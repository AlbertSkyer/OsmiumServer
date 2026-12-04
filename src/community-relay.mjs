import { createRelaySecurity } from "./security/relay-security.mjs";
import { RelayAccountLimits, relayLeaseMs } from "./relay-account-limits.mjs";
import { relayHostname, relayResolver } from "./relay-dns.mjs";
import { createHash, createHmac, createPublicKey, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import https from "node:https";
import { isIP } from "node:net";
import maxmind from "maxmind";
import { WebSocket, WebSocketServer } from "ws";

const roles = ["client", "host"];
const queueLifetimeMs = 120_000;
const queueLimit = 1000;
const requestedBandwidth = { video: 8_000_000, audio: 250_000 };
const validBandwidth = value => Number.isSafeInteger(value) && value >= 1 && value <= 100_000;
const nodeDefinition = `(
  id TEXT PRIMARY KEY, owner TEXT NOT NULL REFERENCES contributor_accounts(id), name TEXT NOT NULL,
  name_key TEXT NOT NULL UNIQUE, ip TEXT NOT NULL, management_port INTEGER NOT NULL,
  user_port INTEGER NOT NULL, credential TEXT NOT NULL, pending TEXT, rotated INTEGER NOT NULL,
  bandwidth_limit_mbps INTEGER NOT NULL DEFAULT 8,
  created_at INTEGER NOT NULL DEFAULT 0, first_online_at INTEGER,
  hostname TEXT, ddns INTEGER NOT NULL DEFAULT 0 CHECK(ddns IN (0,1)),
  paused INTEGER NOT NULL DEFAULT 0 CHECK(paused IN (0,1)),
  upload_limit_mbps INTEGER NOT NULL DEFAULT 8 CHECK(upload_limit_mbps BETWEEN 1 AND 100000),
  download_limit_mbps INTEGER NOT NULL DEFAULT 8 CHECK(download_limit_mbps BETWEEN 1 AND 100000),
  origin_key TEXT, pending_origin_key TEXT
)`;

export const ipv4 = value => String(value ?? "").replace(/^::ffff:/i, "");

export function chinaDate(now = Date.now()) {
  return new Date(now + 8 * 3_600_000).toISOString().slice(0, 10);
}

export function openCommunitySchema(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS contributor_accounts (
      id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, password TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS contributor_otps (
      email TEXT PRIMARY KEY, code TEXT NOT NULL, expires INTEGER NOT NULL, attempts INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS contributor_node_otps (
      owner TEXT PRIMARY KEY, code TEXT NOT NULL, expires INTEGER NOT NULL, attempts INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS contributor_sessions (
      token TEXT PRIMARY KEY, owner TEXT NOT NULL, expires INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS community_nodes ${nodeDefinition};
    CREATE TABLE IF NOT EXISTS contributor_audit (
      seq INTEGER PRIMARY KEY, owner TEXT NOT NULL, at INTEGER NOT NULL, kind TEXT NOT NULL, node TEXT
    );
    CREATE INDEX IF NOT EXISTS contributor_audit_owner ON contributor_audit(owner, kind, seq);
    CREATE TABLE IF NOT EXISTS community_daily (
      node TEXT NOT NULL, day TEXT NOT NULL, region TEXT NOT NULL, isp TEXT NOT NULL,
      succeeded INTEGER NOT NULL DEFAULT 0, failed INTEGER NOT NULL DEFAULT 0,
      upstream INTEGER NOT NULL DEFAULT 0, downstream INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY(node,day,region,isp)
    );
  `);
  const nodeColumns = new Set(db.prepare("PRAGMA table_info(community_nodes)").all().map(column => column.name));
  if (!nodeColumns.has("bandwidth_limit_mbps")) {
    db.exec("ALTER TABLE community_nodes ADD COLUMN bandwidth_limit_mbps INTEGER NOT NULL DEFAULT 0");
  }
  if (!nodeColumns.has("created_at")) {
    db.exec("ALTER TABLE community_nodes ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0");
  }
  if (!nodeColumns.has("first_online_at")) {
    db.exec("ALTER TABLE community_nodes ADD COLUMN first_online_at INTEGER");
  }
  if (!nodeColumns.has("hostname")) {
    db.exec("ALTER TABLE community_nodes ADD COLUMN hostname TEXT");
  }
  if (!nodeColumns.has("ddns")) {
    db.exec("ALTER TABLE community_nodes ADD COLUMN ddns INTEGER NOT NULL DEFAULT 0 CHECK(ddns IN (0,1))");
  }
  if (!nodeColumns.has("paused")) {
    db.exec("ALTER TABLE community_nodes ADD COLUMN paused INTEGER NOT NULL DEFAULT 0 CHECK(paused IN (0,1))");
  }
  if (!nodeColumns.has("upload_limit_mbps")) {
    db.exec(`SAVEPOINT migrate_node_bandwidth;
      ALTER TABLE community_nodes ADD COLUMN upload_limit_mbps INTEGER NOT NULL DEFAULT 8 CHECK(upload_limit_mbps BETWEEN 1 AND 100000);
      ALTER TABLE community_nodes ADD COLUMN download_limit_mbps INTEGER NOT NULL DEFAULT 8 CHECK(download_limit_mbps BETWEEN 1 AND 100000);
      UPDATE community_nodes SET bandwidth_limit_mbps = CASE WHEN bandwidth_limit_mbps BETWEEN 1 AND 100000 THEN bandwidth_limit_mbps ELSE 8 END;
      UPDATE community_nodes SET upload_limit_mbps=bandwidth_limit_mbps, download_limit_mbps=bandwidth_limit_mbps;
      RELEASE migrate_node_bandwidth;`);
  }
  if (!nodeColumns.has("origin_key")) {
    db.exec("ALTER TABLE community_nodes ADD COLUMN origin_key TEXT");
  }
  if (!nodeColumns.has("pending_origin_key")) {
    db.exec("ALTER TABLE community_nodes ADD COLUMN pending_origin_key TEXT");
  }
  const legacyUnique = db.prepare(`SELECT 1 FROM pragma_index_list('community_nodes') AS indexes WHERE origin='u'
    AND (SELECT group_concat(name, ',') FROM pragma_index_info(indexes.name))='ip,user_port'`).get();
  if (legacyUnique) {
    const fields = `id,owner,name,name_key,ip,management_port,user_port,credential,pending,rotated,
      bandwidth_limit_mbps,created_at,first_online_at,hostname,ddns,paused,upload_limit_mbps,
      download_limit_mbps,origin_key,pending_origin_key`;
    db.exec("SAVEPOINT relay_endpoint_claims");
    try {
      db.exec(`CREATE TABLE community_nodes_migrated ${nodeDefinition};
        INSERT INTO community_nodes_migrated(${fields}) SELECT ${fields} FROM community_nodes;
        UPDATE community_nodes_migrated SET first_online_at=0 WHERE created_at=0 AND first_online_at IS NULL;
        DROP TABLE community_nodes;
        ALTER TABLE community_nodes_migrated RENAME TO community_nodes;
        RELEASE relay_endpoint_claims;`);
    } catch (error) {
      db.exec("ROLLBACK TO relay_endpoint_claims; RELEASE relay_endpoint_claims");
      throw error;
    }
  }
  db.exec(`DROP INDEX IF EXISTS community_nodes_host_port;
    CREATE UNIQUE INDEX IF NOT EXISTS community_nodes_verified_ip_port ON community_nodes(ip,user_port)
      WHERE first_online_at IS NOT NULL;
    CREATE UNIQUE INDEX IF NOT EXISTS community_nodes_verified_host_port ON community_nodes(hostname,user_port)
      WHERE hostname IS NOT NULL AND first_online_at IS NOT NULL;`);
}

function distance(a, b) {
  if (!a || !b) return 20_000;
  if ([a.lat, a.lon, b.lat, b.lon].every(Number.isFinite)) {
    const rad = Math.PI / 180;
    const h = Math.sin((a.lat - b.lat) * rad / 2) ** 2 +
      Math.cos(a.lat * rad) * Math.cos(b.lat * rad) * Math.sin((a.lon - b.lon) * rad / 2) ** 2;
    return 12_742 * Math.asin(Math.min(1, Math.sqrt(h)));
  }
  if (a.region && a.region === b.region) return 0;
  return a.country === b.country ? 2_000 : 15_000;
}

function carrier(name) {
  if (/chinanet|china telecom|cn telecom|电信/i.test(name)) return "中国电信";
  if (/cmnet|china mobile|chinamobile|移动/i.test(name)) return "中国移动";
  if (/china unicom|chinaunicom|unicom|联通/i.test(name)) return "中国联通";
  return name;
}

const comparableRegion = name => name?.replace(/(?:省|市|(?:壮族|回族|维吾尔)?自治区)$/, "");

function networkMapGroups(data, owner) {
  const groups = new Map();
  for (const { row, geo, available } of data) {
    if (row.owner === owner) continue;
    const { country = "", region = "", city = "" } = geo;
    const key = JSON.stringify([country, region, city]);
    let group = groups.get(key);
    if (!group) {
      group = { location: { country, region, city, latitude: null, longitude: null }, total: 0, available: 0 };
      groups.set(key, group);
    }
    if (group.location.latitude === null && Number.isFinite(geo.lat) && Number.isFinite(geo.lon)) {
      group.location.latitude = Math.round(geo.lat);
      group.location.longitude = Math.round(geo.lon);
    }
    group.total++;
    group.available += Number(available);
  }
  return [...groups.values()];
}

function isSafeProbeHost(rawHostname) {
  const host = String(rawHostname || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!host || host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) {
    return false;
  }
  const mapped = ipv4(host);
  const family = isIP(mapped);
  if (family === 4) {
    const [a, b, c] = mapped.split(".").map(Number);
    return a > 0 && a < 224 && a !== 10 && a !== 127 &&
      !(a === 100 && b >= 64 && b <= 127) && !(a === 169 && b === 254) &&
      !(a === 172 && b >= 16 && b <= 31) && !(a === 192 && [0, 168].includes(b)) &&
      !(a === 192 && b === 88 && c === 99) && !(a === 198 && [18, 19].includes(b)) &&
      !(a === 198 && b === 51 && c === 100) && !(a === 203 && b === 0 && c === 113);
  }
  if (family === 6) {
    if (mapped === "::" || mapped === "::1") return false;
    if (/^(?:fc|fd|fe[89ab]|ff)/i.test(mapped)) return false;
    return true;
  }
  return true;
}

export class CommunityRelay {
  constructor(db, { city, asn, probe, probes = [], controlOriginFile, maskKey = secret(), clock = Date.now,
    resolveHostname = relayResolver(isPublicIPv4) } = {}) {
    this.db = db;
    this.city = city;
    this.asn = asn;
    this.clock = clock;
    this.probe = probe ?? checkReachability;
    this.resolveHostname = resolveHostname;
    this.probes = probes;
    this.controlOriginFile = controlOriginFile;
    this.maskKey = maskKey;
    this.nodes = new Map();
    this.pendingNodes = new Map();
    this.routes = new Map();
    this.inFlight = new Map();
    this.waiting = new Map();
    this.accountLimits = new RelayAccountLimits();
    this.quotaFenceUntil = 0;
    this.stopping = false;
    this.wss = new WebSocketServer({ noServer: true, maxPayload: 32 * 1024, perMessageDeflate: false });
    openCommunitySchema(db);
  }

  static async open(db, env) {
    const [city, asn] = await Promise.all([
      env.RELAY_GEO_CITY_DB && maxmind.open(env.RELAY_GEO_CITY_DB),
      env.RELAY_GEO_ASN_DB && maxmind.open(env.RELAY_GEO_ASN_DB)
    ]);
    const probes = JSON.parse(env.RELAY_SPEED_PROBES || "[]");
    if (!Array.isArray(probes) || probes.length > 16 || probes.some(item => {
      const url = new URL(item.url);
      return url.protocol !== "https:" || url.username || url.password ||
        !isSafeProbeHost(url.hostname) ||
        url.hostname === new URL(env.PUBLIC_ORIGIN || "https://osmium.fufu.skin").hostname ||
        typeof item.region !== "string" || !item.region || typeof item.isp !== "string" || !item.isp;
    })) throw new Error("Invalid RELAY_SPEED_PROBES configuration");
    if (probes.length && (!city || !asn)) throw new Error("Community relay requires both City and ASN GeoIP databases");
    const relay = new CommunityRelay(db, { city, asn, probes, controlOriginFile: env.RELAY_CONTROL_ORIGIN_FILE?.trim(),
      maskKey: env.APP_SECRET?.length >= 32 ? env.APP_SECRET : secret() });
    relay.quotaFenceUntil = relay.clock() + relayLeaseMs;
    relay.timer = setInterval(() => {
      try { relay.tick(); } catch { console.error("[community-relay] Maintenance failed"); }
    }, 500).unref();
    return relay;
  }

  geo(ip) {
    if (!isIP(ipv4(ip))) return {};
    const city = this.city?.get(ipv4(ip));
    const asn = this.asn?.get(ipv4(ip));
    const names = city?.subdivisions?.[0]?.names;
    return {
      country: city?.country?.iso_code ?? "",
      region: names?.["zh-CN"] ?? names?.en ?? city?.country?.iso_code ?? "",
      city: city?.city?.names?.["zh-CN"] ?? city?.city?.names?.en ?? "",
      accuracyKm: city?.location?.accuracy_radius,
      isp: carrier(asn?.autonomous_system_organization ?? ""),
      lat: city?.location?.latitude, lon: city?.location?.longitude
    };
  }

  audit(owner, kind, node = null) {
    this.db.prepare("INSERT INTO contributor_audit(owner,at,kind,node) VALUES(?,?,?,?)")
      .run(owner, this.clock(), kind, node);
    this.db.prepare(`DELETE FROM contributor_audit WHERE owner=? AND kind=? AND seq <
      COALESCE((SELECT seq FROM contributor_audit WHERE owner=? AND kind=? ORDER BY seq DESC LIMIT 1 OFFSET 999),0)`)
      .run(owner, kind, owner, kind);
  }

  remove(owner, id) {
    if (!this.db.prepare("DELETE FROM community_nodes WHERE owner=? AND id=?").run(owner, id).changes) return false;
    this.pendingNodes.get(id)?.terminate();
    const state = this.nodes.get(id);
    if (state) {
      this.offline(state);
      state.ws.terminate();
      this.nodes.delete(id);
    }
    this.audit(owner, "node_removed", id);
    this.drainQueue();
    return true;
  }

  send(state, message) {
    if (state.ws.readyState !== WebSocket.OPEN || state.ws.bufferedAmount > 128 * 1024) return false;
    try {
      state.ws.send(JSON.stringify(message));
      return true;
    } catch {
      return false;
    }
  }

  record(node, geo, succeeded, failed, input = 0, output = 0) {
    if (!(succeeded || failed || input || output)) return;
    this.db.prepare(`INSERT INTO community_daily VALUES(?,?,?,?,?,?,?,?)
      ON CONFLICT DO UPDATE SET succeeded=succeeded+excluded.succeeded, failed=failed+excluded.failed,
      upstream=upstream+excluded.upstream, downstream=downstream+excluded.downstream`)
      .run(node, chinaDate(this.clock()), geo.traffic ? "" : geo.region || "未知",
        geo.traffic ? "" : geo.isp || "未知", succeeded, failed, input, output);
  }

  score(state, clientGeo, hostGeo) {
    const sameRegion = result => clientGeo.region && comparableRegion(result.region) === comparableRegion(clientGeo.region);
    const path = state.speed.find(result => sameRegion(result) && clientGeo.isp && carrier(result.isp) === clientGeo.isp) ??
      state.speed.find(sameRegion) ??
      state.speed.slice().sort((a, b) => a.latencyMs - b.latencyMs)[0];
    const bandwidth = path
      ? Math.min(path.mbps, state.node.bandwidth_limit_mbps || Infinity)
      : this.nodeCapacity(state) / 1_000_000;
    const capacity = Math.max(1, Math.floor(bandwidth / 16));
    const load = Math.max((state.sessions.size + state.reservations.size) / capacity,
      state.metrics.outBps / Math.max(1, bandwidth * 1_000_000) || 0);
    const sameCarrier = clientGeo.isp && state.geo.isp === clientGeo.isp;
    return distance(clientGeo, state.geo) / 12 + distance(hostGeo, state.geo) / 60 +
      (path?.latencyMs ?? 1000) + 350 * load - (sameCarrier ? 30 : 0);
  }

  bandwidthSettings() {
    this.pruneUnconnectedNodes(this.clock());
    return {
      queueCount: new Set(Array.from(this.waiting.values(), route => route.sid)).size,
      nodes: this.db.prepare(`SELECT id, name, upload_limit_mbps AS uploadLimitMbps,
        download_limit_mbps AS downloadLimitMbps FROM community_nodes ORDER BY name_key`).all()
        .map(node => {
          const state = this.nodes.get(node.id);
          const online = !!state && this.connected(state, this.clock());
          return { ...node, online, applied: online && state.bandwidthApplied,
            outBps: online ? state.metrics.outBps ?? 0 : 0 };
        })
    };
  }

  setBandwidthLimit(id, uploadLimitMbps, downloadLimitMbps, owner = null) {
    if (typeof id !== "string" || !/^[a-f0-9-]{36}$/.test(id) ||
        !validBandwidth(uploadLimitMbps) || !validBandwidth(downloadLimitMbps)) return 400;
    const node = this.db.prepare("SELECT owner, upload_limit_mbps, download_limit_mbps FROM community_nodes WHERE id=?").get(id);
    if (!node || owner !== null && node.owner !== owner) return 404;
    if (node.upload_limit_mbps === uploadLimitMbps && node.download_limit_mbps === downloadLimitMbps) return 200;
    const limitMbps = Math.min(uploadLimitMbps, downloadLimitMbps);
    this.db.prepare(`UPDATE community_nodes SET bandwidth_limit_mbps=?, upload_limit_mbps=?,
      download_limit_mbps=? WHERE id=?`).run(limitMbps, uploadLimitMbps, downloadLimitMbps, id);
    this.audit(node.owner, "bandwidth_limit_changed", id);
    const state = this.nodes.get(id);
    if (state) {
      Object.assign(state.node, { bandwidth_limit_mbps: limitMbps,
        upload_limit_mbps: uploadLimitMbps, download_limit_mbps: downloadLimitMbps });
      if (state.ws.readyState === WebSocket.OPEN) {
        state.bandwidthApplied = false;
        state.bandwidthSentAt = this.clock();
        if (!this.send(state, { type: "bandwidth_limit", ...this.bandwidthLimits(state.node) })) state.ws.terminate();
      }
    }
    this.drainQueue();
    return 200;
  }

  setPaused(owner, id, paused) {
    if (typeof id !== "string" || !/^[a-f0-9-]{36}$/.test(id) || typeof paused !== "boolean") return 400;
    const node = this.db.prepare("SELECT paused FROM community_nodes WHERE id=? AND owner=?").get(id, owner);
    if (!node) return 404;
    if (Boolean(node.paused) === paused) return 200;
    this.db.prepare("UPDATE community_nodes SET paused=? WHERE id=?").run(Number(paused), id);
    const state = this.nodes.get(id);
    if (state) {
      state.node.paused = Number(paused);
      if (paused) {
        for (const pending of this.inFlight.values()) if (pending.ws === state.ws) pending.finish(false);
        for (const routeId of state.sessions) {
          const route = this.routes.get(routeId);
          if (route) this.fail(route, false);
        }
      }
    }
    this.audit(owner, paused ? "node_paused" : "node_resumed", id);
    this.drainQueue();
    return 200;
  }

  nodeCapacity(state) {
    const measured = state.speed.reduce((max, probe) => Math.max(max, probe.mbps), 0) * 1_000_000;
    const configured = state.node.bandwidth_limit_mbps * 1_000_000;
    return Math.min(configured || Infinity, measured || requestedBandwidth.video);
  }

  admission(state, channel, hardBps, capacity = this.nodeCapacity(state)) {
    const estimate = (kind, grantBps = Infinity) =>
      Math.min(grantBps, requestedBandwidth[kind], capacity * (kind === "video" ? 0.75 : 1));
    const committed = Array.from(state.sessions).reduce((sum, id) => {
      const route = this.routes.get(id);
      return sum + estimate(route?.channel ?? "video", route?.grant?.hardBps);
    }, 0);
    const reserved = Array.from(state.reservations).reduce((sum, id) => {
      const grant = this.accountLimits.grants.get(id);
      return grant ? sum + estimate(grant.route.channel, grant.hardBps) : sum;
    }, 0);
    const measuredLoad = state.sessions.size ? Math.max(state.metrics.inBps ?? 0, state.metrics.outBps ?? 0) : 0;
    const load = Math.max(committed, measuredLoad) + reserved;
    return state.bandwidthApplied &&
      load + estimate(channel, hardBps) <= capacity;
  }

  budget(route, state) {
    if (this.clock() < this.quotaFenceUntil || !this.canReserveRoute(state)) return 0;
    const capacity = this.nodeCapacity(state);
    const hardBps = this.accountLimits.budget(route, capacity);
    return hardBps && this.admission(state, route.channel, hardBps, capacity) ? hardBps : 0;
  }

  quotaHeartbeat(state, seq) {
    const grants = [...state.quotaGrants].filter(grant => !grant.retired && grant.ws === state.ws);
    const capacity = this.nodeCapacity(state);
    const committed = grants.reduce((sum, grant) => sum + grant.hardBps, 0);
    const utilization = (state.metrics.outBps || 0) / capacity;
    const pressure = state.quotaPressure ?? 1;
    state.quotaPressure = utilization >= .96 ? Math.max(.65, pressure * .94) :
      utilization <= .80 ? Math.min(1, pressure + .04) : pressure;
    const factor = Math.min(1, capacity / Math.max(1, committed)) * state.quotaPressure;
    const quotas = grants.map(grant => {
      const target = Math.max(8_000, Math.floor(grant.hardBps * factor));
      const bps = Math.min(grant.hardBps, target < grant.bps ? target : Math.min(target, grant.bps * 1.12));
      return { grant, bps: Math.floor(bps) };
    });
    if (!this.send(state, { type: "heartbeat_ack", seq, quotas: quotas.map(({ grant, bps }) => [grant.id, bps]) })) return;
    for (const { grant, bps } of quotas) {
      grant.until = state.last + relayLeaseMs;
      const priorKbps = this.videoKbps(grant);
      grant.bps = bps;
      const currentKbps = this.videoKbps(grant);
      if (grant.route.grant === grant && currentKbps !== priorKbps) grant.route.notifyQuota?.(grant.id, currentKbps);
    }
  }

  videoKbps(grant) {
    return grant.route.channel === "video" ? Math.max(1, Math.floor(grant.bps * .84 / 1000)) : 0;
  }

  releaseRoute(route) {
    if (this.routes.delete(route.id)) this.accountLimits.hold(route.accounts, route.sid, -1);
  }

  request({ sid, channel, clientIp, hostIp, user, hostUser, webController = false, deliver, notifyQueue, notifyQuota }) {
    const id = `${sid}:${channel}`;
    const existing = this.routes.get(id);
    if (existing) {
      existing.deliver = deliver;
      existing.notifyQuota = notifyQuota;
      if (notifyQueue) existing.notifyQueue = notifyQueue;
      if (existing.status === "offered") deliver(existing);
      if (existing.status === "queued" && notifyQueue) notifyQueue(existing.queueStatus);
      return;
    }
    const accounts = [...new Set([user, hostUser].filter(Boolean))];
    if (!user || !this.accountLimits.canOpen(accounts, sid)) return deliver(null, "account_limit");
    const route = { id, sid, channel, user, accounts, webController, clientGeo: this.geo(clientIp), hostGeo: this.geo(hostIp),
      deliver, notifyQueue, notifyQuota, tried: new Map() };
    this.accountLimits.hold(accounts, sid, 1);
    this.routes.set(id, route);
    if (notifyQueue && this.waiting.size && this.candidates(route).length) {
      this.enqueue(route);
      this.drainQueue();
    } else {
      this.assign(route);
    }
  }

  enqueue(route) {
    route.status = "queued";
    route.queueDeadline ??= this.clock() + queueLifetimeMs;
    if (this.waiting.size >= queueLimit || route.queueDeadline <= this.clock()) return this.finishUnavailable(route);
    this.waiting.set(route.id, route);
    this.notifyQueue();
  }

  notifyQueue() {
    const sessions = [...new Set(Array.from(this.waiting.values(), route => route.sid))];
    const positions = new Map(sessions.map((sid, index) => [sid, index + 1]));
    for (const route of this.waiting.values()) {
      const position = positions.get(route.sid);
      const total = sessions.length;
      if (position === route.queueStatus?.position && total === route.queueStatus.total) continue;
      route.queueStatus = { position, total };
      route.notifyQueue(route.queueStatus);
    }
  }

  drainQueue() {
    for (const route of this.waiting.values()) {
      const candidates = this.candidates(route);
      if (route.queueDeadline <= this.clock() || !candidates.length) {
        this.finishUnavailable(route);
      } else if (candidates.some(node => this.budget(route, node))) {
        this.waiting.delete(route.id);
        void this.assign(route);
      }
    }
    this.notifyQueue();
  }

  finishUnavailable(route) {
    this.waiting.delete(route.id);
    if (!route.tried.size) this.record("", route.clientGeo, 0, 1);
    this.drop(route);
    this.releaseRoute(route);
    route.deliver(null);
  }

  pending(sid) {
    return ["video", "audio"].some(channel =>
      ["assigning", "queued", "offered"].includes(this.routes.get(`${sid}:${channel}`)?.status));
  }

  async assign(route) {
    route.status = "assigning";
    const deadline = performance.now() + 9000;
    const saturatedConnections = new Set();
    try {
      while (this.routes.get(route.id) === route && performance.now() < deadline) {
        const candidates = this.candidates(route).filter(state => !saturatedConnections.has(state.ws))
          .map(state => ({ state, hardBps: this.budget(route, state) }))
          .filter(candidate => candidate.hardBps > 0);
        const candidate = candidates.find(entry => entry.hardBps >= requestedBandwidth[route.channel]) ?? candidates[0];
        if (!candidate) break;
        const { state, hardBps } = candidate;
        const connection = state.ws;
        route.tried.set(state.node.id, connection);
        const { routeId, expires, tokens, relayCredentials } = this.reserveCredentials(state, route);
        state.reservations.add(routeId);
        route.pendingId = routeId;
        const grant = this.accountLimits.reserve(route, state, routeId, hardBps, this.clock());
        let proofs;
        try {
          proofs = await new Promise(resolve => {
            const finish = success => {
              clearTimeout(timer);
              this.inFlight.delete(routeId);
              resolve(success);
            };
            const timer = setTimeout(() => finish(false), 1_800);
            this.inFlight.set(routeId, { ws: connection, finish });
            if (this.send(state, { type: "prepare", routeId, key: route.id, sid: route.sid, channel: route.channel,
              expires, hardBps, quotaSeq: state.lastSeq, webController: route.webController, ...relayCredentials })) {
              grant.until = state.last + relayLeaseMs;
            } else finish(false);
          });
        } finally {
          state.reservations.delete(routeId);
          route.pendingId = null;
        }
        const currentConnection = state.ws === connection && this.available(state, this.clock());
        const saturated = proofs && currentConnection &&
          (!this.canReserveRoute(state) || !this.admission(state, route.channel, hardBps));
        if (!proofs || saturated || !currentConnection || this.routes.get(route.id) !== route) {
          this.accountLimits.retire(grant);
          if (state.ws === connection) this.send(state, { type: "revoke", routeId });
          if (!proofs && currentConnection && this.routes.get(route.id) === route) this.record(state.node.id, route.clientGeo, 0, 1);
          if (saturated) {
            route.tried.delete(state.node.id);
            saturatedConnections.add(connection);
          }
          continue;
        }
        const path = `wss://${state.node.hostname ?? state.node.ip}:${state.node.user_port}/${route.channel === "audio" ? "relay-audio" : "relay"}`;
        Object.assign(route, { routeId, path, expires, tokens, proofs, node: state, grant,
          authorized: new Set(), authReplies: new Map(), ready: new Set(), status: "offered" });
        state.sessions.add(route.id);
        route.deliver(route);
        return;
      }
    } catch {
      console.error("[community-relay] Route allocation failed");
      if (this.routes.get(route.id) === route) this.finishUnavailable(route);
      return;
    }
    if (this.routes.get(route.id) !== route) return;
    if (route.notifyQueue && this.candidates(route).length) {
      this.enqueue(route);
    } else {
      this.finishUnavailable(route);
    }
  }

  drop(route) {
    if (!route.node) return;
    for (const respond of route.authReplies.values()) respond(false);
    route.authReplies.clear();
    route.node.sessions.delete(route.id);
    this.accountLimits.retire(route.grant);
    this.send(route.node, { type: "revoke", routeId: route.routeId });
    route.node = null;
    route.tokens = null;
    route.proofs = null;
    route.grant = null;
  }

  fail(route, countFailure = true) {
    if (!["offered", "active"].includes(route.status)) return;
    if (countFailure) this.record(route.node.node.id, route.clientGeo, 0, 1);
    route.tried.set(route.node.node.id, route.grant.ws);
    this.drop(route);
    this.assign(route);
  }

  close(sid) {
    for (const channel of ["video", "audio"]) {
      const id = `${sid}:${channel}`, route = this.routes.get(id);
      if (!route) continue;
      this.releaseRoute(route);
      this.waiting.delete(id);
      this.inFlight.get(route.pendingId)?.finish(false);
      this.drop(route);
    }
    this.drainQueue();
  }

  rejectPending() {
    for (const route of this.routes.values()) {
      if (route.status === "active") continue;
      this.inFlight.get(route.pendingId)?.finish(false);
      this.finishUnavailable(route);
    }
  }

  snapshot(owner) {
    const now = this.clock(), day = chinaDate(now);
    this.pruneUnconnectedNodes(now);
    const summarize = (row, state) => {
      const available = !!state && this.available(state, now);
      const connected = !!state && this.connected(state, now);
      const health = row.paused ? "paused" : available ? "available" : connected ? "unavailable" : "offline";
      const { activeUsers = 0, inBps = 0, outBps = 0, dailyUsers = 0, monthlyUsers = 0, pingMs = 0 } = state?.metrics ?? {};
      const rates = state?.speed?.map(result => result.mbps).sort((a, b) => a - b) ?? [];
      const typicalMbps = rates[Math.floor((rates.length - 1) / 2)] ?? 0;
      const tier = !typicalMbps ? null : typicalMbps >= 200 ? "high" : typicalMbps >= 50 ? "standard" : "entry";
      return { available, health, activeUsers: available ? activeUsers : 0, inBps: available ? inBps : 0,
        outBps: available ? outBps : 0, dailyUsers, monthlyUsers, pingMs: available ? pingMs : null, tier };
    };
    const rows = this.db.prepare(`SELECT id,owner,name,ip,hostname,ddns,paused,management_port,user_port,
      upload_limit_mbps,download_limit_mbps,created_at,first_online_at FROM community_nodes`).all();
    const data = rows.map(row => {
      const state = this.nodes.get(row.id);
      return { row, state, geo: state?.geo ?? this.geo(row.ip), ...summarize(row, state) };
    });
    const totals = data.reduce((acc, node) => {
      acc[node.available ? "available" : "unavailable"]++;
      acc.inBps += node.inBps;
      acc.outBps += node.outBps;
      return acc;
    }, { available: 0, unavailable: 0, inBps: 0, outBps: 0 });
    totals.activeUsers = new Set([...this.routes.values()].filter(route => route.status === "active").map(route => route.user)).size;
    const channelTotals = `COALESCE(sum(succeeded) FILTER (WHERE node<>''),0) AS succeeded,
      COALESCE(sum(failed) FILTER (WHERE node<>''),0) AS failed,
      COALESCE(sum(failed) FILTER (WHERE node=''),0) AS unassigned`;
    const dayTotals = this.db.prepare(`SELECT COALESCE(sum(upstream),0) AS ingress,
      COALESCE(sum(downstream),0) AS egress, ${channelTotals} FROM community_daily WHERE day=?`).get(day);
    const by = field => this.db.prepare(`SELECT ${field} AS name, ${channelTotals}
      FROM community_daily WHERE day=? AND ${field}<>'' GROUP BY ${field} ORDER BY name`).all(day);
    const publicNodes = data.map(({ row, geo, available, tier, activeUsers, inBps, outBps }) =>
      ({ label: this.displayNodeId(row.id), region: geo.region || "未知",
        isp: geo.isp || "未知", available, tier, activeUsers, inBps, outBps }));
    let nodes, mapGroups;
    if (owner) {
      const daily = new Map(this.db.prepare(`SELECT d.node, sum(d.succeeded) AS succeeded, sum(d.failed) AS failed,
        sum(d.upstream) AS ingress, sum(d.downstream) AS egress FROM community_daily d
        INNER JOIN community_nodes n ON n.id=d.node WHERE d.day=? AND n.owner=? GROUP BY d.node`)
        .all(day, owner).map(row => [row.node, row]));
      nodes = data.filter(entry => entry.row.owner === owner).map(({ row, state, geo, ...metrics }) => ({
        id: row.id, name: row.name, ip: row.ip, managementPort: row.management_port, userPort: row.user_port,
        hostname: row.hostname, ddns: Boolean(row.ddns), paused: Boolean(row.paused),
        uploadLimitMbps: row.upload_limit_mbps, downloadLimitMbps: row.download_limit_mbps,
        cpuPercent: state && this.connected(state, now) ? state.metrics.cpuPercent ?? null : null,
        memoryPercent: state && this.connected(state, now) ? state.metrics.memoryPercent ?? null : null,
        createdAt: row.created_at || 0,
        firstOnlineAt: row.first_online_at || null,
        unconnectedExpiresAt: row.created_at > 0 && !row.first_online_at ? row.created_at + UNCONNECTED_NODE_TTL : null,
        location: this.nodeLocation(geo),
        speed: state?.speed ?? [], ...metrics, today: daily.get(row.id) ?? { succeeded: 0, failed: 0, ingress: 0, egress: 0 }
      }));
      mapGroups = networkMapGroups(data, owner);
    }
    const geoAttribution = [this.city, this.asn].some(db => /^db-?ip\b/i.test(db?.metadata?.databaseType ?? "")) ? "db-ip" : null;
    return { totals: { ...totals, ...dayTotals }, regions: by("region"), networks: by("isp"), publicNodes, nodes, mapGroups, geoAttribution };
  }

  nodeLocation(geo) {
    return { country: geo.country || "", region: geo.region || "", city: geo.city || "",
      latitude: Number.isFinite(geo.lat) ? geo.lat : null, longitude: Number.isFinite(geo.lon) ? geo.lon : null,
      accuracyKm: Number.isFinite(geo.accuracyKm) ? geo.accuracyKm : null };
  }

  shutdown() {
    this.stopping = true;
    clearInterval(this.timer);
    for (const ws of this.wss.clients) ws.terminate();
    this.wss.close();
  }
}

const { helpers, methods } = createRelaySecurity({
  WebSocket,
  chinaDate,
  createHash,
  createHmac,
  createPublicKey,
  https,
  ipv4,
  isIP,
  randomBytes,
  randomUUID,
  relayHostname,
  roles,
  validBandwidth,
  timingSafeEqual
});
const {
  UNCONNECTED_NODE_TTL,
  checkReachability,
  digest,
  isPublicIPv4,
  secret,
  validRelayPublicKey
} = helpers;
Object.defineProperties(CommunityRelay.prototype, Object.fromEntries(
  Object.entries(methods).map(([name, value]) => [name, { value, configurable: true, writable: true }])
));
export { UNCONNECTED_NODE_TTL, secret, digest, validRelayPublicKey, isPublicIPv4 };
