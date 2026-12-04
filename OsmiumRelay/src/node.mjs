import { createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { chmodSync, readFileSync, mkdirSync, writeFileSync, renameSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import { isIP } from "node:net";
import { dirname, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { WebSocket, WebSocketServer } from "ws";

const sha256 = value => createHash("sha256").update(value).digest("hex");
const hex = value => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const date = () => new Date(Date.now() + 8 * 3_600_000).toISOString().slice(0, 10);
const securelyEquals = (a, b) => hex(a) && hex(b) && timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
const normalizeRemoteIp = raw => String(raw ?? "").replace(/^::ffff:/i, "");

export function isPublicProbeHost(rawHostname) {
  const host = String(rawHostname ?? "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!host || host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) {
    return false;
  }
  const mapped = normalizeRemoteIp(host);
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

function encryptedBatch(data) {
  if (!Buffer.isBuffer(data)) return false;
  let next = 0;
  while (next < data.length) {
    if (data.length - next < 46) return false;
    const size = data.readUInt16LE(next);
    next += 2;
    if (size < 44 || size > 32_768 || next + size > data.length ||
        data.readUInt32BE(next) !== 0x4f534d31 || data[next + 4] !== 2 || data[next + 5] !== 0x10) return false;
    next += size;
  }
  return next !== 0;
}

const accountMaxBps = 100_000_000;
const quotaLeaseMs = 12_000;
const burstWindowMs = 20;
const maxFlowPendingBytes = 2 * 1024 * 1024;
const maxTotalPendingBytes = 64 * 1024 * 1024;
const peerSoftBufferBytes = 1024 * 1024;
const peerResumeBufferBytes = 512 * 1024;
const peerHardBufferBytes = 4 * 1024 * 1024;
const peerStallTimeoutMs = 4_000;
const browserRelayProtocol = "osmium-relay-v2";

export function createDataPlane({ ready, metrics, paired, unpaired, requireQuota = false, maxFailedUpgradesPerIp = 30 }) {
  const rooms = new Map(), keys = new Map();
  const outgoing = new Map();
  const failedUpgrades = new Map();
  let limitMbps = 0, updatedAt = performance.now(), credit = 0, timer;
  let pendingBytes = 0;
  const wss = new WebSocketServer({
    noServer: true, maxPayload: 128 * 1024, maxFragments: 256, maxBufferedChunks: 1024,
    perMessageDeflate: false,
    handleProtocols: protocols => protocols.has(browserRelayProtocol) ? browserRelayProtocol : false
  });

  function isUpgradeBlocked(ip, now) {
    const entry = failedUpgrades.get(ip);
    if (!entry) return false;
    if (entry.until <= now) {
      failedUpgrades.delete(ip);
      return false;
    }
    return entry.count >= maxFailedUpgradesPerIp;
  }

  function recordFailedUpgrade(ip, now) {
    if (!ip) return;
    if (failedUpgrades.size > 4096 && !failedUpgrades.has(ip)) {
      for (const [k, v] of failedUpgrades) if (v.until <= now) failedUpgrades.delete(k);
      if (failedUpgrades.size > 4096) {
        const drop = Math.max(1, Math.floor(failedUpgrades.size / 4));
        let removed = 0;
        for (const k of failedUpgrades.keys()) {
          failedUpgrades.delete(k);
          if (++removed >= drop) break;
        }
      }
    }
    const prev = failedUpgrades.get(ip);
    if (!prev || prev.until <= now) {
      failedUpgrades.set(ip, { count: 1, until: now + 60_000 });
    } else {
      prev.count += 1;
    }
  }

  function refillNode(now) {
    if (!limitMbps) return Infinity;
    const bytesPerMs = limitMbps * 125;
    credit = Math.min(bytesPerMs * burstWindowMs, credit + (now - updatedAt) * bytesPerMs);
    updatedAt = now;
    return credit;
  }

  function refillQuota(quota, now) {
    if (!quota) return Infinity;
    const bytesPerMs = quota.bps / 8000;
    quota.credit = Math.min(bytesPerMs * burstWindowMs, quota.credit + (now - quota.updatedAt) * bytesPerMs);
    quota.updatedAt = now;
    return quota.credit;
  }

  function discard(ws) {
    const flow = outgoing.get(ws);
    if (!flow) return;
    pendingBytes -= flow.pendingBytes;
    outgoing.delete(ws);
  }

  function forward(peer, data, binary, fin) {
    peer.send(data, { binary, fin }, error => {
      if (binary && !error) metrics.outBytes += data.length;
    });
  }

  function flush() {
    timer = undefined;
    const now = performance.now();
    const bytesPerMs = limitMbps * 125;
    refillNode(now);
    let blocked = 0;
    let nextDelayMs = 5;
    while (outgoing.size > blocked) {
      const [ws, flow] = outgoing.entries().next().value;
      const quota = flow.room.quota;
      if (quota && quota.until <= now) {
        revoke(flow.routeId);
        continue;
      }
      if (flow.peer.readyState !== WebSocket.OPEN || flow.peer.bufferedAmount > peerHardBufferBytes) {
        revoke(flow.routeId);
        continue;
      }
      
      if (flow.peer.bufferedAmount > peerSoftBufferBytes) {
        if (!flow.stalledSince) flow.stalledSince = now;
        else if (now - flow.stalledSince >= peerStallTimeoutMs) {
          revoke(flow.routeId);
          continue;
        }
        outgoing.delete(ws);
        outgoing.set(ws, flow);
        blocked++;
        nextDelayMs = Math.min(nextDelayMs, 4);
        continue;
      }
      if (flow.stalledSince && flow.peer.bufferedAmount <= peerResumeBufferBytes) {
        flow.stalledSince = 0;
      }
      const packet = flow.packets[0];
      const remaining = packet.data.length - packet.offset;
      const quotaBytesPerMs = quota ? quota.bps / 8000 : Infinity;
      const quotaAvail = refillQuota(quota, now);
      const nodeAvail = limitMbps ? credit : Infinity;
      const rate = Math.min(limitMbps ? bytesPerMs : Infinity, quotaBytesPerMs);
      const maxAtomic = Math.floor(rate * burstWindowMs);
      const avail = Math.floor(Math.min(nodeAvail, quotaAvail));

      
      
      let size;
      if (packet.offset === 0 && remaining <= maxAtomic) {
        if (avail < remaining) {
          const waitNode = limitMbps && remaining > nodeAvail ? (remaining - nodeAvail) / bytesPerMs : 0;
          const waitQuota = quota && remaining > quotaAvail ? (remaining - quotaAvail) / quotaBytesPerMs : 0;
          const neededMs = Math.max(waitNode, waitQuota);
          if (neededMs > 0) nextDelayMs = Math.min(nextDelayMs, neededMs);
          outgoing.delete(ws);
          outgoing.set(ws, flow);
          blocked++;
          continue;
        }
        size = remaining;
      } else {
        const minimum = Math.min(remaining, packet.binary ? Math.max(1, Math.floor(rate * 5)) : 1);
        size = Math.min(remaining, avail);
        if (size < minimum || (!packet.binary && size < remaining && rate * burstWindowMs >= remaining)) {
          const target = !packet.binary && rate * burstWindowMs >= remaining ? remaining : minimum;
          const waitNode = limitMbps && target > nodeAvail ? (target - nodeAvail) / bytesPerMs : 0;
          const waitQuota = quota && target > quotaAvail ? (target - quotaAvail) / quotaBytesPerMs : 0;
          const neededMs = Math.max(waitNode, waitQuota);
          if (neededMs > 0) nextDelayMs = Math.min(nextDelayMs, neededMs);
          outgoing.delete(ws);
          outgoing.set(ws, flow);
          blocked++;
          continue;
        }
      }

      const end = packet.offset + size;
      const done = end === packet.data.length;
      const slice = packet.offset === 0 && done ? packet.data : packet.data.subarray(packet.offset, end);
      forward(flow.peer, slice, packet.binary, done);
      if (limitMbps) credit -= size;
      if (quota) quota.credit -= size;
      pendingBytes -= size;
      flow.pendingBytes -= size;
      packet.offset = end;
      if (done) flow.packets.shift();
      outgoing.delete(ws);
      if (flow.packets.length) outgoing.set(ws, flow);
      else if (ws.readyState === WebSocket.OPEN) ws.resume();
      blocked = 0;
    }
    if (outgoing.size) {
      timer = setTimeout(flush, Math.max(1, Math.min(5, Math.ceil(nextDelayMs)))).unref();
    }
  }

  function setBandwidth(value) {
    if (!Number.isSafeInteger(value) || value < 0 || value > 100_000) return false;
    if (limitMbps !== value) {
      limitMbps = value;
      updatedAt = performance.now();
      credit = value ? value * 125 * burstWindowMs : 0;
      clearTimeout(timer);
      flush();
    }
    return true;
  }

  function transmit(room, ws, peer, data, binary) {
    const now = performance.now();
    const quota = room.quota;
    if (quota && quota.until <= now) return revoke(room.routeId);
    
    
    if (!binary) {
      return forward(peer, data, false, true);
    }
    
    
    if (!outgoing.has(ws) && peer.bufferedAmount <= peerSoftBufferBytes) {
      const nodeAvail = refillNode(now);
      const quotaAvail = refillQuota(quota, now);
      if (data.length <= nodeAvail && data.length <= quotaAvail) {
        if (limitMbps) credit -= data.length;
        if (quota) quota.credit -= data.length;
        return forward(peer, data, true, true);
      }
    }
    const flow = outgoing.get(ws) ?? { peer, room, routeId: room.routeId, packets: [], pendingBytes: 0, stalledSince: 0 };
    if (pendingBytes + data.length > maxTotalPendingBytes || flow.pendingBytes + data.length > maxFlowPendingBytes) {
      return revoke(room.routeId);
    }
    flow.packets.push({ data, binary, offset: 0 });
    flow.pendingBytes += data.length;
    pendingBytes += data.length;
    outgoing.set(ws, flow);
    ws.pause();
    if (!timer) flush();
  }

  function revoke(routeId) {
    const room = rooms.get(routeId);
    if (!room) return;
    rooms.delete(routeId);
    if (keys.get(room.key) === routeId) keys.delete(room.key);
    if (room.paired) unpaired(room);
    for (const ws of Object.values(room.peers)) {
      discard(ws);
      ws.terminate();
    }
  }

  function prepare(msg, until) {
    if (!ready() || rooms.size >= 500 || rooms.has(msg.routeId) ||
        !/^[0-9a-f-]{36}$/.test(msg.routeId ?? "") || !/^[0-9a-f]{32}$/i.test(msg.sid ?? "") ||
        !["video", "audio"].includes(msg.channel) || msg.key !== `${msg.sid}:${msg.channel}` ||
        !Number.isSafeInteger(msg.expires) || msg.expires <= Date.now() || msg.expires > Date.now() + 60_000 ||
        !["client", "host"].every(role => hex(msg.tokens?.[role])) ||
        msg.tokens.client === msg.tokens.host || ![msg.dayUser, msg.monthUser, msg.activeUser].every(hex)) return false;
    const existing = keys.get(msg.key);
    const hasQuota = Number.isSafeInteger(msg.hardBps) && msg.hardBps >= 8000 && msg.hardBps <= accountMaxBps &&
      Number.isFinite(until) && until > performance.now();
    if (requireQuota && !hasQuota) return false;
    if (existing) revoke(existing);
    const proofs = { client: randomBytes(32).toString("hex"), host: randomBytes(32).toString("hex") };
    const quota = hasQuota
      ? { hardBps: msg.hardBps, bps: msg.hardBps, until, credit: (msg.hardBps / 8000) * burstWindowMs, updatedAt: performance.now() }
      : null;
    const room = { ...msg, proofs, peers: {}, flow: {}, paired: false, quota };
    rooms.set(msg.routeId, room);
    keys.set(msg.key, msg.routeId);
    return { client: sha256(proofs.client), host: sha256(proofs.host) };
  }

  function renewQuotas(entries, until) {
    if (!Array.isArray(entries) || !Number.isFinite(until) || until <= performance.now()) return;
    for (const entry of entries.slice(0, 500)) {
      if (!Array.isArray(entry)) continue;
      const [id, bps] = entry;
      const quota = rooms.get(id)?.quota;
      if (!quota || !Number.isSafeInteger(bps) || bps < 8000 || bps > quota.hardBps || until < quota.until) continue;
      quota.until = until;
      if (quota.bps !== bps) {
        quota.bps = bps;
        quota.credit = Math.min(quota.credit, bps / 400);
        quota.updatedAt = performance.now();
      }
    }
  }

  function authorize(routeId) {
    const room = rooms.get(routeId);
    if (!ready() || !room || room.paired || Date.now() >= room.expires ||
        !["client", "host"].every(role => room.peers[role]?.readyState === WebSocket.OPEN)) return;
    room.paired = true;
    paired(room);
    const control = JSON.stringify({ type: "relay_peer_ready", routeId, sessionId: room.sid, channel: room.channel,
      flowControl: room.channel === "video" && room.flow.client && room.flow.host });
    for (const peer of Object.values(room.peers)) peer.send(control);
  }

  function upgrade(req, socket, head) {
    socket.on("error", () => {});
    const now = Date.now();
    const remoteIp = normalizeRemoteIp(socket.remoteAddress);
    const deny = (status = "403 Forbidden", countFailure = true) => {
      if (countFailure) recordFailedUpgrade(remoteIp, now);
      socket.end(`HTTP/1.1 ${status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
    };
    if (isUpgradeBlocked(remoteIp, now)) return deny("429 Too Many Requests", false);
    if (!ready() || !req.url || req.url.length > 1024) return deny();
    let url;
    try { url = new URL(req.url, "http://node.invalid"); } catch { return deny(); }
    const channel = url.pathname === "/relay" ? "video" : url.pathname === "/relay-audio" ? "audio" : null;
    const role = url.searchParams.get("role");
    const room = rooms.get(url.searchParams.get("routeId"));
    const protocols = req.headers["sec-websocket-protocol"];
    const browserToken = !req.headers.authorization && role === "client" && typeof protocols === "string"
      ? protocols.match(/^osmium-relay-v2,\s*relay-auth\.([a-f0-9]{64})$/)?.[1] : undefined;
    const token = req.headers.authorization?.match(/^Bearer ([a-f0-9]{64})$/)?.[1] || browserToken;
    if (!channel || !room || !["client", "host"].includes(role) || !token ||
        !securelyEquals(sha256(token), room.tokens[role])) return deny();
    if (room.channel !== channel || room.sid !== url.searchParams.get("sessionId") ||
        now >= room.expires) return deny();
    wss.handleUpgrade(req, socket, head, ws => {
      socket.setNoDelay?.(true);
      socket.setKeepAlive?.(true, 15_000);
      delete room.tokens[role];
      room.peers[role] = ws;
      room.flow[role] = room.webController !== true && url.searchParams.get("flow") === "1";
      ws.on("error", () => revoke(room.routeId));
      ws.on("close", () => revoke(room.routeId));
      const other = role === "host" ? "client" : "host";
      const proof = room.proofs[role];
      delete room.proofs[role];
      ws.send(JSON.stringify({ type: "relay_auth_challenge", routeId: room.routeId, proof }));
      ws.on("message", (data, binary) => {
        if (!room.paired) return;
        const peer = room.peers[other];
        if (binary) {
          if (!encryptedBatch(data)) return revoke(room.routeId);
          metrics.inBytes += data.length;
        }
        if (peer?.readyState !== WebSocket.OPEN) return;
        if (peer.bufferedAmount > peerHardBufferBytes) return revoke(room.routeId);
        if (binary) {
          transmit(room, ws, peer, data, true);
        } else if (role === "client" && channel === "video" && room.flow.host && room.flow.client &&
            data.length <= 64 && /^\{"type":"relay_ack","bytes":\d{1,16}\}$/.test(data.toString())) {
          transmit(room, ws, peer, data, false);
        }
      });
    });
  }

  return { prepare, authorize, revoke, upgrade, rooms, setBandwidth, renewQuotas, get limitMbps() { return limitMbps; }, close() {
    clearTimeout(timer);
    for (const id of rooms.keys()) revoke(id);
    wss.close();
  } };
}

export function readProbes(probes, mainHost, ownIp) {
  if (!Array.isArray(probes) || probes.length < 1 || probes.length > 16) {
    throw new Error("Main server must supply 1–16 mainland speed probes");
  }
  return probes.map(({ region, isp, url }) => {
    const endpoint = new URL(url);
    if (endpoint.protocol !== "https:" || endpoint.username || endpoint.password ||
        !isPublicProbeHost(endpoint.hostname) ||
        [mainHost, ownIp].includes(endpoint.hostname) ||
        typeof region !== "string" || !region.trim() || typeof isp !== "string" || !isp.trim()) {
      throw new Error("Each speed probe needs an external HTTPS endpoint, region and carrier");
    }
    return { region, isp, url: endpoint.href };
  });
}

async function measure({ url, region, isp }) {
  const signal = AbortSignal.timeout(8_000);
  const probe = async method => fetch(url, { method, signal, redirect: "error",
    headers: method === "GET" ? { Range: "bytes=0-1048575", "Cache-Control": "no-cache" } : undefined });
  const start = performance.now(), head = await probe("HEAD");
  await head.body?.cancel().catch(() => {});
  if (!head.ok) throw new Error("Speed probe unavailable");
  const latencyMs = performance.now() - start;
  const download = performance.now(), res = await probe("GET");
  if (!res.ok || !res.body) throw new Error("Speed probe download failed");
  const reader = res.body.getReader();
  let bytes = 0;
  try {
    while (bytes < 1_048_576) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += Math.min(value.length, 1_048_576 - bytes);
    }
  } finally { await reader.cancel().catch(() => {}); }
  if (bytes < 262_144) throw new Error("Speed probe sample is too small");
  return { region, isp, latencyMs: Math.max(1, latencyMs), mbps: bytes * 8 / Math.max(1, performance.now() - download) / 1000 };
}

function startNode(env) {
  const main = new URL("/internal/community-relay", env.RELAY_MAIN_ORIGIN);
  if (main.protocol !== "https:" || main.username || main.password) throw new Error("RELAY_MAIN_ORIGIN must use HTTPS");
  main.protocol = "wss:";
  const config = env.RELAY_CONFIG_FILE
    ? JSON.parse(readFileSync(env.RELAY_CONFIG_FILE, "utf8").replace(/^\uFEFF/, "")) : {};
  const node = {
    id: env.RELAY_NODE_ID ?? config.id, name: env.RELAY_NODE_NAME ?? config.name,
    ip: env.RELAY_PUBLIC_IP ?? config.ip,
    managementPort: Number(env.RELAY_MANAGEMENT_PORT ?? config.managementPort),
    userPort: Number(env.RELAY_USER_PORT ?? config.userPort)
  };
  if (!/^[0-9a-f-]{36}$/.test(node.id ?? "") || !node.name || isIP(node.ip) !== 4 ||
      ![node.managementPort, node.userPort].every(p => Number.isInteger(p) && p > 0 && p <= 65535) ||
      node.managementPort === node.userPort) throw new Error("Invalid node identity or ports");

  const data = resolve(env.RELAY_DATA_DIR ?? "data");
  mkdirSync(data, { recursive: true, mode: 0o700 });
  try { chmodSync(data, 0o700); } catch {}
  const credentialFile = resolve(data, "credential");
  let password;
  try { password = readFileSync(credentialFile, "utf8").trim(); }
  catch (err) { if (err.code !== "ENOENT") throw err; password = env.RELAY_NODE_PASSWORD ?? config.password; }
  if (!hex(password)) throw new Error("A 64-character node password is required");
  const managementSecret = randomBytes(32).toString("hex");
  const bootId = randomUUID();

  const db = new DatabaseSync(resolve(data, "stats.sqlite"));
  db.exec("CREATE TABLE IF NOT EXISTS connected_users(period TEXT, user TEXT, PRIMARY KEY(period,user))");
  const addUser = db.prepare("INSERT OR IGNORE INTO connected_users VALUES(?,?)");
  const countUsers = db.prepare("SELECT count(*) AS count FROM connected_users WHERE period=?");
  const active = new Map(), metrics = { inBytes: 0, outBytes: 0 };
  let control, verified = false, lastAck = 0, nonce, proof, listenersReady, stopping = false;
  const plane = createDataPlane({
    requireQuota: true,
    ready: () => verified && Date.now() - lastAck < 10_000,
    metrics,
    paired(room) {
      const current = date();
      active.set(room.activeUser, (active.get(room.activeUser) ?? 0) + 1);
      addUser.run(current, room.dayUser);
      addUser.run(current.slice(0, 7), room.monthUser);
    },
    unpaired(room) {
      const count = (active.get(room.activeUser) ?? 1) - 1;
      if (count) active.set(room.activeUser, count);
      else active.delete(room.activeUser);
    }
  });

  const tls = () => ({ cert: readFileSync(env.RELAY_TLS_CERT), key: readFileSync(env.RELAY_TLS_KEY), minVersion: "TLSv1.2" });
  const user = https.createServer(tls(), (req, res) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Connection", "close");
    if (req.method === "GET" && nonce && req.url === `/community-probe/${nonce}`) {
      res.writeHead(204, { "X-Osmium-Proof": proof }).end();
    } else res.writeHead(404).end();
  });
  user.maxConnections = 1_200;
  const maxConnectionsPerIp = 64;
  const activeSocketsPerIp = new Map();
  user.on("connection", socket => {
    const ip = normalizeRemoteIp(socket.remoteAddress);
    if (!ip) return;
    const count = (activeSocketsPerIp.get(ip) ?? 0) + 1;
    if (count > maxConnectionsPerIp) {
      socket.destroy();
      return;
    }
    activeSocketsPerIp.set(ip, count);
    socket.once("close", () => {
      const next = (activeSocketsPerIp.get(ip) ?? 1) - 1;
      if (next > 0) activeSocketsPerIp.set(ip, next);
      else activeSocketsPerIp.delete(ip);
    });
  });
  user.on("upgrade", plane.upgrade);
  const management = http.createServer(async (req, res) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Cache-Control", "no-store");
    if (req.method === "GET" && req.url === "/health") {
      return res.writeHead(verified && Date.now() - lastAck < 10_000 ? 204 : 503).end();
    }
    if (req.method !== "POST" || req.url !== "/control" ||
        !securelyEquals(req.headers["x-osmium-local-key"], managementSecret)) return res.writeHead(404).end();
    try {
      const cl = req.headers["content-length"];
      if (cl !== undefined) {
        const declared = Number(cl);
        if (!Number.isFinite(declared) || declared < 0 || declared > 32 * 1024) {
          return res.writeHead(413).end();
        }
      }
      const chunks = [];
      let length = 0;
      for await (const chunk of req) {
        length += chunk.length;
        if (length > 32 * 1024) throw new Error("Request is too large");
        chunks.push(chunk);
      }
      const msg = JSON.parse(Buffer.concat(chunks).toString());
      let reply;
      if (msg.type === "rotate") {
        if (msg.id !== node.id || msg.ip !== node.ip || msg.managementPort !== node.managementPort || !hex(msg.password)) {
          return res.writeHead(400).end();
        }
        writeFileSync(`${credentialFile}.tmp`, msg.password + "\n", { mode: 0o600 });
        renameSync(`${credentialFile}.tmp`, credentialFile);
        password = msg.password;
        reply = { type: "rotated", rotationId: msg.rotationId, ok: true };
      }
      if (reply) res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify(reply));
      else res.writeHead(204).end();
    } catch {
      res.writeHead(400).end();
    }
  });
  management.maxConnections = 32;
  for (const server of [management, user]) {
    server.requestTimeout = 5_000;
    server.headersTimeout = 5_000;
    server.keepAliveTimeout = 5_000;
    server.maxHeadersCount = 48;
    server.on("error", err => {
      console.error("[community-relay] Listener failed:", err.code);
      stop(1);
    });
  }
  function listen(server, port, address) {
    return new Promise(resolve => server.listen(port, address, resolve));
  }
  function send(ws, data) {
    if (ws === control && ws.readyState === WebSocket.OPEN && ws.bufferedAmount < 128 * 1024) {
      ws.send(JSON.stringify(data));
    }
  }

  function connect() {
    if (stopping) return;
    const ws = new WebSocket(main, { handshakeTimeout: 5000, maxPayload: 128 * 1024, perMessageDeflate: false,
      headers: {
        Authorization: `Bearer ${password}`, "X-Osmium-Node-Id": node.id, "X-Osmium-Node-IP": node.ip,
        "X-Osmium-Node-Name": Buffer.from(node.name.normalize("NFC").trim()).toString("base64url"),
        "X-Osmium-Management-Port": node.managementPort.toString(), "X-Osmium-User-Port": node.userPort.toString(),
        "X-Osmium-Bandwidth-Limit": "1", "X-Osmium-Account-Quota": "1", "X-Osmium-Browser-Relay": "1"
      }
    });
    control = ws;
    let sequence = 0, lastAckSeq = 0, pingMs = 0, heartbeat, speedRetry, byteIn = 0, byteOut = 0, probes;
    const heartbeatSentAt = new Map();
    let lastSample = performance.now(), lastPrune = "";
    const beat = () => {
      const current = date(), elapsed = Math.max(1, performance.now() - lastSample);
      if (current !== lastPrune) {
        db.prepare("DELETE FROM connected_users WHERE period<? AND period<>?").run(current, current.slice(0, 7));
        lastPrune = current;
      }
      heartbeatSentAt.set(++sequence, performance.now());
      heartbeatSentAt.delete(sequence - 12);
      send(ws, { type: "heartbeat", seq: sequence, bootId, pingMs, ...metrics, limitMbps: plane.limitMbps,
        inBps: Math.round((metrics.inBytes - byteIn) * 8000 / elapsed),
        outBps: Math.round((metrics.outBytes - byteOut) * 8000 / elapsed),
        activeUsers: active.size, dailyUsers: countUsers.get(current).count, monthlyUsers: countUsers.get(current.slice(0, 7)).count });
      [lastSample, byteIn, byteOut] = [performance.now(), metrics.inBytes, metrics.outBytes];
    };
    async function speedTest() {
      const results = (await Promise.allSettled(probes.map(measure))).filter(result => result.status === "fulfilled").map(result => result.value);
      if (ws !== control || ws.readyState !== WebSocket.OPEN) return;
      if (results.length) send(ws, { type: "speed", results });
      else speedRetry = setTimeout(speedTest, 30_000);
    }
    const handshake = setTimeout(() => ws.terminate(), 18_000);
    ws.on("error", () => {});
    ws.on("close", () => {
      verified = false;
      for (const id of plane.rooms.keys()) plane.revoke(id);
      clearTimeout(handshake);
      clearTimeout(speedRetry);
      clearInterval(heartbeat);
      if (!stopping) setTimeout(connect, 1_000 + Math.random() * 1000);
    });
    ws.on("message", async (raw, binary) => {
      if (binary || stopping) return;
      try {
        const msg = JSON.parse(raw.toString());
        switch (msg.type) {
          case "registered":
            if (!hex(msg.nonce) || !hex(msg.proof) || msg.managementPort !== node.managementPort ||
                msg.userPort !== node.userPort || !plane.setBandwidth(msg.limitMbps ?? 0)) return ws.terminate();
            nonce = msg.nonce;
            proof = msg.proof;
            probes = readProbes(msg.probes, main.hostname, node.ip);
            listenersReady ??= Promise.all([
              listen(management, node.managementPort, "127.0.0.1"),
              listen(user, node.userPort, "0.0.0.0")
            ]);
            await listenersReady;
            send(ws, { type: "listening" });
            break;
          case "verified":
            if (verified) break;
            nonce = proof = null;
            clearTimeout(handshake);
            verified = true;
            lastAck = Date.now();
            beat();
            heartbeat = setInterval(beat, 1000);
            void speedTest();
            console.log("[community-relay] Public endpoint verified");
            break;
          case "heartbeat_ack":
            if (heartbeatSentAt.has(msg.seq) && msg.seq > lastAckSeq) {
              lastAckSeq = msg.seq;
              lastAck = Date.now();
              pingMs = Math.round(performance.now() - heartbeatSentAt.get(msg.seq));
              plane.renewQuotas(msg.quotas, heartbeatSentAt.get(msg.seq) + quotaLeaseMs);
            }
            break;
          case "bandwidth_limit":
            if (!plane.setBandwidth(msg.limitMbps)) return ws.terminate();
            send(ws, { type: "bandwidth_applied", limitMbps: plane.limitMbps });
            break;
          case "prepare": {
            const proofs = plane.prepare(msg, heartbeatSentAt.get(msg.quotaSeq) + quotaLeaseMs);
            send(ws, { type: "prepared", routeId: msg.routeId, ok: Boolean(proofs), proofs });
            break;
          }
          case "authorize":
            plane.authorize(msg.routeId);
            break;
          case "revoke":
            plane.revoke(msg.routeId);
            send(ws, { type: "quota_revoked", routeId: msg.routeId });
            break;
          case "sync_routes": {
            const allowed = new Set(Array.isArray(msg.routes) ? msg.routes : []);
            for (const id of plane.rooms.keys()) if (!allowed.has(id)) plane.revoke(id);
            send(ws, { type: "routes_present", routes: [...plane.rooms.keys()] });
            break;
          }
          case "rotate": {
            const response = await fetch(`http://127.0.0.1:${node.managementPort}/control`, {
              method: "POST", headers: { "X-Osmium-Local-Key": managementSecret },
              body: JSON.stringify(msg), signal: AbortSignal.timeout(1000), redirect: "error"
            });
            if (response.status === 200) send(ws, await response.json());
            break;
          }
        }
      } catch { console.error("[community-relay] Control command failed"); }
    });
  }

  const maintenance = setInterval(() => {
    for (const [id, room] of plane.rooms) {
      if (Date.now() - lastAck >= 10_000 || room.quota?.until <= performance.now() ||
          (!room.paired && Date.now() >= room.expires)) plane.revoke(id);
    }
  }, 500);
  setInterval(() => {
    try { user.setSecureContext(tls()); } catch { console.error("[community-relay] TLS reload failed"); }
  }, 60_000).unref();
  function stop(code) {
    stopping = true;
    clearInterval(maintenance);
    control?.terminate();
    plane.close();
    management.close();
    user.close();
    db.close();
    process.exit(code);
  }
  process.once("SIGINT", () => stop(0));
  process.once("SIGTERM", () => stop(0));
  connect();
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { startNode(process.env); }
  catch (err) { console.error("[community-relay] Cannot start:", err.message); process.exitCode = 1; }
}
