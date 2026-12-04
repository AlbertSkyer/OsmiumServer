export function createRelaySecurity(dependencies) {
  const {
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
    roles,
    timingSafeEqual
  } = dependencies;

  const HEARTBEAT_TIMEOUT = 10_000;

  const RECOVERY_WINDOW = 600_000;

  const ROTATION_INTERVAL = 30 * 86_400_000;

  const ROUTE_TIMEOUT = 22_000;

  const UNCONNECTED_NODE_TTL = 24 * 3_600_000;

  const secret = () => randomBytes(32).toString("hex");

  const digest = value => createHash("sha256").update(value).digest("hex");

  const relaySocketPath = "/internal/community-relay";

  function validRelayPublicKey(value) {
    if (typeof value !== "string" || value.length > 128 || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) return false;
    try {
      const key = createPublicKey({ key: Buffer.from(value, "base64"), format: "der", type: "spki" });
      return key.asymmetricKeyType === "ec" && key.asymmetricKeyDetails.namedCurve === "prime256v1" &&
        key.export({ format: "der", type: "spki" }).toString("base64") === value;
    } catch { return false; }
  }

  function isPublicIPv4(ip) {
    if (isIP(ip) !== 4) return false;
    const [a, b, c] = ip.split(".").map(Number);
    return a > 0 && a < 224 && a !== 10 && a !== 127 &&
      !(a === 100 && b >= 64 && b <= 127) && !(a === 169 && b === 254) &&
      !(a === 172 && b >= 16 && b <= 31) && !(a === 192 && [0, 168].includes(b)) &&
      !(a === 192 && b === 88 && c === 99) && !(a === 198 && [18, 19].includes(b)) &&
      !(a === 198 && b === 51 && c === 100) && !(a === 203 && b === 0 && c === 113);
  }

  function equals(a, b) {
    if (typeof a !== "string" || typeof b !== "string") return false;
    if (!/^[a-f0-9]{64}$/i.test(a) || !/^[a-f0-9]{64}$/i.test(b)) return false;
    const bufA = Buffer.from(a, "hex");
    const bufB = Buffer.from(b, "hex");
    return bufA.byteLength === 32 && bufB.byteLength === 32 && timingSafeEqual(bufA, bufB);
  }

  async function checkReachability(node, nonce, proof) {
    return new Promise(resolve => {
      let settled = false;
      const done = value => {
        if (settled) return;
        settled = true;
        resolve(value);
      };
      const req = https.get({
        hostname: node.ip, port: node.user_port, path: `/community-probe/${nonce}`,
        agent: false, minVersion: "TLSv1.2", headers: { Connection: "close" },
        signal: AbortSignal.timeout(4_000)
      }, res => {
        const actual = res.headers["x-osmium-proof"];
        const ok = res.statusCode === 204 && typeof actual === "string" && /^[a-f0-9]{64}$/.test(actual) && equals(actual, proof);
        res.destroy();
        req.destroy();
        done(ok);
      });
      req.on("error", () => done(false));
    });
  }

  const upgradeRate = new Map();
  function allowUpgradeAttempt(ip, now) {
    const key = ip || "unknown";
    if (upgradeRate.size > 4096 && !upgradeRate.has(key)) {
      for (const [k, w] of upgradeRate) if (w.until <= now) upgradeRate.delete(k);
      if (upgradeRate.size > 4096) {
        const drop = Math.max(1, Math.floor(upgradeRate.size / 4));
        let removed = 0;
        for (const k of upgradeRate.keys()) {
          upgradeRate.delete(k);
          if (++removed >= drop) break;
        }
      }
    }
    let win = upgradeRate.get(key);
    if (!win || win.until <= now) {
      win = { until: now + 60_000, count: 0 };
      upgradeRate.set(key, win);
    }
    return ++win.count <= 20;
  }

  const methods = {
    canReserveRoute(state) {
      return this.available(state, this.clock()) && state.sessions.size + state.reservations.size < 500 &&
        (state.quality === "normal" || !state.probeRoute);
    },

    reserveCredentials(state, route) {
      const now = this.clock();
      const routeId = randomUUID();
      const tokens = Object.fromEntries(roles.map(role => [role, secret()]));
      const period = chinaDate(now);
      const pseudonym = window => createHmac("sha256", this.maskKey)
        .update(JSON.stringify([state.node.id, window, route.user])).digest("hex");
      if (state.quality !== "normal") {
        if (now - state.qualityAt < RECOVERY_WINDOW) state.earlyProbe = true;
        state.probeRoute = routeId;
      }
      return {
        routeId, tokens, expires: now + ROUTE_TIMEOUT,
        relayCredentials: {
          tokens: Object.fromEntries(roles.map(role => [role, digest(tokens[role])])),
          dayUser: pseudonym(period), monthUser: pseudonym(period.slice(0, 7)), activeUser: pseudonym("active")
        }
      };
    },

    displayNodeId(id) {
      return createHmac("sha256", this.maskKey).update(id).digest("hex").slice(0, 10);
    },

    pruneUnconnectedNodes(now = this.clock()) {
      const cutoff = now - UNCONNECTED_NODE_TTL;
      const expired = this.db.prepare(
        "SELECT id, owner FROM community_nodes WHERE created_at > 0 AND first_online_at IS NULL AND created_at <= ?"
      ).all(cutoff);
      let removed = 0;
      for (const row of expired) {
        const state = this.nodes.get(row.id);
        if (state && (state.online || state.verified)) {
          state.node.first_online_at = now;
          this.db.prepare("UPDATE community_nodes SET first_online_at=? WHERE id=? AND first_online_at IS NULL").run(now, row.id);
          continue;
        }
        const del = this.db.prepare("DELETE FROM community_nodes WHERE id=? AND first_online_at IS NULL").run(row.id);
        if (!del.changes) continue;
        if (state) {
          this.offline(state, now, false);
          state.ws.terminate();
          this.nodes.delete(row.id);
        }
        this.audit(row.owner, "node_expired", row.id);
        removed++;
      }
      return removed;
    },

    create(owner, { name, ip, managementPort, userPort }) {
      const now = this.clock();
      this.pruneUnconnectedNodes(now);
      name = typeof name === "string" ? name.normalize("NFC").trim() : "";
      if (!name || [...name].length > 48 || /[\p{Cc}\p{Bidi_Control}]/u.test(name) ||
          !isPublicIPv4(ip) || ![managementPort, userPort].every(p => Number.isInteger(p) && p > 0 && p <= 65535) ||
          managementPort === userPort) return null;
      if (this.db.prepare("SELECT count(*) AS total FROM community_nodes WHERE owner=?").get(owner).total >= 20) return null;
      const id = randomUUID(), password = secret();
      const inserted = this.db.prepare(`INSERT INTO community_nodes
        (id, owner, name, name_key, ip, management_port, user_port, credential, pending, rotated, created_at, first_online_at)
        VALUES(?,?,?,?,?,?,?,?,NULL,?,?,NULL)
      ON CONFLICT DO NOTHING`).run(id, owner, name, name.normalize("NFKC").toLowerCase(), ip,
          managementPort, userPort, digest(password), now, now);
      if (!inserted.changes) return null;
      this.audit(owner, "node_created", id);
      return { id, name, ip, managementPort, userPort, password };
    },

    handleUpgrade(req, socket, head, sourceIp) {
      if (req.url !== relaySocketPath) return false;
      socket.on("error", () => {});
      const reject = (status = "403 Forbidden") => socket.end(`HTTP/1.1 ${status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
      const now = this.clock();
      if (!allowUpgradeAttempt(ipv4(sourceIp), now)) {
        reject("429 Too Many Requests");
        return true;
      }
      this.pruneUnconnectedNodes(now);
      const id = req.headers["x-osmium-node-id"];
      const password = req.headers.authorization?.match(/^Bearer ([a-f0-9]{64})$/)?.[1];
      const bandwidthSupported = req.headers["x-osmium-bandwidth-limit"] === "1";
      const quotaSupported = req.headers["x-osmium-account-quota"] === "1";
      const browserRelay = req.headers["x-osmium-browser-relay"] === "1";
      const node = typeof id === "string" && id.length === 36 && password &&
        this.db.prepare("SELECT * FROM community_nodes WHERE id=?").get(id);
      if (!this.probes.length || !quotaSupported || !node || node.bandwidth_limit_mbps && !bandwidthSupported ||
          ipv4(sourceIp) !== node.ip || req.headers["x-osmium-node-ip"] !== node.ip ||
          req.headers["x-osmium-node-name"] !== Buffer.from(node.name).toString("base64url") ||
          req.headers["x-osmium-management-port"] !== String(node.management_port) ||
          req.headers["x-osmium-user-port"] !== String(node.user_port)) {
        reject();
        return true;
      }
      const presented = digest(password);
      const previous = this.nodes.get(id);
      if (previous?.ws.readyState === WebSocket.OPEN) {
        reject();
        return true;
      }
      if (equals(presented, node.pending)) {
        node.credential = presented;
        node.pending = null;
        node.rotated = this.clock();
        this.db.prepare("UPDATE community_nodes SET credential=?,pending=NULL,rotated=? WHERE id=?").run(presented, node.rotated, id);
        this.audit(node.owner, "credential_rotated", id);
      } else if (!equals(presented, node.credential)) {
        reject();
        return true;
      }
      this.wss.handleUpgrade(req, socket, head, ws => this.register(node, ws, previous, bandwidthSupported, browserRelay));
      return true;
    },

    register(node, ws, previous, bandwidthSupported = false, browserRelay = false) {
      const now = this.clock();
      const state = previous ?? {
        node, outages: [], online: false, quarantined: false, stableSince: now,
        quality: "normal", qualityAt: now, samples: [], sessions: new Set(), reservations: new Set(),
        reservationChannels: new Map(), quotaGrants: new Set(), metrics: {},
        geo: this.geo(node.ip)
      };
      Object.assign(state, { node, ws, last: now, verified: false, speedReady: false, speed: [],
        rotation: node.pending ? state.rotation : null, lastSeq: -1,
        browserRelay, bandwidthSupported, appliedLimitMbps: bandwidthSupported ? null : 0, bandwidthSentAt: null,
        stableSince: previous?.online ? state.stableSince : now });
      this.nodes.set(node.id, state);
      const nonce = secret(), proof = secret();
      const deadline = setTimeout(() => { if (!state.verified && state.ws === ws) ws.terminate(); }, 15_000).unref();
      ws.on("error", () => {});
      ws.on("close", () => {
        clearTimeout(deadline);
        for (const pending of this.inFlight.values()) if (pending.ws === ws) pending.finish(false);
      });
      let verifying = false;
      let msgWindowUntil = 0;
      let msgWindowCount = 0;
      ws.on("message", (data, binary) => {
        if (binary || state.ws !== ws) return;
        const msgNow = this.clock();
        if (msgNow >= msgWindowUntil) {
          msgWindowUntil = msgNow + 10_000;
          msgWindowCount = 0;
        }
        if (++msgWindowCount > 240) {
          ws.close(1008, "Control rate exceeded");
          return;
        }
        let msg;
        try { msg = JSON.parse(data.toString()); } catch { return; }
        if (!msg || typeof msg !== "object") return;
        if (msg.type === "listening" && !verifying) {
          verifying = true;
          void this.probe(node, nonce, proof).then(ok => {
            if (state.ws !== ws || ws.readyState !== WebSocket.OPEN) return;
            if (!ok) return ws.close(1008, "Endpoint verification failed");
            clearTimeout(deadline);
            state.verified = true;
            if (state.bandwidthSupported) state.bandwidthSentAt ??= this.clock();
            this.send(state, { type: "verified" });
            this.send(state, { type: "sync_routes", routes: [...state.sessions].map(id => this.routes.get(id)?.routeId).filter(Boolean) });
          }).catch(() => ws.terminate());
          return;
        }
        if (!state.verified) return;
        try { this.message(state, msg); } catch { console.error("[community-relay] Node update failed"); }
      });
      this.send(state, { type: "registered", nonce, proof, probes: this.probes,
        managementPort: node.management_port, userPort: node.user_port, limitMbps: node.bandwidth_limit_mbps });
    },

    message(state, msg) {
      const now = this.clock();
      if (msg.type === "heartbeat" && Number.isSafeInteger(msg.seq) && msg.seq > state.lastSeq &&
          (now - state.last >= 400 || state.lastSeq < 0)) {
        if (state.online && now - state.last >= HEARTBEAT_TIMEOUT) this.offline(state, now);
        state.last = now;
        state.lastSeq = msg.seq;
        if (!state.online) {
          state.online = true;
          state.stableSince = now;
          if (!state.node.first_online_at) {
            state.node.first_online_at = now;
            this.db.prepare("UPDATE community_nodes SET first_online_at=? WHERE id=? AND first_online_at IS NULL").run(now, state.node.id);
          }
          this.audit(state.node.owner, "online", state.node.id);
        }
        const metrics = {};
        for (const key of ["pingMs", "inBps", "outBps", "activeUsers", "dailyUsers", "monthlyUsers", "inBytes", "outBytes"]) {
          metrics[key] = Number.isSafeInteger(msg[key]) && msg[key] >= 0 ? msg[key] : 0;
        }
        const bootId = typeof msg.bootId === "string" && /^[a-f0-9-]{36}$/.test(msg.bootId) ? msg.bootId : "";
        if (state.lastTraffic?.bootId === bootId) {
          this.record(state.node.id, { region: "", isp: "", traffic: true }, 0, 0,
            Math.min(25_000_000_000, Math.max(0, metrics.inBytes - state.lastTraffic.inBytes)),
            Math.min(25_000_000_000, Math.max(0, metrics.outBytes - state.lastTraffic.outBytes)));
        }
        state.lastTraffic = { ...metrics, bootId };
        state.metrics = metrics;
        if (state.bandwidthSupported && msg.limitMbps === state.node.bandwidth_limit_mbps) {
          state.appliedLimitMbps = msg.limitMbps;
          state.bandwidthSentAt = null;
        }
        this.quotaHeartbeat(state, msg.seq);
      } else if (msg.type === "quota_revoked") {
        const grant = this.accountLimits.grants.get(msg.routeId);
        if (grant?.retired && grant.ws === state.ws) {
          this.accountLimits.release(grant);
          this.drainQueue();
        }
      } else if (msg.type === "bandwidth_applied" && state.bandwidthSupported && msg.limitMbps === state.node.bandwidth_limit_mbps) {
        state.appliedLimitMbps = msg.limitMbps;
        state.bandwidthSentAt = null;
        this.drainQueue();
      } else if (msg.type === "speed" && !state.speedReady && Array.isArray(msg.results)) {
        state.speed = msg.results.slice(0, 16).filter(result => result &&
          this.probes.some(probe => probe.region === result.region && probe.isp === result.isp) &&
          Number.isFinite(result.latencyMs) && result.latencyMs > 0 &&
          result.latencyMs <= 15_000 && Number.isFinite(result.mbps) && result.mbps > 0 && result.mbps <= 100_000)
          .map(({ region, isp, latencyMs, mbps }) => ({ region: region.slice(0, 60), isp: isp.slice(0, 100), latencyMs, mbps }));
        state.speedReady = state.speed.length > 0;
      } else if (msg.type === "prepared") {
        const pending = this.inFlight.get(msg.routeId);
        if (pending?.ws === state.ws) {
          const valid = msg.ok === true && roles.every(role =>
            typeof msg.proofs?.[role] === "string" && /^[a-f0-9]{64}$/.test(msg.proofs[role])) &&
            msg.proofs.client !== msg.proofs.host;
          pending.finish(valid ? msg.proofs : null);
        }
      } else if (msg.type === "routes_present" && Array.isArray(msg.routes)) {
        const present = new Set(msg.routes.slice(0, 5000));
        for (const id of state.sessions) {
          const route = this.routes.get(id);
          if (route && !present.has(route.routeId)) this.fail(route, false);
        }
      } else if (msg.type === "rotated" && state.rotation &&
          msg.rotationId === state.rotation.id && msg.ok === true) {
        const credential = state.rotation.hash;
        this.db.prepare("UPDATE community_nodes SET credential=?,pending=NULL,rotated=? WHERE id=? AND pending=?")
          .run(credential, now, state.node.id, credential);
        Object.assign(state.node, { credential, pending: null, rotated: now });
        state.rotation = null;
        this.audit(state.node.owner, "credential_rotated", state.node.id);
      }
    },

    offline(state, now, count = true) {
      if (state.online) this.audit(state.node.owner, "offline", state.node.id);
      state.online = false;
      state.stableSince = now;
      if (count) {
        state.outages = state.outages.filter(t => now - t < RECOVERY_WINDOW);
        state.outages.push(now);
        if (state.outages.length >= 5) state.quarantined = true;
      }
      for (const id of state.sessions) {
        const route = this.routes.get(id);
        if (route) this.fail(route, false);
      }
    },

    available(state, now) {
      return state.online && state.verified && state.speedReady && !state.quarantined &&
        now - state.last < HEARTBEAT_TIMEOUT && state.ws.readyState === WebSocket.OPEN;
    },

    tick() {
      const now = this.clock();
      this.accountLimits.collect(now);
      if (this.lastUnconnectedPrune === undefined || Math.abs(now - this.lastUnconnectedPrune) >= 10_000) {
        this.lastUnconnectedPrune = now;
        this.pruneUnconnectedNodes(now);
      }
      for (const state of this.nodes.values()) {
        if (state.bandwidthSentAt !== null && now - state.bandwidthSentAt >= 4000 &&
            state.ws.readyState === WebSocket.OPEN) {
          this.offline(state, now, false);
          state.ws.terminate();
        }
        if (state.online && now - state.last >= HEARTBEAT_TIMEOUT) {
          this.offline(state, now);
          state.ws.terminate();
        }
        if (state.quarantined && state.online && now - state.stableSince >= RECOVERY_WINDOW) {
          state.quarantined = false;
          state.outages = [];
        }
        if (this.available(state, now) && now - state.node.rotated >= ROTATION_INTERVAL &&
            (!state.rotation || now - state.rotation.at > 60_000)) {
          if (!state.rotation) {
            const password = secret(), hash = digest(password);
            this.db.prepare("UPDATE community_nodes SET pending=? WHERE id=?").run(hash, state.node.id);
            state.node.pending = hash;
            state.rotation = { id: randomUUID(), at: now, hash, password };
          }
          state.rotation.at = now;
          this.send(state, { type: "rotate", rotationId: state.rotation.id, password: state.rotation.password, id: state.node.id,
            ip: state.node.ip, managementPort: state.node.management_port });
        }
      }
      for (const route of this.routes.values()) {
        if (route.status === "offered" && now >= route.expires) this.fail(route, true);
      }
      this.drainQueue();
    },

    candidates(route) {
      const now = this.clock();
      const candidates = [...this.nodes.values()].filter(state => this.available(state, now) &&
        (!route.webController || state.browserRelay) &&
        !route.tried.has(state.node.id) && state.sessions.size + state.reservations.size < 500);
      const sort = (a, b) => this.score(a, route.clientGeo, route.hostGeo) - this.score(b, route.clientGeo, route.hostGeo);
      const normal = candidates.filter(state => state.quality === "normal").sort(sort);
      const sample = parseInt(createHmac("sha256", this.maskKey).update(route.sid).digest("hex").slice(0, 8), 16) % 100;
      const canaries = candidates.filter(state => !state.probeRoute &&
        ((state.quality === "limited" && (now - state.qualityAt >= RECOVERY_WINDOW || sample < 1 && !state.earlyProbe)) ||
        (state.quality === "recovering" && sample < Math.min(75, 5 * 2 ** state.recoverySuccess))))
        .sort(sort);
      return [...canaries, ...normal];
    },

    observe(route, success) {
      const state = route.node;
      const now = this.clock();
      this.record(state.node.id, route.clientGeo, Number(success), Number(!success));
      state.samples = state.samples.filter(sample => now - sample.at < RECOVERY_WINDOW && sample.sid !== route.sid);
      state.samples.push({ at: now, sid: route.sid, success });
      if (state.quality !== "normal") {
        if (!success) {
          state.quality = "limited";
          state.qualityAt = now;
          state.earlyProbe = true;
        } else if (state.quality === "limited") {
          state.quality = "recovering";
          state.recoverySuccess = 0;
        } else if (++state.recoverySuccess >= 5) {
          state.quality = "normal";
          state.samples = [];
          state.earlyProbe = false;
        }
        return;
      }
      const failures = state.samples.filter(sample => !sample.success).length;
      if (failures >= 5 && failures * 3 >= state.samples.length) {
        state.quality = "limited";
        state.qualityAt = now;
        state.earlyProbe = false;
      }
    },

    verifyProof(sid, channel, routeId, role, proof, reply) {
      const route = this.routes.get(`${sid}:${channel}`);
      if (!route || route.routeId !== routeId || route.status !== "offered" ||
          !roles.includes(role) || route.expires <= this.clock() ||
          typeof proof !== "string" || !/^[a-f0-9]{64}$/.test(proof) ||
          !equals(digest(proof), route.proofs[role])) return reply(false);
      if (route.authorized.size === roles.length) return reply(true);
      route.authReplies.set(role, reply);
      route.authorized.add(role);
      if (route.authorized.size < roles.length) return;
      if (!this.send(route.node, { type: "authorize", routeId })) {
        this.fail(route, false);
        return;
      }
      for (const respond of route.authReplies.values()) respond(true);
      route.authReplies.clear();
    },

    report(sid, channel, routeId, role, status) {
      const route = this.routes.get(`${sid}:${channel}`);
      if (!route || route.routeId !== routeId || !["offered", "active"].includes(route.status)) return;
      if (status === "failed") {
        this.fail(route, true);
      } else if (status === "ready" && route.status === "offered" && route.authorized.size === roles.length) {
        route.ready.add(role);
        if (route.ready.size === 2) {
          route.status = "active";
          this.observe(route, true);
          route.tried.clear();
          this.releaseProbe(route);
        }
      }
    }
  };
  return { helpers: { HEARTBEAT_TIMEOUT, UNCONNECTED_NODE_TTL, checkReachability, digest, isPublicIPv4, secret, validRelayPublicKey }, methods };
}
