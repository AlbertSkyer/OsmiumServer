import { BlockList, isIP } from "node:net";

function firstValidIp(raw, ipv4) {
  if (typeof raw !== "string") return "";
  const candidate = ipv4(raw.trim());
  return isIP(candidate) ? candidate : "";
}

export function createProxyTrust(env, ipv4) {
  const trusted = new Set((env.RELAY_TRUSTED_PROXIES || "").split(",").map(ip => ipv4(ip.trim())).filter(Boolean));
  const trustsForwarding = String(env.TRUST_PROXY || "true").trim().toLowerCase() === "true";
  const peerIp = req => ipv4(req.socket.remoteAddress);
  const cdn = new BlockList();
  for (const proxy of (env.OSMIUM_API_CDN_PROXIES || "").split(",").map(value => value.trim()).filter(Boolean)) {
    const [rawIp, prefix, trailing] = proxy.split("/");
    const ip = ipv4(rawIp);
    const family = isIP(ip);
    if (!family || trailing !== undefined || (prefix !== undefined && !/^[1-9]\d*$/.test(prefix))) {
      throw new Error("Invalid OSMIUM_API_CDN_PROXIES entry");
    }
    const type = family === 4 ? "ipv4" : "ipv6";
    if (prefix === undefined) cdn.addAddress(ip, type);
    else cdn.addSubnet(ip, Number(prefix), type);
  }
  function verifiedIp(req) {
    const source = peerIp(req);
    if (!trustsForwarding || !trusted.has(source)) return source;
    return firstValidIp(req.headers["x-real-ip"], ipv4) || source;
  }
  return {
    verifiedIp,
    verifiedApiIp(req) {
      const source = peerIp(req);
      const family = isIP(source);
      if (!trustsForwarding || !family || !cdn.check(source, family === 4 ? "ipv4" : "ipv6")) return verifiedIp(req);
      const header = req.headers["x-real-ip"];
      const forwarded = typeof header === "string" ? ipv4(header.trim()) : "";
      return isIP(forwarded) ? forwarded : source;
    },
    forwardsRequest(req) {
      return trustsForwarding && trusted.has(peerIp(req));
    },
    secureRelayTraffic(req) {
      if (!trustsForwarding || !trusted.has(peerIp(req))) return Boolean(req.socket.encrypted);
      return !!firstValidIp(req.headers["x-real-ip"], ipv4) &&
        (Boolean(req.socket.encrypted) || req.headers["x-forwarded-proto"] === "https");
    }
  };
}
