#!/usr/bin/env node
/**
 * MCFindit real port scanner (no web APIs).
 * - Real TCP connect port scanning
 * - Optional Minecraft Java handshake/status ping to read MOTD/version/players
 *
 * Usage examples:
 *   node port-scan.mjs --target 127.0.0.1 --ports 25565
 *   node port-scan.mjs --range 192.168.1.1-192.168.1.255 --ports 25565,25566
 *   node port-scan.mjs --random --ports 25565 --concurrency 200
 */

import net from "node:net";
import fs from "node:fs";

const args = parseArgs(process.argv.slice(2));

const TARGET = args.target || "";
const RANGE = args.range || "";
const PORTS = parsePorts(args.ports || "25565");
const CONCURRENCY = clampInt(args.concurrency, 1, 2000, 200);
const TIMEOUT_MS = clampInt(args.timeout, 100, 30000, 2500);
const RANDOM = !!args.random || (!TARGET && !RANGE);
const MINECRAFT_PING = args["mc-ping"] !== "false"; // default true
const OUT = args.out || "";
const LIMIT = clampInt(args.limit, 0, Number.MAX_SAFE_INTEGER, 0); // 0 = infinite for random
const SHOW_CLOSED = args["show-closed"] === "true";

if (PORTS.length === 0) {
  console.error("No valid ports. Use --ports 25565,25566-25570");
  process.exit(1);
}

const results = [];
let checked = 0;
let foundOpen = 0;
let foundMc = 0;
let stopped = false;

process.on("SIGINT", () => {
  stopped = true;
  console.error(`\nStopping... checked=${checked} open=${foundOpen} minecraft=${foundMc}`);
  flushOut();
  process.exit(0);
});

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

async function main() {
  console.error(`MCFindit port scanner (no API)`);
  console.error(`mode=${RANDOM ? "random" : (RANGE ? "range" : "target")} ports=${PORTS.join(",")} concurrency=${CONCURRENCY} timeout=${TIMEOUT_MS}ms mcPing=${MINECRAFT_PING}`);
  if (RANDOM) {
    await scanRandom();
  } else {
    const targets = RANGE ? expandRange(RANGE) : [TARGET];
    if (targets.length === 0) {
      console.error("No targets. Use --target, --range, or --random");
      process.exit(1);
    }
    await scanList(targets);
  }
  flushOut();
  console.error(`Done. checked=${checked} open=${foundOpen} minecraft=${foundMc}`);
}

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith("--")) continue;
    const key = a.slice(2);
    const next = argv[i + 1];
    if (!next || next.startsWith("--")) {
      out[key] = "true";
    } else {
      out[key] = next;
      i++;
    }
  }
  return out;
}

function clampInt(v, min, max, def) {
  const n = Number(v);
  if (!Number.isFinite(n)) return def;
  return Math.max(min, Math.min(max, Math.floor(n)));
}

function parsePorts(raw) {
  const out = [];
  const seen = new Set();
  for (const part of String(raw).split(/[\s,;]+/).filter(Boolean)) {
    const m = part.match(/^(\d{1,5})-(\d{1,5})$/);
    if (m) {
      let a = Number(m[1]), b = Number(m[2]);
      if (a > b) [a, b] = [b, a];
      for (let p = a; p <= b; p++) {
        if (p >= 1 && p <= 65535 && !seen.has(p)) { seen.add(p); out.push(p); }
      }
      continue;
    }
    if (/^\d{1,5}$/.test(part)) {
      const p = Number(part);
      if (p >= 1 && p <= 65535 && !seen.has(p)) { seen.add(p); out.push(p); }
    }
  }
  return out;
}

function isValidIPv4(ip) {
  const parts = ip.trim().split(".");
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
}
function ipToInt(ip) { const [a,b,c,d]=ip.split(".").map(Number); return (((a<<24)>>>0) + (b<<16) + (c<<8) + d) >>> 0; }
function intToIp(n) { return [(n>>>24)&255,(n>>>16)&255,(n>>>8)&255,n&255].join("."); }

function expandRange(range) {
  const s = String(range).trim();
  const m = s.match(/^(\d{1,3}(?:\.\d{1,3}){3})\s*-\s*(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (m && isValidIPv4(m[1]) && isValidIPv4(m[2])) {
    const a = ipToInt(m[1]), b = ipToInt(m[2]);
    const start = Math.min(a,b), end = Math.max(a,b);
    const out = [];
    for (let i = start; i <= end; i++) out.push(intToIp(i));
    return out;
  }
  const m2 = s.match(/^(\d{1,3}(?:\.\d{1,3}){3})\s*-\s*(\d{1,3})$/);
  if (m2 && isValidIPv4(m2[1])) {
    const base = m2[1].split(".").map(Number);
    const from = base[3], to = Number(m2[2]);
    const start = Math.min(from,to), end = Math.max(from,to);
    const out = [];
    for (let i=start;i<=end;i++) out.push(`${base[0]}.${base[1]}.${base[2]}.${i}`);
    return out;
  }
  return [];
}

function isPublicIPv4Int(n) {
  const a=(n>>>24)&255, b=(n>>>16)&255, c=(n>>>8)&255, d=n&255;
  if (a===0||a===10||a===127) return false;
  if (a===100 && b>=64 && b<=127) return false;
  if (a===169 && b===254) return false;
  if (a===172 && b>=16 && b<=31) return false;
  if (a===192 && b===168) return false;
  if (a===192 && b===0) return false;
  if (a===198 && (b===18||b===19)) return false;
  if (a===198 && b===51 && c===100) return false;
  if (a===203 && b===0 && c===113) return false;
  if (a>=224) return false;
  if (d===0||d===255) return false;
  return true;
}
function randomPublicIPv4() {
  for (let i=0;i<100;i++) { const n=(Math.floor(Math.random()*0xffffffff)>>>0); if (isPublicIPv4Int(n)) return intToIp(n); }
  return `${Math.floor(Math.random()*223)+1}.${Math.floor(Math.random()*256)}.${Math.floor(Math.random()*256)}.${Math.floor(Math.random()*254)+1}`;
}

async function scanList(targets) {
  let i = 0;
  async function worker() {
    while (!stopped) {
      const idx = i++;
      if (idx >= targets.length) return;
      const host = targets[idx];
      for (const port of PORTS) {
        if (stopped) return;
        await scanOne(host, port);
        if (LIMIT && checked >= LIMIT) { stopped = true; return; }
      }
    }
  }
  await Promise.all(Array.from({length: Math.min(CONCURRENCY, Math.max(1, targets.length))}, () => worker()));
}

async function scanRandom() {
  let active = 0;
  let done = 0;
  await new Promise((resolve) => {
    const launch = () => {
      while (!stopped && active < CONCURRENCY) {
        if (LIMIT && (checked + active) >= LIMIT) break;
        const host = randomPublicIPv4();
        const port = PORTS[Math.floor(Math.random() * PORTS.length)];
        active++;
        scanOne(host, port).finally(() => {
          active--; done++;
          if (!stopped && (!LIMIT || checked < LIMIT)) launch();
          else if (active === 0) resolve();
        });
      }
      if (active === 0) resolve();
    };
    launch();
  });
}

function tcpConnect(host, port, timeoutMs) {
  return new Promise((resolve) => {
    const start = Date.now();
    const socket = net.createConnection({ host, port });
    let settled = false;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      try { socket.destroy(); } catch {}
      resolve(result);
    };
    socket.setTimeout(timeoutMs);
    socket.once("connect", () => finish({ open: true, latencyMs: Date.now() - start, socketRef: socket }));
    socket.once("timeout", () => finish({ open: false, error: "timeout" }));
    socket.once("error", (err) => finish({ open: false, error: err.code || err.message || "error" }));
    // If it connected, we destroyed above; but we need socket for MC ping.
  });
}

function scanTcpOpen(host, port, timeoutMs) {
  return new Promise((resolve) => {
    const start = Date.now();
    const socket = net.createConnection({ host, port });
    let settled = false;
    const done = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ ...result, socket });
    };
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try { socket.destroy(); } catch {}
      resolve({ open: false, error: "timeout", socket: null });
    }, timeoutMs);
    socket.once("connect", () => done({ open: true, latencyMs: Date.now() - start }));
    socket.once("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { socket.destroy(); } catch {}
      resolve({ open: false, error: err.code || err.message || "error", socket: null });
    });
  });
}

async function scanOne(host, port) {
  const base = { host, port, checkedAt: new Date().toISOString() };
  const conn = await scanTcpOpen(host, port, TIMEOUT_MS);
  checked++;
  if (!conn.open) {
    if (SHOW_CLOSED) printResult({ ...base, open: false, error: conn.error });
    if (checked % 100 === 0) console.error(`[progress] checked=${checked} open=${foundOpen} minecraft=${foundMc} last=${host}:${port} closed`);
    return;
  }

  foundOpen++;
  let mc = null;
  if (MINECRAFT_PING) {
    try {
      mc = await minecraftStatusPing(conn.socket, host, port, TIMEOUT_MS);
    } catch (e) {
      mc = { minecraft: false, error: e && e.message ? e.message : String(e) };
    } finally {
      try { conn.socket.destroy(); } catch {}
    }
  } else {
    try { conn.socket.destroy(); } catch {}
  }

  const record = {
    ...base,
    open: true,
    latencyMs: conn.latencyMs,
    minecraft: !!(mc && mc.minecraft),
    motd: mc && mc.motd ? mc.motd : null,
    version: mc && mc.version ? mc.version : null,
    players: mc && mc.players ? mc.players : null,
    raw: undefined,
  };
  if (record.minecraft) foundMc++;
  printResult(record);
}

function printResult(record) {
  results.push(record);
  // Print compact line; full JSON only in --out file.
  if (record.open) {
    const motd = record.motd ? ` motd=${JSON.stringify(record.motd.replace(/\s+/g, " ").slice(0, 120))}` : "";
    const ver = record.version ? ` version=${JSON.stringify(record.version)}` : "";
    const players = record.players ? ` players=${record.players.online}/${record.players.max}` : "";
    console.log(`[OPEN] ${record.host}:${record.port} mc=${record.minecraft}${ver}${players}${motd}`);
  } else if (SHOW_CLOSED) {
    console.log(`[CLOSED] ${record.host}:${record.port} ${record.error || ""}`);
  }
}

function flushOut() {
  if (!OUT) return;
  const payload = { generatedAt: new Date().toISOString(), checked, foundOpen, foundMc, results };
  fs.writeFileSync(OUT, JSON.stringify(payload, null, 2));
  console.error(`Wrote ${OUT}`);
}

// --- Minimal Minecraft Java status ping (no dependencies) ---
function encodeVarInt(value) {
  const out = [];
  let v = value & 0xffffffff;
  do {
    let temp = v & 0x7f;
    v >>>= 7;
    if (v !== 0) temp |= 0x80;
    out.push(temp);
  } while (v !== 0);
  return Buffer.from(out);
}
function readVarInt(buf, offset) {
  let num = 0;
  let shift = 0;
  let i = offset;
  while (i < buf.length) {
    const b = buf[i++];
    num |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) return { value: num, size: i - offset };
    shift += 7;
    if (shift > 35) throw new Error("VarInt too big");
  }
  throw new Error("Incomplete VarInt");
}
function encodeString(str) {
  const b = Buffer.from(str, "utf8");
  return Buffer.concat([encodeVarInt(b.length), b]);
}

async function minecraftStatusPing(socket, host, port, timeoutMs) {
  // socket is already connected
  return await new Promise((resolve) => {
    let buf = Buffer.alloc(0);
    let done = false;
    const finish = (v) => { if (done) return; done = true; cleanup(); resolve(v); };
    const fail = (e) => { if (done) return; done = true; cleanup(); resolve({ minecraft: false, error: e && e.message ? e.message : String(e) }); };
    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      tryParse();
    };
    const onErr = (e) => fail(e);
    const onClose = () => { if (!done) fail(new Error("closed")); };
    const onTimeout = () => fail(new Error("timeout"));
    const cleanup = () => {
      socket.off("data", onData);
      socket.off("error", onErr);
      socket.off("close", onClose);
      socket.off("timeout", onTimeout);
      socket.setTimeout(0);
    };
    socket.on("data", onData);
    socket.on("error", onErr);
    socket.on("close", onClose);
    socket.setTimeout(timeoutMs, onTimeout);

    // Handshake
    const hostBuf = Buffer.from(host, "utf8");
    const handshakePayload = Buffer.concat([
      encodeVarInt(0x00),            // packet id
      encodeVarInt(760),             // protocol version (ignored by status in most servers)
      encodeVarInt(hostBuf.length), hostBuf,
      Buffer.from([(port >> 8) & 0xff, port & 0xff]),
      encodeVarInt(1),               // next state: status
    ]);
    const handshake = Buffer.concat([encodeVarInt(handshakePayload.length), handshakePayload]);
    const request = Buffer.concat([encodeVarInt(1), encodeVarInt(0x00)]); // status request
    socket.write(handshake);
    socket.write(request);

    function tryParse() {
      try {
        if (buf.length < 5) return;
        const lenInfo = readVarInt(buf, 0);
        const totalLen = lenInfo.value + lenInfo.size;
        if (buf.length < totalLen) return;
        const packet = buf.slice(lenInfo.size, totalLen);
        const idInfo = readVarInt(packet, 0);
        if (idInfo.value !== 0x00) return fail(new Error("unexpected packet"));
        const strLenInfo = readVarInt(packet, idInfo.size);
        const strStart = idInfo.size + strLenInfo.size;
        const strEnd = strStart + strLenInfo.value;
        if (packet.length < strEnd) return fail(new Error("incomplete json"));
        const jsonStr = packet.slice(strStart, strEnd).toString("utf8");
        const data = JSON.parse(jsonStr);
        const motd = normalizeMotd(data.description);
        const version = data.version && (data.version.name || data.version.protocol) ? String(data.version.name || data.version.protocol) : null;
        const players = data.players ? { online: Number(data.players.online || 0), max: Number(data.players.max || 0) } : null;
        finish({ minecraft: true, motd, version, players, raw: data });
      } catch (e) {
        // wait for more data unless clearly broken
        if (buf.length > 1024 * 1024) fail(e);
      }
    }
  });
}

function normalizeMotd(desc) {
  if (desc == null) return "";
  if (typeof desc === "string") return desc.replace(/§./g, "").trim();
  if (Array.isArray(desc)) return desc.map(normalizeMotd).join("").trim();
  if (typeof desc === "object") {
    let out = "";
    if (typeof desc.text === "string") out += desc.text;
    if (Array.isArray(desc.extra)) out += desc.extra.map(normalizeMotd).join("");
    return out.replace(/§./g, "").trim();
  }
  return "";
}
