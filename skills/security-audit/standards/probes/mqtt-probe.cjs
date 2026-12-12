#!/usr/bin/env node
"use strict";

/**
 * An MQTT probe for the active validation mode (ACTIVE-VALIDATION.md). It is a minimal MQTT 3.1.1 client over a raw
 * TCP (or TLS) socket, with no dependencies, so that an authorized active step can check a running broker: whether it
 * accepts an anonymous or wrong-tenant client, whether a low-privilege client may subscribe to or publish on a topic
 * it should not reach, and whether a wildcard crosses a tenant boundary.
 *
 * It is bounded by design: one connection, one action, a short timeout, no loop and no flood. It sends the minimum
 * that establishes the fact. It never stresses the broker.
 *
 * Before it opens a socket it runs the same authorization decision as active-gate.cjs against the engagement record,
 * for protocol `mqtt`, and refuses on anything but `authorized: true`. As a second barrier it also refuses a host that
 * is not a loopback or a private address unless the record's target is an explicit staging entry. There is no flag to
 * turn either barrier off.
 *
 * Usage:
 *   node mqtt-probe.cjs --engagement <file> --target <host:port> --action <connect|subscribe|publish> \
 *     [--topic <filter>] [--payload <text>] [--qos 0|1] [--client-id <id>] \
 *     [--username <user>] [--password-env <VAR>] [--tls] [--timeout <ms>] [--listen <ms>]
 *
 *   --action connect    connect only; reports the CONNACK return code (is an anonymous/supplied identity accepted?).
 *   --action subscribe  connect, subscribe to --topic, and report the SUBACK grant and any messages that arrive
 *                       within --listen ms (wildcard or cross-tenant leakage). --topic is required.
 *   --action publish    connect and publish --payload to --topic; with --qos 1 report the PUBACK. --topic required.
 *   --password-env      the name of an environment variable holding a TEST password. The probe never takes a password
 *                       on the command line and never prints it. Use a dummy credential of the test environment only.
 *   --tls               connect over TLS. Certificates are not verified against a CA, because a staging broker often
 *                       uses a self-signed certificate; this is a reachability probe, not a TLS audit (use the HTTP
 *                       probe / WSTG-CRYP-01 for TLS).
 *
 * Prints one JSON object describing what happened and exits 0 when the probe completed (whatever the broker answered),
 * 4 when the target is not authorized, 2 for bad arguments, 1 on a connection error.
 */

const net = require("net");
const tls = require("tls");
const gate = require("../active-gate.cjs");

const ACTIONS = ["connect", "subscribe", "publish"];
const DEFAULTS = { timeout: 8000, listen: 2000, qos: 0 };
const LIMITS = { payloadBytes: 4096, messages: 20, topicChars: 500 };

class UsageError extends Error {}

function parseArgs(argv) {
  const opts = { engagement: null, target: null, action: null, topic: null, payload: "", qos: DEFAULTS.qos, clientId: `probe-${Math.random().toString(16).slice(2, 10)}`, username: null, passwordEnv: null, tls: false, timeout: DEFAULTS.timeout, listen: DEFAULTS.listen };
  const takesValue = { "--engagement": "engagement", "--target": "target", "--action": "action", "--topic": "topic", "--payload": "payload", "--qos": "qos", "--client-id": "clientId", "--username": "username", "--password-env": "passwordEnv", "--timeout": "timeout", "--listen": "listen" };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--tls") opts.tls = true;
    else if (arg === "--help") opts.help = true;
    else if (Object.prototype.hasOwnProperty.call(takesValue, arg)) {
      if (i + 1 >= argv.length) throw new UsageError(`${arg} needs a value`);
      opts[takesValue[arg]] = argv[i += 1];
    } else throw new UsageError(`unknown option ${arg}`);
  }
  if (opts.help) return opts;
  if (!opts.engagement) throw new UsageError("--engagement <file> is required");
  if (!opts.target) throw new UsageError("--target <host:port> is required");
  if (!ACTIONS.includes(opts.action)) throw new UsageError(`--action is one of ${ACTIONS.join(", ")}`);
  if ((opts.action === "subscribe" || opts.action === "publish") && !opts.topic) throw new UsageError(`--action ${opts.action} needs --topic`);
  if (opts.topic && opts.topic.length > LIMITS.topicChars) throw new UsageError("--topic is too long");
  opts.qos = Number(opts.qos);
  if (![0, 1].includes(opts.qos)) throw new UsageError("--qos is 0 or 1");
  if (Buffer.byteLength(opts.payload) > LIMITS.payloadBytes) throw new UsageError(`--payload is over ${LIMITS.payloadBytes} bytes: this is a probe, not a flood`);
  for (const key of ["timeout", "listen"]) { opts[key] = Number(opts[key]); if (!Number.isInteger(opts[key]) || opts[key] < 0 || opts[key] > 60000) throw new UsageError(`--${key} is 0..60000 ms`); }
  return opts;
}

// ---- MQTT 3.1.1 packet codec (exported for the tests) ----

/** Encodes the remaining-length field (MQTT 3.1.1, 2.2.3). */
function encodeLength(n) {
  const bytes = [];
  do { let b = n % 128; n = Math.floor(n / 128); if (n > 0) b |= 0x80; bytes.push(b); } while (n > 0);
  return Buffer.from(bytes);
}

/** Decodes a remaining-length field from buf at offset. Returns { value, bytes } or null when incomplete. */
function decodeLength(buf, offset) {
  let value = 0; let multiplier = 1; let i = offset;
  for (let count = 0; count < 4; count += 1) {
    if (i >= buf.length) return null;
    const b = buf[i]; i += 1;
    value += (b & 0x7f) * multiplier;
    if ((b & 0x80) === 0) return { value, bytes: i - offset };
    multiplier *= 128;
  }
  throw new Error("malformed remaining length");
}

const mqttString = (s) => { const body = Buffer.from(String(s), "utf8"); const len = Buffer.alloc(2); len.writeUInt16BE(body.length, 0); return Buffer.concat([len, body]); };

/** A CONNECT packet. password is a Buffer or null; it is never logged. */
function connectPacket({ clientId, username, password, keepalive = 30 }) {
  let flags = 0x02; // clean session
  const payload = [mqttString(clientId)];
  if (username !== null && username !== undefined) { flags |= 0x80; payload.push(mqttString(username)); }
  if (password) { flags |= 0x40; const len = Buffer.alloc(2); len.writeUInt16BE(password.length, 0); payload.push(len, password); }
  const ka = Buffer.alloc(2); ka.writeUInt16BE(keepalive, 0);
  const variable = Buffer.concat([mqttString("MQTT"), Buffer.from([0x04, flags]), ka]);
  const body = Buffer.concat([variable, ...payload]);
  return Buffer.concat([Buffer.from([0x10]), encodeLength(body.length), body]);
}

function subscribePacket({ topic, qos, packetId = 1 }) {
  const id = Buffer.alloc(2); id.writeUInt16BE(packetId, 0);
  const body = Buffer.concat([id, mqttString(topic), Buffer.from([qos & 0x03])]);
  return Buffer.concat([Buffer.from([0x82]), encodeLength(body.length), body]);
}

function publishPacket({ topic, payload, qos, packetId = 1 }) {
  const parts = [mqttString(topic)];
  if (qos > 0) { const id = Buffer.alloc(2); id.writeUInt16BE(packetId, 0); parts.push(id); }
  parts.push(Buffer.from(payload));
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([0x30 | ((qos & 0x03) << 1)]), encodeLength(body.length), body]);
}

const DISCONNECT = Buffer.from([0xe0, 0x00]);
const CONNACK_REASONS = { 0: "accepted", 1: "refused: unacceptable protocol version", 2: "refused: identifier rejected", 3: "refused: server unavailable", 4: "refused: bad username or password", 5: "refused: not authorized" };

/** Pulls whole MQTT packets out of a rolling buffer. Returns { packets, rest }. */
function splitPackets(buf) {
  const packets = [];
  let offset = 0;
  while (offset < buf.length) {
    const header = buf[offset];
    const len = decodeLength(buf, offset + 1);
    if (!len) break;
    const start = offset + 1 + len.bytes;
    const end = start + len.value;
    if (end > buf.length) break;
    packets.push({ type: header >> 4, flags: header & 0x0f, body: buf.slice(start, end) });
    offset = end;
  }
  return { packets, rest: buf.slice(offset) };
}

/** The topic and payload of a PUBLISH body, for the listen report. */
function readPublish(body, flags) {
  const qos = (flags >> 1) & 0x03;
  const topicLen = body.readUInt16BE(0);
  const topic = body.slice(2, 2 + topicLen).toString("utf8");
  let pos = 2 + topicLen;
  if (qos > 0) pos += 2;
  return { topic, bytes: body.length - pos, qos };
}

function readJson(file) { try { return JSON.parse(require("fs").readFileSync(file, "utf8")); } catch (error) { return undefined; } }

/** The probe itself. Returns the result object. socketFactory is injectable for the tests. */
function run(opts, socketFactory) {
  return new Promise((resolve) => {
    const { host, port } = gate.splitTarget(opts.target);
    const result = { target: { host, port }, action: opts.action, topic: opts.topic || null };
    const connect = socketFactory || ((cb) => (opts.tls ? tls.connect({ host, port, rejectUnauthorized: false, timeout: opts.timeout }, cb) : net.connect({ host, port, timeout: opts.timeout }, cb)));
    const password = opts.passwordEnv ? Buffer.from(String(process.env[opts.passwordEnv] || ""), "utf8") : null;
    let buf = Buffer.alloc(0);
    let done = false;
    const messages = [];
    let socket;
    const finish = (extra) => { if (done) return; done = true; try { socket && socket.write(DISCONNECT); socket && socket.end(); } catch (error) { /* closing */ } resolve({ ...result, ...extra }); };
    const timer = setTimeout(() => finish({ error: "timeout" }), opts.timeout + opts.listen + 500);
    try {
      socket = connect(() => {
        socket.write(connectPacket({ clientId: opts.clientId, username: opts.username, password }));
      });
    } catch (error) { clearTimeout(timer); return finish({ error: `connect failed: ${error.message}` }); }
    socket.on("error", (error) => { clearTimeout(timer); finish({ error: `socket error: ${error.code || error.message}` }); });
    socket.on("close", () => { if (!result.connack) { clearTimeout(timer); finish({ error: "closed before CONNACK" }); } });
    socket.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const { packets, rest } = splitPackets(buf); buf = rest;
      for (const packet of packets) {
        if (packet.type === 2) { // CONNACK
          const code = packet.body[1];
          result.connack = { code, meaning: CONNACK_REASONS[code] || `code ${code}`, accepted: code === 0 };
          if (code !== 0 || opts.action === "connect") { clearTimeout(timer); return finish({}); }
          if (opts.action === "subscribe") socket.write(subscribePacket({ topic: opts.topic, qos: opts.qos }));
          else if (opts.action === "publish") { socket.write(publishPacket({ topic: opts.topic, payload: opts.payload, qos: opts.qos })); if (opts.qos === 0) { setTimeout(() => finish({ published: true }), 200); } }
        } else if (packet.type === 9) { // SUBACK
          const granted = packet.body[2];
          result.suback = { granted, accepted: granted !== 0x80 };
          setTimeout(() => finish({ messages }), opts.listen);
        } else if (packet.type === 3) { // PUBLISH arriving on our subscription
          if (messages.length < LIMITS.messages) { const m = readPublish(packet.body, packet.flags); messages.push({ topic: m.topic, bytes: m.bytes }); }
        } else if (packet.type === 4) { // PUBACK
          clearTimeout(timer); return finish({ published: true, puback: true });
        }
      }
    });
  });
}

async function main(argv) {
  let opts;
  try { opts = parseArgs(argv); } catch (error) {
    if (!(error instanceof UsageError)) throw error;
    process.stderr.write(`mqtt-probe: ${error.message}\n`); return 2;
  }
  if (opts.help) { process.stdout.write("Usage: node mqtt-probe.cjs --engagement <file> --target <host:port> --action <connect|subscribe|publish> [--topic t] [--tls] ...\n"); return 0; }
  const record = readJson(opts.engagement);
  if (record === undefined) { process.stderr.write(`mqtt-probe: cannot read ${opts.engagement}\n`); return 2; }
  const decision = gate.decide(record, opts.target, "mqtt");
  if (!decision.authorized) { process.stdout.write(`${JSON.stringify({ authorized: false, reason: decision.reason })}\n`); return gate.EXIT_UNAUTHORIZED; }
  // Second barrier: the probe opens a socket only to a loopback or private host, or to the record's explicit staging target.
  const { host } = gate.splitTarget(opts.target);
  const localish = gate.hostAllowed(host, "local") || /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|fc|fd|fe80:)/i.test(host);
  if (!localish && decision.target.label !== "staging") { process.stdout.write(`${JSON.stringify({ authorized: false, reason: `the probe opens a socket only to a loopback, private, or authorised staging host, not ${host}` })}\n`); return gate.EXIT_UNAUTHORIZED; }
  const result = await run(opts);
  process.stdout.write(`${JSON.stringify({ authorized: true, ...result })}\n`);
  return result.error ? 1 : 0;
}

module.exports = { CONNACK_REASONS, connectPacket, decodeLength, encodeLength, mqttString, parseArgs, publishPacket, readPublish, run, splitPackets, subscribePacket };

if (require.main === module) main(process.argv.slice(2)).then((code) => { process.exitCode = code; });
