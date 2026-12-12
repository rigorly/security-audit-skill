#!/usr/bin/env node
"use strict";

/**
 * A streaming probe for the active validation mode (ACTIVE-VALIDATION.md). It speaks RTSP over TCP (or TLS) to a
 * streaming server and reports whether a stream can be reached without credentials: the OPTIONS the server offers,
 * and whether a DESCRIBE of a stream path is answered (200) or demands authentication (401). That settles the play
 * authorization and the WWW-Authenticate scheme that a source review cannot see.
 *
 * Zero dependencies: Node's own net and tls. Bounded: one request, a short timeout, no loop, no media pulled. It
 * reads the RTSP status line and headers only, never a media payload.
 *
 * HLS and DASH are plain HTTP: use the HTTP probe (`http-probe.cjs`) for the playlist and the segment. RTMP (a binary
 * handshake) and WebRTC signaling are not covered here; drive them with the harness tools under the same rules.
 *
 * Before it opens a socket it runs the active-gate.cjs decision for protocol `streaming` and refuses on anything but
 * `authorized: true`, plus the loopback/private/staging barrier of the other probes.
 *
 * Usage:
 *   node streaming-probe.cjs --engagement <file> --target <host:port> --action <options|describe> \
 *     --path <stream> [--tls] [--auth-env VAR] [--timeout ms]
 *
 *   options   send RTSP OPTIONS; reports the status and the Public methods the server advertises.
 *   describe  send RTSP DESCRIBE of --path; status 200 means the stream is described without credentials (open),
 *             401 means it is protected (the WWW-Authenticate scheme is reported). --path is required.
 *   --auth-env VAR   an environment variable holding a TEST "user:password" for RTSP Basic auth. Never on the command
 *                    line, never printed.
 */

const net = require("net");
const tls = require("tls");
const gate = require("../active-gate.cjs");

const ACTIONS = ["options", "describe"];
const LIMITS = { bytes: 16384, timeout: 8000 };

class UsageError extends Error {}

function parseArgs(argv) {
  const opts = { engagement: null, target: null, action: null, path: "/", tls: false, authEnv: null, timeout: LIMITS.timeout };
  const tv = { "--engagement": "engagement", "--target": "target", "--action": "action", "--path": "path", "--auth-env": "authEnv", "--timeout": "timeout" };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--tls") opts.tls = true;
    else if (arg === "--help") opts.help = true;
    else if (Object.prototype.hasOwnProperty.call(tv, arg)) { if (i + 1 >= argv.length) throw new UsageError(`${arg} needs a value`); opts[tv[arg]] = argv[i += 1]; }
    else throw new UsageError(`unknown option ${arg}`);
  }
  if (opts.help) return opts;
  if (!opts.engagement) throw new UsageError("--engagement <file> is required");
  if (!opts.target) throw new UsageError("--target <host:port> is required");
  if (!ACTIONS.includes(opts.action)) throw new UsageError(`--action is one of ${ACTIONS.join(", ")}`);
  if (opts.action === "describe" && !opts.path) throw new UsageError("--action describe needs --path");
  if (!opts.path.startsWith("/")) opts.path = `/${opts.path}`;
  opts.timeout = Number(opts.timeout);
  if (!Number.isInteger(opts.timeout) || opts.timeout < 1 || opts.timeout > 60000) throw new UsageError("--timeout is 1..60000 ms");
  return opts;
}

/** Builds an RTSP request. auth is a Buffer "user:pass" or null. */
function rtspRequest(method, url, cseq, auth, extra = {}) {
  const lines = [`${method} ${url} RTSP/1.0`, `CSeq: ${cseq}`];
  if (method === "DESCRIBE") lines.push("Accept: application/sdp");
  if (auth) lines.push(`Authorization: Basic ${auth.toString("base64")}`);
  for (const [k, v] of Object.entries(extra)) lines.push(`${k}: ${v}`);
  return `${lines.join("\r\n")}\r\n\r\n`;
}

/** Parses an RTSP response head: { status, reason, headers }. */
function parseResponse(text) {
  const head = text.split("\r\n\r\n")[0];
  const [statusLine, ...headerLines] = head.split("\r\n");
  const m = /^RTSP\/1\.0 (\d{3}) (.*)$/.exec(statusLine || "");
  const headers = {};
  for (const line of headerLines) { const at = line.indexOf(":"); if (at > 0) headers[line.slice(0, at).trim().toLowerCase()] = line.slice(at + 1).trim(); }
  return { status: m ? Number(m[1]) : null, reason: m ? m[2] : null, headers };
}

/** Sends one RTSP request and resolves with the parsed response or { error }. socketFactory injectable for tests. */
function run(opts, socketFactory) {
  return new Promise((resolve) => {
    const { host, port } = gate.splitTarget(opts.target);
    const scheme = opts.tls ? "rtsps" : "rtsp";
    const url = `${scheme}://${host}:${port}${opts.action === "describe" ? opts.path : "/"}`;
    const method = opts.action === "options" ? "OPTIONS" : "DESCRIBE";
    const auth = opts.authEnv && process.env[opts.authEnv] ? Buffer.from(String(process.env[opts.authEnv]), "utf8") : null;
    const connect = socketFactory || ((cb) => (opts.tls ? tls.connect({ host, port, rejectUnauthorized: false, timeout: opts.timeout }, cb) : net.connect({ host, port, timeout: opts.timeout }, cb)));
    let buf = ""; let done = false; let socket;
    const finish = (extra) => { if (done) return; done = true; try { socket && socket.end(); } catch (error) { /* closing */ } const base = { target: { host, port }, action: opts.action, path: opts.action === "describe" ? opts.path : null }; resolve({ ...base, ...extra }); };
    const timer = setTimeout(() => finish({ error: "timeout" }), opts.timeout);
    try { socket = connect(() => socket.write(rtspRequest(method, url, 1, auth))); }
    catch (error) { clearTimeout(timer); return finish({ error: `connect failed: ${error.message}` }); }
    socket.on("error", (error) => { clearTimeout(timer); finish({ error: `socket error: ${error.code || error.message}` }); });
    socket.on("data", (chunk) => {
      buf += chunk.toString("latin1");
      if (buf.length > LIMITS.bytes || buf.includes("\r\n\r\n")) {
        clearTimeout(timer);
        const res = parseResponse(buf);
        const out = { status: res.status, reason: res.reason };
        if (opts.action === "options") out.public_methods = res.headers.public || null;
        else { out.requires_auth = res.status === 401; out.www_authenticate = res.headers["www-authenticate"] || null; out.content_type = res.headers["content-type"] || null; }
        finish(out);
      }
    });
    socket.on("close", () => { if (!done) { clearTimeout(timer); finish({ error: "closed before a full response" }); } });
  });
}

function readJson(file) { try { return JSON.parse(require("fs").readFileSync(file, "utf8")); } catch (error) { return undefined; } }

async function main(argv) {
  let opts;
  try { opts = parseArgs(argv); } catch (error) { if (!(error instanceof UsageError)) throw error; process.stderr.write(`streaming-probe: ${error.message}\n`); return 2; }
  if (opts.help) { process.stdout.write("Usage: node streaming-probe.cjs --engagement <file> --target <host:port> --action <options|describe> --path <stream> [--tls] [--auth-env VAR]\n"); return 0; }
  const record = readJson(opts.engagement);
  if (record === undefined) { process.stderr.write(`streaming-probe: cannot read ${opts.engagement}\n`); return 2; }
  const decision = gate.decide(record, opts.target, "streaming");
  if (!decision.authorized) { process.stdout.write(`${JSON.stringify({ authorized: false, reason: decision.reason })}\n`); return gate.EXIT_UNAUTHORIZED; }
  const { host } = gate.splitTarget(opts.target);
  const localish = gate.hostAllowed(host, "local") || /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|fc|fd|fe80:)/i.test(host);
  if (!localish && decision.target.label !== "staging") { process.stdout.write(`${JSON.stringify({ authorized: false, reason: `the probe opens a socket only to a loopback, private, or authorised staging host, not ${host}` })}\n`); return gate.EXIT_UNAUTHORIZED; }
  const result = await run(opts);
  process.stdout.write(`${JSON.stringify({ authorized: true, ...result })}\n`);
  return result.error ? 1 : 0;
}

module.exports = { ACTIONS, parseArgs, parseResponse, rtspRequest, run };

if (require.main === module) main(process.argv.slice(2)).then((code) => { process.exitCode = code; });
