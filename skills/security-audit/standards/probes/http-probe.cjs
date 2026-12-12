#!/usr/bin/env node
"use strict";

/**
 * An HTTP probe for the active validation mode (ACTIVE-VALIDATION.md). It sends one request (or the same request as
 * two identities) to a running web application or API and reports the facts that a source review cannot settle: the
 * status, the security-relevant response headers, the cookie flags, the CORS answer, an error or stack-trace
 * signature in the body, and, for an authorization check, whether a second identity reaches the same resource as the
 * first.
 *
 * Zero dependencies: Node's own http/https. Bounded: one request per identity, a capped body read, a short timeout,
 * no automatic redirect following, no loop. It reports response headers and sizes, never the response body, so a
 * secret or another user's data is not copied into the result.
 *
 * Before it opens a socket it runs the same authorization decision as active-gate.cjs for protocol `http`, and
 * refuses on anything but `authorized: true`. A second barrier refuses a host that is not loopback or private unless
 * the record's target is an explicit staging entry. There is no flag to turn either off.
 *
 * Usage:
 *   node http-probe.cjs --engagement <file> --target <host:port> --action <request|compare> \
 *     [--method GET|HEAD|OPTIONS|POST|PUT|DELETE|PATCH] [--path /resource] [--tls] \
 *     [--header "Name: value"]... [--auth-env VAR] [--auth-b-env VAR] [--body-env VAR] [--timeout ms]
 *
 *   --action request   one request; reports status, headers, cookies, CORS, and any error signature.
 *   --action compare   the same request twice, as identity A (--auth-env) and identity B (--auth-b-env); reports both
 *                       statuses and whether B received the same resource as A (an authorization / IDOR check).
 *   --auth-env VAR      an environment variable holding a TEST credential (a bearer token or a cookie of the test
 *                       environment). Sent as the Authorization header when it looks like a token, else as Cookie.
 *                       Never passed on the command line, never printed.
 *   --tls               HTTPS. The certificate is not verified against a CA (staging is often self-signed); this is a
 *                       behaviour probe, not a TLS audit (use WSTG-CRYP-01 for TLS).
 *
 * Prints one JSON object. Exit 0 when the probe completed, 4 when the target is not authorized, 2 for bad arguments,
 * 1 on a connection error.
 */

const http = require("http");
const https = require("https");
const crypto = require("crypto");
const gate = require("../active-gate.cjs");

const ACTIONS = ["request", "compare"];
const METHODS = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "DELETE", "PATCH"];
const SECURITY_HEADERS = ["strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy", "access-control-allow-origin", "access-control-allow-credentials", "server", "x-powered-by", "location", "www-authenticate"];
// Markers of a leaked error or stack trace. The probe reports which matched, never the body text.
const ERROR_SIGNATURES = [["python-traceback", /Traceback \(most recent call last\)/], ["java-stack", /\bat [\w.$]+\([\w.]+\.java:\d+\)/], ["node-stack", /\n\s+at .+\(.+:\d+:\d+\)/], ["dotnet-stack", /\bat [\w.]+\(\) in /], ["php-error", /\b(Fatal error|Warning|Notice):.+in .+ on line \d+/], ["sql-error", /\b(SQL syntax|SQLSTATE|ORA-\d{5}|psql:|near ")/], ["generic-exception", /\b[A-Z][\w.]*(Exception|Error): /]];
const LIMITS = { bodyBytes: 65536, headers: 50, timeout: 10000 };

class UsageError extends Error {}

function parseArgs(argv) {
  const opts = { engagement: null, target: null, action: null, method: "GET", path: "/", tls: false, headers: [], authEnv: null, authBEnv: null, bodyEnv: null, timeout: LIMITS.timeout };
  const takesValue = { "--engagement": "engagement", "--target": "target", "--action": "action", "--method": "method", "--path": "path", "--auth-env": "authEnv", "--auth-b-env": "authBEnv", "--body-env": "bodyEnv", "--timeout": "timeout" };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--tls") opts.tls = true;
    else if (arg === "--help") opts.help = true;
    else if (arg === "--header") { if (i + 1 >= argv.length) throw new UsageError("--header needs a value"); opts.headers.push(argv[i += 1]); }
    else if (Object.prototype.hasOwnProperty.call(takesValue, arg)) { if (i + 1 >= argv.length) throw new UsageError(`${arg} needs a value`); opts[takesValue[arg]] = argv[i += 1]; }
    else throw new UsageError(`unknown option ${arg}`);
  }
  if (opts.help) return opts;
  if (!opts.engagement) throw new UsageError("--engagement <file> is required");
  if (!opts.target) throw new UsageError("--target <host:port> is required");
  if (!ACTIONS.includes(opts.action)) throw new UsageError(`--action is one of ${ACTIONS.join(", ")}`);
  opts.method = String(opts.method).toUpperCase();
  if (!METHODS.includes(opts.method)) throw new UsageError(`--method is one of ${METHODS.join(", ")}`);
  if (opts.headers.length > LIMITS.headers) throw new UsageError("too many --header");
  for (const h of opts.headers) if (!h.includes(":")) throw new UsageError(`--header must be "Name: value": ${h}`);
  if (!opts.path.startsWith("/")) throw new UsageError("--path starts with /");
  if (opts.action === "compare" && (!opts.authEnv || !opts.authBEnv)) throw new UsageError("--action compare needs --auth-env and --auth-b-env");
  opts.timeout = Number(opts.timeout);
  if (!Number.isInteger(opts.timeout) || opts.timeout < 1 || opts.timeout > 60000) throw new UsageError("--timeout is 1..60000 ms");
  return opts;
}

/** The parsed headers given on the command line (non-secret), as an object. */
function headerObject(headers) {
  const out = {};
  for (const h of headers) { const at = h.indexOf(":"); out[h.slice(0, at).trim()] = h.slice(at + 1).trim(); }
  return out;
}

/** Adds a test credential from the environment as Authorization (a bearer-like token) or Cookie. Never logged. */
function withCredential(headers, envName) {
  if (!envName) return headers;
  const value = process.env[envName];
  if (!value) return headers;
  const copy = { ...headers };
  if (/^[\w-]+=/.test(value) || /;/.test(value)) copy.Cookie = value;
  else copy.Authorization = /^(Bearer|Basic|Digest) /i.test(value) ? value : `Bearer ${value}`;
  return copy;
}

/** The flags of a Set-Cookie header value, without its value. */
function cookieFlags(setCookie) {
  const list = Array.isArray(setCookie) ? setCookie : setCookie ? [setCookie] : [];
  return list.map((c) => { const name = c.split("=")[0].trim(); const low = c.toLowerCase(); const same = /samesite=(\w+)/.exec(low); return { name, secure: low.includes("; secure"), httpOnly: low.includes("httponly"), sameSite: same ? same[1] : null }; });
}

/** The security-relevant parts of a response, and an error signature, without the body text. */
function summariseResponse(res, body) {
  const headers = {};
  for (const name of SECURITY_HEADERS) if (res.headers[name] !== undefined) headers[name] = res.headers[name];
  const text = body.toString("utf8", 0, Math.min(body.length, LIMITS.bodyBytes));
  const signature = ERROR_SIGNATURES.find(([, re]) => re.test(text));
  return {
    status: res.statusCode,
    headers,
    cookies: cookieFlags(res.headers["set-cookie"]),
    content_type: res.headers["content-type"] || null,
    bytes: body.length,
    body_sha256: crypto.createHash("sha256").update(body).digest("hex").slice(0, 16),
    error_signature: signature ? signature[0] : null,
  };
}

/** One request. clientFactory is injectable for the tests. Resolves to the response summary or { error }. */
function request(opts, headers, clientFactory) {
  return new Promise((resolve) => {
    const { host, port } = gate.splitTarget(opts.target);
    const lib = clientFactory || (opts.tls ? https : http);
    const body = opts.bodyEnv ? Buffer.from(String(process.env[opts.bodyEnv] || ""), "utf8") : null;
    const req = lib.request({ host, port, method: opts.method, path: opts.path, headers: { Host: host, ...headers, ...(body ? { "content-length": body.length } : {}) }, rejectUnauthorized: false, timeout: opts.timeout }, (res) => {
      const chunks = []; let total = 0;
      res.on("data", (c) => { total += c.length; if (total <= LIMITS.bodyBytes) chunks.push(c); else res.destroy(); });
      res.on("end", () => resolve(summariseResponse(res, Buffer.concat(chunks))));
      res.on("close", () => resolve(summariseResponse(res, Buffer.concat(chunks))));
    });
    req.on("error", (error) => resolve({ error: `request failed: ${error.code || error.message}` }));
    req.on("timeout", () => { req.destroy(); resolve({ error: "timeout" }); });
    if (body) req.write(body);
    req.end();
  });
}

async function run(opts, clientFactory) {
  const base = headerObject(opts.headers);
  const result = { target: gate.splitTarget(opts.target), method: opts.method, path: opts.path, action: opts.action };
  if (opts.action === "request") {
    return { ...result, response: await request(opts, withCredential(base, opts.authEnv), clientFactory) };
  }
  const a = await request(opts, withCredential(base, opts.authEnv), clientFactory);
  const b = await request(opts, withCredential(base, opts.authBEnv), clientFactory);
  const sameResource = Boolean(a.status && b.status && a.status < 400 && b.status < 400 && a.body_sha256 === b.body_sha256 && a.bytes === b.bytes);
  return { ...result, identity_a: a, identity_b: b, b_reached_same_resource: sameResource };
}

function readJson(file) { try { return JSON.parse(require("fs").readFileSync(file, "utf8")); } catch (error) { return undefined; } }

async function main(argv) {
  let opts;
  try { opts = parseArgs(argv); } catch (error) { if (!(error instanceof UsageError)) throw error; process.stderr.write(`http-probe: ${error.message}\n`); return 2; }
  if (opts.help) { process.stdout.write("Usage: node http-probe.cjs --engagement <file> --target <host:port> --action <request|compare> [--method M] [--path /p] [--tls] [--header 'N: v']... [--auth-env VAR]\n"); return 0; }
  const record = readJson(opts.engagement);
  if (record === undefined) { process.stderr.write(`http-probe: cannot read ${opts.engagement}\n`); return 2; }
  const decision = gate.decide(record, opts.target, "http");
  if (!decision.authorized) { process.stdout.write(`${JSON.stringify({ authorized: false, reason: decision.reason })}\n`); return gate.EXIT_UNAUTHORIZED; }
  const { host } = gate.splitTarget(opts.target);
  const localish = gate.hostAllowed(host, "local") || /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|fc|fd|fe80:)/i.test(host);
  if (!localish && decision.target.label !== "staging") { process.stdout.write(`${JSON.stringify({ authorized: false, reason: `the probe opens a socket only to a loopback, private, or authorised staging host, not ${host}` })}\n`); return gate.EXIT_UNAUTHORIZED; }
  const result = await run(opts);
  process.stdout.write(`${JSON.stringify({ authorized: true, ...result })}\n`);
  const err = result.response ? result.response.error : (result.identity_a && result.identity_a.error) || (result.identity_b && result.identity_b.error);
  return err ? 1 : 0;
}

module.exports = { ERROR_SIGNATURES, METHODS, SECURITY_HEADERS, cookieFlags, headerObject, parseArgs, request, run, summariseResponse, withCredential };

if (require.main === module) main(process.argv.slice(2)).then((code) => { process.exitCode = code; });
