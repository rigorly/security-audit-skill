#!/usr/bin/env node
"use strict";

/**
 * An object-storage probe for the active validation mode (ACTIVE-VALIDATION.md). It talks to an S3-compatible store
 * (AWS S3, MinIO, Ceph, Cloudflare R2, and the like) over HTTP/HTTPS and reports the facts a source review cannot
 * settle: whether an object or a bucket listing is readable with no credentials, whether one tenant's credentials
 * reach another tenant's object, and whether a bucket accepts an anonymous or cross-tenant write.
 *
 * Zero dependencies: Node's own http/https and crypto. Requests that need a credential are signed with AWS Signature
 * Version 4 (sigv4 below, tested against the AWS aws4_testsuite get-vanilla vector). Access keys are TEST keys read
 * from the environment, never from the command line and never printed. Path-style URLs (host/bucket/key) so that a
 * local MinIO works without DNS.
 *
 * Bounded: one request per identity, a capped body read, a short timeout, no loop. It reports status and headers,
 * never the object body.
 *
 * Before it opens a socket it runs the active-gate.cjs decision for protocol `object-storage` and refuses on anything
 * but `authorized: true`, plus the loopback/private/staging barrier of the other probes.
 *
 * Usage:
 *   node s3-probe.cjs --engagement <file> --target <host:port> --action <anonymous|get|list|put|compare> \
 *     --bucket <name> [--key <object>] [--region <r>] [--tls] \
 *     [--access-env VAR --secret-env VAR] [--access-b-env VAR --secret-b-env VAR] [--body-env VAR] [--timeout ms]
 *
 *   anonymous  unsigned GET of the object (--key) or the bucket listing; is public read/list open?
 *   get        signed GET as identity A; reachable with A's credentials?
 *   list       signed GET of the bucket (list objects v2) as identity A; is listing allowed?
 *   put        signed PUT of --key with the body from --body-env (or empty) as identity A; is the write accepted?
 *   compare    signed GET of the same object as identity A and identity B; does B reach A's object?
 */

const http = require("http");
const https = require("https");
const crypto = require("crypto");
const gate = require("../active-gate.cjs");

const ACTIONS = ["anonymous", "get", "list", "put", "compare"];
const REPORT_HEADERS = ["x-amz-bucket-region", "x-amz-request-id", "x-amz-id-2", "server", "content-type", "x-amz-version-id", "www-authenticate", "access-control-allow-origin"];
const LIMITS = { bodyBytes: 65536, timeout: 10000 };

class UsageError extends Error {}

const sha256hex = (data) => crypto.createHash("sha256").update(data).digest("hex");
const hmac = (key, data) => crypto.createHmac("sha256", key).update(data, "utf8").digest();

/**
 * AWS Signature Version 4. Returns the headers to send (Authorization, X-Amz-Date, x-amz-content-sha256, Host).
 * Tested against the aws4_testsuite get-vanilla vector. query is a map; payloadHash is the hex sha256 of the body.
 */
function sigv4({ method, host, path: reqPath, query = {}, headers = {}, payloadHash, accessKey, secretKey, region, service, dateTime }) {
  const date = dateTime.slice(0, 8);
  // host and x-amz-date are always signed. Any other header to sign (for S3, x-amz-content-sha256) comes in `headers`.
  const toSign = { host, "x-amz-date": dateTime, ...headers };
  const lower = {};
  for (const [name, value] of Object.entries(toSign)) lower[name.toLowerCase()] = String(value).trim();
  const names = Object.keys(lower).sort();
  const canonicalHeaders = names.map((n) => `${n}:${lower[n]}\n`).join("");
  const signedHeaders = names.join(";");
  const canonicalQuery = Object.keys(query).sort().map((k) => `${encodeURIComponent(k)}=${encodeURIComponent(query[k])}`).join("&");
  const canonicalRequest = [method, reqPath, canonicalQuery, canonicalHeaders, signedHeaders, payloadHash].join("\n");
  const scope = `${date}/${region}/${service}/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", dateTime, scope, sha256hex(canonicalRequest)].join("\n");
  const signingKey = hmac(hmac(hmac(hmac(`AWS4${secretKey}`, date), region), service), "aws4_request");
  const signature = crypto.createHmac("sha256", signingKey).update(stringToSign, "utf8").digest("hex");
  return { Authorization: `AWS4-HMAC-SHA256 Credential=${accessKey}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`, "X-Amz-Date": dateTime, Host: host, ...headers };
}

function parseArgs(argv) {
  const opts = { engagement: null, target: null, action: null, bucket: null, key: null, region: "us-east-1", tls: false, accessEnv: null, secretEnv: null, accessBEnv: null, secretBEnv: null, bodyEnv: null, timeout: LIMITS.timeout };
  const tv = { "--engagement": "engagement", "--target": "target", "--action": "action", "--bucket": "bucket", "--key": "key", "--region": "region", "--access-env": "accessEnv", "--secret-env": "secretEnv", "--access-b-env": "accessBEnv", "--secret-b-env": "secretBEnv", "--body-env": "bodyEnv", "--timeout": "timeout" };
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
  if (!opts.bucket) throw new UsageError("--bucket is required");
  if (["get", "put", "compare", "anonymous"].includes(opts.action) && opts.action !== "list" && !opts.key && opts.action !== "anonymous") throw new UsageError(`--action ${opts.action} needs --key`);
  if (opts.action === "anonymous" && !opts.key) opts.list = true;
  const signed = { get: [opts.accessEnv, opts.secretEnv], list: [opts.accessEnv, opts.secretEnv], put: [opts.accessEnv, opts.secretEnv], compare: [opts.accessEnv, opts.secretEnv, opts.accessBEnv, opts.secretBEnv] };
  if (signed[opts.action] && signed[opts.action].some((v) => !v)) throw new UsageError(`--action ${opts.action} needs the credential env vars (--access-env/--secret-env${opts.action === "compare" ? " and --access-b-env/--secret-b-env" : ""})`);
  opts.timeout = Number(opts.timeout);
  if (!Number.isInteger(opts.timeout) || opts.timeout < 1 || opts.timeout > 60000) throw new UsageError("--timeout is 1..60000 ms");
  return opts;
}

const amzDate = () => new Date().toISOString().replace(/[:-]|\.\d{3}/g, "");

/** One request against the store. identity is {accessEnv, secretEnv} or null for anonymous. */
function s3request(opts, method, reqPath, identity, query, clientFactory) {
  return new Promise((resolve) => {
    const { host, port } = gate.splitTarget(opts.target);
    const lib = clientFactory || (opts.tls ? https : http);
    const body = method === "PUT" && opts.bodyEnv ? Buffer.from(String(process.env[opts.bodyEnv] || ""), "utf8") : Buffer.alloc(0);
    const payloadHash = sha256hex(body);
    let headers = { Host: host };
    if (identity) {
      const accessKey = process.env[identity.accessEnv]; const secretKey = process.env[identity.secretEnv];
      if (!accessKey || !secretKey) return resolve({ error: `the credential env vars (${identity.accessEnv}, ${identity.secretEnv}) are empty` });
      headers = sigv4({ method, host, path: reqPath, query, headers: { "x-amz-content-sha256": payloadHash }, payloadHash, accessKey, secretKey, region: opts.region, service: "s3", dateTime: amzDate() });
    }
    const qs = Object.keys(query).length ? `?${Object.keys(query).sort().map((k) => `${encodeURIComponent(k)}=${encodeURIComponent(query[k])}`).join("&")}` : "";
    const req = lib.request({ host, port, method, path: reqPath + qs, headers, rejectUnauthorized: false, timeout: opts.timeout }, (res) => {
      const chunks = []; let total = 0;
      res.on("data", (c) => { total += c.length; if (total <= LIMITS.bodyBytes) chunks.push(c); else res.destroy(); });
      const done = () => { const kept = {}; for (const n of REPORT_HEADERS) if (res.headers[n] !== undefined) kept[n] = res.headers[n]; resolve({ status: res.statusCode, headers: kept, bytes: total, body_sha256: sha256hex(Buffer.concat(chunks)).slice(0, 16) }); };
      res.on("end", done); res.on("close", done);
    });
    req.on("error", (error) => resolve({ error: `request failed: ${error.code || error.message}` }));
    req.on("timeout", () => { req.destroy(); resolve({ error: "timeout" }); });
    if (body.length) req.write(body);
    req.end();
  });
}

async function run(opts, clientFactory) {
  const objectPath = `/${opts.bucket}${opts.key ? `/${opts.key}` : ""}`;
  const listPath = `/${opts.bucket}`;
  const idA = { accessEnv: opts.accessEnv, secretEnv: opts.secretEnv };
  const idB = { accessEnv: opts.accessBEnv, secretEnv: opts.secretBEnv };
  const base = { target: gate.splitTarget(opts.target), action: opts.action, bucket: opts.bucket, key: opts.key || null };
  if (opts.action === "anonymous") return { ...base, response: await s3request(opts, "GET", opts.key ? objectPath : listPath, null, opts.key ? {} : { "list-type": "2" }, clientFactory) };
  if (opts.action === "get") return { ...base, response: await s3request(opts, "GET", objectPath, idA, {}, clientFactory) };
  if (opts.action === "list") return { ...base, response: await s3request(opts, "GET", listPath, idA, { "list-type": "2" }, clientFactory) };
  if (opts.action === "put") return { ...base, response: await s3request(opts, "PUT", objectPath, idA, {}, clientFactory) };
  const a = await s3request(opts, "GET", objectPath, idA, {}, clientFactory);
  const b = await s3request(opts, "GET", objectPath, idB, {}, clientFactory);
  const sameObject = Boolean(a.status === 200 && b.status === 200 && a.body_sha256 === b.body_sha256 && a.bytes === b.bytes);
  return { ...base, identity_a: a, identity_b: b, b_reached_same_object: sameObject };
}

function readJson(file) { try { return JSON.parse(require("fs").readFileSync(file, "utf8")); } catch (error) { return undefined; } }

async function main(argv) {
  let opts;
  try { opts = parseArgs(argv); } catch (error) { if (!(error instanceof UsageError)) throw error; process.stderr.write(`s3-probe: ${error.message}\n`); return 2; }
  if (opts.help) { process.stdout.write("Usage: node s3-probe.cjs --engagement <file> --target <host:port> --action <anonymous|get|list|put|compare> --bucket b [--key k] [--tls] [--access-env VAR --secret-env VAR]\n"); return 0; }
  const record = readJson(opts.engagement);
  if (record === undefined) { process.stderr.write(`s3-probe: cannot read ${opts.engagement}\n`); return 2; }
  const decision = gate.decide(record, opts.target, "object-storage");
  if (!decision.authorized) { process.stdout.write(`${JSON.stringify({ authorized: false, reason: decision.reason })}\n`); return gate.EXIT_UNAUTHORIZED; }
  const { host } = gate.splitTarget(opts.target);
  const localish = gate.hostAllowed(host, "local") || /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|fc|fd|fe80:)/i.test(host);
  if (!localish && decision.target.label !== "staging") { process.stdout.write(`${JSON.stringify({ authorized: false, reason: `the probe opens a socket only to a loopback, private, or authorised staging host, not ${host}` })}\n`); return gate.EXIT_UNAUTHORIZED; }
  const result = await run(opts);
  process.stdout.write(`${JSON.stringify({ authorized: true, ...result })}\n`);
  const err = result.response ? result.response.error : (result.identity_a && result.identity_a.error) || (result.identity_b && result.identity_b.error);
  return err ? 1 : 0;
}

module.exports = { ACTIONS, parseArgs, run, s3request, sha256hex, sigv4 };

if (require.main === module) main(process.argv.slice(2)).then((code) => { process.exitCode = code; });
