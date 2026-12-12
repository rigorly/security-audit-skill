#!/usr/bin/env node
"use strict";

/**
 * The authorization gate of the active validation mode (ACTIVE-VALIDATION.md). Active validation is the one mode of
 * this skill that sends traffic to a running system. It runs only against a target that the engagement record
 * authorises, and never against production. This gate decides, before any active step, whether one target and one
 * protocol are authorised. The agent runs it for each target and each protocol and acts only on `authorized: true`.
 *
 * It does not itself test anything and sends no traffic. It reads the engagement record and answers.
 *
 * Usage:
 *   node active-gate.cjs --engagement <file> --target <host[:port]> --protocol <name>
 *   node active-gate.cjs --engagement <file> --list
 *
 *   --target    the host, or host:port, that an active step would reach.
 *   --protocol  one of: http, mqtt, object-storage, streaming, other.
 *   --list      prints the authorised targets of the record and exits.
 *
 * Prints one JSON object: {"authorized": true|false, "reason": "...", "target": {...}}. Exit status 0 when it is
 * authorised, 4 when it is not, 2 for bad arguments or an unreadable record.
 *
 * The record authorises a target only when all of these hold:
 *   - `active_authorization.statement` is exactly true, with `authorized_by` and `authorization_date` set. This is the
 *     written permission of the owner to test the running system. Without it, nothing is authorised.
 *   - `active_authorization.environment` is `local` or `staging`. `production` (or any other value) authorises nothing:
 *     this gate never clears a production target.
 *   - the target is one entry of `authorized_targets`, matched by host (and by port when the entry names ports), its
 *     label is `local` or `staging`, and the protocol is one the entry lists.
 *   - a `staging` host carries a test marker in its name (a label segment such as staging, dev, test, qa, sandbox,
 *     preview, or local, or a .test/.localhost/.internal/.local suffix), or is a private or loopback address. A bare
 *     public hostname is refused even when it is listed, so that a production host cannot be reached by listing it.
 *   - a `local` host is a loopback address (127.0.0.0/8, ::1), `localhost`, or a `.localhost`/`.test` name.
 */

const fs = require("fs");

const PROTOCOLS = ["http", "mqtt", "object-storage", "streaming", "other"];
const ENVIRONMENTS = ["local", "staging"];
const TEST_LABELS = ["staging", "stg", "dev", "develop", "development", "test", "testing", "qa", "sandbox", "sbx", "preview", "uat", "int", "integration", "local"];
const TEST_SUFFIXES = [".test", ".localhost", ".internal", ".local", ".example", ".invalid"];
const EXIT_UNAUTHORIZED = 4;

class UsageError extends Error {}

function parseArgs(argv) {
  const opts = { engagement: null, target: null, protocol: null, list: false };
  const takesValue = { "--engagement": "engagement", "--target": "target", "--protocol": "protocol" };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--list") opts.list = true;
    else if (arg === "--help") opts.help = true;
    else if (Object.prototype.hasOwnProperty.call(takesValue, arg)) {
      if (i + 1 >= argv.length) throw new UsageError(`${arg} needs a value`);
      opts[takesValue[arg]] = argv[i += 1];
    } else throw new UsageError(`unknown option ${arg}`);
  }
  if (opts.help) return opts;
  if (!opts.engagement) throw new UsageError("--engagement <file> is required");
  if (!opts.list) {
    if (!opts.target) throw new UsageError("--target <host[:port]> is required");
    if (!opts.protocol) throw new UsageError("--protocol <name> is required");
    if (!PROTOCOLS.includes(opts.protocol)) throw new UsageError(`--protocol is one of ${PROTOCOLS.join(", ")}`);
  }
  return opts;
}

/** The host and the port of a target string. The port is null when the string names none. IPv6 in [..]:port form. */
function splitTarget(value) {
  const text = String(value).trim().replace(/^\w+:\/\//, "").replace(/\/.*$/, "");
  const bracket = /^\[([^\]]+)\](?::(\d+))?$/.exec(text);
  if (bracket) return { host: bracket[1].toLowerCase(), port: bracket[2] ? Number(bracket[2]) : null };
  const parts = text.split(":");
  if (parts.length === 2 && /^\d+$/.test(parts[1])) return { host: parts[0].toLowerCase(), port: Number(parts[1]) };
  return { host: text.toLowerCase(), port: null };
}

const isLoopback = (host) => host === "localhost" || /^127\./.test(host) || host === "::1" || host === "0:0:0:0:0:0:0:1";
const isPrivate = (host) => /^10\./.test(host) || /^192\.168\./.test(host) || /^172\.(1[6-9]|2\d|3[01])\./.test(host) || /^169\.254\./.test(host) || /^(fc|fd)[0-9a-f]{2}:/i.test(host) || /^fe80:/i.test(host);
const hasTestSuffix = (host) => TEST_SUFFIXES.some((suffix) => host.endsWith(suffix));
const hasTestLabel = (host) => host.split(".").some((label) => TEST_LABELS.includes(label) || TEST_LABELS.some((word) => label.startsWith(`${word}-`) || label.endsWith(`-${word}`) || label.includes(`-${word}-`)));

/** Whether a host is acceptable for a label. `local` must be loopback; `staging` must be local, private, or test-marked. */
function hostAllowed(host, label) {
  if (label === "local") return isLoopback(host) || hasTestSuffix(host) || host.endsWith(".localhost");
  if (label === "staging") return isLoopback(host) || isPrivate(host) || hasTestSuffix(host) || hasTestLabel(host);
  return false;
}

const readJson = (file) => { try { return JSON.parse(fs.readFileSync(file, "utf8")); } catch (error) { return undefined; } };

/** Decides one target and one protocol against a record. Returns { authorized, reason, target? }. */
function decide(record, targetValue, protocol) {
  if (!record || typeof record !== "object" || Array.isArray(record)) return { authorized: false, reason: "the engagement record is not a JSON object" };
  const auth = record.active_authorization;
  if (!auth || typeof auth !== "object") return { authorized: false, reason: "the record has no `active_authorization`: active validation needs the owner's written permission to test the running system" };
  if (auth.statement !== true) return { authorized: false, reason: "`active_authorization.statement` is not true: the owner has not authorised active tests against a running system" };
  if (typeof auth.authorized_by !== "string" || !auth.authorized_by.trim()) return { authorized: false, reason: "`active_authorization.authorized_by` is missing" };
  if (typeof auth.authorization_date !== "string" || !auth.authorization_date.trim()) return { authorized: false, reason: "`active_authorization.authorization_date` is missing" };
  if (!ENVIRONMENTS.includes(auth.environment)) return { authorized: false, reason: `\`active_authorization.environment\` is ${JSON.stringify(auth.environment)}: active validation runs only against ${ENVIRONMENTS.join(" or ")}, never production` };

  const targets = Array.isArray(record.authorized_targets) ? record.authorized_targets : [];
  if (!targets.length) return { authorized: false, reason: "the record has no `authorized_targets`" };
  const { host, port } = splitTarget(targetValue);
  if (!host) return { authorized: false, reason: "no host in the target" };

  // All entries for this host: one may authorise the protocol and port that another does not. The target is
  // authorised when any entry authorises it; otherwise the most specific rejection is reported.
  const matches = targets.filter((entry) => entry && typeof entry === "object" && String(entry.host || "").trim().toLowerCase() === host);
  if (!matches.length) return { authorized: false, reason: `the target ${host} is not in \`authorized_targets\`` };
  let rejection = null;
  const reject = (reason) => { if (!rejection) rejection = reason; };
  for (const entry of matches) {
    const label = entry.label;
    if (!ENVIRONMENTS.includes(label)) { reject(`the target ${host} is listed with label ${JSON.stringify(label)}: a target is local or staging`); continue; }
    if (label === "staging" && auth.environment !== "staging") { reject(`the target ${host} is staging, but \`active_authorization.environment\` is ${JSON.stringify(auth.environment)}`); continue; }
    if (!hostAllowed(host, label)) { reject(`the host ${host} does not look like a ${label} host (loopback, a private address, or a name with a test marker): it is refused so that a production host cannot be reached by listing it`); continue; }
    const protocols = Array.isArray(entry.protocols) ? entry.protocols.map(String) : [];
    if (!protocols.includes(protocol)) { reject(`the protocol ${protocol} is not authorised for ${host} (${protocols.join(", ") || "none"})`); continue; }
    const ports = Array.isArray(entry.ports) ? entry.ports.map(Number) : null;
    if (ports && port !== null && !ports.includes(port)) { reject(`the port ${port} is not among the authorised ports of ${host} for ${protocol}`); continue; }
    if (ports && port === null) { reject(`the target names no port, but ${host} authorises only named ports for ${protocol}: name the port`); continue; }
    return { authorized: true, reason: `authorised ${label} target`, target: { host, port, label, protocols } };
  }
  return { authorized: false, reason: rejection };
}

function main(argv) {
  let opts;
  try { opts = parseArgs(argv); } catch (error) {
    if (!(error instanceof UsageError)) throw error;
    process.stderr.write(`active-gate: ${error.message}\n`);
    return 2;
  }
  if (opts.help) {
    process.stdout.write("Usage:\n  node active-gate.cjs --engagement <file> --target <host[:port]> --protocol <http|mqtt|object-storage|streaming|other>\n  node active-gate.cjs --engagement <file> --list\n");
    return 0;
  }
  const record = readJson(opts.engagement);
  if (record === undefined) { process.stderr.write(`active-gate: cannot read ${opts.engagement}\n`); return 2; }
  if (opts.list) {
    const auth = record && record.active_authorization;
    const ok = auth && auth.statement === true && ENVIRONMENTS.includes(auth.environment);
    const targets = Array.isArray(record && record.authorized_targets) ? record.authorized_targets : [];
    process.stdout.write(`${JSON.stringify({ active_authorized: Boolean(ok), environment: auth ? auth.environment : null, targets }, null, 1)}\n`);
    return 0;
  }
  const result = decide(record, opts.target, opts.protocol);
  process.stdout.write(`${JSON.stringify(result)}\n`);
  return result.authorized ? 0 : EXIT_UNAUTHORIZED;
}

module.exports = { EXIT_UNAUTHORIZED, PROTOCOLS, decide, hostAllowed, parseArgs, splitTarget };

if (require.main === module) process.exitCode = main(process.argv.slice(2));
