#!/usr/bin/env node
"use strict";

/**
 * The standards pass (STANDARDS.md): after an audit, it states the findings in the terms of CVSS v4.0, the OWASP Web
 * Security Testing Guide v4.2, the OWASP Top 10, CWE, and ISO/IEC 27001:2022 Annex A, and writes a report with the
 * structure of the BSI guide for IS penetration tests. It finds no defect and changes no finding.
 *
 * Usage:
 *   node standards.cjs prepare --out <audit dir> [--checklist] [--top10 2021|2025] [--batch <n>]
 *   node standards.cjs report  --out <audit dir> [--engagement <file>] [--lang en|de] [--top10 2021|2025]
 *
 *   prepare   reads <dir>/final.json (unit review, final-report.cjs) or, when there is none, <dir>/findings.json
 *             (six-phase audit). Writes one prompt for each batch of findings to <dir>/standards/prompts/classify-NN.md
 *             and, with --checklist, one prompt for each WSTG category (wstg-<CATEGORY>.md), and the index
 *             <dir>/standards/items.json. Start one read-only agent for each prompt, in the checkout, and save its
 *             reply as <dir>/standards/results/<prompt name>.json.
 *   report    reads the replies, checks each against the catalog (catalog.json), computes each CVSS score
 *             (cvss4.cjs), and writes <dir>/standards/standards.json and <dir>/SECURITY-ASSESSMENT.md.
 *
 *   --engagement <file>  the engagement record (engagement.example.json): test object, scope, period, and who
 *                        authorised the test. Without it the report says so, and that is a gap.
 *   --lang               the language of the headings and fixed sentences of the report (default en). The text of a
 *                        finding stays as the audit wrote it.
 *   --top10              the edition of the OWASP Top 10 (default 2025, the current edition). Use the same value in both commands.
 *   --batch              findings for each classification prompt (default 10)
 *
 * Exit status: 0 the report is complete. 3 the report is written, and it names gaps (a prompt without a reply, a
 * classification that is not valid, no engagement record, gaps of the audit). 2 bad arguments, or no audit in --out.
 * A reply that is not valid is never repaired: its findings stay without a classification, and the report names them.
 */

const fs = require("fs");
const path = require("path");
const cvss4 = require("./cvss4.cjs");
const classes = require("../attack-classes.cjs");
const gate = require("../diff-review/gate.cjs");

const SKILL = path.join(__dirname, "..");
const CATALOG = JSON.parse(fs.readFileSync(path.join(__dirname, "catalog.json"), "utf8"));
const MARKER = "=== STANDARDS DATA ===";
const EXIT_GAPS = 3;
const CHECK_STATUSES = ["control_present", "weakness", "not_applicable", "not_checked"];
const LIMITS = { batch: 10, wstg: 3, iso: 3, reason: 300, note: 400, index: 300 };
const BUDGET = { classify: 60, checklist: 120 };
const BANDS = ["none", "low", "medium", "high", "critical"];

class UsageError extends Error {}

function parseArgs(argv) {
  const [command, ...rest] = argv;
  const opts = { command, out: null, engagement: null, lang: "en", top10: "2025", batch: LIMITS.batch, checklist: false };
  const takesValue = { "--out": "out", "--engagement": "engagement", "--lang": "lang", "--top10": "top10", "--batch": "batch" };
  for (let i = 0; i < rest.length; i += 1) {
    const arg = rest[i];
    if (arg === "--checklist") opts.checklist = true;
    else if (Object.prototype.hasOwnProperty.call(takesValue, arg)) {
      if (i + 1 >= rest.length) throw new UsageError(`${arg} needs a value`);
      opts[takesValue[arg]] = rest[i += 1];
    } else throw new UsageError(`unknown option ${arg}`);
  }
  if (!["prepare", "report"].includes(command)) throw new UsageError("the first argument is prepare or report");
  if (!opts.out) throw new UsageError("--out <audit dir> is required");
  if (!["en", "de"].includes(opts.lang)) throw new UsageError("--lang is en or de");
  if (!CATALOG.owasp_top10[opts.top10]) throw new UsageError(`--top10 is one of ${Object.keys(CATALOG.owasp_top10).join(", ")}`);
  opts.batch = Number(opts.batch);
  if (!Number.isInteger(opts.batch) || opts.batch < 1 || opts.batch > 25) throw new UsageError("--batch is a whole number from 1 to 25");
  return opts;
}

const readJson = (file) => { try { return JSON.parse(fs.readFileSync(file, "utf8")); } catch (error) { return null; } };
const text = (value, max) => (typeof value === "string" ? gate.cleanText(value, max) : "");

/**
 * The audit of a directory in one form, from final.json of the unit review or findings.json of the six-phase audit:
 * { kind, commit, model, findings, primitives, open, gaps, steps }.
 */
function loadAudit(dir) {
  const final = readJson(path.join(dir, "final.json"));
  if (final && Array.isArray(final.findings)) {
    return {
      kind: "unit-review", commit: final.commit || null, model: final.model || null, skill_version: final.skill_version || null,
      findings: final.findings.map((f) => ({
        id: String(f.id), title: f.title || "", severity: f.severity, confidence: f.confidence || null, file: f.file || "", line: f.line || null,
        category: f.category || "", attacker: f.attacker || "", path: f.path || "", missing_control: f.missing_control || "", impact: f.impact || "", fix: f.fix || "",
        holds_if: f.holds_if || null, verdict: f.check ? f.check.verdict : "not checked", step: f.step || "",
      })),
      primitives: (final.primitives || []).map((p) => ({ id: String(p.id), title: p.title || "", file: p.file || "", line: p.line || null, would_need: p.would_need || "", would_give: p.would_give || "" })),
      open: (final.open || []).map((o) => ({ id: String(o.id || ""), text: o.decides || o.claim || "", finding: o.finding || null })),
      gaps: Array.isArray(final.gaps) ? final.gaps.map(String) : [],
      steps: { dependency_check: Boolean(final.steps && final.steps.dependency_check), second_check: Boolean(final.steps && final.steps.second_check), reproduction: false },
    };
  }
  const records = readJson(path.join(dir, "findings.json"));
  if (Array.isArray(records)) {
    const meta = readJson(path.join(dir, "run-metadata.json")) || {};
    const place = (r) => (Array.isArray(r.trace) && r.trace.length ? r.trace[r.trace.length - 1] : {});
    const confirmed = records.filter((r) => r && r.verdict === "confirmed");
    return {
      kind: "six-phase", commit: meta.source_ref || meta.commit || null, model: meta.model || null, skill_version: null,
      findings: confirmed.map((r) => ({
        id: String(r.fingerprint), title: r.title || "", severity: r.severity && r.severity.overall_severity, confidence: r.confidence ? r.confidence.score : null,
        file: place(r).file || "", line: place(r).line || null, category: "", attacker: r.execution ? r.execution.attacker_perspective : "",
        path: (r.trace || []).map((t) => `${t.file}:${t.line}`).join(" -> "), missing_control: r.root_cause || "", impact: r.severity && r.severity.impact ? r.severity.impact.reason : "",
        fix: r.remediation ? r.remediation.strategy : "", holds_if: null, verdict: "confirmed", step: "six-phase audit",
      })),
      primitives: [],
      open: records.filter((r) => r && r.verdict === "needs_validation").map((r) => ({ id: String(r.fingerprint), text: `${r.title}: ${(r.blockers || []).join("; ")}`, finding: null })),
      gaps: meta.run_status && meta.run_status !== "complete" ? [`The six-phase audit is ${meta.run_status}${meta.incomplete_reason ? `: ${meta.incomplete_reason}` : ""}.`] : [],
      steps: { dependency_check: false, second_check: true, reproduction: confirmed.length > 0 },
    };
  }
  return null;
}

const top10Of = (year) => CATALOG.owasp_top10[year].categories;
const categoryOf = (id) => id.split("-")[1];
const lines = (rows) => rows.map((row) => `- ${row}`).join("\n");

/** The lists of identifiers that a classification may use, as they stand in a prompt. */
function identifierLists(year) {
  return [
    "WSTG v4.2 tests:", lines(CATALOG.wstg.tests.map((t) => `${t.id} ${t.name}`)), "",
    `OWASP Top 10:${year} categories:`, lines(top10Of(year).map((c) => `${c.id} ${c.name}`)), "",
    "ISO/IEC 27001:2022 Annex A controls:", lines(CATALOG.iso27001.controls.map((c) => `${c.id} ${c.name}`)),
  ].join("\n");
}

const promptFinding = (f) => ({ id: f.id, title: f.title, severity: f.severity, file: f.file, line: f.line, category: f.category, attacker: f.attacker, path: f.path, missing_control: f.missing_control, impact: f.impact, ...(f.holds_if ? { holds_if: f.holds_if } : {}) });

function classifyPrompt(batch, year) {
  const instructions = classes.withParts(fs.readFileSync(path.join(__dirname, "classify.md"), "utf8").trim(), { MARKER, BUDGET: BUDGET.classify, TOP_YEAR: year }, SKILL);
  return `${instructions}\n\n${MARKER}\n\n${identifierLists(year)}\n\nFindings:\n\n${JSON.stringify(batch.map(promptFinding), null, 1)}\n\nClassify the findings now. Reply with the JSON object only.\n`;
}

function checklistPrompt(category, audit) {
  const instructions = classes.withParts(fs.readFileSync(path.join(__dirname, "wstg-check.md"), "utf8").trim(), { MARKER, BUDGET: BUDGET.checklist }, SKILL);
  const tests = CATALOG.wstg.tests.filter((t) => categoryOf(t.id) === category && t.evidence !== "runtime").map((t) => ({ id: t.id, name: t.name, runtime_part: t.evidence === "both" }));
  const index = audit.findings.slice(0, LIMITS.index).map((f) => ({ id: f.id, title: f.title, file: f.file, line: f.line }));
  return `${instructions}\n\n${MARKER}\n\nCategory ${category}: ${CATALOG.wstg.categories[category]}\n\nTests:\n\n${JSON.stringify(tests, null, 1)}\n\nIndex of findings:\n\n${JSON.stringify(index, null, 1)}\n\nGo through the tests now. Reply with the JSON object only.\n`;
}

function prepare(opts) {
  const audit = loadAudit(opts.out);
  if (!audit) throw new UsageError(`no final.json and no findings.json in ${opts.out}: run the audit and its final report first`);
  const dir = path.join(opts.out, "standards");
  fs.mkdirSync(path.join(dir, "prompts"), { recursive: true });
  fs.mkdirSync(path.join(dir, "results"), { recursive: true });
  const packets = [];
  for (let i = 0; i < audit.findings.length; i += opts.batch) {
    const batch = audit.findings.slice(i, i + opts.batch);
    const name = `classify-${String(packets.length + 1).padStart(2, "0")}`;
    fs.writeFileSync(path.join(dir, "prompts", `${name}.md`), classifyPrompt(batch, opts.top10));
    packets.push({ name, kind: "classify", ids: batch.map((f) => f.id) });
  }
  if (opts.checklist) {
    for (const category of Object.keys(CATALOG.wstg.categories)) {
      if (!CATALOG.wstg.tests.some((t) => categoryOf(t.id) === category && t.evidence !== "runtime")) continue;
      const name = `wstg-${category}`;
      fs.writeFileSync(path.join(dir, "prompts", `${name}.md`), checklistPrompt(category, audit));
      packets.push({ name, kind: "checklist", category });
    }
  }
  const items = { version: 1, kind: "standards", top10: opts.top10, checklist: opts.checklist, audit: audit.kind, commit: audit.commit, packets };
  fs.writeFileSync(path.join(dir, "items.json"), `${JSON.stringify(items, null, 2)}\n`);
  process.stderr.write(`standards: ${packets.length} prompt${packets.length === 1 ? "" : "s"} in ${path.join(dir, "prompts")} (${packets.filter((p) => p.kind === "classify").length} classification, ${packets.filter((p) => p.kind === "checklist").length} checklist) for ${audit.findings.length} findings\n`);
  process.stderr.write(`next: start one read-only agent for each prompt in the checkout, save each reply as ${path.join(dir, "results", "<name>.json")}, then run: node ${path.relative(process.cwd(), __filename) || __filename} report --out ${opts.out}\n`);
  return 0;
}

/** The JSON object of a reply: the whole text, or the last object in it that has the wanted list. Null when there is none. */
function replyObject(raw, field) {
  const body = String(raw).replace(/^\uFEFF/, "").trim();
  const tryParse = (value) => { try { return JSON.parse(value); } catch (error) { return undefined; } };
  const whole = tryParse(body);
  const candidates = whole !== undefined ? [whole] : gate.embeddedObjects(body).map(tryParse);
  const found = candidates.filter((c) => c && typeof c === "object" && !Array.isArray(c) && Array.isArray(c[field])).pop();
  return found || null;
}

function readReply(dir, name, field) {
  const file = [".json", ".txt", ".md"].map((ext) => path.join(dir, "results", `${name}${ext}`)).find((f) => fs.existsSync(f));
  if (!file) return { error: "no reply" };
  const object = replyObject(fs.readFileSync(file, "utf8"), field);
  return object ? { object } : { error: `the reply has no JSON object with \`${field}\`` };
}

/** Checks one classification of a reply. Returns { value } or { error }. */
function checkClassification(input, year) {
  const fail = (error) => ({ error });
  if (!input || typeof input !== "object" || Array.isArray(input)) return fail("not an object");
  const c = input.cvss;
  if (!c || typeof c !== "object" || typeof c.vector !== "string") return fail("no cvss.vector");
  let scored;
  try { scored = cvss4.score(c.vector); } catch (error) {
    if (!(error instanceof cvss4.VectorError)) throw error;
    return fail(`cvss.vector: ${error.message}`);
  }
  const extra = Object.keys(scored.metrics).filter((name) => !cvss4.BASE.includes(name));
  if (extra.length) return fail(`cvss.vector: only the base metrics are accepted, and it has ${extra.join(", ")}`);
  const reasons = {};
  for (const name of cvss4.BASE) {
    reasons[name] = text(c.reasons && c.reasons[name], LIMITS.reason);
    if (!reasons[name]) return fail(`cvss.reasons.${name}: required text`);
  }
  const basis = text(c.basis, LIMITS.reason);
  if (!basis) return fail("cvss.basis: required text");
  const list = (value, known, max, what) => {
    if (!Array.isArray(value)) return { error: `${what}: not a list` };
    const ids = [...new Set(value.map(String))];
    const unknown = ids.filter((id) => !known.includes(id));
    if (unknown.length) return { error: `${what}: ${unknown.join(", ")} ${unknown.length === 1 ? "is" : "are"} not in the catalog` };
    if (ids.length > max) return { error: `${what}: more than ${max}` };
    return { ids };
  };
  const wstg = list(input.wstg, CATALOG.wstg.tests.map((t) => t.id), LIMITS.wstg, "wstg");
  if (wstg.error) return fail(wstg.error);
  const iso = list(input.iso27001, CATALOG.iso27001.controls.map((x) => x.id), LIMITS.iso, "iso27001");
  if (iso.error) return fail(iso.error);
  const top = input.owasp_top10 === null || input.owasp_top10 === undefined ? null : String(input.owasp_top10);
  if (top !== null && !top10Of(year).some((x) => x.id === top)) return fail(`owasp_top10: ${top} is not a category of the Top 10:${year}`);
  if (typeof input.cwe !== "string" || !/^CWE-[1-9][0-9]{0,5}$/.test(input.cwe)) return fail("cwe: not of the form CWE-<number>");
  return { value: { cvss: { vector: scored.vector, score: scored.score, severity: scored.severity, nomenclature: scored.nomenclature, basis, reasons }, wstg: wstg.ids, owasp_top10: top, cwe: input.cwe, iso27001: iso.ids } };
}

/**
 * The summary of an active validation pass: <out>/active/active.json, written by the agent after the pass
 * (ACTIVE-VALIDATION.md). { ran, environment, targets, protocols, tests, problems }. Null when there is none. The
 * tests whose id is not in the catalog are dropped and named in problems. The pass itself is gated by
 * active-gate.cjs; this only reads what it recorded.
 */
function loadActive(dir) {
  const data = readJson(path.join(dir, "active", "active.json"));
  if (!data || typeof data !== "object" || data.ran !== true) return null;
  const problems = [];
  const known = new Set(CATALOG.wstg.tests.map((x) => x.id));
  const tests = (Array.isArray(data.tests) ? data.tests : []).filter((entry) => {
    if (!entry || !known.has(String(entry.id))) { if (entry && entry.id) problems.push(`active: the test ${entry.id} is not in the catalog`); return false; }
    return CHECK_STATUSES.includes(entry.status) && entry.status !== "not_checked";
  }).map((entry) => ({ id: String(entry.id), status: entry.status, evidence: text(entry.evidence, 300), note: text(entry.note, LIMITS.note), finding: typeof entry.finding === "string" ? entry.finding : null }));
  const environment = ["local", "staging"].includes(data.environment) ? data.environment : null;
  if (!environment) problems.push(`active: the environment is ${JSON.stringify(data.environment)}: active validation runs only against local or staging`);
  return {
    ran: true, environment,
    protocols: Array.isArray(data.protocols) ? data.protocols.map(String) : [],
    targets: (Array.isArray(data.targets) ? data.targets : []).map((x) => ({ host: text(x && x.host, 200), port: x && Number.isInteger(x.port) ? x.port : null, protocol: text(x && x.protocol, 40) })).filter((x) => x.host),
    tests, problems,
  };
}

const bsiRating = (severity) => CATALOG.bsi.ratings.find((r) => r.severities.includes(severity)) || CATALOG.bsi.ratings[CATALOG.bsi.ratings.length - 1];

/** The raw `active_authorization` of the engagement record, or null. */
function engagementRaw(file) {
  const record = file ? readJson(file) : null;
  return record && typeof record === "object" ? record.active_authorization || null : null;
}

/** The engagement record: { record, problems }. A record with a problem is used, and each problem is a gap. */
function loadEngagement(file) {
  if (!file) return { record: null, problems: ["No engagement record (--engagement): the report states no test object, no scope, and no authorisation of the test."] };
  const record = readJson(file);
  if (!record || typeof record !== "object" || Array.isArray(record)) return { record: null, problems: [`The engagement record ${file} is not a JSON object.`] };
  const problems = [];
  for (const field of ["test_object", "authorized_by", "authorization_date"]) if (!text(record[field], 300)) problems.push(`The engagement record has no \`${field}\`.`);
  if (!Array.isArray(record.scope) || !record.scope.some((s) => text(s, 300))) problems.push("The engagement record has no `scope`.");
  if (record.owner_statement !== true) problems.push("The engagement record does not state that the client owns the test object or may have it tested: `owner_statement` is not true.");
  return { record, problems };
}

/** Reads the replies and builds the data of the report. */
function build(opts) {
  const audit = loadAudit(opts.out);
  if (!audit) throw new UsageError(`no final.json and no findings.json in ${opts.out}`);
  const dir = path.join(opts.out, "standards");
  const items = readJson(path.join(dir, "items.json"));
  if (!items || !Array.isArray(items.packets)) throw new UsageError(`no ${path.join(dir, "items.json")}: run prepare first`);
  const year = items.top10 || opts.top10;
  const gaps = [];
  const byId = new Map(audit.findings.map((f) => [f.id, f]));
  const classified = new Map();
  for (const packet of items.packets.filter((p) => p.kind === "classify")) {
    const reply = readReply(dir, packet.name, "classifications");
    if (reply.error) { gaps.push(`${packet.name}: ${reply.error} (${packet.ids.length} findings without a classification).`); continue; }
    for (const entry of reply.object.classifications) {
      const id = entry && typeof entry.id === "string" ? entry.id : "";
      if (!packet.ids.includes(id) || classified.has(id)) continue;
      const checked = checkClassification(entry, year);
      if (checked.error) gaps.push(`${id}: the classification is not valid (${checked.error}).`);
      else classified.set(id, checked.value);
    }
  }
  const stale = [...new Set(items.packets.filter((p) => p.kind === "classify").flatMap((p) => p.ids))].filter((id) => !byId.has(id));
  if (stale.length || audit.findings.some((f) => !items.packets.some((p) => p.kind === "classify" && p.ids.includes(f.id)))) gaps.push("The findings of the audit changed after `prepare`: run prepare and the agents again.");

  const findings = audit.findings.map((f) => {
    const c = classified.get(f.id) || null;
    const rating = bsiRating(f.severity);
    const differs = c ? Math.abs(BANDS.indexOf(c.cvss.severity) - BANDS.indexOf(f.severity)) >= 2 : false;
    return { ...f, bsi: { rating: rating.id, reaction: rating.reaction }, classification: c, rating_differs: differs };
  });
  const unclassified = findings.filter((f) => !f.classification).length;
  if (unclassified && !gaps.some((g) => /without a classification|not valid/.test(g))) gaps.push(`${unclassified} findings have no classification.`);

  // The checklist: one status for each test of the catalog. A test that only a running system can answer is never
  // given to an agent.
  const checklist = new Map(CATALOG.wstg.tests.map((t) => [t.id, { id: t.id, name: t.name, evidence: t.evidence, status: t.evidence === "runtime" ? "needs_runtime" : "not_checked", note: "", location: "", finding: null, by: "" }]));
  const ran = items.packets.some((p) => p.kind === "checklist");
  for (const packet of items.packets.filter((p) => p.kind === "checklist")) {
    const reply = readReply(dir, packet.name, "tests");
    if (reply.error) { gaps.push(`${packet.name}: ${reply.error} (the tests of the category are not checked).`); continue; }
    for (const entry of reply.object.tests) {
      const row = entry && checklist.get(String(entry.id));
      if (!row || row.evidence === "runtime" || categoryOf(row.id) !== packet.category || row.status !== "not_checked") continue;
      const status = CHECK_STATUSES.includes(entry.status) ? entry.status : null;
      const location = text(entry.evidence, 300);
      // An answer about the code needs a place in the code.
      if (!status || ((status === "control_present" || status === "weakness") && !/\S:\d+/.test(location))) { row.note = "The answer of the pass was not valid."; continue; }
      const finding = typeof entry.finding === "string" && byId.has(entry.finding) ? entry.finding : null;
      Object.assign(row, { status, note: text(entry.note, LIMITS.note), location, finding, by: "source" });
    }
  }
  for (const f of findings) for (const id of (f.classification ? f.classification.wstg : [])) checklist.get(id).findings = [...(checklist.get(id).findings || []), f.id];
  const tests = [...checklist.values()];
  const leads = tests.filter((t) => t.status === "weakness" && !t.finding);

  const active = loadActive(opts.out);
  if (active) {
    audit.steps.reproduction = audit.steps.reproduction || active.tests.length > 0;
    audit.steps.active = true;
    audit.steps.active_environment = active.environment;
    gaps.push(...active.problems);
    // The engagement record must authorise active tests when active results are present.
    const auth = engagementRaw(opts.engagement);
    if (!auth || auth.statement !== true || !["local", "staging"].includes(auth.environment)) gaps.push("Active results are present, but the engagement record does not authorise active tests (`active_authorization`).");
    else if (active.environment && active.environment !== auth.environment) gaps.push(`The active results name the environment ${active.environment}, but the record authorises ${auth.environment}.`);
    // An active observation answers a runtime or still-open test; it never overturns a source weakness that names a finding.
    for (const entry of active.tests) {
      const row = checklist.get(entry.id);
      if (!row) continue;
      if (row.status === "weakness" && row.finding) continue;
      if (!["needs_runtime", "not_checked"].includes(row.status) && row.evidence) continue;
      Object.assign(row, { status: entry.status, note: entry.note || row.note, location: entry.evidence, finding: entry.finding, by: "active" });
    }
  }

  const engagement = loadEngagement(opts.engagement);
  gaps.push(...engagement.problems);
  return {
    version: 1, lang: opts.lang, top10: year, audit: { kind: audit.kind, commit: audit.commit, model: audit.model, skill_version: audit.skill_version, steps: audit.steps, gaps: audit.gaps },
    engagement: engagement.record, findings, primitives: audit.primitives, open: audit.open,
    wstg: { checklist_ran: ran, tests, leads: leads.map((t) => t.id) }, active, gaps,
  };
}

const STRINGS = {
  en: {
    title: "Security assessment report", object: "1. Test object and test conditions", summary: "2. Management summary", technical: "3. Technical findings",
    coverage: "4. Coverage against the OWASP Web Security Testing Guide v4.2", iso: "5. Reference to ISO/IEC 27001:2022 Annex A", limits: "6. Gaps and limits of this assessment",
    type: "Type of test", typeText: "White-box review of the source code by AI agents. No request was sent to a running system, and no exploit was run against one.",
    noEngagement: "No engagement record was given. The test object, the scope, and the authorisation of the test are not stated.",
    field: { client: "Client", test_object: "Test object", scope: "Scope", out_of_scope: "Out of scope", period: "Test period", authorized_by: "Authorised by", authorization_date: "Date of authorisation", protection_need: "Protection need", contacts: "Contacts", data_handling: "Handling of the results", classification: "Confidentiality", notes: "Notes" },
    method: "Method", standard: "Standard", use: "Use in this assessment",
    uses: { bsi: "structure of this report, test modules, rating scale", wstg: "each finding names the tests that would find it; no checklist pass", wstgChecklist: "each finding names the tests that would find it; a checklist pass answered the tests that source code can answer", top10: "category of each finding", cvss: "base vector of each finding, with the score computed from it (CVSS-B)", iso: "Annex A controls that each finding touches" },
    modules: "Test modules of the BSI guide", module: "Module", status: "Status",
    done: "performed", partial: "in part", notDone: "not performed",
    m1: "from the source code, by the audit", m2: "only what the repository holds: configuration, defaults of frameworks, deployment files. The deployed systems were not examined", m3yes: "the locked dependency versions, against public advisories", m3no: "the dependency check of the audit did not run", m4no: "no exploit was run", m4local: "confirmed findings were reproduced in a local sandbox, with no traffic to a deployed system",
    rating: "Rating", reaction: "Required reaction", count: "Findings", finding: "Finding", location: "Location", none: "none",
    summaryNone: "The assessment has no finding.", top10: "Findings by OWASP Top 10 category", category: "Category",
    notClassified: "not classified", auditSeverity: "audit severity", secondCheck: "second check", conditional: "Conditional: holds if",
    differs: "The CVSS rating and the audit severity are two or more levels apart: read both reasons before you set the priority.",
    attacker: "Attacker", path: "Path", missing: "Missing control", impact: "Impact", fix: "Remediation", basis: "CVSS basis",
    primitives: "For information: weaknesses that need another defect", open: "Facts that the owners must check",
    checklistNo: "The checklist pass did not run. The table shows only the tests that a finding names; no test has a recorded result.",
    tests: "Tests", present: "Control present", weakness: "Weakness", na: "Not applicable", notChecked: "Not checked", runtime: "Needs a running system",
    runtimeList: "Tests that only a running system can answer (not performed)", runtimePart: "Tests answered for the code only: the deployed part is open",
    leads: "Leads of the checklist pass (not verified, not findings)", weaknesses: "Tests with a weakness",
    isoText: "The controls below are those whose objective a finding shows as not met. This is a reference for the owners of the ISMS. It is not an audit of the controls, and a control without a finding is not shown as effective.",
    isoSupports: "An assessment of this kind is evidence for the controls", control: "Control",
    limitsText: "The findings are claims from the reading of source code, each checked by a second reviewer. They are strong leads, not proof.",
    noGaps: "The standards pass has no gap.", auditGaps: "Gaps of the audit", passGaps: "Gaps of the standards pass",
    activeTitle: "4. Active validation against the running system", activeNone: "No active validation was run. Every result in this report comes from reading source code.",
    activeIntro: "Active validation ran against the authorised", activeEnv: "environment", activeProtocols: "Protocols tested", activeTarget: "Target", activeProto: "Protocol", activeAnswered: "Tests answered by active validation",
    activeAuthMissing: "Active results are present without an authorisation in the engagement record.", m2active: "the configuration of the running system on the authorised {env} environment was also tested", m4active: "performed: confirmed findings were reproduced against the authorised {env} target, and the running-system tests were run",
  },
  de: {
    title: "Bericht zur Sicherheitsprüfung", object: "1. Prüfobjekt und Prüfbedingungen", summary: "2. Management-Zusammenfassung", technical: "3. Technische Feststellungen",
    coverage: "4. Abdeckung gegenüber dem OWASP Web Security Testing Guide v4.2", iso: "5. Bezug zu ISO/IEC 27001:2022 Anhang A", limits: "6. Lücken und Grenzen dieser Prüfung",
    type: "Art der Prüfung", typeText: "White-Box-Prüfung des Quellcodes durch KI-Agenten. Es wurden keine Anfragen an ein laufendes System gesendet und keine Exploits gegen ein System ausgeführt.",
    noEngagement: "Es wurde kein Prüfauftrag angegeben. Prüfobjekt, Prüfumfang und Freigabe der Prüfung sind nicht dokumentiert.",
    field: { client: "Auftraggeber", test_object: "Prüfobjekt", scope: "Prüfumfang", out_of_scope: "Nicht im Umfang", period: "Prüfzeitraum", authorized_by: "Freigegeben durch", authorization_date: "Datum der Freigabe", protection_need: "Schutzbedarf", contacts: "Ansprechpartner", data_handling: "Umgang mit den Ergebnissen", classification: "Vertraulichkeit", notes: "Hinweise" },
    method: "Methodik", standard: "Standard", use: "Anwendung in dieser Prüfung",
    uses: { bsi: "Aufbau dieses Berichts, Prüfmodule, Bewertungsskala", wstg: "jede Feststellung nennt die Tests, die sie finden würden; kein Checklisten-Durchlauf", wstgChecklist: "jede Feststellung nennt die Tests, die sie finden würden; ein Checklisten-Durchlauf hat die Tests beantwortet, die sich aus dem Quellcode beantworten lassen", top10: "Kategorie jeder Feststellung", cvss: "Basisvektor jeder Feststellung, Score daraus berechnet (CVSS-B)", iso: "Maßnahmen aus Anhang A, die eine Feststellung berührt" },
    modules: "Prüfmodule nach BSI-Leitfaden", module: "Modul", status: "Status",
    done: "durchgeführt", partial: "teilweise", notDone: "nicht durchgeführt",
    m1: "anhand des Quellcodes, durch das Audit", m2: "nur was das Repository enthält: Konfiguration, Framework-Voreinstellungen, Deployment-Dateien. Die betriebenen Systeme wurden nicht untersucht", m3yes: "die festgeschriebenen Versionen der Abhängigkeiten, gegen öffentliche Schwachstellenmeldungen", m3no: "die Abhängigkeitsprüfung des Audits wurde nicht ausgeführt", m4no: "es wurde kein Exploit ausgeführt", m4local: "bestätigte Feststellungen wurden in einer lokalen Sandbox nachgestellt, ohne Zugriffe auf ein betriebenes System",
    rating: "Schadenspotenzial", reaction: "Erforderliche Reaktion", count: "Feststellungen", finding: "Feststellung", location: "Fundstelle", none: "keine",
    summaryNone: "Die Prüfung hat keine Feststellung ergeben.", top10: "Feststellungen nach OWASP-Top-10-Kategorie", category: "Kategorie",
    notClassified: "nicht klassifiziert", auditSeverity: "Schweregrad des Audits", secondCheck: "Zweitprüfung", conditional: "Bedingt: gilt, wenn",
    differs: "CVSS-Einstufung und Schweregrad des Audits liegen zwei oder mehr Stufen auseinander: vor der Priorisierung beide Begründungen lesen.",
    attacker: "Angreifer", path: "Pfad", missing: "Fehlende Maßnahme", impact: "Auswirkung", fix: "Behebung", basis: "CVSS-Grundlage",
    primitives: "Zur Information: Schwächen, die einen weiteren Fehler voraussetzen", open: "Fakten, die die Verantwortlichen prüfen müssen",
    checklistNo: "Der Checklisten-Durchlauf wurde nicht ausgeführt. Die Tabelle zeigt nur Tests, die eine Feststellung nennt; für keinen Test ist ein Ergebnis dokumentiert.",
    tests: "Tests", present: "Maßnahme vorhanden", weakness: "Schwäche", na: "Nicht anwendbar", notChecked: "Nicht geprüft", runtime: "Benötigt laufendes System",
    runtimeList: "Tests, die nur ein laufendes System beantworten kann (nicht durchgeführt)", runtimePart: "Tests, die nur für den Code beantwortet sind: der betriebene Teil ist offen",
    leads: "Hinweise aus dem Checklisten-Durchlauf (nicht verifiziert, keine Feststellungen)", weaknesses: "Tests mit Schwäche",
    isoText: "Die folgenden Maßnahmen sind jene, deren Ziel eine Feststellung als nicht erreicht zeigt. Das ist ein Bezug für die Verantwortlichen des ISMS. Es ist kein Audit der Maßnahmen, und eine Maßnahme ohne Feststellung gilt damit nicht als wirksam.",
    isoSupports: "Eine Prüfung dieser Art ist ein Nachweis für die Maßnahmen", control: "Maßnahme",
    limitsText: "Die Feststellungen sind Aussagen aus dem Lesen des Quellcodes, jeweils von einem zweiten Prüfer kontrolliert. Sie sind belastbare Hinweise, kein Beweis.",
    noGaps: "Der Standards-Durchlauf hat keine Lücke.", auditGaps: "Lücken des Audits", passGaps: "Lücken des Standards-Durchlaufs",
    activeTitle: "4. Aktive Prüfung gegen das laufende System", activeNone: "Es wurde keine aktive Prüfung durchgeführt. Jedes Ergebnis dieses Berichts stammt aus dem Lesen des Quellcodes.",
    activeIntro: "Die aktive Prüfung lief gegen die freigegebene", activeEnv: "Umgebung", activeProtocols: "Geprüfte Protokolle", activeTarget: "Ziel", activeProto: "Protokoll", activeAnswered: "Durch die aktive Prüfung beantwortete Tests",
    activeAuthMissing: "Aktive Ergebnisse liegen vor, ohne Freigabe im Prüfauftrag.", m2active: "die Konfiguration des laufenden Systems auf der freigegebenen {env}-Umgebung wurde ebenfalls geprüft", m4active: "durchgeführt: bestätigte Feststellungen wurden gegen das freigegebene {env}-Ziel nachgestellt, und die Tests am laufenden System liefen",
  },
};

const code = (value) => `\`${gate.cleanText(value, 400).replace(/`/g, "'")}\``;
const table = (head, rows) => [`| ${head.join(" | ")} |`, `|${head.map(() => "---").join("|")}|`, ...rows.map((row) => `| ${row.join(" | ")} |`)];

function render(r) {
  const s = STRINGS[r.lang] || STRINGS.en;
  const md = (value) => gate.md(gate.cleanText(value, 2000));
  let sectionNo = 0;
  const sec = (title) => `${(sectionNo += 1)}. ${title.replace(/^\d+\.\s*/, "")}`;
  const out = [`# ${s.title}`, ""];
  const controlName = (id) => (CATALOG.iso27001.controls.find((c) => c.id === id) || {}).name || "";

  out.push(`## ${sec(s.object)}`, "");
  const e = r.engagement;
  if (!e) out.push(s.noEngagement, "");
  else {
    const value = (field) => {
      const v = e[field];
      if (field === "period" && v && typeof v === "object") return [v.from, v.to].filter(Boolean).map(md).join(" - ");
      if (field === "contacts" && Array.isArray(v)) return v.map((c) => [c.name, c.role, c.reach].filter(Boolean).map(md).join(", ")).join("; ");
      if (Array.isArray(v)) return v.map(md).join("; ");
      return typeof v === "string" ? md(v) : "";
    };
    for (const field of Object.keys(s.field)) if (value(field)) out.push(`- ${s.field[field]}: ${value(field)}`);
    out.push("");
  }
  out.push(`- ${s.type}: ${s.typeText}`, `- Commit ${r.audit.commit ? code(r.audit.commit) : "?"}. Model ${r.audit.model ? code(r.audit.model) : "?"}.`, "");
  out.push(`### ${s.method}`, "", ...table([s.standard, s.use], [
    [CATALOG.bsi.source, s.uses.bsi],
    [`OWASP Web Security Testing Guide v${CATALOG.wstg.version}`, r.wstg.checklist_ran ? s.uses.wstgChecklist : s.uses.wstg],
    [`OWASP Top 10:${r.top10}`, s.uses.top10],
    ["CVSS v4.0", s.uses.cvss],
    [`ISO/IEC 27001:${CATALOG.iso27001.version}`, s.uses.iso],
  ]), "");
  const steps = r.audit.steps;
  const envText = (tpl) => tpl.replace("{env}", steps.active_environment || "");
  const m2 = steps.active ? `${s.partial}: ${s.m2}; ${envText(s.m2active)}` : `${s.partial}: ${s.m2}`;
  const m4 = steps.active ? envText(s.m4active) : steps.reproduction ? `${s.partial}: ${s.m4local}` : `${s.notDone}: ${s.m4no}`;
  out.push(`### ${s.modules}`, "", ...table([s.module, s.status], [
    [`1 ${CATALOG.bsi.modules[0].name}`, `${s.done}: ${s.m1}`],
    [`2 ${CATALOG.bsi.modules[1].name}`, m2],
    [`3 ${CATALOG.bsi.modules[2].name}`, steps.dependency_check ? `${s.partial}: ${s.m3yes}` : `${s.notDone}: ${s.m3no}`],
    [`4 ${CATALOG.bsi.modules[3].name}`, m4],
  ]), "");

  out.push(`## ${sec(s.summary)}`, "");
  if (!r.findings.length) out.push(s.summaryNone, "");
  else {
    out.push(...table([s.rating, s.reaction, s.count], CATALOG.bsi.ratings.map((b) => [b.id, b.reaction, String(b.id === "zur Information" ? r.primitives.length : r.findings.filter((f) => f.bsi.rating === b.id).length)])), "");
    out.push(...table([s.finding, s.rating, "CVSS v4.0", s.location], r.findings.slice(0, 15).map((f) => [md(f.title), f.bsi.rating, f.classification ? `${f.classification.cvss.score.toFixed(1)} ${f.classification.cvss.severity}` : s.notClassified, code(`${f.file}:${f.line}`)])), "");
    const counts = top10Of(r.top10).map((c) => [`${c.id} ${c.name}`, r.findings.filter((f) => f.classification && f.classification.owasp_top10 === c.id).length]).filter(([, n]) => n);
    if (counts.length) out.push(`### ${s.top10}`, "", ...table([s.category, s.count], counts.map(([name, n]) => [name, String(n)])), "");
  }
  out.push(s.limitsText, "");

  out.push(`## ${sec(s.technical)}`, "");
  for (const band of CATALOG.bsi.ratings) {
    const list = r.findings.filter((f) => f.bsi.rating === band.id);
    if (!list.length) continue;
    out.push(`### ${s.rating}: ${band.id} (${s.reaction}: ${band.reaction})`, "");
    for (const f of list) {
      const c = f.classification;
      out.push(`#### ${md(f.title)}`, "", `${f.id} · ${code(`${f.file}:${f.line}`)} · ${s.auditSeverity} ${f.severity} · ${s.secondCheck}: ${f.verdict}`, "");
      if (c) {
        out.push(`- CVSS v4.0: ${c.cvss.score.toFixed(1)} (${c.cvss.severity}, ${c.cvss.nomenclature}) ${code(c.cvss.vector)}`, `- ${s.basis}: ${md(c.cvss.basis)}`);
        out.push(`- WSTG: ${c.wstg.length ? c.wstg.join(", ") : s.none} · OWASP Top 10: ${c.owasp_top10 || s.none} · ${c.cwe} · ISO/IEC 27001: ${c.iso27001.length ? c.iso27001.join(", ") : s.none}`);
        if (f.rating_differs) out.push(`- ${s.differs}`);
      } else out.push(`- ${s.notClassified}`);
      if (f.holds_if) out.push(`- ${s.conditional}: ${md(f.holds_if)}`);
      for (const [label, field] of [[s.attacker, "attacker"], [s.path, "path"], [s.missing, "missing_control"], [s.impact, "impact"], [s.fix, "fix"]]) if (f[field]) out.push(`- ${label}: ${md(f[field])}`);
      out.push("");
    }
  }
  if (r.primitives.length) out.push(`### ${s.primitives}`, "", ...r.primitives.map((p) => `- ${p.id}: ${md(p.title)} (${code(`${p.file}:${p.line}`)})`), "");
  if (r.open.length) out.push(`### ${s.open}`, "", ...r.open.map((o) => `- ${md(o.text)}${o.finding ? ` (${o.finding})` : ""}`), "");

  out.push(`## ${sec(s.activeTitle)}`, "");
  if (!r.active) out.push(s.activeNone, "");
  else {
    out.push(`${s.activeIntro} ${md(r.active.environment || "")} ${s.activeEnv}.${r.active.protocols.length ? ` ${s.activeProtocols}: ${r.active.protocols.map(md).join(", ")}.` : ""}`, "");
    if (r.active.targets.length) out.push(...table([s.activeTarget, s.activeProto], r.active.targets.map((x) => [code(`${x.host}${x.port ? `:${x.port}` : ""}`), md(x.protocol)])), "");
    const answered = r.wstg.tests.filter((x) => x.by === "active");
    if (answered.length) out.push(`${s.activeAnswered}:`, "", ...answered.map((x) => `- ${x.id} ${x.name}: ${x.status}${x.finding ? ` (${x.finding})` : ""}${x.location ? ` (${code(x.location)})` : ""}`), "");
  }
  out.push(`## ${sec(s.coverage)}`, "");
  if (!r.wstg.checklist_ran) out.push(s.checklistNo, "");
  const count = (list, status) => String(list.filter((t) => t.status === status).length);
  out.push(...table([s.category, s.tests, s.present, s.weakness, s.na, s.notChecked, s.runtime, s.count], Object.entries(CATALOG.wstg.categories).map(([key, name]) => {
    const list = r.wstg.tests.filter((t) => categoryOf(t.id) === key);
    return [`${key} ${name}`, String(list.length), count(list, "control_present"), count(list, "weakness"), count(list, "not_applicable"), count(list, "not_checked"), count(list, "needs_runtime"), String(new Set(list.flatMap((t) => t.findings || [])).size)];
  })), "");
  const weak = r.wstg.tests.filter((t) => t.status === "weakness" && t.finding);
  if (weak.length) out.push(`### ${s.weaknesses}`, "", ...weak.map((t) => `- ${t.id} ${t.name}: ${t.finding} (${code(t.location)})`), "");
  if (r.wstg.leads.length) out.push(`### ${s.leads}`, "", ...r.wstg.tests.filter((t) => r.wstg.leads.includes(t.id)).map((t) => `- ${t.id} ${t.name} (${code(t.location)}): ${md(t.note)}`), "");
  const runtimeOpen = r.wstg.tests.filter((t) => t.evidence === "runtime" && t.status === "needs_runtime");
  if (runtimeOpen.length) out.push(`### ${s.runtimeList}`, "", ...runtimeOpen.map((t) => `- ${t.id} ${t.name}`), "");
  const partial = r.wstg.tests.filter((t) => t.evidence === "both" && ["control_present", "weakness"].includes(t.status));
  if (partial.length) out.push(`### ${s.runtimePart}`, "", ...partial.map((t) => `- ${t.id} ${t.name}`), "");

  out.push(`## ${sec(s.iso)}`, "", s.isoText, "");
  const controls = new Map();
  for (const f of r.findings) for (const id of (f.classification ? f.classification.iso27001 : [])) controls.set(id, [...(controls.get(id) || []), f.id]);
  const order = CATALOG.iso27001.controls.map((c) => c.id);
  if (controls.size) out.push(...table([s.control, s.count], [...controls].sort((a, b) => order.indexOf(a[0]) - order.indexOf(b[0])).map(([id, ids]) => [`${id} ${controlName(id)}`, ids.join(", ")])), "");
  out.push(`${s.isoSupports} ${CATALOG.iso27001.audit_supports.map((id) => `${id} ${controlName(id)}`).join("; ")}.`, "");

  out.push(`## ${sec(s.limits)}`, "");
  out.push(`### ${s.passGaps}`, "", ...(r.gaps.length ? r.gaps.map((g) => `- ${md(g)}`) : [s.noGaps]), "");
  if (r.audit.gaps.length) out.push(`### ${s.auditGaps}`, "", ...r.audit.gaps.map((g) => `- ${md(g)}`), "");
  return `${out.join("\n").replace(/\n{3,}/g, "\n\n").trim()}\n`;
}

function report(opts) {
  const r = build(opts);
  fs.writeFileSync(path.join(opts.out, "standards", "standards.json"), `${JSON.stringify(r, null, 2)}\n`);
  const file = path.join(opts.out, "SECURITY-ASSESSMENT.md");
  fs.writeFileSync(file, render(r));
  const gaps = r.gaps.length + r.audit.gaps.length;
  process.stderr.write(`standards: ${r.findings.filter((f) => f.classification).length} of ${r.findings.length} findings classified, ${r.wstg.checklist_ran ? `${r.wstg.tests.filter((t) => !["not_checked", "needs_runtime"].includes(t.status)).length} of ${r.wstg.tests.length} WSTG tests answered` : "no checklist pass"}, ${gaps ? `${gaps} GAPS` : "no gap"} (${file})\n`);
  return gaps ? EXIT_GAPS : 0;
}

function main(argv) {
  if (argv.includes("--help") || !argv.length) {
    process.stdout.write("Usage:\n  node standards.cjs prepare --out <audit dir> [--checklist] [--top10 2021|2025] [--batch <n>]\n  node standards.cjs report --out <audit dir> [--engagement <file>] [--lang en|de]\n");
    return argv.length ? 0 : 2;
  }
  try {
    const opts = parseArgs(argv);
    return opts.command === "prepare" ? prepare(opts) : report(opts);
  } catch (error) {
    if (!(error instanceof UsageError)) throw error;
    process.stderr.write(`standards: ${error.message}\n`);
    return 2;
  }
}

module.exports = { CATALOG, CHECK_STATUSES, MARKER, build, bsiRating, checkClassification, checklistPrompt, classifyPrompt, loadAudit, loadEngagement, parseArgs, prepare, render, replyObject, report };

if (require.main === module) process.exitCode = main(process.argv.slice(2));
