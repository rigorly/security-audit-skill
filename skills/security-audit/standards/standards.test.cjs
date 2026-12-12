const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { CATALOG, build, checkClassification, loadAudit, parseArgs, prepare, render, replyObject, report } = require("./standards.cjs");

const finding = (id, severity, extra = {}) => ({ id, step: "unit review", severity, confidence: "high", title: `T ${id}`, file: "src/a.js", line: 10, category: "idor", attacker: "a", path: "p", missing_control: "m", impact: "i", fix: "x", check: { verdict: "confirmed" }, ...extra });
const reasons = Object.fromEntries(["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"].map((m) => [m, `why ${m}`]));
const good = (id, extra = {}) => ({ id, cvss: { vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N", basis: "b", reasons }, wstg: ["WSTG-ATHZ-04"], owasp_top10: "A01:2025", cwe: "CWE-639", iso27001: ["A.8.3"], ...extra });
const quiet = (run) => { const write = process.stderr.write; process.stderr.write = () => true; try { return run(); } finally { process.stderr.write = write; } };

function audit(findings = [finding("F-1", "high"), finding("F-2", "low", { holds_if: "the gateway does not check" })], extra = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "standards-"));
  fs.writeFileSync(path.join(dir, "final.json"), JSON.stringify({ version: 1, commit: "abc", model: "m", steps: { dependency_check: true, second_check: true }, findings, primitives: [{ id: "F-9", title: "P", file: "src/p.js", line: 3 }], open: [], gaps: [], ...extra }));
  return dir;
}
const reply = (dir, name, object) => fs.writeFileSync(path.join(dir, "standards", "results", `${name}.json`), typeof object === "string" ? object : JSON.stringify(object));
const engagement = (dir, record = JSON.parse(fs.readFileSync(path.join(__dirname, "engagement.example.json"), "utf8"))) => { const file = path.join(dir, "engagement.json"); fs.writeFileSync(file, JSON.stringify(record)); return file; };

test("the catalog: 97 WSTG tests in 12 categories, two Top 10 editions, unique ids", () => {
  const ids = CATALOG.wstg.tests.map((t) => t.id);
  assert.equal(ids.length, 97);
  assert.equal(new Set(ids).size, 97);
  assert.deepEqual([...new Set(ids.map((id) => id.split("-")[1]))], Object.keys(CATALOG.wstg.categories));
  for (const t of CATALOG.wstg.tests) assert.ok(["source", "both", "runtime"].includes(t.evidence), t.id);
  for (const year of ["2025", "2021"]) assert.deepEqual(CATALOG.owasp_top10[year].categories.map((c) => c.id), Array.from({ length: 10 }, (_, i) => `A${String(i + 1).padStart(2, "0")}:${year}`));
  const controls = CATALOG.iso27001.controls.map((c) => c.id);
  assert.equal(new Set(controls).size, controls.length);
  for (const id of CATALOG.iso27001.audit_supports) assert.ok(controls.includes(id), id);
  // Each severity of a finding has one BSI rating.
  assert.deepEqual(CATALOG.bsi.ratings.flatMap((r) => r.severities).sort(), ["critical", "high", "low", "medium"]);
});

test("prepare writes one classification prompt for each batch, with the rules, the lists, and no placeholder", () => {
  const dir = audit([finding("F-1", "high"), finding("F-2", "low"), finding("F-3", "medium")]);
  assert.equal(quiet(() => prepare(parseArgs(["prepare", "--out", dir, "--batch", "2", "--checklist"]))), 0);
  const items = JSON.parse(fs.readFileSync(path.join(dir, "standards", "items.json"), "utf8"));
  assert.deepEqual(items.packets.filter((p) => p.kind === "classify").map((p) => p.ids), [["F-1", "F-2"], ["F-3"]]);
  assert.equal(items.packets.filter((p) => p.kind === "checklist").length, 12);
  for (const packet of items.packets) {
    const prompt = fs.readFileSync(path.join(dir, "standards", "prompts", `${packet.name}.md`), "utf8");
    assert.doesNotMatch(prompt, /\{\{[A-Z_]+/, packet.name);
    assert.equal(prompt.split("=== STANDARDS DATA ===").length - 1, 2, `${packet.name}: the marker is named in the data rule and stands before the data`);
    assert.match(prompt, /Read files only/, packet.name);
  }
  const first = fs.readFileSync(path.join(dir, "standards", "prompts", "classify-01.md"), "utf8");
  assert.match(first, /WSTG-ATHZ-04 Testing for Insecure Direct Object References/);
  assert.match(first, /A10:2025 Mishandling of Exceptional Conditions/);
  assert.match(first, /A\.8\.28 Secure coding/);
  // A test that only a running system can answer is not given to an agent.
  const info = fs.readFileSync(path.join(dir, "standards", "prompts", "wstg-INFO.md"), "utf8");
  assert.doesNotMatch(info, /WSTG-INFO-02/);
  assert.match(info, /WSTG-INFO-06/);
});

test("a classification is checked against the catalog and never repaired", () => {
  assert.deepEqual([checkClassification(good("F-1"), "2025").value.cvss.score, checkClassification(good("F-1"), "2025").value.cvss.severity], [7.1, "high"]);
  const bad = [
    [{ cvss: { vector: "CVSS:4.0/AV:N", basis: "b", reasons } }, /cvss\.vector/],
    [{ cvss: { vector: `${good("x").cvss.vector}/E:P`, basis: "b", reasons } }, /only the base metrics/],
    [{ cvss: { ...good("x").cvss, reasons: { ...reasons, VC: " " } } }, /cvss\.reasons\.VC/],
    [{ cvss: { ...good("x").cvss, basis: "" } }, /cvss\.basis/],
    [{ wstg: ["WSTG-ATHZ-99"] }, /wstg: WSTG-ATHZ-99 is not in the catalog/],
    [{ wstg: ["WSTG-ATHZ-01", "WSTG-ATHZ-02", "WSTG-ATHZ-03", "WSTG-ATHZ-04"] }, /more than 3/],
    [{ owasp_top10: "A01:2021" }, /not a category of the Top 10:2025/],
    [{ cwe: "639" }, /cwe/],
    [{ iso27001: ["A.9.9"] }, /iso27001/],
    [{ iso27001: "A.8.3" }, /iso27001: not a list/],
  ];
  for (const [change, message] of bad) assert.match(checkClassification(good("F-1", change), "2025").error, message, JSON.stringify(change));
  assert.equal(checkClassification(good("F-1", { owasp_top10: null, wstg: [], iso27001: [] }), "2025").value.owasp_top10, null);
  assert.equal(checkClassification(good("F-1", { owasp_top10: "A01:2021" }), "2021").value.owasp_top10, "A01:2021");
});

test("the report: computed scores, BSI ratings, a finding without a valid classification is a gap", () => {
  const dir = audit();
  quiet(() => prepare(parseArgs(["prepare", "--out", dir])));
  reply(dir, "classify-01", `Here is the result.\n\n${JSON.stringify({ classifications: [{ ...good("F-1"), cvss: { ...good("F-1").cvss, score: 1.0 } }, good("F-2", { cwe: "none" }), good("F-404")] })}`);
  const r = build(parseArgs(["report", "--out", dir, "--engagement", engagement(dir)]));
  assert.equal(r.findings[0].classification.cvss.score, 7.1, "the score is computed, not read from the reply");
  assert.deepEqual([r.findings[0].bsi.rating, r.findings[0].bsi.reaction], ["hoch", "sofort"]);
  assert.equal(r.findings[1].classification, null);
  assert.equal(r.findings[1].bsi.rating, "niedrig");
  assert.deepEqual(r.gaps, ["F-2: the classification is not valid (cwe: not of the form CWE-<number>)."]);
  assert.equal(quiet(() => report(parseArgs(["report", "--out", dir, "--engagement", engagement(dir)]))), 3);
  const text = fs.readFileSync(path.join(dir, "SECURITY-ASSESSMENT.md"), "utf8");
  assert.match(text, /CVSS v4\.0: 7\.1 \(high, CVSS-B\)/);
  assert.match(text, /WSTG: WSTG-ATHZ-04 · OWASP Top 10: A01:2025 · CWE-639 · ISO\/IEC 27001: A\.8\.3/);
  assert.match(text, /not classified/);
  assert.match(text, /Conditional: holds if: the gateway does not check/);
  assert.match(text, /4 Exploits \| not performed/);
  assert.match(text, /The checklist pass did not run/);
  assert.match(text, /WSTG-CRYP-01 Testing for Weak Transport Layer Security/, "the tests that need a running system are listed as not performed");
});

test("a complete pass has no gap; the report has German headings with --lang de", () => {
  const dir = audit([finding("F-1", "low")]);
  quiet(() => prepare(parseArgs(["prepare", "--out", dir])));
  reply(dir, "classify-01", { classifications: [good("F-1", { cvss: { ...good("F-1").cvss, vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" } })] });
  assert.equal(quiet(() => report(parseArgs(["report", "--out", dir, "--engagement", engagement(dir), "--lang", "de"]))), 0);
  const text = fs.readFileSync(path.join(dir, "SECURITY-ASSESSMENT.md"), "utf8");
  assert.match(text, /^# Bericht zur Sicherheitsprüfung/);
  assert.match(text, /Prüfobjekt: example-service/);
  // Audit severity low and CVSS critical: the report says that the two ratings are far apart.
  assert.match(text, /CVSS-Einstufung und Schweregrad des Audits liegen zwei oder mehr Stufen auseinander/);
});

test("no reply, no engagement record, and a changed audit are gaps", () => {
  const dir = audit();
  quiet(() => prepare(parseArgs(["prepare", "--out", dir])));
  let r = build(parseArgs(["report", "--out", dir]));
  assert.match(r.gaps[0], /classify-01: no reply \(2 findings without a classification\)/);
  assert.match(r.gaps[1], /No engagement record/);
  r = build(parseArgs(["report", "--out", dir, "--engagement", engagement(dir, { test_object: "x", scope: [], owner_statement: false })]));
  assert.deepEqual(r.gaps.slice(1).map((g) => /`(\w+)`/.exec(g)[1]), ["authorized_by", "authorization_date", "scope", "owner_statement"]);
  fs.writeFileSync(path.join(dir, "final.json"), JSON.stringify({ findings: [finding("F-7", "high")], primitives: [], open: [], gaps: ["g"] }));
  r = build(parseArgs(["report", "--out", dir]));
  assert.ok(r.gaps.some((g) => /changed after `prepare`/.test(g)));
  assert.deepEqual(r.audit.gaps, ["g"]);
});

test("the checklist pass: an answer about the code needs a place, a weakness without a finding is a lead", () => {
  const dir = audit([finding("F-1", "high")]);
  quiet(() => prepare(parseArgs(["prepare", "--out", dir, "--checklist"])));
  reply(dir, "classify-01", { classifications: [good("F-1")] });
  reply(dir, "wstg-ATHZ", { category: "ATHZ", tests: [
    { id: "WSTG-ATHZ-01", status: "control_present", evidence: "src/files.js:20", note: "n", finding: null },
    { id: "WSTG-ATHZ-02", status: "weakness", evidence: "src/b.js:7", note: "a route without the check", finding: null },
    { id: "WSTG-ATHZ-03", status: "control_present", evidence: "somewhere", note: "n" },
    { id: "WSTG-ATHZ-04", status: "weakness", evidence: "src/a.js:10", note: "n", finding: "F-1" },
    { id: "WSTG-SESS-01", status: "control_present", evidence: "src/s.js:1", note: "another category" },
  ] });
  reply(dir, "wstg-CRYP", { category: "CRYP", tests: [{ id: "WSTG-CRYP-01", status: "control_present", evidence: "nginx.conf:3", note: "n" }, { id: "WSTG-CRYP-04", status: "not_applicable", note: "no encryption in this code" }] });
  const r = build(parseArgs(["report", "--out", dir, "--engagement", engagement(dir)]));
  const status = (id) => r.wstg.tests.find((t) => t.id === id).status;
  assert.deepEqual(["WSTG-ATHZ-01", "WSTG-ATHZ-02", "WSTG-ATHZ-03", "WSTG-ATHZ-04", "WSTG-SESS-01", "WSTG-CRYP-01", "WSTG-CRYP-04", "WSTG-INFO-02"].map(status),
    ["control_present", "weakness", "not_checked", "weakness", "not_checked", "needs_runtime", "not_applicable", "needs_runtime"]);
  assert.deepEqual(r.wstg.leads, ["WSTG-ATHZ-02"]);
  assert.equal(r.gaps.filter((g) => /^wstg-/.test(g)).length, 10, "ten categories have no reply");
  const text = render(r);
  assert.match(text, /Leads of the checklist pass \(not verified, not findings\)\n\n- WSTG-ATHZ-02/);
  assert.match(text, /\| ATHZ Authorization Testing \| 4 \| 1 \| 2 \| 0 \| 1 \| 0 \| 1 \|/);
});

test("the six-phase audit: confirmed records are the findings, needs_validation records are facts for the owners", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "standards-"));
  const trace = [{ kind: "entrypoint", file: "api.go", line: 4, scope: "s", description: "d" }, { kind: "sink", file: "db.go", line: 9, scope: "s", description: "d" }];
  fs.writeFileSync(path.join(dir, "findings.json"), JSON.stringify([
    { verdict: "confirmed", fingerprint: "sqli:db.go", title: "SQL injection", root_cause: "rc", trace, execution: { attacker_perspective: "anonymous" }, remediation: { strategy: "bind" }, severity: { impact: { score: "high", reason: "reads all rows" }, overall_severity: "high" }, confidence: { score: "high" } },
    { verdict: "needs_validation", fingerprint: "x", title: "Open", blockers: ["the proxy setting"] },
    { verdict: "rejected", fingerprint: "y", title: "No" },
  ]));
  const a = loadAudit(dir);
  assert.deepEqual(a.findings.map((f) => [f.id, f.severity, f.file, f.line, f.path]), [["sqli:db.go", "high", "db.go", 9, "api.go:4 -> db.go:9"]]);
  assert.deepEqual(a.open.map((o) => o.text), ["Open: the proxy setting"]);
  assert.equal(a.steps.reproduction, true);
  assert.equal(loadAudit(fs.mkdtempSync(path.join(os.tmpdir(), "standards-"))), null);
});

test("the JSON object of a reply", () => {
  assert.deepEqual(replyObject('{"tests":[]}', "tests"), { tests: [] });
  assert.deepEqual(replyObject('text {"a":1} more\n```json\n{"tests":[{"id":"x"}]}\n```', "tests"), { tests: [{ id: "x" }] });
  assert.equal(replyObject("no object", "tests"), null);
  assert.equal(replyObject('{"tests":"x"}', "tests"), null);
});

test("arguments", () => {
  for (const argv of [["x", "--out", "d"], ["report"], ["report", "--out", "d", "--lang", "fr"], ["prepare", "--out", "d", "--top10", "2017"], ["prepare", "--out", "d", "--batch", "0"], ["prepare", "--out", "d", "--nope"], ["prepare", "--out"]]) assert.throws(() => parseArgs(argv), argv.join(" "));
  assert.equal(parseArgs(["prepare", "--out", "d", "--top10", "2021"]).top10, "2021");
});

const activeSummary = (over = {}) => ({ ran: true, environment: "staging", protocols: ["http", "mqtt"], targets: [{ host: "127.0.0.1", port: 8080, protocol: "http" }, { host: "127.0.0.1", port: 1883, protocol: "mqtt" }], tests: [{ id: "WSTG-CRYP-01", status: "control_present", evidence: "127.0.0.1:8443", note: "TLS 1.3 only" }, { id: "WSTG-ATHZ-04", status: "weakness", evidence: "127.0.0.1:8080/orders/2", note: "read another tenant", finding: "F-1" }], ...over });
const writeActive = (dir, summary = activeSummary()) => { fs.mkdirSync(path.join(dir, "active"), { recursive: true }); fs.writeFileSync(path.join(dir, "active", "active.json"), JSON.stringify(summary)); };

test("active validation: results answer runtime tests, change the BSI modules, and get their own section", () => {
  const dir = audit([finding("F-1", "high")]);
  quiet(() => prepare(parseArgs(["prepare", "--out", dir, "--checklist"])));
  reply(dir, "classify-01", { classifications: [good("F-1")] });
  writeActive(dir);
  const r = build(parseArgs(["report", "--out", dir, "--engagement", engagement(dir)]));
  assert.equal(r.active.environment, "staging");
  const cryp = r.wstg.tests.find((x) => x.id === "WSTG-CRYP-01");
  assert.deepEqual([cryp.status, cryp.by], ["control_present", "active"], "an active observation answers a runtime test");
  assert.ok(r.audit.steps.active && r.audit.steps.active_environment === "staging");
  const text = render(r);
  assert.match(text, /## 4\. Active validation against the running system/);
  assert.match(text, /## 5\. Coverage against the OWASP/);
  assert.match(text, /## 7\. Gaps and limits/);
  assert.match(text, /4 Exploits \| performed: confirmed findings were reproduced against the authorised staging target/);
  assert.match(text, /Protocols tested: http, mqtt/);
  assert.match(text, /WSTG-CRYP-01 Testing for Weak Transport Layer Security: control_present/);
  // The runtime test it answered is no longer listed as not performed.
  assert.doesNotMatch(text.split("Tests that only a running system").pop(), /WSTG-CRYP-01/);
  assert.equal(r.gaps.filter((g) => /authorise active/.test(g)).length, 0);
});

test("active results without an authorisation in the record, and an active weakness that overturns nothing with a finding", () => {
  const dir = audit([finding("F-1", "high")]);
  quiet(() => prepare(parseArgs(["prepare", "--out", dir, "--checklist"])));
  reply(dir, "classify-01", { classifications: [good("F-1")] });
  writeActive(dir);
  const noAuth = JSON.parse(fs.readFileSync(path.join(__dirname, "engagement.example.json"), "utf8")); delete noAuth.active_authorization;
  const r = build(parseArgs(["report", "--out", dir, "--engagement", engagement(dir, noAuth)]));
  assert.ok(r.gaps.some((g) => /does not authorise active tests/.test(g)));
  // A production environment in the active summary is a gap; an unknown test id is dropped with a note.
  writeActive(dir, activeSummary({ environment: "production", tests: [{ id: "WSTG-XXXX-99", status: "weakness" }] }));
  const r2 = build(parseArgs(["report", "--out", dir, "--engagement", engagement(dir)]));
  assert.ok(r2.gaps.some((g) => /only against local or staging/.test(g)));
  assert.ok(r2.gaps.some((g) => /WSTG-XXXX-99 is not in the catalog/.test(g)));
});

test("no active.json means no active validation and section 4 says so", () => {
  const dir = audit([finding("F-1", "low")]);
  quiet(() => prepare(parseArgs(["prepare", "--out", dir])));
  reply(dir, "classify-01", { classifications: [good("F-1", { cvss: { ...good("F-1").cvss, vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" } })] });
  const r = build(parseArgs(["report", "--out", dir, "--engagement", engagement(dir)]));
  assert.equal(r.active, null);
  assert.match(render(r), /No active validation was run/);
});

test("the active catalog: four protocols, each with classes, and valid wstg_answers ids", () => {
  const ids = new Set(CATALOG.wstg.tests.map((x) => x.id));
  assert.deepEqual(CATALOG.active.protocols.map((x) => x.id), ["http", "mqtt", "object-storage", "streaming"]);
  for (const proto of CATALOG.active.protocols) {
    assert.ok(proto.classes.length >= 3, proto.id);
    for (const id of proto.wstg_answers) assert.ok(ids.has(id), `${proto.id} ${id}`);
  }
});
