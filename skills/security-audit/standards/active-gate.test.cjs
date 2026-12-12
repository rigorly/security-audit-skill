const assert = require("node:assert/strict");
const test = require("node:test");
const { EXIT_UNAUTHORIZED, decide, hostAllowed, parseArgs, splitTarget } = require("./active-gate.cjs");

const auth = { statement: true, authorized_by: "Owner", authorization_date: "2026-01-09", environment: "staging" };
const record = (over = {}) => ({
  active_authorization: { ...auth, ...(over.active_authorization || {}) },
  authorized_targets: over.authorized_targets || [
    { host: "127.0.0.1", label: "local", ports: [8080, 1883], protocols: ["http", "mqtt"] },
    { host: "staging.example.test", label: "staging", protocols: ["http", "streaming"] },
    { host: "10.0.5.4", label: "staging", protocols: ["object-storage"] },
  ],
});

test("an authorised local and staging target with the right protocol and port passes", () => {
  assert.equal(decide(record(), "127.0.0.1:8080", "http").authorized, true);
  assert.equal(decide(record(), "127.0.0.1:1883", "mqtt").authorized, true);
  assert.equal(decide(record(), "staging.example.test", "streaming").authorized, true);
  assert.equal(decide(record(), "10.0.5.4", "object-storage").authorized, true);
  // A URL form and a bracketed IPv6 are accepted.
  assert.equal(decide(record({ authorized_targets: [{ host: "localhost", label: "local", protocols: ["http"] }] }), "http://localhost/path", "http").authorized, true);
});

test("production is never authorised, however the record is written", () => {
  for (const environment of ["production", "prod", "live", undefined, "", "LOCAL"]) {
    const r = decide(record({ active_authorization: { environment } }), "127.0.0.1:8080", "http");
    assert.equal(r.authorized, false, String(environment));
    assert.match(r.reason, /environment|never production|not true/);
  }
  // A production-looking host listed as staging is refused: it carries no test marker.
  const r = decide(record({ authorized_targets: [{ host: "api.drones-control.com", label: "staging", protocols: ["http"] }] }), "api.drones-control.com", "http");
  assert.equal(r.authorized, false);
  assert.match(r.reason, /does not look like a staging host/);
});

test("without the written statement nothing is authorised", () => {
  assert.match(decide(record({ active_authorization: { statement: false } }), "127.0.0.1:8080", "http").reason, /statement.*not true/);
  assert.match(decide({ authorized_targets: [] }, "127.0.0.1", "http").reason, /no `active_authorization`/);
  assert.match(decide(record({ active_authorization: { authorized_by: "" } }), "127.0.0.1:8080", "http").reason, /authorized_by/);
  assert.match(decide(record({ active_authorization: { authorization_date: "" } }), "127.0.0.1:8080", "http").reason, /authorization_date/);
});

test("a target, port or protocol that the record does not list is refused", () => {
  assert.match(decide(record(), "127.0.0.1:9999", "http").reason, /port 9999 is not among/);
  assert.match(decide(record(), "127.0.0.1", "http").reason, /names no port/);
  assert.match(decide(record(), "127.0.0.1:8080", "object-storage").reason, /protocol object-storage is not authorised/);
  assert.match(decide(record(), "other.example.test", "http").reason, /not in `authorized_targets`/);
  // A staging entry needs the staging environment on the authorisation.
  assert.match(decide(record({ active_authorization: { environment: "local" } }), "staging.example.test", "http").reason, /is staging, but/);
});

test("host rules: local is loopback only, staging allows private and test-marked names", () => {
  assert.equal(hostAllowed("127.0.0.1", "local"), true);
  assert.equal(hostAllowed("app.localhost", "local"), true);
  assert.equal(hostAllowed("10.0.0.3", "local"), false);
  assert.equal(hostAllowed("10.0.0.3", "staging"), true);
  assert.equal(hostAllowed("dev-api.example.com", "staging"), true);
  assert.equal(hostAllowed("qa.example.com", "staging"), true);
  assert.equal(hostAllowed("example.com", "staging"), false);
  assert.equal(hostAllowed("example.com", "nonsense"), false);
});

test("splitTarget", () => {
  assert.deepEqual(splitTarget("127.0.0.1:8080"), { host: "127.0.0.1", port: 8080 });
  assert.deepEqual(splitTarget("mqtt://staging.test:1883/x"), { host: "staging.test", port: 1883 });
  assert.deepEqual(splitTarget("[::1]:9000"), { host: "::1", port: 9000 });
  assert.deepEqual(splitTarget("localhost"), { host: "localhost", port: null });
});

test("arguments", () => {
  for (const argv of [["--engagement", "e", "--target", "t"], ["--engagement", "e", "--target", "t", "--protocol", "ftp"], ["--target", "t", "--protocol", "http"], ["--engagement"]]) assert.throws(() => parseArgs(argv), argv.join(" "));
  assert.equal(parseArgs(["--engagement", "e", "--list"]).list, true);
  assert.equal(EXIT_UNAUTHORIZED, 4);
});
