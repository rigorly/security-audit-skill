const assert = require("node:assert/strict");
const http = require("node:http");
const test = require("node:test");
const probe = require("./http-probe.cjs");

test("cookieFlags reads the flags of each Set-Cookie without its value", () => {
  assert.deepEqual(probe.cookieFlags(["sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax", "t=1"]), [
    { name: "sid", secure: true, httpOnly: true, sameSite: "lax" },
    { name: "t", secure: false, httpOnly: false, sameSite: null },
  ]);
  assert.deepEqual(probe.cookieFlags(undefined), []);
});

test("withCredential sends a token as Authorization and a cookie string as Cookie, from the environment only", () => {
  process.env.PROBE_TOK = "eyJhbGciOi.X.Y"; process.env.PROBE_COOKIE = "sid=secret; r=1";
  assert.equal(probe.withCredential({}, "PROBE_TOK").Authorization, "Bearer eyJhbGciOi.X.Y");
  assert.equal(probe.withCredential({}, "PROBE_COOKIE").Cookie, "sid=secret; r=1");
  process.env.PROBE_BEARER = "Bearer keep"; assert.equal(probe.withCredential({}, "PROBE_BEARER").Authorization, "Bearer keep");
  assert.deepEqual(probe.withCredential({ A: "1" }, "MISSING_VAR"), { A: "1" });
});

test("summariseResponse keeps security headers and an error signature, never the body text", () => {
  const res = { statusCode: 500, headers: { "strict-transport-security": "max-age=63072000", "set-cookie": ["s=1; HttpOnly"], "content-type": "text/html", server: "nginx", "x-secret": "leak" } };
  const s = probe.summariseResponse(res, Buffer.from("Traceback (most recent call last):\n  File x"));
  assert.equal(s.error_signature, "python-traceback");
  assert.equal(s.headers["strict-transport-security"], "max-age=63072000");
  assert.equal(s.headers["x-secret"], undefined, "only the known security headers are kept");
  assert.equal(s.cookies[0].httpOnly, true);
  assert.ok(!JSON.stringify(s).includes("Traceback"), "the body text is not in the result");
});

const listen = (server) => new Promise((res) => server.listen(0, "127.0.0.1", () => res(server.address().port)));
const opts = (over) => ({ target: `127.0.0.1:${over.port}`, action: "request", method: "GET", path: "/", tls: false, headers: [], authEnv: null, authBEnv: null, bodyEnv: null, timeout: 2000, ...over });

test("request against a running server reports status, headers and cookie flags", async () => {
  const server = http.createServer((req, res) => {
    res.setHeader("Strict-Transport-Security", "max-age=31536000");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Set-Cookie", "sid=zzz; Secure; HttpOnly; SameSite=Strict");
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end('{"ok":true}');
  });
  const port = await listen(server);
  const r = await probe.run(opts({ port }));
  assert.equal(r.response.status, 200);
  assert.equal(r.response.headers["strict-transport-security"], "max-age=31536000");
  assert.equal(r.response.headers["x-frame-options"], "DENY");
  assert.deepEqual(r.response.cookies[0], { name: "sid", secure: true, httpOnly: true, sameSite: "strict" });
  assert.equal(r.response.error_signature, null);
  server.close();
});

test("compare: a second identity reaching the same resource is flagged (IDOR / broken authorization)", async () => {
  // The server ignores the credential and serves the same object to anyone: an authorization defect.
  const server = http.createServer((req, res) => { res.writeHead(200); res.end("order-2-of-tenant-A"); });
  const port = await listen(server);
  process.env.A_TOKEN = "token-a"; process.env.B_TOKEN = "token-b";
  const r = await probe.run(opts({ port, action: "compare", path: "/orders/2", authEnv: "A_TOKEN", authBEnv: "B_TOKEN" }));
  assert.equal(r.b_reached_same_resource, true);
  assert.deepEqual([r.identity_a.status, r.identity_b.status], [200, 200]);
  server.close();
  // A server that scopes by identity: B is denied, not flagged.
  const scoped = http.createServer((req, res) => { const auth = req.headers.authorization || ""; if (auth.includes("token-a")) { res.writeHead(200); res.end("A's order"); } else { res.writeHead(403); res.end("denied"); } });
  const p2 = await listen(scoped);
  const r2 = await probe.run(opts({ port: p2, action: "compare", path: "/orders/2", authEnv: "A_TOKEN", authBEnv: "B_TOKEN" }));
  assert.equal(r2.b_reached_same_resource, false);
  assert.deepEqual([r2.identity_a.status, r2.identity_b.status], [200, 403]);
  scoped.close();
});

test("a connection error is reported, not thrown", async () => {
  const r = await probe.run(opts({ port: 1, timeout: 400 }));
  assert.ok(r.response.error, "error in the result");
});

test("arguments", () => {
  for (const argv of [["--target", "x", "--action", "request"], ["--engagement", "e", "--action", "request"], ["--engagement", "e", "--target", "x", "--action", "spider"], ["--engagement", "e", "--target", "x", "--action", "request", "--method", "TRACE"], ["--engagement", "e", "--target", "x", "--action", "request", "--header", "bad"], ["--engagement", "e", "--target", "x", "--action", "compare", "--auth-env", "A"]]) assert.throws(() => probe.parseArgs(argv), argv.join(" "));
  assert.equal(probe.parseArgs(["--engagement", "e", "--target", "x", "--action", "request", "--method", "post"]).method, "POST");
  assert.deepEqual(probe.headerObject(["X-A: 1", "X-B: two: 3"]), { "X-A": "1", "X-B": "two: 3" });
});
