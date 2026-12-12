const assert = require("node:assert/strict");
const http = require("node:http");
const test = require("node:test");
const probe = require("./s3-probe.cjs");

test("SigV4 reproduces the AWS aws4_testsuite get-vanilla signature", () => {
  const r = probe.sigv4({ method: "GET", host: "example.amazonaws.com", path: "/", query: {}, payloadHash: probe.sha256hex(""), accessKey: "AKIDEXAMPLE", secretKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", region: "us-east-1", service: "service", dateTime: "20150830T123600Z" });
  assert.ok(r.Authorization.endsWith("Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"), r.Authorization);
  assert.match(r.Authorization, /Credential=AKIDEXAMPLE\/20150830\/us-east-1\/service\/aws4_request/);
  assert.match(r.Authorization, /SignedHeaders=host;x-amz-date,/);
});

// A mock S3 store: it serves the object to any request that carries credentials for "ka" (identity A) or, when
// `shared` is set, to any signed request; anonymous (no Authorization) gets `anon` status. PUT returns 200.
function mockStore({ anon = 403, shared = false } = {}) {
  return http.createServer((req, res) => {
    const auth = req.headers.authorization || "";
    if (req.method === "PUT") { res.writeHead(200); return res.end(); }
    if (!auth) { res.writeHead(anon); return res.end(anon === 200 ? "public-object" : "denied"); }
    const isA = auth.includes("Credential=ka/");
    if (isA || shared) { res.writeHead(200); return res.end("the-object-bytes"); }
    res.writeHead(403); res.end("denied");
  });
}
const listen = (server) => new Promise((r) => server.listen(0, "127.0.0.1", () => r(server.address().port)));
const opts = (over) => ({ target: `127.0.0.1:${over.port}`, action: "get", bucket: "b", key: "k", region: "us-east-1", tls: false, accessEnv: "KA", secretEnv: "SA", accessBEnv: "KB", secretBEnv: "SB", bodyEnv: null, timeout: 2000, ...over });

test("anonymous: a public object is 200, a closed one is 403", async () => {
  const open = mockStore({ anon: 200 }); const p1 = await listen(open);
  assert.equal((await probe.run(opts({ port: p1, action: "anonymous" }))).response.status, 200);
  open.close();
  const closed = mockStore({ anon: 403 }); const p2 = await listen(closed);
  assert.equal((await probe.run(opts({ port: p2, action: "anonymous" }))).response.status, 403);
  closed.close();
});

test("compare: identity B reaching A's object is flagged (cross-tenant), a scoped store is not", async () => {
  process.env.KA = "ka"; process.env.SA = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"; process.env.KB = "kb"; process.env.SB = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
  const shared = mockStore({ shared: true }); const p1 = await listen(shared);
  const r = await probe.run(opts({ port: p1, action: "compare" }));
  assert.deepEqual([r.identity_a.status, r.identity_b.status, r.b_reached_same_object], [200, 200, true]);
  shared.close();
  const scoped = mockStore({ shared: false }); const p2 = await listen(scoped);
  const r2 = await probe.run(opts({ port: p2, action: "compare" }));
  assert.deepEqual([r2.identity_a.status, r2.identity_b.status, r2.b_reached_same_object], [200, 403, false]);
  scoped.close();
});

test("get is signed (reaches the object), list and put reach the store", async () => {
  process.env.KA = "ka"; process.env.SA = "secretsecret";
  const store = mockStore(); const port = await listen(store);
  const get = await probe.run(opts({ port, action: "get" }));
  const list = await probe.run(opts({ port, action: "list", key: null }));
  const put = await probe.run(opts({ port, action: "put" }));
  store.close();
  assert.equal(get.response.status, 200, "signed GET reaches the object");
  assert.equal(list.response.status, 200, "signed list is accepted (identity A)");
  assert.equal(put.response.status, 200, "signed PUT is accepted");
});

test("a signed action without its credential env vars is a usage error; bad args are rejected", () => {
  for (const argv of [["--engagement", "e", "--target", "x", "--action", "get", "--bucket", "b", "--key", "k"], ["--engagement", "e", "--target", "x", "--action", "snapshot", "--bucket", "b"], ["--engagement", "e", "--target", "x", "--action", "get", "--bucket", "b"], ["--engagement", "e", "--target", "x", "--action", "compare", "--bucket", "b", "--key", "k", "--access-env", "KA", "--secret-env", "SA"]]) assert.throws(() => probe.parseArgs(argv), argv.join(" "));
  assert.equal(probe.parseArgs(["--engagement", "e", "--target", "x", "--action", "anonymous", "--bucket", "b"]).list, true, "anonymous with no key lists the bucket");
});
