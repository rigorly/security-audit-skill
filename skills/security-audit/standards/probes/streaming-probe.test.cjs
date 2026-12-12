const assert = require("node:assert/strict");
const net = require("node:net");
const test = require("node:test");
const probe = require("./streaming-probe.cjs");

test("rtspRequest builds a valid request line with CSeq and optional Basic auth", () => {
  assert.match(probe.rtspRequest("OPTIONS", "rtsp://h:554/", 1, null), /^OPTIONS rtsp:\/\/h:554\/ RTSP\/1\.0\r\nCSeq: 1\r\n\r\n$/);
  assert.match(probe.rtspRequest("DESCRIBE", "rtsp://h:554/s", 2, Buffer.from("u:p")), /Accept: application\/sdp\r\nAuthorization: Basic dTpw\r\n/);
});

test("parseResponse reads the status and headers", () => {
  const r = probe.parseResponse("RTSP/1.0 401 Unauthorized\r\nCSeq: 2\r\nWWW-Authenticate: Digest realm=\"x\"\r\n\r\n");
  assert.deepEqual([r.status, r.reason, r.headers["www-authenticate"]], [401, "Unauthorized", 'Digest realm="x"']);
});

function mockRtsp(handler) { return net.createServer((socket) => { socket.on("data", (d) => handler(socket, d.toString())); socket.on("error", () => {}); }); }
const listen = (server) => new Promise((r) => server.listen(0, "127.0.0.1", () => r(server.address().port)));
const opts = (over) => ({ target: `127.0.0.1:${over.port}`, action: "options", path: "/live", tls: false, authEnv: null, timeout: 1500, ...over });

test("options: reports the Public methods the server advertises", async () => {
  const server = mockRtsp((s) => s.write("RTSP/1.0 200 OK\r\nCSeq: 1\r\nPublic: OPTIONS, DESCRIBE, PLAY\r\n\r\n")); const port = await listen(server);
  const r = await probe.run(opts({ port, action: "options" }));
  assert.deepEqual([r.status, r.public_methods], [200, "OPTIONS, DESCRIBE, PLAY"]);
  server.close();
});

test("describe: an open stream is 200, a protected one is 401 with its scheme", async () => {
  const open = mockRtsp((s) => s.write("RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Type: application/sdp\r\n\r\nv=0")); const p1 = await listen(open);
  const r1 = await probe.run(opts({ port: p1, action: "describe", path: "/public" }));
  assert.deepEqual([r1.status, r1.requires_auth], [200, false]);
  open.close();
  const protectedServer = mockRtsp((s) => s.write('RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\nWWW-Authenticate: Digest realm="cam"\r\n\r\n')); const p2 = await listen(protectedServer);
  const r2 = await probe.run(opts({ port: p2, action: "describe", path: "/cam1" }));
  assert.deepEqual([r2.status, r2.requires_auth, r2.www_authenticate], [401, true, 'Digest realm="cam"']);
  protectedServer.close();
});

test("a refused connection is reported, not thrown", async () => {
  const r = await probe.run(opts({ port: 1, timeout: 400 }));
  assert.ok(r.error);
});

test("arguments", () => {
  for (const argv of [["--target", "x", "--action", "options"], ["--engagement", "e", "--action", "options"], ["--engagement", "e", "--target", "x", "--action", "play"]]) assert.throws(() => probe.parseArgs(argv), argv.join(" "));
  assert.equal(probe.parseArgs(["--engagement", "e", "--target", "x", "--action", "describe", "--path", "live"]).path, "/live");
});
