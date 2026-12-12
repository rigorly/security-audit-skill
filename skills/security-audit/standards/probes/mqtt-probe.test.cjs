const assert = require("node:assert/strict");
const net = require("node:net");
const test = require("node:test");
const probe = require("./mqtt-probe.cjs");

test("remaining-length codec round-trips at the boundaries (MQTT 3.1.1 2.2.3)", () => {
  for (const n of [0, 1, 127, 128, 16383, 16384, 2097151, 2097152, 268435455]) {
    const buf = probe.encodeLength(n);
    const decoded = probe.decodeLength(buf, 0);
    assert.equal(decoded.value, n, String(n));
    assert.equal(decoded.bytes, buf.length, String(n));
  }
  assert.equal(probe.decodeLength(Buffer.from([0x80]), 0), null, "incomplete length is null");
});

test("CONNECT carries the protocol name, the clean-session flag, and only sets username/password when given", () => {
  const plain = probe.connectPacket({ clientId: "c1" });
  assert.equal(plain[0], 0x10);
  assert.ok(plain.includes(Buffer.from("MQTT")));
  const flags = plain[plain.indexOf(Buffer.from("MQTT")) + 5];
  assert.equal(flags, 0x02, "clean session, no username, no password");
  const withCreds = probe.connectPacket({ clientId: "c1", username: "u", password: Buffer.from("p") });
  const f2 = withCreds[withCreds.indexOf(Buffer.from("MQTT")) + 5];
  assert.equal(f2 & 0x80, 0x80, "username flag"); assert.equal(f2 & 0x40, 0x40, "password flag");
});

test("splitPackets reassembles packets across chunk boundaries and leaves a partial tail", () => {
  const whole = Buffer.concat([probe.subscribePacket({ topic: "a/b", qos: 1 }), probe.publishPacket({ topic: "a/b", payload: "hi", qos: 0 })]);
  let out = [];
  let rest = Buffer.alloc(0);
  for (const byte of whole) { ({ packets: [...out] } = { packets: out }); const r = probe.splitPackets(Buffer.concat([rest, Buffer.from([byte])])); out = out.concat(r.packets); rest = r.rest; }
  assert.deepEqual(out.map((p) => p.type), [8, 3], "SUBSCRIBE then PUBLISH, found only once each");
  assert.equal(rest.length, 0);
  const pub = out.find((p) => p.type === 3);
  assert.deepEqual(probe.readPublish(pub.body, pub.flags), { topic: "a/b", bytes: 2, qos: 0 });
});

// A tiny MQTT 3.1.1 broker for the integration test: it accepts the connection, grants the subscription, delivers one
// message on the subscribed topic, and acks a QoS1 publish. It speaks only what the probe needs.
function mockBroker({ connackCode = 0, deliverOn = null } = {}) {
  return net.createServer((socket) => {
    let buf = Buffer.alloc(0);
    socket.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const { packets, rest } = probe.splitPackets(buf); buf = rest;
      for (const p of packets) {
        if (p.type === 1) socket.write(Buffer.from([0x20, 0x02, 0x00, connackCode]));
        else if (p.type === 8) { // SUBSCRIBE -> SUBACK, then a PUBLISH
          const id = p.body.slice(0, 2);
          socket.write(Buffer.concat([Buffer.from([0x90, 0x03]), id, Buffer.from([0x01])]));
          if (deliverOn) socket.write(probe.publishPacket({ topic: deliverOn, payload: "leaked", qos: 0 }));
        } else if (p.type === 3) { // PUBLISH -> PUBACK when QoS1 (has packet id)
          const qos = (p.flags >> 1) & 0x03;
          if (qos === 1) { const tl = p.body.readUInt16BE(0); const id = p.body.slice(2 + tl, 4 + tl); socket.write(Buffer.concat([Buffer.from([0x40, 0x02]), id])); }
        }
      }
    });
    socket.on("error", () => {});
  });
}

const listen = (server) => new Promise((res) => server.listen(0, "127.0.0.1", () => res(server.address().port)));
const opts = (over) => ({ target: `127.0.0.1:${over.port}`, action: "connect", topic: null, payload: "", qos: 0, clientId: "t", username: null, passwordEnv: null, tls: false, timeout: 3000, listen: 300, ...over });

test("connect: reports the CONNACK return code", async () => {
  const ok = mockBroker({ connackCode: 0 }); const port = await listen(ok);
  const r = await probe.run(opts({ port, action: "connect" }));
  assert.deepEqual([r.connack.accepted, r.connack.code], [true, 0]);
  ok.close();
  const denied = mockBroker({ connackCode: 5 }); const p2 = await listen(denied);
  const r2 = await probe.run(opts({ port: p2, action: "connect" }));
  assert.deepEqual([r2.connack.accepted, r2.connack.meaning], [false, "refused: not authorized"]);
  denied.close();
});

test("subscribe: reports the SUBACK grant and any message that arrives (wildcard/cross-tenant leakage)", async () => {
  const server = mockBroker({ deliverOn: "tenant-b/secret" }); const port = await listen(server);
  const r = await probe.run(opts({ port, action: "subscribe", topic: "#", listen: 300 }));
  assert.equal(r.suback.accepted, true);
  assert.deepEqual(r.messages, [{ topic: "tenant-b/secret", bytes: 6 }], "a message of another tenant arrived on the wildcard");
  server.close();
});

test("publish QoS1: reports the PUBACK", async () => {
  const server = mockBroker(); const port = await listen(server);
  const r = await probe.run(opts({ port, action: "publish", topic: "a", payload: "x", qos: 1 }));
  assert.deepEqual([r.published, r.puback], [true, true]);
  server.close();
});

test("a refused connection is reported, not thrown", async () => {
  const r = await probe.run(opts({ port: 1, action: "connect", timeout: 500 }));
  assert.ok(r.error, "connection error is in the result");
});

test("arguments", () => {
  for (const argv of [["--target", "x", "--action", "connect"], ["--engagement", "e", "--action", "connect"], ["--engagement", "e", "--target", "x", "--action", "flood"], ["--engagement", "e", "--target", "x", "--action", "subscribe"], ["--engagement", "e", "--target", "x", "--action", "connect", "--qos", "2"]]) assert.throws(() => probe.parseArgs(argv), argv.join(" "));
  assert.equal(probe.parseArgs(["--engagement", "e", "--target", "x", "--action", "connect"]).timeout, 8000);
});
