const assert = require("node:assert/strict");
const test = require("node:test");
const { VectorError, macroVector, parse, score, severity } = require("./cvss4.cjs");

const v = (rest) => `CVSS:4.0/${rest}`;

test("scores of known vectors", () => {
  // Vectors with scores that the FIRST calculator and public advisories give.
  const known = [
    ["AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10.0, "critical"],
    ["AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3, "critical"],
    ["AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.2, "critical"],
    ["AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.2, "critical"],
    ["AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.7, "high"],
    ["AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.6, "high"],
    ["AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.5, "high"],
    ["AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", 8.7, "high"],
    ["AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N", 8.7, "high"],
    ["AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", 6.9, "medium"],
    ["AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", 5.3, "medium"],
    ["AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", 5.3, "medium"],
    ["AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", 5.1, "medium"],
    ["AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:L/VA:L/SC:L/SI:L/SA:L", 1.0, "low"],
    ["AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0.0, "none"],
  ];
  for (const [rest, expected, rating] of known) {
    const r = score(v(rest));
    assert.equal(r.score, expected, rest);
    assert.equal(r.severity, rating, rest);
    assert.equal(r.nomenclature, "CVSS-B", rest);
  }
});

test("threat and environmental metrics change the score and the nomenclature", () => {
  const base = "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";
  assert.deepEqual([score(v(`${base}/E:P`)).score, score(v(`${base}/E:P`)).nomenclature], [8.9, "CVSS-BT"]);
  assert.equal(score(v(`${base}/E:U`)).score, 8.1);
  assert.equal(score(v(`${base}/E:X`)).nomenclature, "CVSS-B", "a metric that is not defined adds no group");
  assert.deepEqual([score(v(`${base}/CR:L/IR:L/AR:L`)).score, score(v(`${base}/CR:L/IR:L/AR:L`)).nomenclature], [8.9, "CVSS-BE"]);
  assert.equal(score(v(`${base}/E:P/MAV:L`)).nomenclature, "CVSS-BTE");
  // A modified metric replaces its base metric: MAV:N on a local vector scores as the network vector.
  assert.equal(score(v("AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/MAV:N")).score, 9.3);
  // Safety in a subsequent system is the highest level of its group.
  assert.equal(macroVector(parse(v("AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N/MSI:S")))[3], "0");
});

test("a vector that the specification does not allow is rejected", () => {
  const base = "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";
  const bad = [
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", /does not start with/],
    [base, /does not start with/],
    [v("AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N"), /SA is missing/],
    [v("AC:L/AV:N/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"), /out of order/],
    [v(`${base}/AV:N`), /two times/],
    [v(base.replace("AV:N", "AV:X")), /AV has no value/],
    [v(base.replace("SI:N", "SI:S")), /SI has no value/],
    [v(`${base}/XX:Y`), /unknown metric/],
    [v(`${base}/`), /unknown metric/],
    [v(`${base}/e:p`), /unknown metric/],
  ];
  for (const [vector, message] of bad) assert.throws(() => score(vector), (error) => error instanceof VectorError && message.test(error.message), vector);
  assert.throws(() => score(null), VectorError);
});

test("the rating bands", () => {
  assert.deepEqual([0, 0.1, 3.9, 4, 6.9, 7, 8.9, 9, 10].map(severity), ["none", "low", "low", "medium", "medium", "high", "high", "critical", "critical"]);
});
