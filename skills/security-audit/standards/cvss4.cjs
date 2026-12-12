#!/usr/bin/env node
"use strict";

/**
 * CVSS v4.0: reads a vector string, checks it, and computes the score. The model that classifies a finding gives the
 * vector; this file gives the number, so that no score in a report is a guess.
 *
 * Usage:
 *   node cvss4.cjs <vector>          prints {"vector", "score", "severity", "nomenclature", "macrovector"}
 *
 * The scoring method and the three tables below (LOOKUP, MAX_COMPOSED, MAX_SEVERITY) are those of the FIRST reference
 * calculator (https://github.com/FIRSTdotorg/cvss-v4-calculator, commit c5b0d409, files cvss_score.js, cvss_lookup.js,
 * max_composed.js, max_severity.js), written again for this file:
 *
 *   Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors. SPDX-License-Identifier: BSD-2-Clause
 *
 *   Redistribution and use in source and binary forms, with or without modification, are permitted provided that the
 *   following conditions are met:
 *   1. Redistributions of source code must retain the above copyright notice, this list of conditions and the
 *      following disclaimer.
 *   2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the
 *      following disclaimer in the documentation and/or other materials provided with the distribution.
 *
 *   THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES,
 *   INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 *   DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 *   SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 *   SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
 *   WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE
 *   USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

// The metrics in the order that the specification requires, each with its values.
const METRICS = {
  AV: ["N", "A", "L", "P"], AC: ["L", "H"], AT: ["N", "P"], PR: ["N", "L", "H"], UI: ["N", "P", "A"],
  VC: ["H", "L", "N"], VI: ["H", "L", "N"], VA: ["H", "L", "N"], SC: ["H", "L", "N"], SI: ["H", "L", "N"], SA: ["H", "L", "N"],
  E: ["X", "A", "P", "U"],
  CR: ["X", "H", "M", "L"], IR: ["X", "H", "M", "L"], AR: ["X", "H", "M", "L"],
  MAV: ["X", "N", "A", "L", "P"], MAC: ["X", "L", "H"], MAT: ["X", "N", "P"], MPR: ["X", "N", "L", "H"], MUI: ["X", "N", "P", "A"],
  MVC: ["X", "H", "L", "N"], MVI: ["X", "H", "L", "N"], MVA: ["X", "H", "L", "N"],
  MSC: ["X", "H", "L", "N"], MSI: ["X", "S", "H", "L", "N"], MSA: ["X", "S", "H", "L", "N"],
  S: ["X", "N", "P"], AU: ["X", "N", "Y"], R: ["X", "A", "U", "I"], V: ["X", "D", "C"], RE: ["X", "L", "M", "H"],
  U: ["X", "Clear", "Green", "Amber", "Red"],
};
const ORDER = Object.keys(METRICS);
const BASE = ORDER.slice(0, 11);
const THREAT = ["E"];
const ENVIRONMENTAL = ORDER.slice(12, 26);
const PREFIX = "CVSS:4.0";

// The score of the most severe vector of each MacroVector.
const LOOKUP = {
  "000000": 10, "000001": 9.9, "000010": 9.8, "000011": 9.5, "000020": 9.5, "000021": 9.2, "000100": 10, "000101": 9.6, "000110": 9.3,
  "000111": 8.7, "000120": 9.1, "000121": 8.1, "000200": 9.3, "000201": 9, "000210": 8.9, "000211": 8, "000220": 8.1, "000221": 6.8,
  "001000": 9.8, "001001": 9.5, "001010": 9.5, "001011": 9.2, "001020": 9, "001021": 8.4, "001100": 9.3, "001101": 9.2, "001110": 8.9,
  "001111": 8.1, "001120": 8.1, "001121": 6.5, "001200": 8.8, "001201": 8, "001210": 7.8, "001211": 7, "001220": 6.9, "001221": 4.8,
  "002001": 9.2, "002011": 8.2, "002021": 7.2, "002101": 7.9, "002111": 6.9, "002121": 5, "002201": 6.9, "002211": 5.5, "002221": 2.7,
  "010000": 9.9, "010001": 9.7, "010010": 9.5, "010011": 9.2, "010020": 9.2, "010021": 8.5, "010100": 9.5, "010101": 9.1, "010110": 9,
  "010111": 8.3, "010120": 8.4, "010121": 7.1, "010200": 9.2, "010201": 8.1, "010210": 8.2, "010211": 7.1, "010220": 7.2, "010221": 5.3,
  "011000": 9.5, "011001": 9.3, "011010": 9.2, "011011": 8.5, "011020": 8.5, "011021": 7.3, "011100": 9.2, "011101": 8.2, "011110": 8,
  "011111": 7.2, "011120": 7, "011121": 5.9, "011200": 8.4, "011201": 7, "011210": 7.1, "011211": 5.2, "011220": 5, "011221": 3,
  "012001": 8.6, "012011": 7.5, "012021": 5.2, "012101": 7.1, "012111": 5.2, "012121": 2.9, "012201": 6.3, "012211": 2.9, "012221": 1.7,
  "100000": 9.8, "100001": 9.5, "100010": 9.4, "100011": 8.7, "100020": 9.1, "100021": 8.1, "100100": 9.4, "100101": 8.9, "100110": 8.6,
  "100111": 7.4, "100120": 7.7, "100121": 6.4, "100200": 8.7, "100201": 7.5, "100210": 7.4, "100211": 6.3, "100220": 6.3, "100221": 4.9,
  "101000": 9.4, "101001": 8.9, "101010": 8.8, "101011": 7.7, "101020": 7.6, "101021": 6.7, "101100": 8.6, "101101": 7.6, "101110": 7.4,
  "101111": 5.8, "101120": 5.9, "101121": 5, "101200": 7.2, "101201": 5.7, "101210": 5.7, "101211": 5.2, "101220": 5.2, "101221": 2.5,
  "102001": 8.3, "102011": 7, "102021": 5.4, "102101": 6.5, "102111": 5.8, "102121": 2.6, "102201": 5.3, "102211": 2.1, "102221": 1.3,
  "110000": 9.5, "110001": 9, "110010": 8.8, "110011": 7.6, "110020": 7.6, "110021": 7, "110100": 9, "110101": 7.7, "110110": 7.5,
  "110111": 6.2, "110120": 6.1, "110121": 5.3, "110200": 7.7, "110201": 6.6, "110210": 6.8, "110211": 5.9, "110220": 5.2, "110221": 3,
  "111000": 8.9, "111001": 7.8, "111010": 7.6, "111011": 6.7, "111020": 6.2, "111021": 5.8, "111100": 7.4, "111101": 5.9, "111110": 5.7,
  "111111": 5.7, "111120": 4.7, "111121": 2.3, "111200": 6.1, "111201": 5.2, "111210": 5.7, "111211": 2.9, "111220": 2.4, "111221": 1.6,
  "112001": 7.1, "112011": 5.9, "112021": 3, "112101": 5.8, "112111": 2.6, "112121": 1.5, "112201": 2.3, "112211": 1.3, "112221": 0.6,
  "200000": 9.3, "200001": 8.7, "200010": 8.6, "200011": 7.2, "200020": 7.5, "200021": 5.8, "200100": 8.6, "200101": 7.4, "200110": 7.4,
  "200111": 6.1, "200120": 5.6, "200121": 3.4, "200200": 7, "200201": 5.4, "200210": 5.2, "200211": 4, "200220": 4, "200221": 2.2,
  "201000": 8.5, "201001": 7.5, "201010": 7.4, "201011": 5.5, "201020": 6.2, "201021": 5.1, "201100": 7.2, "201101": 5.7, "201110": 5.5,
  "201111": 4.1, "201120": 4.6, "201121": 1.9, "201200": 5.3, "201201": 3.6, "201210": 3.4, "201211": 1.9, "201220": 1.9, "201221": 0.8,
  "202001": 6.4, "202011": 5.1, "202021": 2, "202101": 4.7, "202111": 2.1, "202121": 1.1, "202201": 2.4, "202211": 0.9, "202221": 0.4,
  "210000": 8.8, "210001": 7.5, "210010": 7.3, "210011": 5.3, "210020": 6, "210021": 5, "210100": 7.3, "210101": 5.5, "210110": 5.9,
  "210111": 4, "210120": 4.1, "210121": 2, "210200": 5.4, "210201": 4.3, "210210": 4.5, "210211": 2.2, "210220": 2, "210221": 1.1,
  "211000": 7.5, "211001": 5.5, "211010": 5.8, "211011": 4.5, "211020": 4, "211021": 2.1, "211100": 6.1, "211101": 5.1, "211110": 4.8,
  "211111": 1.8, "211120": 2, "211121": 0.9, "211200": 4.6, "211201": 1.8, "211210": 1.7, "211211": 0.7, "211220": 0.8, "211221": 0.2,
  "212001": 5.3, "212011": 2.4, "212021": 1.4, "212101": 2.4, "212111": 1.2, "212121": 0.5, "212201": 1, "212211": 0.3, "212221": 0.1,
};

const MAX_COMPOSED = {
  eq1: { 0: ["AV:N/PR:N/UI:N/"], 1: ["AV:A/PR:N/UI:N/", "AV:N/PR:L/UI:N/", "AV:N/PR:N/UI:P/"], 2: ["AV:P/PR:N/UI:N/", "AV:A/PR:L/UI:P/"] },
  eq2: { 0: ["AC:L/AT:N/"], 1: ["AC:H/AT:N/", "AC:L/AT:P/"] },
  eq3: {
    0: { 0: ["VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/"], 1: ["VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/", "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/"] },
    1: { 0: ["VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/", "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/"],
      1: ["VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/", "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/", "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/", "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/", "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/"] },
    2: { 1: ["VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/"] },
  },
  eq4: { 0: ["SC:H/SI:S/SA:S/"], 1: ["SC:H/SI:H/SA:H/"], 2: ["SC:L/SI:L/SA:L/"] },
  eq5: { 0: ["E:A/"], 1: ["E:P/"], 2: ["E:U/"] },
};

// The depth of each MacroVector level, in steps of 0.1, plus one.
const MAX_SEVERITY = {
  eq1: { 0: 1, 1: 4, 2: 5 },
  eq2: { 0: 1, 1: 2 },
  eq3eq6: { 0: { 0: 7, 1: 6 }, 1: { 0: 8, 1: 8 }, 2: { 1: 10 } },
  eq4: { 0: 6, 1: 5, 2: 4 },
};

// The distance of each value from the most severe value of its metric.
const LEVELS = {
  AV: { N: 0.0, A: 0.1, L: 0.2, P: 0.3 }, PR: { N: 0.0, L: 0.1, H: 0.2 }, UI: { N: 0.0, P: 0.1, A: 0.2 },
  AC: { L: 0.0, H: 0.1 }, AT: { N: 0.0, P: 0.1 },
  VC: { H: 0.0, L: 0.1, N: 0.2 }, VI: { H: 0.0, L: 0.1, N: 0.2 }, VA: { H: 0.0, L: 0.1, N: 0.2 },
  SC: { H: 0.1, L: 0.2, N: 0.3 }, SI: { S: 0.0, H: 0.1, L: 0.2, N: 0.3 }, SA: { S: 0.0, H: 0.1, L: 0.2, N: 0.3 },
  CR: { H: 0.0, M: 0.1, L: 0.2 }, IR: { H: 0.0, M: 0.1, L: 0.2 }, AR: { H: 0.0, M: 0.1, L: 0.2 },
};
const EQ1 = ["AV", "PR", "UI"];
const EQ2 = ["AC", "AT"];
const EQ3EQ6 = ["VC", "VI", "VA", "CR", "IR", "AR"];
const EQ4 = ["SC", "SI", "SA"];

class VectorError extends Error {}

/**
 * The metrics of a vector string. Throws VectorError for a string that the specification does not allow: a wrong
 * prefix, a metric that is unknown, repeated, or out of order, a value that the metric does not have, or a missing
 * base metric.
 */
function parse(vector) {
  if (typeof vector !== "string") throw new VectorError("the vector is not a string");
  const parts = vector.trim().split("/");
  if (parts.shift() !== PREFIX) throw new VectorError(`the vector does not start with ${PREFIX}/`);
  const metrics = {};
  let last = -1;
  for (const part of parts) {
    const at = part.indexOf(":");
    const name = at < 0 ? part : part.slice(0, at);
    const value = at < 0 ? "" : part.slice(at + 1);
    const index = ORDER.indexOf(name);
    if (index < 0) throw new VectorError(`unknown metric ${JSON.stringify(name)}`);
    if (Object.prototype.hasOwnProperty.call(metrics, name)) throw new VectorError(`the metric ${name} is given two times`);
    if (index < last) throw new VectorError(`the metric ${name} is out of order: the order is ${ORDER.join(", ")}`);
    if (!METRICS[name].includes(value)) throw new VectorError(`the metric ${name} has no value ${JSON.stringify(value)}: ${METRICS[name].join(", ")}`);
    metrics[name] = value;
    last = index;
  }
  const missing = BASE.filter((name) => !Object.prototype.hasOwnProperty.call(metrics, name));
  if (missing.length) throw new VectorError(`the base metric${missing.length === 1 ? "" : "s"} ${missing.join(", ")} ${missing.length === 1 ? "is" : "are"} missing`);
  return metrics;
}

/** The value that the score uses for a metric: a modified metric replaces its base metric, and X is the worst case. */
function effective(metrics, name) {
  const value = metrics[name] || "X";
  if (name === "E" && value === "X") return "A";
  if ((name === "CR" || name === "IR" || name === "AR") && value === "X") return "H";
  const modified = metrics[`M${name}`];
  if (modified && modified !== "X") return modified;
  return value;
}

/** The six digits of the MacroVector of a set of metrics. */
function macroVector(metrics) {
  const m = (name) => effective(metrics, name);
  const eq1 = m("AV") === "N" && m("PR") === "N" && m("UI") === "N" ? 0
    : (m("AV") === "N" || m("PR") === "N" || m("UI") === "N") && m("AV") !== "P" ? 1 : 2;
  const eq2 = m("AC") === "L" && m("AT") === "N" ? 0 : 1;
  const eq3 = m("VC") === "H" && m("VI") === "H" ? 0 : m("VC") === "H" || m("VI") === "H" || m("VA") === "H" ? 1 : 2;
  const subsequentSafety = (metrics.MSI || "X") === "S" || (metrics.MSA || "X") === "S";
  const eq4 = subsequentSafety ? 0 : m("SC") === "H" || m("SI") === "H" || m("SA") === "H" ? 1 : 2;
  const eq5 = { A: 0, P: 1, U: 2 }[m("E")];
  const eq6 = (m("CR") === "H" && m("VC") === "H") || (m("IR") === "H" && m("VI") === "H") || (m("AR") === "H" && m("VA") === "H") ? 0 : 1;
  return `${eq1}${eq2}${eq3}${eq4}${eq5}${eq6}`;
}

const valueIn = (maxVector, name) => new RegExp(`(?:^|/)${name}:([A-Za-z]+)`).exec(maxVector)[1];

/** The score of a set of metrics, from 0.0 to 10.0 with one decimal place. */
function scoreMetrics(metrics) {
  const m = (name) => effective(metrics, name);
  if (["VC", "VI", "VA", "SC", "SI", "SA"].every((name) => m(name) === "N")) return 0.0;
  const macro = macroVector(metrics);
  const [eq1, eq2, eq3, eq4, eq5, eq6] = [...macro].map(Number);
  let value = LOOKUP[macro];
  const lower = (...digits) => LOOKUP[digits.join("")];

  // The score of the next lower MacroVector of each group; undefined when there is none.
  const lower1 = lower(eq1 + 1, eq2, eq3, eq4, eq5, eq6);
  const lower2 = lower(eq1, eq2 + 1, eq3, eq4, eq5, eq6);
  let lower36;
  if (eq3 === 1 && eq6 === 1) lower36 = lower(eq1, eq2, eq3 + 1, eq4, eq5, eq6);
  else if (eq3 === 0 && eq6 === 1) lower36 = lower(eq1, eq2, eq3 + 1, eq4, eq5, eq6);
  else if (eq3 === 1 && eq6 === 0) lower36 = lower(eq1, eq2, eq3, eq4, eq5, eq6 + 1);
  else if (eq3 === 0 && eq6 === 0) {
    const left = lower(eq1, eq2, eq3, eq4, eq5, eq6 + 1);
    const right = lower(eq1, eq2, eq3 + 1, eq4, eq5, eq6);
    lower36 = left > right ? left : right;
  } else lower36 = lower(eq1, eq2, eq3 + 1, eq4, eq5, eq6 + 1);
  const lower4 = lower(eq1, eq2, eq3, eq4 + 1, eq5, eq6);
  const lower5 = lower(eq1, eq2, eq3, eq4, eq5 + 1, eq6);

  // The most severe vector of this MacroVector that is at least as severe as the vector in every metric.
  let distance = null;
  search:
  for (const a of MAX_COMPOSED.eq1[eq1]) for (const b of MAX_COMPOSED.eq2[eq2]) for (const c of MAX_COMPOSED.eq3[eq3][eq6]) for (const d of MAX_COMPOSED.eq4[eq4]) {
    const max = a + b + c + d;
    const candidate = {};
    let below = false;
    for (const name of Object.keys(LEVELS)) {
      candidate[name] = LEVELS[name][m(name)] - LEVELS[name][valueIn(max, name)];
      if (candidate[name] < 0) below = true;
    }
    distance = candidate;
    if (!below) break search;
  }
  const sum = (names) => names.reduce((n, name) => n + distance[name], 0);
  const step = 0.1;
  const groups = [
    [lower1, sum(EQ1), MAX_SEVERITY.eq1[eq1] * step],
    [lower2, sum(EQ2), MAX_SEVERITY.eq2[eq2] * step],
    [lower36, sum(EQ3EQ6), MAX_SEVERITY.eq3eq6[eq3][eq6] * step],
    [lower4, sum(EQ4), MAX_SEVERITY.eq4[eq4] * step],
    [lower5, 0, 1],
  ];
  let existing = 0;
  let total = 0;
  for (const [next, current, depth] of groups) {
    if (next === undefined) continue;
    existing += 1;
    total += (value - next) * (current / depth);
  }
  value -= existing ? total / existing : 0;
  return Math.round(Math.min(10, Math.max(0, value)) * 10) / 10;
}

/** The qualitative rating of a score (specification, section 6). */
function severity(score) {
  if (score === 0) return "none";
  if (score < 4) return "low";
  if (score < 7) return "medium";
  if (score < 9) return "high";
  return "critical";
}

/** CVSS-B, CVSS-BT, CVSS-BE, or CVSS-BTE: which metric groups the vector uses (specification, section 1.3). */
function nomenclature(metrics) {
  const used = (names) => names.some((name) => metrics[name] && metrics[name] !== "X");
  return `CVSS-B${used(THREAT) ? "T" : ""}${used(ENVIRONMENTAL) ? "E" : ""}`;
}

/** Parses and scores a vector string. Throws VectorError for a vector that is not valid. */
function score(vector) {
  const metrics = parse(vector);
  const value = scoreMetrics(metrics);
  return { vector: vector.trim(), score: value, severity: severity(value), nomenclature: nomenclature(metrics), macrovector: macroVector(metrics), metrics };
}

module.exports = { BASE, METRICS, ORDER, PREFIX, VectorError, macroVector, nomenclature, parse, score, severity };

if (require.main === module) {
  const [vector] = process.argv.slice(2);
  if (!vector || vector === "--help") {
    process.stdout.write("Usage: node cvss4.cjs <CVSS:4.0/...>\n");
    process.exitCode = vector ? 0 : 2;
  } else {
    try {
      const { metrics, ...result } = score(vector);
      process.stdout.write(`${JSON.stringify(result)}\n`);
    } catch (error) {
      if (!(error instanceof VectorError)) throw error;
      process.stderr.write(`cvss4: ${error.message}\n`);
      process.exitCode = 2;
    }
  }
}
