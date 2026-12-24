"use strict";

const assert = require("node:assert/strict");
const { performance } = require("node:perf_hooks");
const detector = require("../js/detector.js");
const scenarios = require("../js/scenarios.js");

const started = performance.now();
let assertions = 0;

function check(condition, message) {
  assert.ok(condition, message);
  assertions += 1;
}

function same(actual, expected, message) {
  assert.equal(actual, expected, message);
  assertions += 1;
}

const requiredScamPresets = ["digital-arrest", "bank-kyc", "cloned-relative"];
for (const id of requiredScamPresets) {
  const scenario = scenarios.find(function (item) { return item.id === id; });
  check(Boolean(scenario), "Missing scam preset: " + id);
  const result = detector.analyze(scenario.message);
  check(result.tier === "High Risk" || result.tier === "Scam Likely", id + " should be high risk or scam likely");
  check(typeof result.summary === "string" && result.summary.trim().length > 0, id + " should explain the warning signs");
  check(Array.isArray(result.actions) && result.actions.length > 0, id + " should provide action steps");
  check(result.actions.every(function (step) { return typeof step === "string" && /^\d+\.\s+/.test(step); }), id + " actions should be calm numbered steps");
}

const benignMessages = [
  "Your courier delivery window is within 2 hours. No payment is needed by message. Call me back soon if this time does not work for you.",
  "Call me back soon."
];
for (const message of benignMessages) {
  const result = detector.analyze(message);
  check(result.score <= 35, "Benign message must not cause panic: " + message);
  check(result.tier === "No known signs found" || result.tier === "Caution", "Benign messages must remain cautious and non-alarming");
}

const obfuscated = "🚨 U.R.G.E.N.T!! P-O-L-I-C-E C.B.I!! Share O-T-P n.o.w!! 🚨";
const obfuscatedResult = detector.analyze(obfuscated);
check(obfuscatedResult.score >= 71, "Obfuscated scam text should score at least 71");
same(obfuscatedResult.tier, "Scam Likely", "Obfuscated scam text should be Scam Likely");

const unexpectedInputs = [
  "",
  "   \n\t  ",
  null,
  undefined,
  12345,
  "<script>alert('xss')</script> urgent KYC OTP"
];
let injectionResult = null;
for (const input of unexpectedInputs) {
  let result;
  assert.doesNotThrow(function () { result = detector.analyze(input); }, "analyze should not throw for an unexpected input");
  check(Number.isFinite(result.score), "Scores must remain finite");
  check(result.score >= 0 && result.score <= 100, "Scores must stay within 0-100");
  check(!Number.isNaN(result.score), "Scores must never be NaN");
  if (input === "" || input === "   \n\t  " || input === null || input === undefined || input === 12345) {
    same(result.score, 0, "Empty and non-string inputs should be neutral");
    same(result.tier, "EMPTY", "Empty and non-string inputs should show the prompt tier");
  }
  if (typeof input === "string" && input.indexOf("<script>") !== -1) injectionResult = result;
}
check(injectionResult && injectionResult.score > 0, "Valid urgent, KYC, and OTP words should still be scored beside markup-like text");
check(injectionResult.matches.every(function (match) { return !match.matchedText.includes("<") && !match.matchedText.includes(">") && !match.matchedText.includes("script"); }), "Markup-like input must not become a matched HTML fragment");

const oversized = "urgent ".repeat(14285) + " now!";
const oversizedStart = performance.now();
const oversizedResult = detector.analyze(oversized);
const oversizedMs = performance.now() - oversizedStart;
same(oversizedResult.meta.wasTruncated, true, "Oversized input should report truncation");
same(oversizedResult.meta.processedLength, detector.maxInputLength, "Only the detector's bounded input should be processed");
check(oversizedMs < 250, "Oversized analysis should finish below 250 ms; took " + oversizedMs.toFixed(2) + " ms");

const benchmarkMessage = "Call me back soon.";
const expectedBenchmarkResult = detector.analyze(benchmarkMessage);
same(expectedBenchmarkResult.score, 0, "Short benign benchmark text should stay neutral");
const benchmarkStart = performance.now();
let benchmarkResult = null;
for (let index = 0; index < 10000; index += 1) {
  benchmarkResult = detector.analyze(benchmarkMessage);
}
const benchmarkMs = performance.now() - benchmarkStart;
same(benchmarkResult.score, expectedBenchmarkResult.score, "Repeated analyses should remain deterministic");
same(benchmarkResult.tier, expectedBenchmarkResult.tier, "Repeated tier results should remain deterministic");
check(benchmarkMs < 5000, "10,000 analyses should finish below 5 seconds; took " + benchmarkMs.toFixed(2) + " ms");

const totalMs = performance.now() - started;
console.log("PASS: " + assertions + " assertions");
console.log("Oversized input: " + oversizedMs.toFixed(2) + " ms for " + oversized.length.toLocaleString("en-US") + " characters");
console.log("Production benchmark: " + benchmarkMs.toFixed(2) + " ms for 10,000 analyses");
console.log("Total verification time: " + totalMs.toFixed(2) + " ms");
