"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const { performance } = require("node:perf_hooks");
const detector = require("../js/detector.js");

test("detector exports for both Node and browser globals", function () {
  const sandbox = {};
  vm.runInNewContext(fs.readFileSync(require.resolve("../js/detector.js"), "utf8"), sandbox);
  assert.equal(typeof detector.analyze, "function");
  assert.equal(typeof sandbox.CallGuardDetector.analyze, "function");
});

test("empty and non-string values return a neutral result", function () {
  for (const input of [null, undefined, 42, {}, "", " \t\n "]) {
    const result = detector.analyze(input);
    assert.deepEqual(Object.keys(result), ["score", "tier", "label", "summary", "matches", "actions", "meta"]);
    assert.equal(result.score, 0);
    assert.equal(result.tier, "EMPTY");
    assert.equal(result.matches.length, 0);
    assert.match(result.summary, /Paste a message/i);
  }
});

test("all four exact hook categories produce a capped scam-likely result", function () {
  const result = detector.analyze("CBI says act now. Share your OTP; keep this confidential.");
  assert.equal(result.score, 100);
  assert.equal(result.tier, "Scam Likely");
  assert.deepEqual(result.matches.map(function (match) { return match.confidence; }), [1, 1, 1, 1]);
  assert.equal(result.matches.reduce(function (sum, match) { return sum + match.contribution; }, 0), 100);
});

test("dotted, hyphenated, spaced, zero-width, Unicode, and leetspeak hooks normalize", function () {
  const result = detector.analyze("C.B.I says U.R.G.E.N.T; send O-T-P now. Police​ warn of 0TP fraud.");
  assert.equal(result.score, 80);
  assert.deepEqual(result.matches.map(function (match) { return match.category; }), ["authority", "urgency", "payment_or_access"]);
  assert.equal(detector.analyze("СВІ says act now and share OTP").score, 80);
  assert.equal(detector.analyze("U R G E N T").score, 25);
  assert.equal(detector.analyze("O🔒T🔒P").score, 25);
});

test("single-character typos are contextual matches and repeated hooks are deduplicated", function () {
  const typo = detector.analyze("urgnt");
  assert.equal(typo.matches[0].confidence, 0.6);
  assert.equal(typo.matches[0].contribution, 15);

  const repeated = detector.analyze("urgent urgent urgent urgent urgent");
  assert.equal(repeated.score, 25);
  assert.equal(repeated.matches.length, 1);

  const authorityTypo = detector.analyze("polise");
  assert.equal(authorityTypo.matches[0].confidence, 0.6);
  assert.equal(detector.analyze("I read the policy on digital access.").score, 0);
});

test("benign everyday urgency stays below high risk", function () {
  for (const message of [
    "Your courier delivery window is within 2 hours.",
    "Your doctor appointment reminder is soon. Call me back soon.",
    "Call me back soon when you have a moment."
  ]) {
    const result = detector.analyze(message);
    assert.ok(result.score <= 35, message + " scored " + result.score);
    assert.ok(result.tier === "Likely Safe" || result.tier === "Caution");
  }
});

test("protective advice and clearly framed scam examples do not score as live hooks", function () {
  for (const message of [
    "Never share your OTP. Police will never ask for your PIN.",
    "Banks don't ask you for your OTP or PIN.",
    "Scam warning: \"CBI says act now and share your OTP\".",
    "This is an example of a scam: keep this confidential and transfer money."
  ]) {
    assert.equal(detector.analyze(message).score, 0, message);
  }
});

test("structured output and bounded long-input processing are stable", function () {
  const output = detector.analyze("A".repeat(100000) + " CBI");
  assert.equal(output.score, 0);
  assert.equal(output.meta.processedLength, 8000);
  assert.equal(output.meta.wasTruncated, true);
  assert.ok(output.actions.every(function (action, index) { return action.startsWith(String(index + 1) + ". "); }));

  const startedAt = performance.now();
  detector.analyze("urgent ".repeat(15000));
  assert.ok(performance.now() - startedAt < 20, "bounded analysis should finish under 20 ms");
});
