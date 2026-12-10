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

test("authority, urgency, payment, and secrecy hooks combine deterministically", function () {
  const result = detector.analyze("CBI says act now. Share your OTP; keep this confidential.");
  assert.equal(result.score, 100);
  assert.equal(result.tier, "Scam Likely");
  assert.deepEqual(result.matches.map(function (match) { return match.confidence; }), [1, 1, 1, 1]);
  assert.equal(result.matches.reduce(function (sum, match) { return sum + match.contribution; }, 0), 100);
});

test("an isolated pressure cue produces a measured caution result", function () {
  const result = detector.analyze("Act now.");
  assert.equal(result.tier, "Caution");
  assert.ok(result.score >= 21 && result.score <= 35);
  assert.equal(result.matches.length, 1);
});

test("core hook scenarios are categorized consistently", function () {
  const cases = [
    ["A caller says they are from the cyber police.", "authority"],
    ["Act now; this offer expires today.", "urgency"],
    ["Share your OTP to verify the account.", "payment_or_access"],
    ["Click this link to verify your bank account.", "remote_access_or_link"],
    ["Do not tell your family. Stay on the line.", "secrecy"]
  ];
  for (const item of cases) {
    const result = detector.analyze(item[0]);
    assert.ok(result.matches.some(function (match) { return match.category === item[1]; }), item[0]);
  }
});

test("structured matches explain each tactic and give a safer check", function () {
  const result = detector.analyze("Click this link immediately to verify your bank account.");
  assert.ok(result.matches.length > 0);
  for (const match of result.matches) {
    assert.equal(typeof match.tactic, "string");
    assert.equal(typeof match.reason, "string");
    assert.equal(typeof match.recommendedAction, "string");
    assert.ok(match.recommendedAction.length > 10);
  }
  assert.match(result.summary, /Possible pressure signs/);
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
  assert.equal(detector.analyze("Your courier delivery window is within 2 hours. No payment is needed by message.").tier, "Likely Safe");
  assert.ok(detector.analyze("Delivery in 2 hours. Pay immediately to avoid account suspension.").matches.some(function (match) { return match.category === "urgency"; }));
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

test("voice-style scam transcripts score hooks while routine call transcripts stay safe", function () {
  const scamCall = "Caller: This is the cyber police. Your account is frozen and an arrest warrant is coming. Read your OTP now, stay on the line, and do not tell your family.";
  const scamResult = detector.analyze(scamCall);
  assert.equal(scamResult.tier, "Scam Likely");
  assert.deepEqual(scamResult.matches.map(function (match) { return match.category; }), ["authority", "urgency", "payment_or_access", "secrecy"]);

  const ordinaryCall = "Doctor's office calling with an appointment reminder. Your appointment is in two hours. Call back when you have a moment.";
  assert.equal(detector.analyze(ordinaryCall).tier, "Likely Safe");

  const transcriptWithTypos = "Caller: cyber polise from your bank. Your account is urgnt. Read your one time code and install Team Viewer.";
  const typoTranscriptResult = detector.analyze(transcriptWithTypos);
  assert.equal(typoTranscriptResult.tier, "Scam Likely");
  assert.ok(typoTranscriptResult.matches.some(function (match) { return match.category === "authority"; }));
  assert.ok(typoTranscriptResult.matches.some(function (match) { return match.category === "remote_access_or_link"; }));
});

test("input boundaries around 8,000 characters are bounded and reported accurately", function () {
  const belowLimit = "urgent " + "x".repeat(7992);
  const atLimit = "urgent " + "x".repeat(7993);
  const aboveLimit = "urgent " + "x".repeat(7994);

  assert.equal(belowLimit.length, 7999);
  assert.equal(atLimit.length, 8000);
  assert.equal(aboveLimit.length, 8001);
  assert.equal(detector.analyze(belowLimit).meta.wasTruncated, false);
  assert.equal(detector.analyze(atLimit).meta.wasTruncated, false);
  const bounded = detector.analyze(aboveLimit);
  assert.equal(bounded.meta.wasTruncated, true);
  assert.equal(bounded.meta.inputLength, 8001);
  assert.equal(bounded.meta.processedLength, 8000);
  assert.equal(bounded.tier, "Caution");
});

test("structured output and bounded long-input processing are stable", function () {
  const output = detector.analyze("A".repeat(100000) + " CBI");
  assert.equal(output.score, 0);
  assert.equal(output.meta.processedLength, 8000);
  assert.equal(output.meta.wasTruncated, true);
  assert.ok(output.actions.every(function (action, index) { return action.startsWith(String(index + 1) + ". "); }));

  const startedAt = performance.now();
  const message = "Please call me back soon.";
  for (let index = 0; index < 10000; index += 1) detector.analyze(message);
  const elapsedMs = performance.now() - startedAt;
  assert.ok(elapsedMs < 500, "10,000 bounded analyses should finish under 500 ms; took " + elapsedMs.toFixed(2) + " ms");
});
