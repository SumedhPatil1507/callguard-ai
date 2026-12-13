"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const scenarios = require("../js/scenarios.js");
const detector = require("../js/detector.js");

test("all built-in preset scenarios produce their documented result", function () {
  assert.deepEqual(scenarios.map(function (scenario) { return scenario.id; }), [
    "digital-arrest",
    "bank-kyc",
    "cloned-relative",
    "courier-customs-fee",
    "executive-wire-request",
    "voice-transcript-typos",
    "sms-short-link-hinglish",
    "whatsapp-upi-apk-trap",
    "email-invoice-domain-spoof",
    "call-sextortion-threat",
    "hinglish-cbi-otp-pressure",
    "benign-delivery",
    "empty-input"
  ]);
  for (const scenario of scenarios) {
    const result = detector.analyze(scenario.message, scenario.channel || "auto");
    assert.equal(result.tier, scenario.expectedTier, scenario.id + " scored " + result.score);
  }
});
