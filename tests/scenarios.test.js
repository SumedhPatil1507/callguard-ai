"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const scenarios = require("../js/scenarios.js");
const detector = require("../js/detector.js");

test("all five preset scenarios produce their documented result", function () {
  assert.deepEqual(scenarios.map(function (scenario) { return scenario.id; }), [
    "digital-arrest",
    "bank-kyc",
    "cloned-relative",
    "benign-delivery",
    "empty-input"
  ]);
  for (const scenario of scenarios) {
    const result = detector.analyze(scenario.message);
    assert.equal(result.tier, scenario.expectedTier, scenario.id + " scored " + result.score);
  }
});
