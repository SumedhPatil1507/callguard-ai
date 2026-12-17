"use strict";

// Offline only: fit an interpretable logistic model against detector features.
// A deterministic category/label-stratified holdout is kept out of fitting and
// threshold selection so the report gives a basic overfit check.
const fs = require("node:fs");
const path = require("node:path");
const { performance } = require("node:perf_hooks");
const detector = require(path.join(__dirname, "..", "js", "detector.js"));

const examples = JSON.parse(fs.readFileSync(path.join(__dirname, "dataset.json"), "utf8"));
const FEATURE_NAMES = [
  "authority_or_threat", "coercive_urgency", "secrecy_or_isolation",
  "credential_or_payment_demand", "remote_access_or_link_trap",
  "link_or_domain_risk", "protective_intent_guard", "direct_demand",
  "pressure_plus_high_risk_action", "passive_mention", "detector_score_normalized"
];
const L2 = 0.35;
const MAX_PASSES = 180;
const BASELINE_THRESHOLD = 21;
const HOLDOUT_EVERY = 4;

function indicators(result) {
  const dimensions = new Set(result.signals.dimensions.map(function (item) { return item.id; }));
  const links = result.signals.linkInspection.findings;
  const intent = result.signals.intent;
  const linkRisk = links.some(function (finding) {
    return ["idn_punycode", "raw_ip_url", "deceptive_subdomain", "shortened_url", "dangerous_download", "sender_domain_mismatch", "upi_payment_uri"].indexOf(finding.type) !== -1;
  });
  return [
    dimensions.has("authority_or_threat"),
    dimensions.has("coercive_urgency"),
    dimensions.has("secrecy_or_isolation"),
    dimensions.has("credential_or_payment_demand"),
    dimensions.has("remote_access_or_link_trap"),
    linkRisk,
    intent.protective || intent.educational,
    intent.imperativeDemand,
    intent.coercivePressure && intent.highRiskActionDemand,
    intent.passiveMention,
    result.score / 100
  ].map(function (value) { return typeof value === "boolean" ? (value ? 1 : 0) : value; });
}

function stableHash(value) {
  let hash = 2166136261;
  for (let index = 0; index < value.length; index += 1) {
    hash ^= value.charCodeAt(index);
    hash = Math.imul(hash, 16777619);
  }
  return hash >>> 0;
}

function splitStratified(rows) {
  const groups = new Map();
  rows.forEach(function (row) {
    const key = row.category + "|" + (row.label ? "scam" : "benign");
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(row);
  });
  const train = [];
  const test = [];
  groups.forEach(function (group) {
    group.sort(function (left, right) {
      const delta = stableHash(left.id) - stableHash(right.id);
      return delta || left.id.localeCompare(right.id);
    });
    group.forEach(function (row, index) {
      (index % HOLDOUT_EVERY === 0 ? test : train).push(row);
    });
  });
  return { train: train, test: test };
}

function sigmoid(value) {
  if (value > 30) return 1;
  if (value < -30) return 0;
  return 1 / (1 + Math.exp(-value));
}

function linear(weights, features) {
  let total = weights[0];
  for (let index = 0; index < features.length; index += 1) total += weights[index + 1] * features[index];
  return total;
}

function fit(rows) {
  const weights = new Array(FEATURE_NAMES.length + 1).fill(0);
  const rate = rows.filter(function (row) { return row.label; }).length / rows.length;
  weights[0] = Math.log(rate / (1 - rate));
  for (let pass = 0; pass < MAX_PASSES; pass += 1) {
    let largestChange = 0;
    for (let coordinate = 0; coordinate < weights.length; coordinate += 1) {
      let gradient = coordinate === 0 ? 0 : L2 * weights[coordinate];
      let curvature = coordinate === 0 ? 1e-8 : L2;
      rows.forEach(function (row) {
        const value = coordinate === 0 ? 1 : row.features[coordinate - 1];
        if (!value) return;
        const probability = sigmoid(linear(weights, row.features));
        gradient += (probability - (row.label ? 1 : 0)) * value;
        curvature += probability * (1 - probability) * value * value;
      });
      const change = gradient / curvature;
      weights[coordinate] -= change;
      largestChange = Math.max(largestChange, Math.abs(change));
    }
    if (largestChange < 1e-7) break;
  }
  return weights;
}

function confusion(rows, predict) {
  return rows.reduce(function (counts, row) {
    const predicted = predict(row);
    if (row.label && predicted) counts.tp += 1;
    else if (!row.label && predicted) counts.fp += 1;
    else if (row.label && !predicted) counts.fn += 1;
    else counts.tn += 1;
    return counts;
  }, { tp: 0, fp: 0, fn: 0, tn: 0 });
}

function rates(counts) {
  return {
    precision: counts.tp / Math.max(1, counts.tp + counts.fp),
    recall: counts.tp / Math.max(1, counts.tp + counts.fn),
    fnr: counts.fn / Math.max(1, counts.tp + counts.fn),
    fpr: counts.fp / Math.max(1, counts.fp + counts.tn)
  };
}

function formatMetrics(counts) {
  const value = rates(counts);
  return "P " + (value.precision * 100).toFixed(1) + "% | R " + (value.recall * 100).toFixed(1)
    + "% | FNR " + (value.fnr * 100).toFixed(1) + "% | FPR " + (value.fpr * 100).toFixed(1)
    + "% | TP=" + counts.tp + " FP=" + counts.fp + " FN=" + counts.fn + " TN=" + counts.tn;
}

const started = performance.now();
const rows = examples.map(function (example) {
  const result = detector.analyze(example.text, example.channel);
  return { id: example.id, category: example.category, label: example.label === "scam", result: result, features: indicators(result) };
});
const split = splitStratified(rows);
if (!split.train.length || !split.test.length) throw new Error("Calibration needs non-empty train and held-out splits");
const weights = fit(split.train);
const before = confusion(split.test, function (row) { return row.result.score >= BASELINE_THRESHOLD; });
const after = confusion(split.test, function (row) { return sigmoid(linear(weights, row.features)) >= 0.5; });
const trainAfter = confusion(split.train, function (row) { return sigmoid(linear(weights, row.features)) >= 0.5; });
const beforeRates = rates(before);
const afterRates = rates(after);
const improvesOrMatches = after.fp <= before.fp && after.fn <= before.fn;
const hasHoldoutImprovement = after.fp < before.fp || after.fn < before.fn;

process.stdout.write("Offline logistic weight calibration | " + rows.length + " labeled examples\n");
process.stdout.write("Interpretable detector dimensions, intent guards, link risk, and normalized detector score\n");
process.stdout.write("Deterministic category/label-stratified holdout: train " + split.train.length + " / test " + split.test.length
  + " | fixed probability threshold 0.50 | L2=" + L2 + " | max passes=" + MAX_PASSES + "\n\n");
process.stdout.write("Held-out baseline (detector score >= " + BASELINE_THRESHOLD + "): " + formatMetrics(before) + "\n");
process.stdout.write("Held-out calibrated model:                   " + formatMetrics(after) + "\n");
process.stdout.write("Training calibrated model:                   " + formatMetrics(trainAfter) + "\n\n");
process.stdout.write("Intercept: " + weights[0].toFixed(4) + "\nCoefficients (positive raises scam probability):\n");
FEATURE_NAMES.forEach(function (name, index) {
  process.stdout.write(name.padEnd(38) + weights[index + 1].toFixed(4) + "\n");
});
process.stdout.write("\nHoldout comparison: " + (hasHoldoutImprovement ? "reduced errors" : "no error reduction")
  + (improvesOrMatches ? "; no false-positive/false-negative regression" : "; regression detected") + "\n");
process.stdout.write("Fit and evaluation time: " + (performance.now() - started).toFixed(2) + " ms\n");
if (improvesOrMatches) {
  process.stdout.write("Runtime weights unchanged: calibrated coefficients are empirical evidence only; apply only after an independent quality gain.\n");
} else {
  process.stderr.write("Calibration rejected: held-out results regress against the detector baseline.\n");
  process.exitCode = 1;
}
