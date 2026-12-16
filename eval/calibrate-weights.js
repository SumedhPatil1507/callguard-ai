"use strict";

const fs = require("node:fs");
const path = require("node:path");
const detector = require(path.join(__dirname, "..", "js", "detector.js"));

const examples = JSON.parse(fs.readFileSync(path.join(__dirname, "dataset.json"), "utf8"));
const FEATURES = [
  "authority_or_threat", "coercive_urgency", "secrecy_or_isolation", "credential_or_payment_demand",
  "remote_access_or_link_trap", "punycode_domain", "raw_ip_url", "deceptive_subdomain",
  "shortened_url", "dangerous_download", "sender_domain_mismatch", "upi_payment_uri",
  "direct_demand", "pressure_plus_high_risk_action", "protective_context", "educational_context", "passive_mention"
];
const L2 = 0.5;
const MAX_PASSES = 160;

function indicators(result) {
  const dimensions = new Set(result.signals.dimensions.map(function (item) { return item.id; }));
  const linkTypes = new Set(result.signals.linkInspection.findings.map(function (item) { return item.type; }));
  const intent = result.signals.intent;
  return [
    dimensions.has("authority_or_threat"), dimensions.has("coercive_urgency"), dimensions.has("secrecy_or_isolation"),
    dimensions.has("credential_or_payment_demand"), dimensions.has("remote_access_or_link_trap"),
    linkTypes.has("idn_punycode"), linkTypes.has("raw_ip_url"), linkTypes.has("deceptive_subdomain"),
    linkTypes.has("shortened_url"), linkTypes.has("dangerous_download"), linkTypes.has("sender_domain_mismatch"),
    linkTypes.has("upi_payment_uri"), intent.imperativeDemand, intent.coercivePressure && intent.highRiskActionDemand,
    intent.protective, intent.educational, intent.passiveMention
  ].map(function (value) { return value ? 1 : 0; });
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
  const weights = new Array(FEATURES.length + 1).fill(0);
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

function scoreCounts(rows, weights) {
  return rows.reduce(function (counts, row) {
    const predicted = sigmoid(linear(weights, row.features)) >= 0.5;
    if (row.label && predicted) counts.tp += 1;
    else if (!row.label && predicted) counts.fp += 1;
    else if (row.label && !predicted) counts.fn += 1;
    else counts.tn += 1;
    return counts;
  }, { tp: 0, fp: 0, fn: 0, tn: 0 });
}

const rows = examples.map(function (example) {
  const result = detector.analyze(example.text, example.channel);
  return { label: example.label === "scam", features: indicators(result) };
});
const weights = fit(rows);
const counts = scoreCounts(rows, weights);
const precision = counts.tp / Math.max(1, counts.tp + counts.fp);
const recall = counts.tp / Math.max(1, counts.tp + counts.fn);

process.stdout.write("Offline logistic weight calibration: " + rows.length + " labeled examples\n");
process.stdout.write("Input features are interpretable detector dimensions, link indicators, and intent flags. Runtime detector weights are unchanged.\n");
process.stdout.write("Deterministic coordinate Newton optimization | L2=" + L2 + " | max passes=" + MAX_PASSES + "\n\n");
process.stdout.write("Intercept: " + weights[0].toFixed(4) + "\nCoefficients (positive raises scam probability):\n");
FEATURES.forEach(function (name, index) { process.stdout.write(name.padEnd(38) + weights[index + 1].toFixed(4) + "\n"); });
process.stdout.write("\nFit at probability >= 0.50: precision " + (precision * 100).toFixed(1) + "% | recall " + (recall * 100).toFixed(1) + "%\n");
process.stdout.write("Confusion counts: TP=" + counts.tp + " FP=" + counts.fp + " FN=" + counts.fn + " TN=" + counts.tn + "\n");
