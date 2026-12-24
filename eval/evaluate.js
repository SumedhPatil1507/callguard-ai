"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { performance } = require("node:perf_hooks");
const detector = require(path.join(__dirname, "..", "js", "detector.js"));

const DEFAULT_DATASET_PATH = path.join(__dirname, "dataset.json");
// Caution and above is treated as a positive detector signal for this gate.
const POSITIVE_THRESHOLD = 21;
const MAX_FPR = 0.10;
const MAX_FNR = 0.10;

function parseDatasetPath(args) {
  const datasetArg = args.indexOf("--dataset");
  if (datasetArg === -1) {
    if (args.length) throw new Error("Usage: node eval/evaluate.js [--dataset <json-file>]");
    return DEFAULT_DATASET_PATH;
  }
  if (args.length !== 2 || datasetArg !== 0 || !args[1]) {
    throw new Error("Usage: node eval/evaluate.js [--dataset <json-file>]");
  }
  return path.resolve(process.cwd(), args[1]);
}

function loadDataset(datasetPath) {
  const data = JSON.parse(fs.readFileSync(datasetPath, "utf8"));
  if (!Array.isArray(data) || data.length < 80) throw new Error("dataset.json must contain at least 80 examples");
  data.forEach(function (example, index) {
    if (!example.id || !example.category || !["scam", "benign"].includes(example.label) || typeof example.text !== "string") {
      throw new Error("Invalid dataset row at index " + index);
    }
  });
  return data;
}

function percent(numerator, denominator) { return denominator ? numerator / denominator : 0; }
function formatRate(value) { return (value * 100).toFixed(1) + "%"; }

function confusion(rows) {
  return rows.reduce(function (counts, row) {
    if (row.actual && row.predicted) counts.tp += 1;
    else if (!row.actual && row.predicted) counts.fp += 1;
    else if (row.actual && !row.predicted) counts.fn += 1;
    else counts.tn += 1;
    return counts;
  }, { tp: 0, fp: 0, fn: 0, tn: 0 });
}

function metrics(counts) {
  return {
    precision: percent(counts.tp, counts.tp + counts.fp),
    recall: percent(counts.tp, counts.tp + counts.fn),
    fnr: percent(counts.fn, counts.tp + counts.fn),
    fpr: percent(counts.fp, counts.fp + counts.tn)
  };
}

function percentile(values, fraction) {
  if (!values.length) return 0;
  const sorted = values.slice().sort(function (left, right) { return left - right; });
  const position = (sorted.length - 1) * fraction;
  const lower = Math.floor(position);
  const upper = Math.ceil(position);
  return sorted[lower] + (sorted[upper] - sorted[lower]) * (position - lower);
}

const datasetPath = parseDatasetPath(process.argv.slice(2));
const dataset = loadDataset(datasetPath);
const repositoryRoot = path.resolve(__dirname, "..");
const rows = [];
const latencies = [];
dataset.forEach(function (example) {
  const started = performance.now();
  const result = detector.analyze(example.text, example.channel);
  latencies.push(performance.now() - started);
  rows.push({ example: example, result: result, actual: example.label === "scam", predicted: result.score >= POSITIVE_THRESHOLD });
});

const overallCounts = confusion(rows);
const overall = metrics(overallCounts);
const categories = Array.from(new Set(dataset.map(function (row) { return row.category; }))).sort();

process.stdout.write("CallGuard offline evaluation: " + path.relative(repositoryRoot, datasetPath).replace(/\\/g, "/") + "\n");
process.stdout.write("Examples: " + dataset.length + " | positive threshold: score >= " + POSITIVE_THRESHOLD + " | FPR limit: " + formatRate(MAX_FPR) + " | FNR limit: " + formatRate(MAX_FNR) + "\n\n");
process.stdout.write("Overall: Precision " + formatRate(overall.precision) + " | Recall " + formatRate(overall.recall) + " | FNR " + formatRate(overall.fnr) + " | FPR " + formatRate(overall.fpr) + "\n");
process.stdout.write("Confusion matrix (actual rows, predicted columns)\n");
process.stdout.write("                 Predicted scam  Predicted benign\n");
process.stdout.write("Actual scam      " + String(overallCounts.tp).padStart(8) + "  " + String(overallCounts.fn).padStart(15) + "\n");
process.stdout.write("Actual benign    " + String(overallCounts.fp).padStart(8) + "  " + String(overallCounts.tn).padStart(15) + "\n\n");
process.stdout.write("Per-category metrics and confusion counts (within category)\n");
process.stdout.write("Category                         N  Scam Benign  TP  FP  FN  TN  Precision  Recall    FNR    FPR\n");
const categoryReports = categories.map(function (category) {
  const categoryRows = rows.filter(function (row) { return row.example.category === category; });
  const positiveRows = categoryRows.filter(function (row) { return row.actual; });
  const benignRows = categoryRows.filter(function (row) { return !row.actual; });
  const counts = confusion(categoryRows);
  const report = metrics(counts);
  const sampleCount = categoryRows.length;
  const precision = counts.tp + counts.fp ? formatRate(report.precision) : "—";
  const recall = counts.tp + counts.fn ? formatRate(report.recall) : "—";
  const fnr = counts.tp + counts.fn ? formatRate(report.fnr) : "—";
  const fpr = counts.fp + counts.tn ? formatRate(report.fpr) : "—";
  process.stdout.write(category.padEnd(32) + String(sampleCount).padStart(3) + "  " + String(positiveRows.length).padStart(4) + "  " + String(benignRows.length).padStart(6) + "  " + String(counts.tp).padStart(2) + "  " + String(counts.fp).padStart(2) + "  " + String(counts.fn).padStart(2) + "  " + String(counts.tn).padStart(2) + "  " + precision.padStart(9) + "  " + recall.padStart(7) + "  " + fnr.padStart(6) + "  " + fpr.padStart(6) + "\n");
  return { category: category, metrics: report, counts: counts, hasScamSupport: counts.tp + counts.fn > 0, hasBenignSupport: counts.fp + counts.tn > 0 };
});

process.stdout.write("\nLatency (ms): p50 " + percentile(latencies, 0.50).toFixed(4) + " | p95 " + percentile(latencies, 0.95).toFixed(4) + " | p99 " + percentile(latencies, 0.99).toFixed(4) + "\n");
const failures = [];
if (overall.fpr > MAX_FPR) failures.push("overall FPR " + formatRate(overall.fpr) + " exceeds " + formatRate(MAX_FPR));
if (overall.fnr > MAX_FNR) failures.push("overall FNR " + formatRate(overall.fnr) + " exceeds " + formatRate(MAX_FNR));
categoryReports.forEach(function (report) {
  if (report.hasScamSupport && report.metrics.fnr > MAX_FNR) failures.push(report.category + " FNR " + formatRate(report.metrics.fnr) + " exceeds " + formatRate(MAX_FNR));
  if (report.hasBenignSupport && report.metrics.fpr > MAX_FPR) failures.push(report.category + " FPR " + formatRate(report.metrics.fpr) + " exceeds " + formatRate(MAX_FPR));
});
if (failures.length) {
  process.stderr.write("\nQUALITY GATE FAILED: " + failures.join("; ") + "\n");
  process.exitCode = 1;
} else {
  process.stdout.write("\nQUALITY GATE PASSED\n");
}
