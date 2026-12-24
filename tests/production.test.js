"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { performance } = require("node:perf_hooks");

const root = path.resolve(__dirname, "..");
const webDetectorPath = path.join(root, "js", "detector.js");
const extensionDetectorPath = path.join(root, "extension", "js", "detector.js");
const webDetector = require(webDetectorPath);
const extensionDetector = require(extensionDetectorPath);
const CHANNELS = ["auto", "call", "whatsapp", "sms", "email"];
const SOAK_ITERATIONS = 25000;
const MAX_P99_MS_PER_CALL = 50;
const MAX_HEAP_GROWTH_BYTES = 96 * 1024 * 1024;

function makeLongPayload(prefix, suffix) {
  const fillLength = Math.max(0, 8000 - prefix.length - suffix.length);
  return (prefix + "x".repeat(fillLength) + suffix).slice(0, 8000);
}

function buildMixedInputs() {
  const urls = "https://example.test/login?next=account&token=not-a-secret ".repeat(180);
  const unicodeFlood = "🙂🛡️🚨 नमस्ते ಕನ್ನಡ தமிழ் ".repeat(700);
  const adversarial = "http://" + "a".repeat(1800) + "." + "a".repeat(1800) + "@".repeat(1200) + "(".repeat(1000) + ")".repeat(1000);
  return [
    "Urgent: cyber police says share your OTP now and do not tell your family.",
    makeLongPayload("Routine delivery update. No action is needed. ", " End of long plain-text sample."),
    makeLongPayload("Check these links: ", urls),
    makeLongPayload("", unicodeFlood),
    makeLongPayload("", adversarial)
  ];
}

test("25,000 mixed analyses stay below p99 latency and heap-growth limits", function () {
  const inputs = buildMixedInputs();
  for (let index = 0; index < 1000; index += 1) webDetector.analyze(inputs[index % inputs.length], CHANNELS[index % CHANNELS.length]);

  if (typeof global.gc === "function") global.gc();
  const heapBefore = process.memoryUsage().heapUsed;
  const latencies = new Float64Array(SOAK_ITERATIONS);
  for (let index = 0; index < SOAK_ITERATIONS; index += 1) {
    const startedAt = performance.now();
    const result = webDetector.analyze(inputs[index % inputs.length], CHANNELS[index % CHANNELS.length]);
    latencies[index] = performance.now() - startedAt;
    assert.ok(result && Number.isFinite(result.score), "analysis should return a finite score");
  }
  if (typeof global.gc === "function") global.gc();
  const heapGrowth = process.memoryUsage().heapUsed - heapBefore;
  const ordered = Array.from(latencies).sort(function (left, right) { return left - right; });
  const p99 = ordered[Math.ceil(ordered.length * 0.99) - 1];

  assert.ok(p99 < MAX_P99_MS_PER_CALL, "p99 latency was " + p99.toFixed(3) + " ms/call");
  process.stdout.write("INFO production soak p99: " + p99.toFixed(3) + " ms/call (limit " + MAX_P99_MS_PER_CALL + ")\n");
  assert.ok(heapGrowth < MAX_HEAP_GROWTH_BYTES, "heap grew by " + (heapGrowth / (1024 * 1024)).toFixed(1) + " MiB");
});

test("web and extension entry points resolve identical detector rules and channel behavior", function () {
  const extensionLinkInspectorPath = path.join(root, "extension", "js", "link-inspector.js");
  const webLinkInspectorPath = path.join(root, "js", "link-inspector.js");
  const extensionSidepanelPath = path.join(root, "extension", "sidepanel.html");
  const extensionSidepanel = fs.readFileSync(extensionSidepanelPath, "utf8");

  [webDetectorPath, extensionDetectorPath, webLinkInspectorPath, extensionLinkInspectorPath, extensionSidepanelPath].forEach(function (filePath) {
    assert.ok(fs.existsSync(filePath), "required entry file is missing: " + path.relative(root, filePath));
  });
  assert.equal(fs.readFileSync(webDetectorPath, "utf8"), fs.readFileSync(extensionDetectorPath, "utf8"), "extension detector copy must match canonical detector source");
  assert.equal(fs.readFileSync(webLinkInspectorPath, "utf8"), fs.readFileSync(extensionLinkInspectorPath, "utf8"), "extension link-inspector copy must match canonical source");
  assert.match(extensionSidepanel, /src=["']js\/link-inspector\.js["']/);
  assert.match(extensionSidepanel, /src=["']js\/detector\.js["']/);
  assert.ok(extensionSidepanel.indexOf("js/link-inspector.js") < extensionSidepanel.indexOf("js/detector.js"), "link inspector must load before detector");

  const examples = [
    "Routine message, no action needed.",
    "Caller says cyber police. Share your OTP now and stay on the line.",
    "Your bank KYC expires today; verify at https://example.test/account.",
    "upi://pay?pa=merchant%40upi&pn=Refund&am=500&cu=INR approve the request now."
  ];
  examples.forEach(function (message) {
    CHANNELS.forEach(function (channel) {
      assert.deepEqual(extensionDetector.analyze(message, channel), webDetector.analyze(message, channel), channel + " output should match");
    });
  });
});

test("source security audit finds no unsafe HTML/eval sinks or hardcoded credentials", function () {
  const files = [path.join(root, "index.html"), path.join(root, "sw.js")];
  const textExtensions = new Set([".js", ".html", ".json", ".css", ".md"]);
  function collect(directory) {
    fs.readdirSync(directory, { withFileTypes: true }).forEach(function (entry) {
      const filePath = path.join(directory, entry.name);
      if (entry.isDirectory()) collect(filePath);
      else if (entry.isFile() && textExtensions.has(path.extname(entry.name).toLowerCase())) files.push(filePath);
    });
  }
  collect(path.join(root, "js"));
  collect(path.join(root, "extension"));

  const forbidden = [
    [/\binnerHTML\b/i, "innerHTML"],
    [/\beval\s*\(/i, "eval("],
    [/\bnew\s+Function\s*\(/i, "new Function("],
    [/\bAKIA[0-9A-Z]{16}\b/, "AWS access key"],
    [/\bgh[pousr]_[A-Za-z0-9]{30,}\b/, "GitHub token"],
    [/\b(?:sk_(?:live|test)_|AIza)[A-Za-z0-9_-]{16,}\b/, "service credential"],
    [/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/, "private key"],
    [/(?:api[_-]?key|client[_-]?secret|access[_-]?token|password|passwd|secret)\s*[:=]\s*["'][^"']{8,}["']/i, "hardcoded credential"]
  ];
  files.forEach(function (filePath) {
    const content = fs.readFileSync(filePath, "utf8");
    forbidden.forEach(function (check) {
      assert.equal(check[0].test(content), false, check[1] + " found in " + path.relative(root, filePath));
    });
  });
});
