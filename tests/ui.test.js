"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const detector = require("../js/detector.js");
const scenarios = require("../js/scenarios.js");

class FakeElement {
  constructor(tagName, id, document) {
    this.tagName = tagName;
    this.id = id || "";
    this.document = document;
    this.children = [];
    this.attributes = Object.create(null);
    this.listeners = Object.create(null);
    this.dataset = Object.create(null);
    this.textContent = "";
    this.value = "";
    this.hidden = false;
    this.disabled = false;
    this.className = "";
  }
  addEventListener(name, handler) {
    (this.listeners[name] || (this.listeners[name] = [])).push(handler);
  }
  dispatch(name, event) {
    const value = Object.assign({ key: "", ctrlKey: false, metaKey: false, preventDefault: function () {} }, event || {});
    (this.listeners[name] || []).forEach(function (handler) { handler(value); });
  }
  appendChild(child) { this.children.push(child); return child; }
  replaceChildren() { this.children = Array.from(arguments); }
  setAttribute(name, value) { this.attributes[name] = String(value); }
  getAttribute(name) { return this.attributes[name] || null; }
  removeAttribute(name) { delete this.attributes[name]; }
  focus() { this.document.activeElement = this; }
  querySelectorAll(selector) { return selector === "li" ? this.children.filter(function (child) { return child.tagName === "li"; }) : []; }
  dispatchEvent(event) { this.dispatch(event.type, event); return true; }
  click() {
    if (this.disabled) return;
    this.dispatch("click");
  }
}

function createPage(detectorOverride, scenariosOverride, browserOptions) {
  const options = browserOptions || {};
  const elements = Object.create(null);
  const createdTags = [];
  const document = {
    readyState: "complete",
    activeElement: null,
    documentElement: { dataset: Object.create(null) },
    getElementById: function (id) { return elements[id] || null; },
    createElement: function (tagName) {
      createdTags.push(tagName);
      return new FakeElement(tagName, "", document);
    },
    addEventListener: function (name, handler) {
      (document.listeners[name] || (document.listeners[name] = [])).push(handler);
    },
    listeners: Object.create(null),
    dispatch: function (name, event) {
      const value = Object.assign({ key: "", preventDefault: function () {} }, event || {});
      (document.listeners[name] || []).forEach(function (handler) { handler(value); });
    }
  };
  ["message-input", "analyze-button", "clear-button", "microphone-button", "speech-guidance-button", "speech-stop-button", "voice-status", "preset-list", "result-panel", "result-icon", "result-badge", "verdict", "explanation", "matches-list", "actions-list", "status-announcer", "character-count"].forEach(function (id) {
    elements[id] = new FakeElement(id === "message-input" ? "textarea" : "div", id, document);
  });
  let recognitionCount = 0;
  const recognitionInstances = [];
  class FakeRecognition {
    constructor() { recognitionCount += 1; this.stopCount = 0; recognitionInstances.push(this); }
    start() { if (this.onstart) this.onstart(); }
    stop() { this.stopCount += 1; if (this.onend) this.onend(); }
  }
  const speech = { cancelCount: 0, utterances: [], cancel: function () { this.cancelCount += 1; }, speak: function (utterance) { this.utterances.push(utterance); } };
  class FakeUtterance {
    constructor(text) { this.text = text; }
  }
  const window = {
    CallGuardDetector: detectorOverride || detector,
    CallGuardScenarios: scenariosOverride || scenarios,
    location: { protocol: "https:" },
    setTimeout: setTimeout,
    clearTimeout: clearTimeout,
    SpeechRecognition: FakeRecognition,
    speechSynthesis: speech,
    SpeechSynthesisUtterance: FakeUtterance
  };
  if (options.noRecognition) delete window.SpeechRecognition;
  if (options.noSpeechSynthesis) {
    delete window.speechSynthesis;
    delete window.SpeechSynthesisUtterance;
  }
  const navigator = { serviceWorker: { register: function () { return Promise.resolve({}); } } };
  const source = fs.readFileSync(require.resolve("../js/ui.js"), "utf8");
  vm.runInNewContext(source, { document: document, window: window, navigator: navigator, Event: Event });
  return {
    elements: elements,
    document: document,
    createdTags: createdTags,
    recognitionInstances: recognitionInstances,
    get recognitionCount() { return recognitionCount; },
    speech: speech
  };
}

test("presets render as safe buttons and rapid clicks cannot append stale results", async function () {
  const page = createPage();
  const elements = page.elements;
  assert.equal(elements["preset-list"].children.length, scenarios.length);
  const digitalButton = elements["preset-list"].children[0];
  const bankButton = elements["preset-list"].children[1];

  digitalButton.click();
  assert.equal(elements["result-badge"].textContent, "Scam Likely");
  assert.equal(digitalButton.getAttribute("aria-pressed"), "true");
  assert.equal(elements["matches-list"].children.length, 4);
  bankButton.click();
  assert.equal(elements["result-badge"].textContent, "Scam Likely");
  assert.equal(elements["matches-list"].children.length, 4);

  await new Promise(function (resolve) { setTimeout(resolve, 240); });
  bankButton.click();
  assert.equal(elements["result-badge"].textContent, "Scam Likely");
  assert.equal(elements["matches-list"].children.length, 4);
  assert.ok(elements["actions-list"].children.length > 0);
});

test("Escape, Clear, and Ctrl/Cmd+Enter update state and announce results", function () {
  const page = createPage();
  const elements = page.elements;
  const input = elements["message-input"];
  input.value = "CBI says act now.";
  input.dispatch("keydown", { key: "Enter", ctrlKey: true });
  assert.equal(elements["result-badge"].textContent, "High Risk");
  assert.match(elements["status-announcer"].textContent, /High Risk/);

  page.document.dispatch("keydown", { key: "Escape" });
  assert.equal(input.value, "");
  assert.equal(elements["result-panel"].hidden, true);
  assert.match(elements["status-announcer"].textContent, /cleared/i);

  input.value = "OTP";
  elements["analyze-button"].click();
  assert.equal(elements["result-panel"].hidden, false);
  elements["clear-button"].click();
  assert.equal(elements["result-panel"].hidden, true);
});

test("untrusted scenario and detector strings are rendered as text, never parsed as markup", function () {
  const payload = '<img src=x onerror="alert(1)">';
  const maliciousScenarios = [{ id: "xss-case", label: payload, description: payload, expectedTier: "Caution", message: "test" }];
  const maliciousDetector = {
    maxInputLength: 8000,
    analyze: function () {
      return {
        score: 100,
        tier: "Scam Likely",
        label: payload,
        summary: "<script>alert(1)</script>",
        matches: [{ label: payload, whyItMatters: payload, matchedText: payload }],
        actions: ["1. " + payload]
      };
    }
  };
  const page = createPage(maliciousDetector, maliciousScenarios);
  const button = page.elements["preset-list"].children[0];
  assert.equal(button.textContent, payload);
  button.click();
  assert.equal(page.elements.verdict.textContent, payload);
  assert.equal(page.elements.explanation.textContent, "<script>alert(1)</script>");
  assert.equal(page.elements["matches-list"].children[0].children[0].textContent, payload);
  assert.equal(page.createdTags.includes("img"), false);
  assert.equal(page.createdTags.includes("script"), false);
  assert.equal(fs.readFileSync(require.resolve("../js/ui.js"), "utf8").includes("innerHTML"), false);
});

test("microphone rapid clicks reuse recognition and no-speech stays calm", function () {
  const page = createPage();
  const mic = page.elements["microphone-button"];
  mic.click();
  assert.equal(page.recognitionCount, 1);
  assert.equal(mic.getAttribute("aria-pressed"), "true");
  page.recognitionInstances[0].onerror({ error: "no-speech" });
  assert.match(page.elements["voice-status"].textContent, /didn't hear speech/i);
  assert.equal(mic.disabled, false);
  mic.click();
  assert.equal(page.recognitionCount, 1);
  assert.equal(page.recognitionInstances[0].stopCount, 1);
});

test("final speech appends once and changing presets stops listening", function () {
  const page = createPage();
  const input = page.elements["message-input"];
  page.elements["microphone-button"].click();
  const first = { isFinal: true, 0: { transcript: "Please call" } };
  const second = { isFinal: true, 0: { transcript: "the bank" } };
  const recognition = page.recognitionInstances[0];
  recognition.onresult({ resultIndex: 0, results: [{ isFinal: false, 0: { transcript: "Please call" } }] });
  assert.equal(input.value, "");
  recognition.onresult({ resultIndex: 0, results: [first] });
  recognition.onresult({ resultIndex: 0, results: [first] });
  recognition.onresult({ resultIndex: 1, results: [first, second] });
  assert.equal(input.value, "Please call the bank");

  page.elements["preset-list"].children[1].click();
  assert.equal(recognition.stopCount, 1);
  assert.equal(input.value, scenarios[1].message);
});

test("Clear and Escape stop microphone and cancel spoken guidance", function () {
  const page = createPage();
  const elements = page.elements;
  elements["microphone-button"].click();
  elements["speech-guidance-button"].click();
  elements["message-input"].value = "CBI says act now and share your OTP.";
  elements["analyze-button"].click();
  assert.equal(page.speech.utterances.length, 1);
  const cancelCount = page.speech.cancelCount;
  elements["clear-button"].click();
  assert.ok(page.speech.cancelCount > cancelCount);
  assert.equal(elements["message-input"].value, "");
  assert.equal(elements["microphone-button"].getAttribute("aria-pressed"), "false");
  assert.match(elements["status-announcer"].textContent, /cleared/i);
  elements["microphone-button"].click();
  elements["message-input"].value = "CBI says act now.";
  elements["analyze-button"].click();
  const escapeCancelCount = page.speech.cancelCount;
  page.document.dispatch("keydown", { key: "Escape" });
  assert.ok(page.speech.cancelCount > escapeCancelCount);
  assert.equal(elements["microphone-button"].getAttribute("aria-pressed"), "false");
  assert.equal(elements["message-input"].value, "");
});

test("new analysis cancels the previous spoken result", async function () {
  const page = createPage();
  const elements = page.elements;
  elements["speech-guidance-button"].click();
  elements["message-input"].value = "CBI says act now.";
  elements["analyze-button"].click();
  assert.equal(page.speech.utterances.length, 1);
  const cancelCount = page.speech.cancelCount;
  await new Promise(function (resolve) { setTimeout(resolve, 240); });
  elements["message-input"].value = "Share your OTP.";
  elements["analyze-button"].click();
  assert.ok(page.speech.cancelCount > cancelCount);
  assert.equal(page.speech.utterances.length, 2);
});

test("denied microphone permission and speech synthesis errors are announced safely", function () {
  const page = createPage();
  const mic = page.elements["microphone-button"];
  mic.click();
  page.recognitionInstances[0].onerror({ error: "not-allowed" });
  assert.match(page.elements["voice-status"].textContent, /access was denied/i);
  page.recognitionInstances[0].onend();
  assert.equal(mic.disabled, false);

  page.elements["speech-guidance-button"].click();
  page.elements["message-input"].value = "CBI says act now.";
  page.elements["analyze-button"].click();
  page.speech.utterances[0].onerror({ error: "audio-busy" });
  assert.match(page.elements["voice-status"].textContent, /couldn't play/i);
});

test("missing browser voice APIs leave text analysis available", function () {
  const page = createPage(undefined, undefined, { noRecognition: true, noSpeechSynthesis: true });
  assert.equal(page.elements["microphone-button"].disabled, true);
  assert.equal(page.elements["speech-guidance-button"].disabled, true);
  assert.equal(page.elements["analyze-button"].disabled, false);
  assert.match(page.elements["voice-status"].textContent, /isn't supported/i);
  page.elements["message-input"].value = "CBI says act now.";
  page.elements["analyze-button"].click();
  assert.equal(page.elements["result-badge"].textContent, "High Risk");
});

test("critical page assets have no third-party runtime or tracking calls", function () {
  const html = fs.readFileSync(require.resolve("../index.html"), "utf8");
  const detectorSource = fs.readFileSync(require.resolve("../js/detector.js"), "utf8");
  const scenariosSource = fs.readFileSync(require.resolve("../js/scenarios.js"), "utf8");
  const uiSource = fs.readFileSync(require.resolve("../js/ui.js"), "utf8");
  const workerSource = fs.readFileSync(require.resolve("../sw.js"), "utf8");
  assert.doesNotMatch(html, /<(?:script|link)[^>]+(?:src|href)=["']https?:\/\//i);
  assert.doesNotMatch(html + uiSource, /google-analytics|gtag\(|segment\.com|hotjar|clarity\.ms|sendBeacon\(/i);
  assert.doesNotMatch(detectorSource + scenariosSource, /fetch\(|XMLHttpRequest|sendBeacon\(/);
  assert.match(workerSource, /url\.origin !== self\.location\.origin/);
  assert.match(workerSource, /APP_PATHS\.has\(url\.pathname\)/);
});

test("page hierarchy, live feedback, focus styling, and Vercel security headers stay in place", function () {
  const html = fs.readFileSync(require.resolve("../index.html"), "utf8");
  const css = fs.readFileSync(require.resolve("../css/style.css"), "utf8");
  const vercel = JSON.parse(fs.readFileSync(require.resolve("../vercel.json"), "utf8"));
  const headerMap = Object.create(null);
  for (const header of vercel.headers[0].headers) headerMap[header.key.toLowerCase()] = header.value;

  assert.equal((html.match(/<h1\b/g) || []).length, 1);
  assert.match(html, /id="verdict" aria-live="polite" aria-atomic="true"/);
  assert.match(html, /id="status-announcer" role="status" aria-live="polite"/);
  assert.match(html, /Ctrl<\/kbd>\/.*Enter<\/kbd> to analyze/);
  assert.match(html, /Esc<\/kbd> to clear/);
  assert.match(html, /Pause\. Check\. Decide\./);
  assert.doesNotMatch(html, /What counts|Who you're building for|Build in English|hackathon/i);
  assert.match(css, /button:focus-visible, textarea:focus-visible, a:focus-visible/);
  assert.match(css, /--focus: #a54400/);
  assert.equal(headerMap["x-content-type-options"], "nosniff");
  assert.equal(headerMap["x-frame-options"], "DENY");
  assert.equal(headerMap["referrer-policy"], "strict-origin-when-cross-origin");
  assert.match(headerMap["content-security-policy"], /default-src 'self'/);
  assert.equal(headerMap["cache-control"], "public, max-age=0, must-revalidate");
});
