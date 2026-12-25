"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const zlib = require("node:zlib");
const detector = require("../js/detector.js");
const scenarios = require("../js/scenarios.js");
const i18n = require("../js/i18n.js");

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
    this.style = Object.create(null);
  }
  addEventListener(name, handler) {
    (this.listeners[name] || (this.listeners[name] = [])).push(handler);
  }
  dispatch(name, event) {
    const value = Object.assign({ key: "", ctrlKey: false, metaKey: false, preventDefault: function () {} }, event || {});
    (this.listeners[name] || []).forEach(function (handler) { handler(value); });
  }
  appendChild(child) { child.parentNode = this; this.children.push(child); return child; }
  replaceChildren() { this.children = Array.from(arguments); }
  remove() { if (this.parentNode) this.parentNode.children = this.parentNode.children.filter((child) => child !== this); }
  setAttribute(name, value) { this.attributes[name] = String(value); }
  getAttribute(name) { return this.attributes[name] || null; }
  removeAttribute(name) { delete this.attributes[name]; }
  focus() { this.document.activeElement = this; }
  querySelectorAll(selector) { return selector === "li" ? this.children.filter(function (child) { return child.tagName === "li"; }) : []; }
  dispatchEvent(event) { this.dispatch(event.type, event); return true; }
  select() {}
  click() {
    if (this.disabled) return;
    this.dispatch("click");
  }
}

function assertOpaqueSquarePng(bytes, expectedSize) {
  assert.deepEqual(Array.from(bytes.subarray(0, 8)), [137, 80, 78, 71, 13, 10, 26, 10]);
  const width = bytes.readUInt32BE(16);
  const height = bytes.readUInt32BE(20);
  assert.equal(width, expectedSize);
  assert.equal(height, expectedSize);
  assert.equal(bytes[24], 8);
  assert.equal(bytes[25], 6);
  const imageData = [];
  for (let offset = 8; offset < bytes.length;) {
    const length = bytes.readUInt32BE(offset);
    const type = bytes.toString("ascii", offset + 4, offset + 8);
    if (type === "IDAT") imageData.push(bytes.subarray(offset + 8, offset + 8 + length));
    offset += length + 12;
  }
  const packed = zlib.inflateSync(Buffer.concat(imageData));
  const stride = width * 4;
  let previous = new Uint8Array(stride);
  let cursor = 0;
  for (let y = 0; y < height; y += 1) {
    const filter = packed[cursor++];
    const row = new Uint8Array(stride);
    for (let x = 0; x < stride; x += 1) {
      const raw = packed[cursor++];
      const left = x >= 4 ? row[x - 4] : 0;
      const above = previous[x];
      const upperLeft = x >= 4 ? previous[x - 4] : 0;
      let predictor = 0;
      if (filter === 1) predictor = left;
      else if (filter === 2) predictor = above;
      else if (filter === 3) predictor = Math.floor((left + above) / 2);
      else if (filter === 4) {
        const base = left + above - upperLeft;
        const da = Math.abs(base - left);
        const db = Math.abs(base - above);
        const dc = Math.abs(base - upperLeft);
        predictor = da <= db && da <= dc ? left : (db <= dc ? above : upperLeft);
      }
      row[x] = (raw + predictor) & 255;
    }
    for (let x = 3; x < stride; x += 4) assert.equal(row[x], 255, "maskable icon pixels must be opaque");
    previous = row;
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
    head: { appendChild: function (element) { createdTags.push("script-src:" + element.src); } },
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
  document.body = new FakeElement("body", "", document);
  let fallbackCopiedText = "";
  document.execCommand = function (command) {
    if (command === "copy" && document.body.children[0]) fallbackCopiedText = document.body.children[0].value;
    return command === "copy";
  };
  ["message-input", "analyze-button", "clear-button", "microphone-button", "speech-guidance-button", "speech-stop-button", "copy-summary-button", "copy-status", "copy-fallback", "file-input", "upload-status", "audio-preview-container", "voice-status", "language-select", "channel-select", "region-select", "region-help-content", "preset-list", "result-panel", "result-icon", "result-badge", "verdict", "low-risk-note", "explanation", "matches-list", "actions-list", "edge-export-open", "edge-export-content", "edge-export-label", "edge-export-preview", "edge-export-copy", "edge-export-download", "edge-export-status", "status-announcer", "character-count"].forEach(function (id) {
    elements[id] = new FakeElement(id === "message-input" ? "textarea" : "div", id, document);
  });
  elements["language-select"].value = "en-IN";
  elements["channel-select"].value = "auto";
  elements["channel-select"].options = ["auto", "call", "whatsapp", "sms", "email"].map(function (value) { return { value: value, textContent: value }; });
  let recognitionCount = 0;
  const recognitionInstances = [];
  class FakeRecognition {
    constructor() { recognitionCount += 1; this.stopCount = 0; recognitionInstances.push(this); }
    start() { if (this.onstart) this.onstart(); }
    stop() { this.stopCount += 1; if (this.onend) this.onend(); }
  }
  const speech = { cancelCount: 0, utterances: [], cancel: function () { this.cancelCount += 1; }, speak: function (utterance) { this.utterances.push(utterance); } };
  class FakeFileReader {
    readAsText(file) {
      this.result = typeof file.contents === "string" ? file.contents : "";
      if (this.onload) this.onload();
    }
  }
  class FakeUtterance {
    constructor(text) { this.text = text; }
  }
  const window = {
    CallGuardDetector: detectorOverride || detector,
    CallGuardScenarios: scenariosOverride || scenarios,
    CallGuardI18n: i18n,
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
  const copiedTexts = [];
  const navigator = {
    serviceWorker: { register: function () { return Promise.resolve({}); } },
    clipboard: options.noClipboard ? undefined : {
      writeText: function (text) {
        if (options.clipboardReject) return Promise.reject(new Error("clipboard blocked"));
        copiedTexts.push(text);
        return Promise.resolve();
      }
    }
  };
  const source = fs.readFileSync(require.resolve("../js/ui.js"), "utf8");
  vm.runInNewContext(source, { document: document, window: window, navigator: navigator, Event: Event, FileReader: FakeFileReader });
  return {
    elements: elements,
    document: document,
    createdTags: createdTags,
    recognitionInstances: recognitionInstances,
    copiedTexts: copiedTexts,
    get fallbackCopiedText() { return fallbackCopiedText; },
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
  assert.equal(elements["matches-list"].children.length, detector.analyze(scenarios[0].message, scenarios[0].channel).matches.length);
  bankButton.click();
  assert.equal(elements["result-badge"].textContent, "Scam Likely");
  assert.equal(elements["matches-list"].children.length, detector.analyze(scenarios[0].message, scenarios[0].channel).matches.length);

  await new Promise(function (resolve) { setTimeout(resolve, 240); });
  bankButton.click();
  assert.equal(elements["result-badge"].textContent, "Scam Likely");
  assert.equal(elements["matches-list"].children.length, detector.analyze(scenarios[1].message, scenarios[1].channel).matches.length);
  assert.ok(elements["actions-list"].children.length > 0);
});

test("lowest-risk verdict uses non-reassuring wording with its independent-check note", async function () {
  const page = createPage();
  page.elements["message-input"].value = "The family lunch is at noon. Bring the folder if you can.";
  page.elements["analyze-button"].click();
  await new Promise(function (resolve) { setTimeout(resolve, 390); });
  assert.equal(page.elements.verdict.textContent, "No known signs found");
  assert.equal(page.elements["low-risk-note"].hidden, false);
  assert.equal(page.elements["low-risk-note"].textContent, "This check only looks for common pressure tactics—if something feels off, verify independently before acting.");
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
  assert.equal(page.elements.verdict.textContent, "Scam Likely");
  assert.doesNotMatch(page.elements.explanation.textContent, /<script>/);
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

test("text uploads are read locally, bounded, and analyzed with the selected channel", function () {
  let receivedText = "";
  let receivedChannel = "";
  const localDetector = {
    maxInputLength: 8000,
    channels: detector.channels,
    analyze: function (text, channel) {
      receivedText = text;
      receivedChannel = channel;
      return detector.analyze(text, channel);
    }
  };
  const page = createPage(localDetector);
  const input = page.elements["message-input"];
  page.elements["channel-select"].value = "email";
  page.elements["file-input"].files = [{ name: "notice.txt", size: 18, contents: "Urgent invoice: verify your account at http://bit.ly/pay" }];
  page.elements["file-input"].dispatch("change");
  assert.equal(receivedChannel, "email");
  assert.equal(input.value, receivedText);
  assert.match(receivedText, /Urgent invoice/);
  assert.equal(page.elements["upload-status"].textContent, "Text extracted and analyzed on this device.");

  page.elements["file-input"].files = [{ name: "mail.eml", size: 150, contents: "From: alerts@example.test\r\nSubject: Account update\r\nContent-Type: multipart/alternative; boundary=outer\r\n\r\n--outer\r\nContent-Type: multipart/alternative; boundary=inner\r\n\r\n--inner\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nYour account is urgent=2E Verify now.\r\n--inner--\r\n--outer--\r\n" }];
  page.elements["file-input"].dispatch("change");
  assert.match(input.value, /Subject: Account update/);
  assert.match(input.value, /Your account is urgent\. Verify now\./);

  page.elements["file-input"].files = [{ name: "large.md", size: 9000, contents: "x".repeat(9000) }];
  page.elements["file-input"].dispatch("change");
  assert.equal(input.value.length, 8000);
  assert.match(page.elements["upload-status"].textContent, /shortened to 8,000 characters/i);
});

test("screenshot OCR engine is loaded only after image selection", function () {
  const page = createPage();
  assert.equal(page.createdTags.some(function (tag) { return tag.indexOf("script-src:") === 0; }), false);
  page.elements["file-input"].files = [{ name: "screen.webp", size: 120, contents: "" }];
  page.elements["file-input"].dispatch("change");
  assert.equal(page.createdTags.some(function (tag) { return tag === "script-src:/vendor/tesseract/tesseract.min.js"; }), true);
  assert.match(page.elements["upload-status"].textContent, /Reading text from screenshot on this device/);
});

test("family summary copies the rendered verdict, signals, and safe next steps", async function () {
  const page = createPage();
  page.elements["preset-list"].children[0].click();
  page.elements["copy-summary-button"].click();
  await new Promise(function (resolve) { setImmediate(resolve); });
  assert.match(page.copiedTexts[0], /Verdict: Scam Likely/);
  assert.match(page.copiedTexts[0], /Possible warning signs:/);
  assert.match(page.copiedTexts[0], /verify the request using contact details you find independently/i);
  assert.match(page.elements["copy-status"].textContent, /copied/i);
});

test("family summary uses a selection-based copy fallback if clipboard access is unavailable", async function () {
  const page = createPage(undefined, undefined, { noClipboard: true });
  page.elements["preset-list"].children[0].click();
  page.elements["copy-summary-button"].click();
  await new Promise(function (resolve) { setImmediate(resolve); });
  assert.match(page.fallbackCopiedText, /CallGuard check/);
  assert.match(page.elements["copy-status"].textContent, /copied/i);
});

test("PWA manifest, opaque square icons, and offline help guidance are present", function () {
  const manifest = JSON.parse(fs.readFileSync(require.resolve("../manifest.json"), "utf8"));
  const html = fs.readFileSync(require.resolve("../index.html"), "utf8");
  const uiSource = fs.readFileSync(require.resolve("../js/ui.js"), "utf8");
  const vercel = JSON.parse(fs.readFileSync(require.resolve("../vercel.json"), "utf8"));
  assert.equal(manifest.id, "/");
  assert.equal(manifest.start_url, "/");
  assert.equal(manifest.scope, "/");
  assert.equal(manifest.display, "standalone");
  assert.ok(manifest.name && manifest.short_name && manifest.theme_color && manifest.background_color);
  for (const icon of manifest.icons) {
    const bytes = fs.readFileSync(require.resolve(".." + icon.src));
    assert.ok(icon.purpose.split(" ").includes("maskable"));
    assertOpaqueSquarePng(bytes, Number.parseInt(icon.sizes, 10));
  }
  assert.match(html, /rel="manifest" href="\/manifest\.json"/);
  assert.match(html, /Official Help &amp; Safe Checks/);
  assert.match(html, /http-equiv="Content-Security-Policy"/);
  assert.match(html, /<option value="en-IN"/);
  assert.match(html, /<option value="hi-IN"/);
  assert.doesNotMatch(html.match(/<select id="language-select"[\s\S]*?<\/select>/)[0], /value="(?:kn-IN|ta-IN|mr-IN)"/);
  assert.match(html, /Stop Before You Act/);
  assert.match(html, /Copy safe summary for family/);
  assert.match(html, /language-coverage-note/);
  const extensionHtml = fs.readFileSync(require.resolve("../extension/sidepanel.html"), "utf8");
  const extensionUi = fs.readFileSync(require.resolve("../extension/sidepanel.js"), "utf8");
  assert.match(extensionHtml, /This check only looks for common pressure tactics—if something feels off, verify independently before acting\./);
  assert.match(extensionHtml, /Stop Before You Act/);
  assert.match(extensionHtml, /Do NOT share an OTP or UPI PIN/);
  assert.match(extensionHtml, /Do NOT install APKs or screen-sharing apps/);
  assert.match(extensionHtml, /Copy safe summary for family/);
  assert.match(extensionHtml, /English and Hindi/);
  assert.match(extensionUi, /stopBeforeAct\.hidden = !showInterruption/);
  assert.match(extensionUi, /copySummaryButton\.addEventListener/);
  assert.doesNotMatch(extensionUi, /innerHTML/);
  assert.match(uiSource, /\/vendor\/tesseract\/tesseract\.min\.js/);
  assert.match(uiSource, /\/vendor\/tesseract\/worker\.min\.js/);
  assert.doesNotMatch(uiSource, /https:\/\/(?:cdn\.jsdelivr\.net|tessdata\.projectnaptha\.com)/i);
  const csp = vercel.headers[0].headers.find(function (header) { return header.key === "Content-Security-Policy"; }).value;
  assert.doesNotMatch(csp, /jsdelivr/i);
  assert.doesNotMatch(csp, /https:\/\//i);
  assert.match(csp, /worker-src 'self' blob:/);
  assert.ok(i18n.officialHelp.regions.india.links.some(function (entry) { return entry.href === "tel:1930"; }));
  assert.ok(i18n.officialHelp.regions.india.links.some(function (entry) { return entry.href.indexOf("cybercrime.gov.in") !== -1; }));
  assert.ok(i18n.officialHelp.regions.india.links.some(function (entry) { return entry.href.indexOf("sancharsaathi.gov.in/sfc") !== -1; }));
  assert.match(i18n.officialHelp.regions.india.scope, /number on your card/i);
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
  assert.match(html, /Ctrl<\/kbd>\/.*Enter<\/kbd> <span id="keyboard-analyze-label">to analyze/);
  assert.match(html, /Esc<\/kbd> <span id="keyboard-clear-label">to clear/);
  assert.match(html, /Pause\. Check\. Decide\./);
  assert.doesNotMatch(html, /What counts|Who you're building for|Build in English|hackathon/i);
  assert.match(css, /:focus-visible/);
  assert.match(css, /--focus: #a54400/);
  assert.equal(headerMap["x-content-type-options"], "nosniff");
  assert.equal(headerMap["x-frame-options"], "DENY");
  assert.equal(headerMap["referrer-policy"], "strict-origin-when-cross-origin");
  assert.match(headerMap["content-security-policy"], /default-src 'self'/);
  assert.equal(headerMap["cache-control"], "public, max-age=0, must-revalidate");
});
