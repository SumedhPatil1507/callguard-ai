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
  click() {
    if (this.disabled) return;
    this.dispatch("click");
  }
}

function createPage(detectorOverride, scenariosOverride) {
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
  ["message-input", "analyze-button", "clear-button", "preset-list", "result-panel", "result-icon", "result-badge", "verdict", "explanation", "matches-list", "actions-list", "status-announcer", "character-count"].forEach(function (id) {
    elements[id] = new FakeElement(id === "message-input" ? "textarea" : "div", id, document);
  });
  const window = {
    CallGuardDetector: detectorOverride || detector,
    CallGuardScenarios: scenariosOverride || scenarios,
    location: { protocol: "https:" },
    setTimeout: setTimeout,
    clearTimeout: clearTimeout
  };
  const navigator = { serviceWorker: { register: function () { return Promise.resolve({}); } } };
  const source = fs.readFileSync(require.resolve("../js/ui.js"), "utf8");
  vm.runInNewContext(source, { document: document, window: window, navigator: navigator });
  return { elements: elements, document: document, createdTags: createdTags };
}

test("presets render as safe buttons and rapid clicks cannot append stale results", async function () {
  const page = createPage();
  const elements = page.elements;
  assert.equal(elements["preset-list"].children.length, 5);
  const digitalButton = elements["preset-list"].children[0].children[0];
  const bankButton = elements["preset-list"].children[1].children[0];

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
  assert.equal(elements["matches-list"].children.length, 3);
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
  const button = page.elements["preset-list"].children[0].children[0];
  assert.equal(button.textContent, payload);
  button.click();
  assert.equal(page.elements.verdict.textContent, payload);
  assert.equal(page.elements.explanation.textContent, "<script>alert(1)</script>");
  assert.equal(page.elements["matches-list"].children[0].children[0].textContent, payload);
  assert.equal(page.createdTags.includes("img"), false);
  assert.equal(page.createdTags.includes("script"), false);
  assert.equal(fs.readFileSync(require.resolve("../js/ui.js"), "utf8").includes("innerHTML"), false);
});
