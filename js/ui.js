(function () {
  "use strict";

  const DEBOUNCE_MS = 350;
  const INTERACTION_LOCK_MS = 220;
  const TIER_PRESENTATION = Object.freeze({
    "Likely Safe": { level: "low", icon: "✓" },
    "Caution": { level: "medium", icon: "!" },
    "High Risk": { level: "high", icon: "⚠" },
    "Scam Likely": { level: "critical", icon: "⛔" },
    EMPTY: { level: "empty", icon: "…" }
  });

  function initialize() {
    const input = document.getElementById("message-input");
    const analyzeButton = document.getElementById("analyze-button");
    const clearButton = document.getElementById("clear-button");
    const presetList = document.getElementById("preset-list");
    const resultPanel = document.getElementById("result-panel");
    const resultIcon = document.getElementById("result-icon");
    const resultBadge = document.getElementById("result-badge");
    const verdict = document.getElementById("verdict");
    const explanation = document.getElementById("explanation");
    const matchesList = document.getElementById("matches-list");
    const actionsList = document.getElementById("actions-list");
    const announcer = document.getElementById("status-announcer");
    const characterCount = document.getElementById("character-count");
    const detector = window.CallGuardDetector;
    const scenarios = window.CallGuardScenarios;

    if (!input || !analyzeButton || !clearButton || !presetList || !resultPanel || !resultIcon || !resultBadge || !verdict || !explanation || !matchesList || !actionsList || !announcer || !characterCount || !detector || typeof detector.analyze !== "function") return;
    if (document.documentElement.dataset.callGuardReady === "true") return;
    document.documentElement.dataset.callGuardReady = "true";

    const detectorLimit = Number.isInteger(detector.maxInputLength) ? detector.maxInputLength : 8000;
    const maxInputLength = Math.max(1, Math.min(8000, detectorLimit));
    let debounceTimer = 0;
    let unlockTimer = 0;
    let controlsLocked = false;
    let presetButtons = [];

    function safeText(value, fallback) {
      return typeof value === "string" ? value : (fallback || "");
    }

    function announce(message) {
      announcer.textContent = safeText(message);
    }

    function updateCharacterCount() {
      characterCount.textContent = input.value.length + " / " + maxInputLength;
    }

    function setActivePreset(activeId) {
      presetButtons.forEach(function (entry) {
        entry.button.setAttribute("aria-pressed", entry.id === activeId ? "true" : "false");
      });
    }

    function resetResultContent() {
      resultIcon.textContent = "";
      resultBadge.textContent = "";
      verdict.textContent = "";
      explanation.textContent = "";
      matchesList.replaceChildren();
      actionsList.replaceChildren();
      resultPanel.removeAttribute("data-level");
      resultPanel.hidden = true;
    }

    function renderResult(result) {
      const requestedTier = safeText(result && result.tier, "Caution");
      const tier = Object.prototype.hasOwnProperty.call(TIER_PRESENTATION, requestedTier) ? requestedTier : "Caution";
      const presentation = TIER_PRESENTATION[tier];
      const matches = result && Array.isArray(result.matches) ? result.matches : [];
      const actions = result && Array.isArray(result.actions) ? result.actions : [];

      // Every evaluation replaces all result content before adding the new result.
      resetResultContent();
      resultPanel.dataset.level = presentation.level;
      resultIcon.textContent = presentation.icon;
      resultBadge.textContent = tier === "EMPTY" ? "Empty input" : tier;
      verdict.textContent = safeText(result && result.label, tier === "EMPTY" ? "Add a message to check" : tier);
      explanation.textContent = safeText(result && result.summary, "Check the message before responding.");

      matches.forEach(function (match) {
        if (!match || typeof match !== "object") return;
        const card = document.createElement("article");
        card.className = "match-card";
        const heading = document.createElement("h4");
        heading.textContent = safeText(match.label, "Warning sign");
        card.appendChild(heading);
        const detail = document.createElement("p");
        detail.textContent = safeText(match.whyItMatters, "This wording can be used to pressure someone into acting quickly.");
        card.appendChild(detail);
        if (typeof match.matchedText === "string" && match.matchedText) {
          const phrase = document.createElement("p");
          phrase.className = "matched-phrase";
          phrase.textContent = "Matched wording: “" + match.matchedText + "”";
          card.appendChild(phrase);
        }
        matchesList.appendChild(card);
      });

      actions.forEach(function (step) {
        if (typeof step !== "string" || !step.trim()) return;
        const item = document.createElement("li");
        item.className = "action-step";
        item.textContent = step.replace(/^\s*\d+\.\s*/, "");
        actionsList.appendChild(item);
      });

      resultPanel.hidden = false;
      if (tier === "EMPTY") {
        announce("No message to check. Paste a message without personal details.");
      } else {
        announce(tier + ". " + matches.length + (matches.length === 1 ? " warning sign" : " warning signs") + " found.");
      }
    }

    function evaluateCurrentInput() {
      input.value = input.value.slice(0, maxInputLength);
      updateCharacterCount();
      try {
        renderResult(detector.analyze(input.value));
      } catch (_error) {
        renderResult({
          tier: "Caution",
          label: "Check could not be completed",
          summary: "The message could not be checked. Pause and verify any request using contact details you find independently.",
          matches: [],
          actions: [
            "1. Do not share passwords, PINs, one-time codes, or payment details.",
            "2. Contact the organization through its official app, website, or a saved trusted number."
          ]
        });
      }
    }

    function unlockControls() {
      controlsLocked = false;
      analyzeButton.disabled = false;
      presetButtons.forEach(function (entry) { entry.button.disabled = false; });
      unlockTimer = 0;
    }

    function lockControls() {
      if (controlsLocked) return false;
      controlsLocked = true;
      analyzeButton.disabled = true;
      presetButtons.forEach(function (entry) { entry.button.disabled = true; });
      window.clearTimeout(unlockTimer);
      unlockTimer = window.setTimeout(unlockControls, INTERACTION_LOCK_MS);
      return true;
    }

    function analyzeFromControl() {
      if (!lockControls()) return;
      window.clearTimeout(debounceTimer);
      evaluateCurrentInput();
    }

    function clearAll() {
      window.clearTimeout(debounceTimer);
      window.clearTimeout(unlockTimer);
      input.value = "";
      updateCharacterCount();
      setActivePreset("");
      resetResultContent();
      unlockControls();
      announce("Message and results cleared.");
      input.focus();
    }

    function queueAnalysis() {
      window.clearTimeout(debounceTimer);
      input.value = input.value.slice(0, maxInputLength);
      updateCharacterCount();
      setActivePreset("");
      resetResultContent();
      if (!input.value.trim()) {
        announce("");
        return;
      }
      debounceTimer = window.setTimeout(evaluateCurrentInput, DEBOUNCE_MS);
    }

    function buildPresets() {
      presetList.replaceChildren();
      presetButtons = [];
      if (!Array.isArray(scenarios)) return;

      const seenIds = Object.create(null);
      scenarios.forEach(function (scenario) {
        if (!scenario || typeof scenario.id !== "string" || !/^[a-z0-9-]{1,64}$/.test(scenario.id) || seenIds[scenario.id] || typeof scenario.label !== "string" || typeof scenario.message !== "string") return;
        seenIds[scenario.id] = true;

        const option = document.createElement("div");
        option.className = "preset-option";
        const button = document.createElement("button");
        button.type = "button";
        button.className = "preset-button";
        button.textContent = scenario.label;
        button.setAttribute("aria-pressed", "false");
        button.setAttribute("aria-label", scenario.label + ". " + safeText(scenario.description));
        option.appendChild(button);

        if (typeof scenario.expectedTier === "string") {
          const hint = document.createElement("span");
          hint.className = "preset-hint";
          hint.textContent = scenario.expectedTier === "EMPTY" ? "Prompt state" : "Example: " + scenario.expectedTier;
          option.appendChild(hint);
        }

        presetList.appendChild(option);
        const entry = { id: scenario.id, button: button, message: scenario.message };
        presetButtons.push(entry);
        button.addEventListener("click", function () {
          if (!lockControls()) return;
          window.clearTimeout(debounceTimer);
          input.value = entry.message.slice(0, maxInputLength);
          updateCharacterCount();
          setActivePreset(entry.id);
          input.focus();
          evaluateCurrentInput();
        });
      });
    }

    analyzeButton.addEventListener("click", analyzeFromControl);
    clearButton.addEventListener("click", clearAll);
    input.addEventListener("input", queueAnalysis);
    input.addEventListener("keydown", function (event) {
      if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
        event.preventDefault();
        analyzeFromControl();
      }
    });
    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape") {
        event.preventDefault();
        clearAll();
      }
    });

    buildPresets();

    if ("serviceWorker" in navigator && window.location.protocol !== "file:") {
      navigator.serviceWorker.register("/sw.js").catch(function () {
        // The app remains fully usable online if offline caching is unavailable.
      });
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initialize, { once: true });
  } else {
    initialize();
  }
})();
