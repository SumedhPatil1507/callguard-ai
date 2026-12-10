/**
 * @file Browser UI adapter for CallGuard. The UI calls the local detector,
 * reads built-in scenarios, and uses native browser speech APIs when available.
 */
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

  /** @returns {void} Binds controls once and renders the preset buttons. */
  function initialize() {
    const input = document.getElementById("message-input");
    const analyzeButton = document.getElementById("analyze-button");
    const clearButton = document.getElementById("clear-button");
    const microphoneButton = document.getElementById("microphone-button");
    const speechGuidanceButton = document.getElementById("speech-guidance-button");
    const speechStopButton = document.getElementById("speech-stop-button");
    const voiceStatus = document.getElementById("voice-status");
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

    if (!input || !analyzeButton || !clearButton || !microphoneButton || !speechGuidanceButton || !speechStopButton || !voiceStatus || !presetList || !resultPanel || !resultIcon || !resultBadge || !verdict || !explanation || !matchesList || !actionsList || !announcer || !characterCount || !detector || typeof detector.analyze !== "function") return;
    if (document.documentElement.dataset.callGuardReady === "true") return;
    document.documentElement.dataset.callGuardReady = "true";

    const detectorLimit = Number.isInteger(detector.maxInputLength) ? detector.maxInputLength : 8000;
    const maxInputLength = Math.max(1, Math.min(8000, detectorLimit));
    let debounceTimer = 0;
    let unlockTimer = 0;
    let controlsLocked = false;
    let presetButtons = [];
    let recognition = null;
    let recognitionState = "idle";
    let recognitionMessage = "";
    let finalizedResultIndexes = new Set();
    let spokenGuidanceEnabled = false;
    let speechRequestId = 0;
    const Recognition = window.SpeechRecognition || window.webkitSpeechRecognition;
    const speechAvailable = Boolean(window.speechSynthesis && typeof window.speechSynthesis.speak === "function" && typeof window.speechSynthesis.cancel === "function" && typeof window.SpeechSynthesisUtterance === "function");

    function safeText(value, fallback) {
      return typeof value === "string" ? value : (fallback || "");
    }

    function announce(message) {
      announcer.textContent = safeText(message);
    }

    function announceVoice(message) {
      const text = safeText(message);
      voiceStatus.textContent = text;
      voiceStatus.hidden = !text;
      announce(text);
    }

    function cancelSpokenGuidance() {
      speechRequestId += 1;
      if (!window.speechSynthesis) return;
      try {
        window.speechSynthesis.cancel();
      } catch (_error) {
        // Some browsers can reject speech calls while their audio service starts or exits.
      }
    }

    function speakCurrentResult() {
      if (!spokenGuidanceEnabled || !speechAvailable || resultPanel.hidden) return;
      const actionItems = actionsList.querySelectorAll("li");
      const spokenActions = Array.prototype.slice.call(actionItems, 0, 2).map(function (item) { return item.textContent; });
      const guidance = [verdict.textContent, explanation.textContent].concat(spokenActions).filter(Boolean).join(". ");
      if (!guidance) return;
      const requestId = ++speechRequestId;
      try {
        const utterance = new window.SpeechSynthesisUtterance(guidance);
        utterance.lang = "en-US";
        utterance.onerror = function (event) {
          const error = safeText(event && event.error, "");
          if (requestId !== speechRequestId || !spokenGuidanceEnabled || error === "canceled" || error === "interrupted") return;
          announceVoice("Spoken guidance couldn't play. You can read the result and steps on screen.");
        };
        window.speechSynthesis.speak(utterance);
      } catch (_error) {
        announceVoice("Spoken guidance couldn't start. You can read the result and steps on screen.");
      }
    }

    function updateMicrophoneButton(listening, disabled) {
      microphoneButton.disabled = Boolean(disabled) || !Recognition;
      microphoneButton.setAttribute("aria-pressed", listening ? "true" : "false");
      microphoneButton.textContent = listening ? "Stop microphone" : "Start microphone";
      microphoneButton.setAttribute("aria-label", listening ? "Stop microphone transcription" : "Start microphone transcription");
    }

    function stopMicrophone(shouldAnnounce) {
      if (recognitionState === "idle") return;
      recognitionState = "stopping";
      updateMicrophoneButton(false, true);
      try {
        if (recognition) recognition.stop();
        if (shouldAnnounce) announceVoice("Microphone transcription stopped.");
      } catch (_error) {
        recognitionState = "idle";
        updateMicrophoneButton(false, false);
        if (shouldAnnounce) announceVoice("Microphone transcription has stopped.");
      }
    }

    function startMicrophone() {
      if (!Recognition) {
        announceVoice("Microphone speech recognition isn't supported in this browser. You can type or paste the message instead.");
        return;
      }
      if (recognitionState !== "idle") return;
      if (!recognition) {
        try {
          recognition = new Recognition();
          recognition.continuous = true;
          recognition.interimResults = true;
          recognition.lang = "en-US";
          recognition.onstart = function () {
            if (recognitionState !== "starting") return;
            recognitionState = "listening";
            updateMicrophoneButton(true, false);
            announceVoice("Listening. Speak when you're ready.");
          };
          recognition.onresult = function (event) {
            if (recognitionState !== "starting" && recognitionState !== "listening") return;
            const finalizedSegments = [];
            const firstChangedIndex = Number.isInteger(event.resultIndex) ? Math.max(0, event.resultIndex) : 0;
            for (let index = firstChangedIndex; index < event.results.length; index += 1) {
              const result = event.results[index];
              if (!result || !result.isFinal || finalizedResultIndexes.has(index)) continue;
              const transcript = result[0] && typeof result[0].transcript === "string" ? result[0].transcript.trim() : "";
              if (!transcript) continue;
              finalizedResultIndexes.add(index);
              finalizedSegments.push(transcript);
            }
            const finalizedText = finalizedSegments.join(" ");
            if (!finalizedText) return;
            const separator = input.value && !/\s$/.test(input.value) ? " " : "";
            input.value = (input.value + separator + finalizedText.trim()).slice(0, maxInputLength);
            input.dispatchEvent(new Event("input", { bubbles: true }));
          };
          recognition.onerror = function (event) {
            const error = safeText(event && event.error, "");
            if (error === "aborted") return;
            if (error === "no-speech") {
              announceVoice("I didn't hear speech just now. The microphone is still listening.");
              return;
            } else if (error === "not-allowed" || error === "service-not-allowed" || error === "permission-denied") {
              recognitionMessage = "Microphone access was denied. Allow microphone access in your browser, or type the message instead.";
            } else {
              recognitionMessage = "Microphone transcription had a problem. You can try again or type the message instead.";
            }
            announceVoice(recognitionMessage);
            recognitionState = "stopping";
            updateMicrophoneButton(false, true);
          };
          recognition.onend = function () {
            const wasStopping = recognitionState === "stopping";
            recognitionState = "idle";
            updateMicrophoneButton(false, false);
            if (recognitionMessage) {
              announceVoice(recognitionMessage);
              recognitionMessage = "";
            } else if (!wasStopping) {
              announceVoice("Microphone transcription ended. Start it again whenever you're ready.");
            }
          };
        } catch (_error) {
          recognition = null;
          announceVoice("Microphone transcription couldn't start. You can type or paste the message instead.");
          return;
        }
      }
      recognitionState = "starting";
      recognitionMessage = "";
      finalizedResultIndexes = new Set();
      updateMicrophoneButton(true, false);
      announceVoice("Starting microphone transcription.");
      try {
        recognition.start();
      } catch (_error) {
        recognitionState = "idle";
        updateMicrophoneButton(false, false);
        announceVoice("Microphone transcription couldn't start. Check microphone access or type the message instead.");
      }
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

    /**
     * Render a detector result using textContent and created elements only.
     * @param {Object} result Detector result or safe fallback result.
     * @returns {void}
     */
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
        const heading = document.createElement("h5");
        heading.textContent = safeText(match.label, "Warning sign");
        card.appendChild(heading);
        const detail = document.createElement("p");
        detail.textContent = safeText(match.reason, safeText(match.whyItMatters, "This wording can be used to pressure someone into acting quickly."));
        card.appendChild(detail);
        if (typeof match.recommendedAction === "string" && match.recommendedAction) {
          const nextStep = document.createElement("p");
          nextStep.className = "match-next-step";
          nextStep.textContent = "Safer check: " + match.recommendedAction;
          card.appendChild(nextStep);
        }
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

    /** @returns {void} Analyzes the current bounded textarea value locally. */
    function evaluateCurrentInput() {
      cancelSpokenGuidance();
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
      speakCurrentResult();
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

    /** @returns {void} Cancels voice output, stops recognition, and resets UI state. */
    function clearAll() {
      window.clearTimeout(debounceTimer);
      window.clearTimeout(unlockTimer);
      stopMicrophone(false);
      recognitionMessage = "";
      cancelSpokenGuidance();
      input.value = "";
      updateCharacterCount();
      setActivePreset("");
      resetResultContent();
      unlockControls();
      announceVoice("");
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

    /** @returns {void} Creates one-click example buttons from validated scenarios. */
    function buildPresets() {
      presetList.replaceChildren();
      presetButtons = [];
      if (!Array.isArray(scenarios)) return;

      const seenIds = Object.create(null);
      scenarios.forEach(function (scenario) {
        if (!scenario || typeof scenario.id !== "string" || !/^[a-z0-9-]{1,64}$/.test(scenario.id) || seenIds[scenario.id] || typeof scenario.label !== "string" || typeof scenario.message !== "string") return;
        seenIds[scenario.id] = true;

        const button = document.createElement("button");
        button.type = "button";
        button.className = "preset-button";
        button.textContent = scenario.label;
        button.setAttribute("aria-pressed", "false");
        button.setAttribute("aria-label", scenario.label + ". " + safeText(scenario.description));
        presetList.appendChild(button);
        const entry = { id: scenario.id, button: button, message: scenario.message };
        presetButtons.push(entry);
        button.addEventListener("click", function () {
          stopMicrophone(false);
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
    updateMicrophoneButton(false, false);
    speechGuidanceButton.disabled = !speechAvailable;
    speechStopButton.disabled = !speechAvailable;
    if (!speechAvailable) {
      speechGuidanceButton.setAttribute("aria-label", "Spoken guidance is not supported in this browser");
      speechStopButton.disabled = true;
    }
    microphoneButton.addEventListener("click", function () {
      if (recognitionState === "starting" || recognitionState === "listening") stopMicrophone(true);
      else if (recognitionState === "idle") startMicrophone();
    });
    speechGuidanceButton.addEventListener("click", function () {
      if (!speechAvailable) return;
      spokenGuidanceEnabled = !spokenGuidanceEnabled;
      speechGuidanceButton.setAttribute("aria-pressed", spokenGuidanceEnabled ? "true" : "false");
      speechGuidanceButton.textContent = spokenGuidanceEnabled ? "Spoken guidance: On" : "Spoken guidance: Off";
      speechGuidanceButton.setAttribute("aria-label", spokenGuidanceEnabled ? "Turn spoken guidance off" : "Turn spoken guidance on");
      if (spokenGuidanceEnabled) speakCurrentResult();
      else cancelSpokenGuidance();
    });
    speechStopButton.addEventListener("click", function () {
      cancelSpokenGuidance();
      if (spokenGuidanceEnabled) announceVoice("Spoken guidance stopped. Turn it back on whenever you're ready.");
    });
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

    const unavailableFeatures = [];
    if (!Recognition) unavailableFeatures.push("Microphone speech recognition isn't supported here; you can type or paste a message.");
    if (!speechAvailable) unavailableFeatures.push("Spoken guidance isn't supported here; results remain available on screen.");
    if (unavailableFeatures.length) announceVoice(unavailableFeatures.join(" "));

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
