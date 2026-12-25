/**
 * @file Side-panel UI that reuses the shared local detector and scenarios.
 * @returns {void} Initializes controls, session handoff, speech input, and safe rendering.
 */
(function () {
  "use strict";

  const MAX_INPUT_LENGTH = 8000;
  const PENDING_SELECTION_KEY = "callGuardPendingSelection";
  const SELECTION_MAX_AGE_MS = 2 * 60 * 1000;

  const input = document.getElementById("message-input");
  const analyzeButton = document.getElementById("analyze-button");
  const clearButton = document.getElementById("clear-button");
  const microphoneButton = document.getElementById("microphone-button");
  const characterCount = document.getElementById("character-count");
  const statusText = document.getElementById("status-text");
  const examplesList = document.getElementById("example-list");
  const resultPanel = document.getElementById("result-panel");
  const verdict = document.getElementById("verdict");
  const lowRiskNote = document.getElementById("low-risk-note");
  const stopBeforeAct = document.getElementById("stop-before-act");
  const copySummaryButton = document.getElementById("copy-summary-button");
  const copyStatus = document.getElementById("copy-status");
  const copyFallback = document.getElementById("copy-fallback");
  const summary = document.getElementById("summary");
  const signalsList = document.getElementById("signals-list");
  const actionsList = document.getElementById("actions-list");
  const detector = window.CallGuardDetector;
  const scenarios = window.CallGuardScenarios;

  if (!input || !analyzeButton || !clearButton || !microphoneButton || !characterCount || !statusText || !examplesList || !resultPanel || !verdict || !lowRiskNote || !stopBeforeAct || !copySummaryButton || !copyStatus || !copyFallback || !summary || !signalsList || !actionsList || !detector || typeof detector.analyze !== "function") return;

  let analysisTimer = 0;
  let recognition = null;
  let recognitionState = "idle";
  let recognitionErrorMessage = "";
  let finalizedResultIndexes = new Set();
  let lastSelectionToken = "";
  let familySummaryText = "";
  const Recognition = window.SpeechRecognition || window.webkitSpeechRecognition;

  function setStatus(message) {
    statusText.textContent = typeof message === "string" ? message : "";
  }

  function updateCharacterCount() {
    if (input.value.length > MAX_INPUT_LENGTH) input.value = input.value.slice(0, MAX_INPUT_LENGTH);
    characterCount.textContent = input.value.length + " / " + MAX_INPUT_LENGTH;
  }

  function clearResult() {
    resultPanel.hidden = true;
    verdict.textContent = "";
    lowRiskNote.hidden = true;
    stopBeforeAct.hidden = true;
    copyStatus.textContent = "";
    copyStatus.hidden = true;
    copyFallback.value = "";
    copyFallback.hidden = true;
    familySummaryText = "";
    summary.textContent = "";
    signalsList.replaceChildren();
    actionsList.replaceChildren();
  }

  /** Render untrusted detector output using textContent and newly created nodes only. */
  function renderResult(result) {
    clearResult();
    const tier = typeof result.tier === "string" ? result.tier : "Caution";
    verdict.textContent = tier;
    lowRiskNote.hidden = tier !== "No known signs found";
    summary.textContent = typeof result.summary === "string" ? result.summary : "Check the request through an independent, trusted channel.";
    const showInterruption = tier === "High Risk" || tier === "Scam Likely";
    stopBeforeAct.hidden = !showInterruption;
    copySummaryButton.hidden = !showInterruption;

    const matches = Array.isArray(result.matches) ? result.matches : [];
    matches.forEach(function (match) {
      if (!match || typeof match !== "object") return;
      const card = document.createElement("article");
      card.className = "match-card";
      const heading = document.createElement("h4");
      heading.textContent = typeof match.label === "string" ? match.label : "Warning sign";
      card.appendChild(heading);
      const detail = document.createElement("p");
      detail.textContent = typeof match.reason === "string" ? match.reason : "This wording can create pressure to act before checking.";
      card.appendChild(detail);
      signalsList.appendChild(card);
    });

    const actions = Array.isArray(result.actions) ? result.actions : [];
    actions.forEach(function (action) {
      if (typeof action !== "string" || !action.trim()) return;
      const item = document.createElement("li");
      item.className = "action-step";
      item.textContent = action.replace(/^\s*\d+\.\s*/, "");
      actionsList.appendChild(item);
    });
    familySummaryText = [
      "CallGuard check: " + tier,
      summary.textContent,
      "Do not share OTPs or PINs, install an APK, or screen-share at a caller's request.",
      "Verify independently with a trusted number or official app."
    ].join("\n");
    resultPanel.hidden = false;
  }

  function copyFamilySummary() {
    if (!familySummaryText) return;
    copyStatus.hidden = false;
    copyFallback.hidden = true;
    const clipboard = navigator.clipboard;
    if (clipboard && typeof clipboard.writeText === "function") {
      clipboard.writeText(familySummaryText).then(function () {
        copyStatus.textContent = "Safe summary copied. Share it with someone you trust.";
      }).catch(function () {
        showCopyFallback();
      });
      return;
    }
    showCopyFallback();
  }

  function showCopyFallback() {
    copyFallback.value = familySummaryText;
    copyFallback.hidden = false;
    copyFallback.focus();
    copyFallback.select();
    copyStatus.textContent = "Select and copy this summary to share it with someone you trust.";
  }

  /** Analyze the current text through the shared detector module. */
  function analyzeCurrentInput() {
    window.clearTimeout(analysisTimer);
    updateCharacterCount();
    if (!input.value.trim()) {
      clearResult();
      setStatus("Paste or select a message to check.");
      return;
    }
    try {
      renderResult(detector.analyze(input.value.slice(0, MAX_INPUT_LENGTH)));
      setStatus("Checked locally. Verify unexpected requests independently.");
    } catch (_error) {
      clearResult();
      setStatus("This text could not be checked. Try again or verify the request independently.");
    }
  }

  function queueAnalysis() {
    updateCharacterCount();
    window.clearTimeout(analysisTimer);
    if (!input.value.trim()) {
      clearResult();
      setStatus("");
      return;
    }
    analysisTimer = window.setTimeout(analyzeCurrentInput, 300);
  }

  function removeConsumedSelection(token) {
    chrome.storage.session.get(PENDING_SELECTION_KEY).then(function (stored) {
      const current = stored && stored[PENDING_SELECTION_KEY];
      if (current && current.token === token) return chrome.storage.session.remove(PENDING_SELECTION_KEY);
      return undefined;
    }).catch(function () {
      // Session storage is only a handoff; the panel remains usable without cleanup access.
    });
  }

  function loadSelectedText(selection) {
    if (!selection || typeof selection.text !== "string" || !selection.text.trim() || typeof selection.token !== "string") return;
    if (selection.token === lastSelectionToken) return;
    lastSelectionToken = selection.token;
    if (!Number.isFinite(selection.capturedAt) || Date.now() - selection.capturedAt > SELECTION_MAX_AGE_MS) {
      setStatus("That selection expired. Select the text again to check it.");
      removeConsumedSelection(selection.token);
      return;
    }
    input.value = selection.text.slice(0, MAX_INPUT_LENGTH);
    updateCharacterCount();
    analyzeCurrentInput();
    setStatus("Selected text checked locally. The selection is held only in session memory.");
    removeConsumedSelection(selection.token);
  }

  function startRecognition() {
    if (!Recognition) {
      setStatus("Microphone transcription is not supported in this browser. Paste or type the transcript instead.");
      return;
    }
    if (recognitionState !== "idle") return;
    try {
      if (!recognition) {
        recognition = new Recognition();
        recognition.continuous = true;
        recognition.interimResults = true;
        recognition.lang = "en-IN";
        recognition.onstart = function () {
          if (recognitionState !== "starting") return;
          recognitionState = "listening";
          microphoneButton.textContent = "Stop microphone";
          microphoneButton.setAttribute("aria-pressed", "true");
          setStatus("Listening. Speak when ready.");
        };
        recognition.onresult = function (event) {
          if (recognitionState !== "starting" && recognitionState !== "listening") return;
          const addedTranscripts = [];
          const firstIndex = Number.isInteger(event.resultIndex) ? Math.max(0, event.resultIndex) : 0;
          for (let index = firstIndex; index < event.results.length; index += 1) {
            const result = event.results[index];
            if (!result || !result.isFinal || finalizedResultIndexes.has(index)) continue;
            const transcript = result[0] && typeof result[0].transcript === "string" ? result[0].transcript.trim() : "";
            if (!transcript) continue;
            finalizedResultIndexes.add(index);
            addedTranscripts.push(transcript);
          }
          if (!addedTranscripts.length) return;
          const separator = input.value && !/\s$/.test(input.value) ? " " : "";
          input.value = (input.value + separator + addedTranscripts.join(" ")).slice(0, MAX_INPUT_LENGTH);
          input.dispatchEvent(new Event("input", { bubbles: true }));
        };
        recognition.onerror = function (event) {
          const error = event && typeof event.error === "string" ? event.error : "";
          if (error === "no-speech") {
            setStatus("No speech heard yet. The microphone is still listening.");
            return;
          }
          if (error === "aborted") return;
          recognitionState = "stopping";
          recognitionErrorMessage = error === "not-allowed" || error === "service-not-allowed"
            ? "Microphone access was denied. Paste or type the transcript instead."
            : "Microphone transcription had a problem. You can paste or type the transcript instead.";
          setStatus(recognitionErrorMessage);
          try { recognition.stop(); }
          catch (_stopError) {
            recognitionState = "idle";
            microphoneButton.textContent = "Speak transcript";
            microphoneButton.setAttribute("aria-pressed", "false");
          }
        };
        recognition.onend = function () {
          recognitionState = "idle";
          microphoneButton.textContent = "Speak transcript";
          microphoneButton.setAttribute("aria-pressed", "false");
          setStatus(recognitionErrorMessage || "Microphone stopped.");
          recognitionErrorMessage = "";
        };
      }
      recognitionState = "starting";
      finalizedResultIndexes = new Set();
      recognitionErrorMessage = "";
      try { recognition.lang = "en-IN"; } catch (_error) { /* A browser may expose a read-only locale. */ }
      microphoneButton.textContent = "Starting microphone...";
      setStatus("Starting microphone transcription.");
      recognition.start();
    } catch (_error) {
      recognitionState = "idle";
      microphoneButton.textContent = "Speak transcript";
      microphoneButton.setAttribute("aria-pressed", "false");
      setStatus("Microphone could not start. Paste or type the transcript instead.");
    }
  }

  function stopRecognition() {
    if (recognitionState === "idle") return;
    recognitionState = "stopping";
    try { recognition.stop(); }
    catch (_error) {
      recognitionState = "idle";
      microphoneButton.textContent = "Speak transcript";
      microphoneButton.setAttribute("aria-pressed", "false");
      setStatus("Microphone stopped.");
    }
  }

  function renderExamples() {
    examplesList.replaceChildren();
    if (!Array.isArray(scenarios)) return;
    scenarios.slice(0, 4).forEach(function (scenario) {
      if (!scenario || typeof scenario.label !== "string" || typeof scenario.message !== "string") return;
      const button = document.createElement("button");
      button.type = "button";
      button.className = "preset-button";
      button.textContent = scenario.label;
      button.addEventListener("click", function () {
        stopRecognition();
        input.value = scenario.message.slice(0, MAX_INPUT_LENGTH);
        analyzeCurrentInput();
        input.focus();
      });
      examplesList.appendChild(button);
    });
  }

  analyzeButton.addEventListener("click", analyzeCurrentInput);
  copySummaryButton.addEventListener("click", copyFamilySummary);
  clearButton.addEventListener("click", function () {
    window.clearTimeout(analysisTimer);
    stopRecognition();
    input.value = "";
    finalizedResultIndexes = new Set();
    updateCharacterCount();
    clearResult();
    setStatus("Text and results cleared.");
    chrome.storage.session.remove(PENDING_SELECTION_KEY).catch(function () {});
    input.focus();
  });
  microphoneButton.disabled = !Recognition;
  microphoneButton.addEventListener("click", function () {
    if (recognitionState === "starting" || recognitionState === "listening") stopRecognition();
    else startRecognition();
  });
  input.addEventListener("input", queueAnalysis);
  input.addEventListener("keydown", function (event) {
    if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
      event.preventDefault();
      analyzeCurrentInput();
    }
  });
  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape") {
      event.preventDefault();
      clearButton.click();
    }
  });

  chrome.storage.onChanged.addListener(function (changes, areaName) {
    if (areaName !== "session" || !changes[PENDING_SELECTION_KEY]) return;
    loadSelectedText(changes[PENDING_SELECTION_KEY].newValue);
  });

  renderExamples();
  updateCharacterCount();
  if (!Recognition) setStatus("Microphone transcription is not supported in this browser. Paste or type a transcript instead.");
  chrome.storage.session.get(PENDING_SELECTION_KEY).then(function (stored) {
    loadSelectedText(stored && stored[PENDING_SELECTION_KEY]);
  }).catch(function () {
    setStatus("Select or paste text to check it locally.");
  });
})();
