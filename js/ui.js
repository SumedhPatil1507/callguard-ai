/**
 * @file Browser UI adapter for CallGuard. The UI calls the local detector,
 * reads built-in scenarios, and uses native browser speech APIs when available.
 */
(function () {
  "use strict";

  const DEBOUNCE_MS = 350;
  const INTERACTION_LOCK_MS = 220;
  const TIER_PRESENTATION = Object.freeze({
    "No known signs found": { level: "low", icon: "✓" },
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
    const fileInput = document.getElementById("file-input");
    const uploadStatus = document.getElementById("upload-status");
    const audioPreviewContainer = document.getElementById("audio-preview-container");
    const languageSelect = document.getElementById("language-select");
    const channelSelect = document.getElementById("channel-select");
    const regionSelect = document.getElementById("region-select");
    const regionHelpContent = document.getElementById("region-help-content");
    const voiceStatus = document.getElementById("voice-status");
    const presetList = document.getElementById("preset-list");
    const resultPanel = document.getElementById("result-panel");
    const stopBeforeAct = document.getElementById("stop-before-act");
    const resultIcon = document.getElementById("result-icon");
    const resultBadge = document.getElementById("result-badge");
    const verdict = document.getElementById("verdict");
    const lowRiskNote = document.getElementById("low-risk-note");
    const explanation = document.getElementById("explanation");
    const matchesList = document.getElementById("matches-list");
    const actionsList = document.getElementById("actions-list");
    const copySummaryButton = document.getElementById("copy-summary-button");
    const copyStatus = document.getElementById("copy-status");
    const copyFallback = document.getElementById("copy-fallback");
    const edgeExportOpen = document.getElementById("edge-export-open");
    const edgeExportContent = document.getElementById("edge-export-content");
    const edgeExportLabel = document.getElementById("edge-export-label");
    const edgeExportPreview = document.getElementById("edge-export-preview");
    const edgeExportCopy = document.getElementById("edge-export-copy");
    const edgeExportDownload = document.getElementById("edge-export-download");
    const edgeExportStatus = document.getElementById("edge-export-status");
    const announcer = document.getElementById("status-announcer");
    const characterCount = document.getElementById("character-count");
    const detector = window.CallGuardDetector;
    const scenarios = window.CallGuardScenarios;
    const i18n = window.CallGuardI18n;

    if (!input || !analyzeButton || !clearButton || !microphoneButton || !speechGuidanceButton || !speechStopButton || !fileInput || !uploadStatus || !audioPreviewContainer || !languageSelect || !channelSelect || !voiceStatus || !presetList || !resultPanel || !resultIcon || !resultBadge || !verdict || !lowRiskNote || !explanation || !matchesList || !actionsList || !copySummaryButton || !copyStatus || !copyFallback || !edgeExportOpen || !edgeExportContent || !edgeExportLabel || !edgeExportPreview || !edgeExportCopy || !edgeExportDownload || !edgeExportStatus || !announcer || !characterCount || !detector || typeof detector.analyze !== "function" || !i18n || typeof i18n.get !== "function") return;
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
    let copyRequestId = 0;
    let messages = i18n.get(languageSelect.value || i18n.defaultLocale);
    const defaultMessages = i18n.get(i18n.defaultLocale);
    let latestResult = null;
    let latestAnalyzedText = "";
    let uploadRequestId = 0;
    let settingUploadedText = false;
    let tesseractLoadPromise = null;
    let activeOcrWorker = null;
    let audioPreviewUrl = "";
    const maxUploadBytes = 15 * 1024 * 1024;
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

    function localizedText(id, value) {
      const element = document.getElementById(id);
      if (element) element.textContent = value;
    }

    function format(template, values) {
      return Object.keys(values).reduce(function (text, key) {
        return text.replace("{" + key + "}", String(values[key]));
      }, template);
    }

    function label(key, fallback) {
      return safeText(messages.labels[key], safeText(defaultMessages.labels[key], fallback || key));
    }

    function renderRegionHelp() {
      if (!regionSelect || !regionHelpContent || !i18n.officialHelp || !i18n.officialHelp.regions) return;
      const region = i18n.officialHelp.regions[regionSelect.value] || i18n.officialHelp.regions.india;
      if (!region) return;
      regionHelpContent.replaceChildren();

      const guidance = document.createElement("p");
      guidance.className = "region-guidance-copy";
      guidance.textContent = region.guidance;
      regionHelpContent.appendChild(guidance);

      const scope = document.createElement("p");
      scope.className = "region-scope-copy";
      const scopeLabel = document.createElement("strong");
      scopeLabel.textContent = label("helpScopeLabel", "Scope and safe verification") + ": ";
      scope.appendChild(scopeLabel);
      const scopeText = document.createElement("span");
      scopeText.textContent = region.scope + " " + region.emergency;
      scope.appendChild(scopeText);
      regionHelpContent.appendChild(scope);

      const linksTitle = document.createElement("h3");
      linksTitle.className = "region-links-title";
      linksTitle.textContent = label("helpLinkLabel", "Official reporting and emergency routes");
      regionHelpContent.appendChild(linksTitle);

      const linksList = document.createElement("ul");
      linksList.className = "region-links-list";
      region.links.forEach(function (entry) {
        const item = document.createElement("li");
        const link = document.createElement("a");
        link.textContent = entry.label;
        link.setAttribute("href", entry.href);
        if (/^https:\/\//.test(entry.href)) {
          link.setAttribute("target", "_blank");
          link.setAttribute("rel", "noopener noreferrer");
        }
        item.appendChild(link);
        linksList.appendChild(item);
      });
      regionHelpContent.appendChild(linksList);
    }

    function applyStaticTranslations() {
      const labels = messages.labels;
      localizedText("page-title", labels.tagline);
      localizedText("intro-subtitle", labels.subtitle);
      localizedText("checker-title", labels.checker);
      localizedText("input-label", labels.message);
      localizedText("input-help", labels.inputHelp);
      localizedText("language-label", labels.language);
      localizedText("channel-label", labels.channel);
      localizedText("keyboard-analyze-label", labels.keyboardAnalyze);
      localizedText("keyboard-clear-label", labels.keyboardClear);
      localizedText("presets-title", labels.presets);
      localizedText("why-title", labels.why);
      localizedText("actions-title", labels.actionsTitle);
      lowRiskNote.textContent = label("safeVerdictNote", "This check only looks for common pressure tactics—if something feels off, verify independently before acting.");
      localizedText("safety-copy", labels.safety);
      localizedText("voice-help", labels.voiceHelp);
      localizedText("stop-before-act-title", label("stopTitle", "Stop Before You Act"));
      localizedText("blocked-action-otp", label("blockedOtp", "Do NOT share an OTP or UPI PIN."));
      localizedText("blocked-action-apps", label("blockedApps", "Do NOT install APKs or screen-sharing apps."));
      localizedText("blocked-action-hangup", label("blockedHangup", "Hang up and verify independently using a trusted number or official app."));
      localizedText("official-help-title", label("officialHelp", "Official Help & Safe Checks"));
      localizedText("region-label", label("region", "Region / Country"));
      localizedText("help-offline-note", label("helpOffline", "This guidance is available offline. Official portals need an internet connection. Always confirm contact details independently."));
      copySummaryButton.textContent = label("copyFamily", "Copy safe summary for family");
      input.setAttribute("placeholder", labels.placeholder);
      analyzeButton.textContent = labels.analyze;
      clearButton.textContent = labels.clear;
      speechGuidanceButton.textContent = spokenGuidanceEnabled ? labels.speechOn : labels.speechOff;
      speechGuidanceButton.setAttribute("aria-label", spokenGuidanceEnabled ? labels.speechOn : labels.speechOff);
      speechStopButton.textContent = labels.speechStop;
      speechStopButton.setAttribute("aria-label", labels.speechStop);
      updateMicrophoneButton(recognitionState === "starting" || recognitionState === "listening", recognitionState === "stopping");
      if (channelSelect.options) {
        Array.prototype.forEach.call(channelSelect.options, function (option) {
          if (labels.channels[option.value]) option.textContent = labels.channels[option.value];
        });
      }
      if (regionSelect && regionSelect.options) {
        Array.prototype.forEach.call(regionSelect.options, function (option) {
          const names = labels.helpRegionNames || defaultMessages.labels.helpRegionNames || {};
          if (names[option.value]) option.textContent = names[option.value];
        });
      }
      renderRegionHelp();
      updateCharacterCount();
      if (!speechAvailable) {
        speechGuidanceButton.setAttribute("aria-label", labels.speechUnsupported);
        speechStopButton.disabled = true;
      }
      if (recognitionState === "listening") announceVoice(labels.listening);
      if (latestResult && !resultPanel.hidden) renderResult(latestResult);
      else buildPresets();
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
        utterance.lang = messages.speechLocale;
        utterance.onerror = function (event) {
          const error = safeText(event && event.error, "");
          if (requestId !== speechRequestId || !spokenGuidanceEnabled || error === "canceled" || error === "interrupted") return;
          announceVoice(messages.labels.speechError);
        };
        window.speechSynthesis.speak(utterance);
      } catch (_error) {
        announceVoice(messages.labels.speechStartError);
      }
    }

    function updateMicrophoneButton(listening, disabled) {
      microphoneButton.disabled = Boolean(disabled) || !Recognition;
      microphoneButton.setAttribute("aria-pressed", listening ? "true" : "false");
      microphoneButton.textContent = listening ? messages.labels.microphoneStop : messages.labels.microphoneStart;
      microphoneButton.setAttribute("aria-label", listening ? messages.labels.microphoneStop : messages.labels.microphoneStart);
    }

    function stopMicrophone(shouldAnnounce) {
      if (recognitionState === "idle") return;
      recognitionState = "stopping";
      updateMicrophoneButton(false, true);
      try {
        if (recognition) recognition.stop();
        if (shouldAnnounce) announceVoice(messages.labels.micStopped);
      } catch (_error) {
        recognitionState = "idle";
        updateMicrophoneButton(false, false);
        if (shouldAnnounce) announceVoice(messages.labels.micStopped);
      }
    }

    function startMicrophone() {
      if (!Recognition) {
        announceVoice(messages.labels.micUnsupported);
        return;
      }
      if (recognitionState !== "idle") return;
      if (!recognition) {
        try {
          recognition = new Recognition();
          recognition.continuous = true;
          recognition.interimResults = true;
          recognition.lang = messages.speechLocale;
          recognition.onstart = function () {
            if (recognitionState !== "starting") return;
            recognitionState = "listening";
            updateMicrophoneButton(true, false);
            announceVoice(messages.labels.listening);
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
              announceVoice(messages.labels.noSpeech);
              return;
            } else if (error === "not-allowed" || error === "service-not-allowed" || error === "permission-denied") {
              recognitionMessage = messages.labels.micDenied;
            } else {
              recognitionMessage = messages.labels.micError;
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
              announceVoice(messages.labels.micEnded);
            }
          };
        } catch (_error) {
          recognition = null;
          announceVoice(messages.labels.micStartError);
          return;
        }
      }
      recognitionState = "starting";
      recognitionMessage = "";
      finalizedResultIndexes = new Set();
      try { recognition.lang = messages.speechLocale; } catch (_error) { /* Some implementations expose a read-only locale. */ }
      updateMicrophoneButton(true, false);
      announceVoice(messages.labels.listeningStart);
      try {
        recognition.start();
      } catch (_error) {
        recognitionState = "idle";
        updateMicrophoneButton(false, false);
        announceVoice(messages.labels.micStartError);
      }
    }

    function updateCharacterCount() {
      characterCount.textContent = input.value.length + " / " + maxInputLength;
    }

    function setUploadStatus(message) {
      uploadStatus.textContent = safeText(message);
      uploadStatus.hidden = !message;
      if (message) announce(message);
    }

    function cancelPendingUpload() {
      uploadRequestId += 1;
      setUploadStatus("");
      if (activeOcrWorker && typeof activeOcrWorker.terminate === "function") {
        try { activeOcrWorker.terminate(); } catch (_error) { /* Ignore a worker that is already stopping. */ }
        activeOcrWorker = null;
      }
    }

    function clearAudioPreview() {
      audioPreviewContainer.replaceChildren();
      if (audioPreviewUrl && window.URL && typeof window.URL.revokeObjectURL === "function") {
        try { window.URL.revokeObjectURL(audioPreviewUrl); } catch (_error) { /* The browser may already have released this URL. */ }
      }
      audioPreviewUrl = "";
    }

    function showAudioFile(file) {
      clearAudioPreview();
      if (!window.URL || typeof window.URL.createObjectURL !== "function") {
        setUploadStatus("This browser cannot play a local voice file. Try playing it on another device and use Start microphone.");
        return;
      }
      try {
        audioPreviewUrl = window.URL.createObjectURL(file);
        const player = document.createElement("audio");
        player.controls = true;
        player.preload = "metadata";
        player.src = audioPreviewUrl;
        player.setAttribute("aria-label", "Play uploaded voice file");
        audioPreviewContainer.appendChild(player);
        setUploadStatus("Voice file ready. Play it aloud near your microphone, then select Start microphone to transcribe. Browser speech recognition cannot transcribe an uploaded audio file directly.");
      } catch (_error) {
        clearAudioPreview();
        setUploadStatus("This voice file could not be opened. Try another audio file or use Start microphone.");
      }
    }

    function decodeQuotedPrintable(value) {
      return value.replace(/=\r?\n/g, "").replace(/=([0-9a-f]{2})/gi, function (_match, hex) {
        return String.fromCharCode(parseInt(hex, 16));
      });
    }

    function decodeBase64(value) {
      if (typeof window.atob !== "function") return "";
      const binary = window.atob(value.replace(/\s/g, ""));
      const bytes = new Uint8Array(binary.length);
      for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
      return typeof window.TextDecoder === "function" ? new window.TextDecoder("utf-8", { fatal: false }).decode(bytes) : binary;
    }

    function readableHtml(value) {
      return value.replace(/<\s*(br|\/p|\/div|\/li|\/tr|\/h[1-6])\b[^>]*>/gi, "\n")
        .replace(/<[^>]*>/g, " ")
        .replace(/&nbsp;/gi, " ").replace(/&amp;/gi, "&").replace(/&lt;/gi, "<")
        .replace(/&gt;/gi, ">").replace(/&quot;/gi, '"').replace(/&#39;|&apos;/gi, "'")
        .replace(/&#(\d+);/g, function (_match, code) { return String.fromCodePoint(Math.min(0x10ffff, Number(code))); })
        .replace(/[ \t]+/g, " ").replace(/\n\s*\n+/g, "\n").trim();
    }

    function decodeMimeBody(part) {
      const separator = part.search(/\r?\n\r?\n/);
      const headers = separator < 0 ? "" : part.slice(0, separator);
      let body = separator < 0 ? part : part.slice(separator).replace(/^\r?\n\r?\n/, "");
      const transfer = (headers.match(/^content-transfer-encoding:\s*([^\r\n]+)/im) || ["", ""])[1].trim().toLowerCase();
      if (transfer === "quoted-printable") body = decodeQuotedPrintable(body);
      else if (transfer === "base64") {
        try { body = decodeBase64(body); } catch (_error) { return ""; }
      }
      const contentType = (headers.match(/^content-type:\s*([^\r\n]+)/im) || ["", "text/plain"])[1].toLowerCase();
      return contentType.indexOf("text/html") !== -1 ? readableHtml(body) : body;
    }

    function extractEmailText(source) {
      const normalized = source.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
      const split = normalized.indexOf("\n\n");
      if (split < 0) return normalized;
      const headers = normalized.slice(0, split);
      const body = normalized.slice(split + 2);
      const subject = (headers.match(/^subject:\s*(.*(?:\n[ \t].*)*)/im) || ["", ""])[1].replace(/\n[ \t]+/g, " ").trim();
      const contentType = headers.match(/^content-type:\s*([^\n]+)/im);
      let readableBody = body;
      if (contentType && /multipart\//i.test(contentType[1])) {
        const parts = body.split(/(?:^|\n)--[^\n]+(?:--)?[ \t]*(?=\n|$)/g).filter(function (part) {
          const partHeaders = part.split(/\n\s*\n/, 1)[0];
          return /^content-type:\s*text\/(?:plain|html)\b/im.test(partHeaders);
        });
        const plainPart = parts.find(function (part) { return /^content-type:\s*text\/plain\b/im.test(part.trimStart()); });
        const htmlPart = parts.find(function (part) { return /^content-type:\s*text\/html\b/im.test(part.trimStart()); });
        const chosen = plainPart || htmlPart;
        readableBody = chosen ? decodeMimeBody(chosen) : "";
      } else if (/content-type:\s*text\/html/i.test(headers)) {
        readableBody = readableHtml(body);
      } else {
        const transfer = (headers.match(/^content-transfer-encoding:\s*([^\n]+)/im) || ["", ""])[1].trim().toLowerCase();
        if (transfer === "quoted-printable") readableBody = decodeQuotedPrintable(body);
        else if (transfer === "base64") {
          try { readableBody = decodeBase64(body); } catch (_error) { readableBody = ""; }
        }
      }
      return [subject && "Subject: " + subject, readableBody].filter(Boolean).join("\n\n");
    }

    function loadTesseract() {
      if (window.Tesseract && typeof window.Tesseract.createWorker === "function") return Promise.resolve(window.Tesseract);
      if (tesseractLoadPromise) return tesseractLoadPromise;
      tesseractLoadPromise = new Promise(function (resolve, reject) {
        const script = document.createElement("script");
        script.src = "/vendor/tesseract/tesseract.min.js";
        script.async = true;
        script.onload = function () {
          if (window.Tesseract && typeof window.Tesseract.createWorker === "function") resolve(window.Tesseract);
          else reject(new Error("OCR engine did not initialize"));
        };
        script.onerror = function () { reject(new Error("OCR engine could not be loaded")); };
        document.head.appendChild(script);
      }).catch(function (error) {
        tesseractLoadPromise = null;
        throw error;
      });
      return tesseractLoadPromise;
    }

    async function readQrPayloads(file) {
      if (typeof window.BarcodeDetector !== "function" || typeof window.createImageBitmap !== "function") return [];
      let bitmap;
      try {
        const detectorInstance = new window.BarcodeDetector({ formats: ["qr_code"] });
        bitmap = await window.createImageBitmap(file);
        const codes = await detectorInstance.detect(bitmap);
        return Array.isArray(codes) ? codes.map(function (code) { return safeText(code && code.rawValue).trim(); }).filter(Boolean) : [];
      } catch (_error) {
        return [];
      } finally {
        if (bitmap && typeof bitmap.close === "function") bitmap.close();
      }
    }

    function analyzeUploadedText(text, requestId, qrPayloads) {
      if (requestId !== uploadRequestId) return;
      const content = safeText(text).trim();
      const qrText = (qrPayloads || []).map(function (payload) { return "QR code payload: " + safeText(payload).slice(0, 300); }).join("\n").slice(0, 1200);
      const textBudget = Math.max(0, maxInputLength - qrText.length - (content && qrText ? 2 : 0));
      const wasTruncated = content.length > textBudget;
      const combined = [content.slice(0, textBudget), qrText].filter(Boolean).join("\n\n");
      if (!combined) {
        setUploadStatus("No readable text was found. Try a clearer screenshot or a plain-text file.");
        return;
      }
      input.value = combined.slice(0, maxInputLength);
      settingUploadedText = true;
      input.dispatchEvent(new Event("input", { bubbles: true }));
      settingUploadedText = false;
      window.clearTimeout(debounceTimer);
      updateCharacterCount();
      setActivePreset("");
      evaluateCurrentInput();
      setUploadStatus(wasTruncated || combined.length > maxInputLength
        ? "Text was shortened to 8,000 characters and analyzed on this device."
        : "Text extracted and analyzed on this device.");
    }

    function readTextFile(file, requestId) {
      if (typeof FileReader !== "function") {
        setUploadStatus("This browser cannot read local files. Paste the message into the text box instead.");
        return;
      }
      const reader = new FileReader();
      reader.onload = function () {
        if (requestId !== uploadRequestId) return;
        const raw = typeof reader.result === "string" ? reader.result : "";
        const text = /\.eml$/i.test(file.name) ? extractEmailText(raw) : raw;
        if (!text.trim()) {
          setUploadStatus("This file does not contain readable message text.");
          return;
        }
        analyzeUploadedText(text, requestId, []);
      };
      reader.onerror = function () {
        if (requestId === uploadRequestId) setUploadStatus("The file could not be read. Try another file or paste its text.");
      };
      reader.onabort = function () {
        if (requestId === uploadRequestId) setUploadStatus("File reading was stopped.");
      };
      try { reader.readAsText(file); }
      catch (_error) { setUploadStatus("The file could not be read. Try another file or paste its text."); }
    }

    async function readImageFile(file, requestId) {
      setUploadStatus("Reading text from screenshot on this device...");
      const qrPromise = readQrPayloads(file);
      let worker;
      try {
        const tesseract = await loadTesseract();
        if (requestId !== uploadRequestId) return;
        worker = await tesseract.createWorker("eng", 1, {
          workerPath: "/vendor/tesseract/worker.min.js",
          corePath: "/vendor/tesseract/core/",
          langPath: "/vendor/tesseract/lang-data",
          logger: function (progress) {
            if (requestId !== uploadRequestId || !progress || progress.status !== "recognizing text" || !Number.isFinite(progress.progress)) return;
            const percent = Math.max(0, Math.min(100, Math.round(progress.progress * 100)));
            setUploadStatus("Reading text from screenshot on this device... " + percent + "%");
          }
        });
        activeOcrWorker = worker;
        const result = await worker.recognize(file);
        const qrPayloads = await qrPromise;
        if (requestId !== uploadRequestId) return;
        analyzeUploadedText(result && result.data && result.data.text, requestId, qrPayloads);
      } catch (_error) {
        const qrPayloads = await qrPromise;
        if (requestId !== uploadRequestId) return;
        if (qrPayloads.length) analyzeUploadedText("", requestId, qrPayloads);
        else setUploadStatus("Screenshot text reading is unavailable. Add the local OCR files using docs/LOCAL_OCR.md, or type the message instead.");
      } finally {
        if (worker) {
          if (activeOcrWorker === worker) activeOcrWorker = null;
          try { await worker.terminate(); } catch (_error) { /* A completed worker may already be closed. */ }
        }
      }
    }

    function handleFileSelection() {
      const file = fileInput.files && fileInput.files[0];
      fileInput.value = "";
      if (!file) return;
      cancelPendingUpload();
      clearAudioPreview();
      const requestId = ++uploadRequestId;
      stopMicrophone(false);
      cancelSpokenGuidance();
      window.clearTimeout(debounceTimer);
      if (file.size > maxUploadBytes) {
        setUploadStatus("This file is too large to read here. Choose a file smaller than 15 MB.");
        return;
      }
      if (/\.(txt|md|eml)$/i.test(file.name)) readTextFile(file, requestId);
      else if (/\.(png|jpe?g|webp)$/i.test(file.name)) readImageFile(file, requestId);
      else if (/\.(wav|mp3|m4a|ogg|webm|aac|flac)$/i.test(file.name) || /^audio\//i.test(file.type)) showAudioFile(file);
      else setUploadStatus("Choose a text, image, or audio file such as .txt, .png, .mp3, .wav, .m4a, .ogg, or .webm.");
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
      copyStatus.textContent = "";
      copyStatus.hidden = true;
      copyFallback.value = "";
      copyFallback.hidden = true;
      edgeExportOpen.setAttribute("aria-expanded", "false");
      edgeExportContent.hidden = true;
      edgeExportLabel.value = "";
      edgeExportPreview.textContent = "";
      edgeExportStatus.textContent = "";
      edgeExportStatus.hidden = true;
      latestAnalyzedText = "";
      copyRequestId += 1;
      if (stopBeforeAct) stopBeforeAct.hidden = true;
      copySummaryButton.hidden = true;
      resultPanel.removeAttribute("data-level");
      resultPanel.hidden = true;
    }

    /**
     * Render a detector result using textContent and created elements only.
     * @param {Object} result Detector result or safe fallback result.
     * @returns {void}
     */
    function renderResult(result) {
      latestResult = result;
      const requestedTier = safeText(result && result.tier, "Caution");
      const tier = Object.prototype.hasOwnProperty.call(TIER_PRESENTATION, requestedTier) ? requestedTier : "Caution";
      const presentation = TIER_PRESENTATION[tier];
      const showInterruption = tier === "High Risk" || tier === "Scam Likely";
      const matches = result && Array.isArray(result.matches) ? result.matches : [];
      const actions = result && Array.isArray(result.actions) ? result.actions : [];

      // Every evaluation replaces all result content before adding the new result.
      resetResultContent();
      latestAnalyzedText = input.value;
      resultPanel.dataset.level = presentation.level;
      if (stopBeforeAct) stopBeforeAct.hidden = !showInterruption;
      copySummaryButton.hidden = !showInterruption;
      resultIcon.textContent = presentation.icon;
      const translatedTier = safeText(messages.tiers[tier], tier);
      resultBadge.textContent = tier === "EMPTY" ? messages.labels.emptyBadge : translatedTier;
      verdict.textContent = tier === "EMPTY" ? messages.labels.emptyVerdict : translatedTier;
      lowRiskNote.hidden = tier !== "No known signs found";
      if (tier === "EMPTY") {
        explanation.textContent = messages.labels.summaryEmpty;
      } else if (matches.length) {
        const signalNames = matches.map(function (match) {
          return safeText(messages.categories[match && match.category], safeText(match && match.label, "Warning sign"));
        });
        explanation.textContent = format(messages.labels.summarySignals, { signals: signalNames.join(", ") });
      } else {
        explanation.textContent = messages.labels.summarySafe;
      }

      matches.forEach(function (match) {
        if (!match || typeof match !== "object") return;
        const card = document.createElement("article");
        card.className = "match-card";
        const heading = document.createElement("h5");
        heading.textContent = safeText(messages.categories[match.category], safeText(match.label, "Warning sign"));
        card.appendChild(heading);
        const detail = document.createElement("p");
        detail.textContent = messages.speechLocale === "en-IN"
          ? safeText(match.reason, safeText(match.whyItMatters, messages.labels.genericReason))
          : messages.labels.genericReason;
        card.appendChild(detail);
        if (typeof match.recommendedAction === "string" && match.recommendedAction) {
          const nextStep = document.createElement("p");
          nextStep.className = "match-next-step";
          const action = messages.speechLocale === "en-IN" ? match.recommendedAction : messages.labels.genericAction;
          nextStep.textContent = messages.labels.saferPrefix + " " + safeText(action, messages.labels.genericAction);
          card.appendChild(nextStep);
        }
        if (typeof match.matchedText === "string" && match.matchedText) {
          const phrase = document.createElement("p");
          phrase.className = "matched-phrase";
          phrase.textContent = messages.labels.matchedPrefix + " “" + match.matchedText + "”";
          card.appendChild(phrase);
        }
        matchesList.appendChild(card);
      });

      const localizedActions = Array.isArray(messages.actions[tier]) ? messages.actions[tier] : actions;
      localizedActions.forEach(function (step) {
        if (typeof step !== "string" || !step.trim()) return;
        const item = document.createElement("li");
        item.className = "action-step";
        item.textContent = step.replace(/^\s*\d+\.\s*/, "");
        actionsList.appendChild(item);
      });

      resultPanel.hidden = false;
      if (tier === "EMPTY") {
        announce(messages.labels.emptyAnnouncement);
      } else {
        announce(format(matches.length === 1 ? messages.labels.signalCountOne : messages.labels.signalCountMany, {
          tier: translatedTier,
          count: matches.length
        }));
      }
    }

    function buildSafeSummary() {
      const signals = Array.prototype.map.call(matchesList.children, function (card) {
        return card && card.children[0] ? card.children[0].textContent.trim() : "";
      }).filter(Boolean);
      const actions = Array.prototype.slice.call(actionsList.children, 0, 2).map(function (item) {
        return item && item.textContent ? item.textContent.trim() : "";
      }).filter(Boolean);
      const lines = ["CallGuard check", "Verdict: " + verdict.textContent.trim()];
      lines.push("Possible warning signs: " + (signals.length ? signals.join(", ") : "No clear warning signs found by this check."));
      if (actions.length) lines.push("Safer next steps:\n- " + actions.join("\n- "));
      lines.push("Before acting, verify the request using contact details you find independently. This quick check cannot guarantee a message is safe.");
      return lines.join("\n\n");
    }

    async function copySafeSummary() {
      if (!latestResult || resultPanel.hidden) return;
      const requestId = ++copyRequestId;
      const summary = buildSafeSummary();
      let copied = false;
      try {
        if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
          await navigator.clipboard.writeText(summary);
          copied = true;
        }
      } catch (_error) {
        // Try the selection-based fallback when clipboard permission is unavailable.
      }
      if (!copied && document.body && typeof document.execCommand === "function") {
        const temporaryInput = document.createElement("textarea");
        temporaryInput.value = summary;
        temporaryInput.setAttribute("readonly", "");
        temporaryInput.setAttribute("aria-hidden", "true");
        temporaryInput.style.position = "fixed";
        temporaryInput.style.opacity = "0";
        document.body.appendChild(temporaryInput);
        try {
          temporaryInput.select();
          copied = document.execCommand("copy");
        } catch (_error) {
          copied = false;
        }
        temporaryInput.remove();
      }
      if (requestId !== copyRequestId) return;
      copyFallback.value = copied ? "" : summary;
      copyFallback.hidden = copied;
      copyStatus.textContent = copied
        ? "Safe summary copied. Verify any request independently before acting."
        : "Copy did not work. Select the summary below and copy it.";
      copyStatus.hidden = false;
    }

    function sanitizeForExport(value) {
      let text = safeText(value).slice(0, maxInputLength);
      text = text.replace(/upi:\/\/pay\?[^\s<>"'`]{1,1200}/giu, "[REDACTED_PAYMENT_URI]");
      text = text.replace(/(?:https?:\/\/|www\.)[^\s<>"'`]{1,2048}/giu, "[REDACTED_URL]");
      text = text.replace(/\b[A-Z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Z0-9.-]{1,253}\.[A-Z]{2,63}\b/giu, "[REDACTED_EMAIL]");
      text = text.replace(/(?<![\p{L}\p{N}])\+?\d[\d\s().-]{5,}\d(?![\p{L}\p{N}])/gu, function (candidate) {
        return (candidate.match(/\d/g) || []).length >= 7 ? "[REDACTED_PHONE]" : candidate;
      });
      text = text.replace(/\b(?:aadhaar|ssn|account|acct|card|passport|license|licence|customer|policy|employee|tax|reference|ref|transaction|utr|order|tracking|member|client)\b(?:\s+(?:no\.?|number|id))?\s*[:#-]?\s*([A-Z0-9][A-Z0-9-]{3,31})/giu, function (whole, identifier) {
        return /\d/.test(identifier) ? whole.replace(identifier, "[REDACTED_ID]") : whole;
      });
      text = text.replace(/\b(?:access[_ -]?token|auth[_ -]?token|session[_ -]?id|verification[_ -]?code|otp|one[ -]?time[ -]?code|pin|cvv)\s*(?:=|:|#)\s*[A-Z0-9._~-]{3,128}/giu, "[REDACTED_TOKEN]");
      text = text.replace(/(?<![\p{L}\p{N}])\d(?:[\d -]{2,30}\d)?(?![\p{L}\p{N}])/gu, function (candidate) {
        const count = (candidate.match(/\d/g) || []).length;
        return count >= 4 && count <= 16 ? "[REDACTED_NUMBER]" : candidate;
      });
      return text;
    }

    function buildSanitizedExport() {
      if (!latestResult || latestAnalyzedText !== input.value) {
        edgeExportStatus.textContent = "Run the check again to export the current message and result together.";
        edgeExportStatus.hidden = false;
        return null;
      }
      const exportData = {
        sanitizedText: sanitizeForExport(input.value),
        channel: safeText(channelSelect.value, "auto"),
        language: safeText(languageSelect.value, i18n.defaultLocale),
        predictedTier: safeText(latestResult.tier, "Caution")
      };
      if (edgeExportLabel.value) exportData.userLabel = edgeExportLabel.value;
      return exportData;
    }

    function updateSanitizedPreview() {
      const sanitized = sanitizeForExport(input.value);
      edgeExportPreview.textContent = sanitized || "[No message text to preview]";
      edgeExportStatus.textContent = "Review this redacted preview before exporting. It stays on this device unless you choose to copy or save the JSON.";
      edgeExportStatus.hidden = false;
    }

    async function copySanitizedExport() {
      const exportData = buildSanitizedExport();
      if (!exportData) return;
      const json = JSON.stringify(exportData, null, 2);
      let copied = false;
      try {
        if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
          await navigator.clipboard.writeText(json);
          copied = true;
        }
      } catch (_error) {
        // Use the same local selection fallback as the family summary.
      }
      if (!copied && document.body && typeof document.execCommand === "function") {
        const temporaryInput = document.createElement("textarea");
        temporaryInput.value = json;
        temporaryInput.setAttribute("readonly", "");
        temporaryInput.setAttribute("aria-hidden", "true");
        temporaryInput.style.position = "fixed";
        temporaryInput.style.opacity = "0";
        document.body.appendChild(temporaryInput);
        try {
          temporaryInput.select();
          copied = document.execCommand("copy");
        } catch (_error) {
          copied = false;
        }
        temporaryInput.remove();
      }
      edgeExportStatus.textContent = copied
        ? "Sanitized JSON copied. Review the preview before sharing it."
        : "Copy was unavailable. You can download the JSON locally instead.";
      edgeExportStatus.hidden = false;
    }

    function downloadSanitizedExport() {
      const exportData = buildSanitizedExport();
      if (!exportData || typeof Blob !== "function" || !window.URL || typeof window.URL.createObjectURL !== "function") {
        edgeExportStatus.textContent = "Local download is unavailable in this browser.";
        edgeExportStatus.hidden = false;
        return;
      }
      const blob = new Blob([JSON.stringify(exportData, null, 2)], { type: "application/json;charset=utf-8" });
      const objectUrl = window.URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = objectUrl;
      link.download = "callguard-sanitized-edge-case.json";
      link.setAttribute("aria-hidden", "true");
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.setTimeout(function () { window.URL.revokeObjectURL(objectUrl); }, 0);
      edgeExportStatus.textContent = "Sanitized JSON downloaded to this device.";
      edgeExportStatus.hidden = false;
    }

    /** @returns {void} Analyzes the current bounded textarea value locally. */
    function evaluateCurrentInput() {
      cancelSpokenGuidance();
      input.value = input.value.slice(0, maxInputLength);
      updateCharacterCount();
      try {
        renderResult(detector.analyze(input.value, channelSelect.value));
      } catch (_error) {
        renderResult({
          tier: "Caution",
          label: messages.labels.fallbackVerdict,
          summary: messages.labels.statusCheckError,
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
      cancelPendingUpload();
      evaluateCurrentInput();
    }

    /** @returns {void} Cancels voice output, stops recognition, and resets UI state. */
    function clearAll() {
      window.clearTimeout(debounceTimer);
      window.clearTimeout(unlockTimer);
      cancelPendingUpload();
      clearAudioPreview();
      stopMicrophone(false);
      recognitionMessage = "";
      cancelSpokenGuidance();
      setUploadStatus("");
      input.value = "";
      updateCharacterCount();
      setActivePreset("");
      resetResultContent();
      unlockControls();
      announceVoice("");
      latestResult = null;
      announce(messages.labels.clearAnnouncement);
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
        const localizedPreset = messages.presetNames[scenario.id] || scenario.label;
        button.textContent = localizedPreset;
        button.setAttribute("aria-pressed", "false");
        button.setAttribute("aria-label", localizedPreset + ". " + safeText(scenario.description));
        presetList.appendChild(button);
        const entry = { id: scenario.id, button: button, message: scenario.message, scenarioChannel: scenario.channel || "auto" };
        presetButtons.push(entry);
        button.addEventListener("click", function () {
          cancelPendingUpload();
          stopMicrophone(false);
          if (!lockControls()) return;
          window.clearTimeout(debounceTimer);
          input.value = entry.message.slice(0, maxInputLength);
          channelSelect.value = entry.scenarioChannel;
          updateCharacterCount();
          setActivePreset(entry.id);
          input.focus();
          evaluateCurrentInput();
        });
      });
    }

    analyzeButton.addEventListener("click", analyzeFromControl);
    clearButton.addEventListener("click", clearAll);
    copySummaryButton.addEventListener("click", copySafeSummary);
    edgeExportOpen.addEventListener("click", function () {
      const opening = edgeExportContent.hidden;
      edgeExportContent.hidden = !opening;
      edgeExportOpen.setAttribute("aria-expanded", opening ? "true" : "false");
      if (opening) updateSanitizedPreview();
      else {
        edgeExportStatus.textContent = "";
        edgeExportStatus.hidden = true;
      }
    });
    edgeExportCopy.addEventListener("click", copySanitizedExport);
    edgeExportDownload.addEventListener("click", downloadSanitizedExport);
    if (regionSelect) regionSelect.addEventListener("change", renderRegionHelp);
    updateMicrophoneButton(false, false);
    speechGuidanceButton.disabled = !speechAvailable;
    speechStopButton.disabled = !speechAvailable;
    if (!speechAvailable) {
      speechGuidanceButton.setAttribute("aria-label", messages.labels.speechUnsupported);
      speechStopButton.disabled = true;
    }
    if (detector.channels && detector.channels.indexOf(channelSelect.value) === -1) channelSelect.value = "auto";
    applyStaticTranslations();

    microphoneButton.addEventListener("click", function () {
      if (recognitionState === "starting" || recognitionState === "listening") stopMicrophone(true);
      else if (recognitionState === "idle") startMicrophone();
    });
    speechGuidanceButton.addEventListener("click", function () {
      if (!speechAvailable) return;
      spokenGuidanceEnabled = !spokenGuidanceEnabled;
      speechGuidanceButton.setAttribute("aria-pressed", spokenGuidanceEnabled ? "true" : "false");
      speechGuidanceButton.textContent = spokenGuidanceEnabled ? messages.labels.speechOn : messages.labels.speechOff;
      speechGuidanceButton.setAttribute("aria-label", spokenGuidanceEnabled ? messages.labels.speechOn : messages.labels.speechOff);
      if (spokenGuidanceEnabled) speakCurrentResult();
      else cancelSpokenGuidance();
    });
    speechStopButton.addEventListener("click", function () {
      cancelSpokenGuidance();
      if (spokenGuidanceEnabled) announceVoice(messages.labels.speechStopped);
    });
    languageSelect.addEventListener("change", function () {
      const wasListening = recognitionState === "starting" || recognitionState === "listening";
      stopMicrophone(false);
      cancelSpokenGuidance();
      messages = i18n.get(languageSelect.value);
      languageSelect.value = messages.speechLocale;
      applyStaticTranslations();
      if (latestResult && !resultPanel.hidden && spokenGuidanceEnabled) speakCurrentResult();
      else if (!latestResult && !Recognition) announceVoice(messages.labels.micUnsupported);
      if (wasListening && recognitionState === "idle") announceVoice(messages.labels.micStopped);
    });
    channelSelect.addEventListener("change", function () {
      cancelPendingUpload();
      stopMicrophone(false);
      if (input.value.trim()) evaluateCurrentInput();
    });
    input.addEventListener("input", function () {
      if (!settingUploadedText) cancelPendingUpload();
      queueAnalysis();
    });
    fileInput.addEventListener("change", handleFileSelection);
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
    if (!Recognition) unavailableFeatures.push(messages.labels.micUnsupported);
    if (!speechAvailable) unavailableFeatures.push(messages.labels.speechUnsupported);
    if (unavailableFeatures.length) announceVoice(unavailableFeatures.join(" "));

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
