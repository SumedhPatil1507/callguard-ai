# CallGuard AI

CallGuard is a browser-based scam-awareness checker focused on **The Hook**: pressure tactics such as false authority, urgent deadlines, secrecy, requests for money or verification codes, and remote-access instructions. The goal is to pick one problem, go deep, and give people who may feel rushed a clear next step.

CallGuard is an informational screening aid. It can miss scams or flag legitimate messages; a result does not prove that a message is safe.

## Use the checker

The streamlined page keeps the main workflow together:

1. Type or paste a suspicious message or call transcript, or select a one-click example.
2. Optionally start the microphone to append finalized speech transcripts to the message field. You can edit the transcript before analyzing it.
3. Select **Analyze message** or use **Ctrl/Cmd + Enter**. Press **Esc** or select **Clear** to reset the page.
4. Review the verdict, **Why this was flagged**, and the numbered **What to do right now** steps.
5. Optionally turn on spoken guidance to hear the verdict, summary, and first two actions. **Stop / Mute** cancels current playback.

## Browser and device support

- Microphone transcription uses `SpeechRecognition` or `webkitSpeechRecognition`. Browser support varies, and some browsers do not provide speech recognition.
- Microphone access normally requires a secure context, such as HTTPS or `localhost`, and the user must grant permission. Mobile browser support, permission prompts, and recognition quality vary by browser and device.
- The browser's speech-recognition service may send audio to the browser vendor or its speech provider. CallGuard does not control that service or guarantee that audio stays on the device. Check the browser's privacy information before using the microphone.
- Spoken guidance uses the browser's `speechSynthesis` and `SpeechSynthesisUtterance` APIs. Availability, installed English voices, and playback behavior vary by device. If unavailable, the written result remains usable.
- The text detector itself works offline. Microphone recognition may require an internet connection and may not work offline; speech playback depends on available browser voices.

## Privacy and security

- Message text is analyzed by deterministic JavaScript rules in the browser. The detector makes no network requests and sends no message text to a CallGuard server.
- The core page has no analytics, advertising pixels, external scripts, or third-party runtime resources. The service worker only fetches allowlisted same-origin app files when they are not cached.
- The repository contains no API keys or secrets, and the client code does not require credentials.
- Microphone audio follows the browser's speech-recognition implementation, which can use a remote provider as described above. Use typed or pasted text if you do not want to use that service.
- Dynamic results are rendered as text, not interpreted as HTML. Do not enter passwords, one-time codes, payment details, or other secrets into the checker.

## Detection and offline mode

The detector checks authority impersonation, coercive urgency, credential and payment requests, remote-access and link pressure, and secrecy or isolation. It includes courier, executive-transfer, relative-emergency, and voice-transcript examples with common speech-to-text errors. It normalizes common obfuscation and typos, limits analysis to 8,000 characters, and suppresses some matches in protective advice, educational examples, and routine delivery or appointment timing.

`js/detector.js` exports a documented `analyze(input)` function. Its result includes `score`, `tier`, `label`, `summary`, `matches`, numbered `actions`, and `meta`. Each match identifies its category and tactic, the matched wording, confidence and score contribution, a plain-English reason, and a recommended verification step. The analyzer is deterministic and has no DOM, storage, or network dependencies. `js/scenarios.js` exports a frozen array of documented example records; `js/ui.js` renders them and results with text nodes and `textContent`.

The app uses static HTML, CSS, and JavaScript with no external runtime libraries, fonts, or API services. On HTTPS or `localhost`, the service worker caches `/`, `index.html`, the stylesheet, and the local JavaScript files after the first successful load. The text detector can then run without a network connection. Browser speech recognition may still need a network connection.

## Run locally and verify

Serve the repository root on `localhost`, for example:

```sh
python -m http.server 8000
```

Then open <http://localhost:8000>. Use Node.js from the repository root to check syntax and run detector tests:

```sh
node --check js/detector.js js/ui.js js/scenarios.js sw.js tests/detector.test.js
node tests/detector.test.js
```

The tests use Node.js built-in modules and have no third-party dependencies. To run the complete detector, preset, and UI regression suite:

```sh
node --test tests/*.test.js
node tests/run-tests.js
```

## Project links

- Live demo: [callguard-roan.vercel.app](https://callguard-roan.vercel.app/)
- Repository: [SumedhPatil1507/callguard-ai](https://github.com/SumedhPatil1507/callguard-ai)
