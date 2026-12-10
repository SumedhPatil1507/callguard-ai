# CallGuard AI

CallGuard is a local-first checker for high-pressure social engineering in messages and call transcripts. It looks for hooks such as false authority, manufactured urgency, secrecy, requests for money or verification codes, and pressure to open links or install remote-access apps. It gives a calm verdict, explains the signals it found, and suggests safer next steps.

This is an awareness aid, not a guarantee: a heuristic can miss a scam or flag legitimate language. Verify unexpected requests independently.

## Engineering case study

The core problem is helping someone pause when a caller or message is pushing them to act quickly, keep a secret, share a code, or move money. The checker must remain useful during a network outage and must not send message contents to a CallGuard service.

The app uses plain HTML, CSS, and browser JavaScript with no runtime packages or remote assets. `js/detector.js` is a deterministic rule engine with bounded input, weighted signals, protective-context suppression, and human-readable explanations. `js/scenarios.js` provides immutable examples. `js/ui.js` handles safe text rendering, keyboard controls, and optional browser speech APIs. `sw.js` keeps an allowlisted same-origin app shell available offline.

| Choice | Benefit | Trade-off |
| --- | --- | --- |
| Explainable weighted rules | Fast, deterministic, testable, and easy to review | Heuristics cannot understand every context and need careful tuning to avoid false positives |
| No model or service dependency | Message analysis works locally and offline | Less semantic coverage than a large language model |
| Native browser speech APIs | Voice input and spoken results without app-side audio services | Speech recognition support, language quality, network use, and permissions vary by browser and device |
| Same-origin static assets | Small deployment surface and simple offline caching | Deployments must update the service-worker cache version when the shell changes |

## Privacy boundary

Typed or pasted text is analyzed in this browser. The detector and scenario modules make no network requests and use no analytics, trackers, storage, or credentials. The service worker requests only the app's allowlisted same-origin files when refreshing its cache. Do not enter passwords, one-time codes, payment details, or other secrets.

Microphone transcription is performed by the browser's `SpeechRecognition` or `webkitSpeechRecognition` implementation. A browser may send audio to its own speech provider; CallGuard cannot guarantee that microphone audio stays on the device. Spoken guidance uses the device's `speechSynthesis` API. Both features are optional and can be unavailable.

## Run locally

Requirements: Node.js 18 or newer for the built-in test runner, and Python 3 if using the HTTP server command below. There are no npm dependencies to install.

From the repository root:

```sh
node --version
python -m http.server 8000
```

Open <http://localhost:8000>. Stop the server with `Ctrl+C`. `localhost` is a secure context for browser microphone permissions; remote deployments need HTTPS.

Run syntax checks and tests:

```sh
npm run check
npm test
```

Or run both in sequence:

```sh
npm run verify
```

In Windows PowerShell, if script execution policy blocks `npm.ps1`, use the command shim instead: `npm.cmd run check`, `npm.cmd test`, or `npm.cmd run verify`.

The tests use Node's built-in `node:test`, `assert`, `vm`, and `perf_hooks` modules. They cover high-risk and caution cases, benign urgency, obfuscation and typos, transcript phrasing, input boundaries, UI voice lifecycle behavior, and analysis throughput. Browser microphone permission prompts and actual speech output still need manual checks in a supported HTTPS browser.

## Live project

- Demo: <https://callguard-roan.vercel.app/>
- Source: <https://github.com/SumedhPatil1507/callguard-ai>
