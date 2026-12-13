# CallGuard AI

CallGuard is a local-first scam-awareness checker for pressured messages and call transcripts. It looks for explainable signals such as impersonated authority, manufactured urgency, secrecy, requests for codes or payments, suspicious links, remote-access instructions, and channel-specific lures. Results include a calm verdict, the signals found, and practical verification steps.

CallGuard is an awareness aid, not proof that a message is safe. Its deterministic heuristics can miss scams or flag legitimate wording; verify unexpected requests independently.

## Architecture

| File or area | Responsibility |
| --- | --- |
| `index.html`, `css/style.css` | Accessible, responsive checker and PWA entry page |
| `js/detector.js` | Pure, deterministic, bounded rule engine; channel-aware results and explanations |
| `js/scenarios.js` | Reusable example messages and transcripts |
| `js/i18n.js` | UI labels, verdict/action text, and browser speech locales |
| `js/ui.js` | Text/file input, microphone and spoken guidance lifecycle, local OCR/QR handoff, results, and PWA registration |
| `manifest.json`, `icons/`, `sw.js` | Install metadata, opaque maskable icons, and allowlisted offline app-shell caching |
| `extension/` | Manifest V3 Chrome/Edge side panel; detector and examples are generated from the canonical root modules |
| `tests/` | Built-in Node checks for detection, UI behavior, scenarios, and service-worker caching |

The core checker has no runtime package dependencies or server-side analysis. Weighted rules favor explainability and predictable offline behavior over the broader context understanding of a large machine-learning model. This makes the project easy to audit and extend, but rule coverage is not exhaustive.

For technical reviewers, the project demonstrates a pure detector shared by separate web and extension interfaces, bounded inputs, accessible UI state, offline caching, and deterministic regression tests. For freelance clients, the same approach fits privacy-sensitive checkers and guided workflows that benefit from low hosting cost and offline-capable core features. It is not a certified fraud-detection service or a replacement for a client's security review.

## Privacy and browser boundaries

- Typed, pasted, selected, and text-file content is analyzed locally in the browser. The detector and scenarios make no network requests; the app has no analytics or trackers and requires no API key.
- `.txt`, `.eml`, and `.md` files are read in-page and capped at 8,000 characters. Screenshot text is processed on-device with Tesseract.js v7, loaded only after an image is selected. The image is not uploaded by CallGuard. On first OCR use, the browser may download the OCR engine, worker, and language data from their configured hosts; OCR may therefore need a connection even though core text analysis works offline.
- QR extraction uses the browser's `BarcodeDetector` when available. QR payloads are appended to the local analysis text.
- Microphone transcription relies on browser `SpeechRecognition` / `webkitSpeechRecognition`. Browser support varies, microphone permission is required, and the browser's speech provider may process audio outside the device. Spoken guidance uses the native `speechSynthesis` API. Both features are optional.
- The extension passes selected text through `chrome.storage.session` for the side-panel handoff, then removes the consumed value. It requests no host permissions and sends no selected text to a CallGuard server.

## Run the web app locally

Requirements: Node.js 18 or newer for the test commands, and Python 3 for the sample static server. No `npm install` is required.

From the repository root:

```sh
python -m http.server 8000
```

Open <http://localhost:8000>. Stop the server with `Ctrl+C`. `localhost` is treated as a secure context by browsers for speech and PWA features. A deployed site must use HTTPS for microphone access and install prompts. Speech API availability and speech-service privacy vary by browser, operating system, and language.

## Install the PWA

Serve the site over HTTPS (or localhost) in a supported browser, then use that browser's **Install app** or **Add to Home Screen** command. The manifest and square maskable icons are included in the service-worker app shell. Core analysis and the cached help guidance remain available offline; external reporting portals and first-use OCR downloads need a connection.

## Load the Chrome/Edge extension

Prepare the package from the repository root:

```sh
node extension/prepare.js
```

In Chrome, open `chrome://extensions`; in Edge, open `edge://extensions`. Enable **Developer mode**, choose **Load unpacked**, and select the `extension/` folder. Select text on a page and choose **Check with CallGuard AI**, or click the toolbar button to open the side panel. The generated `extension/js/` files are package copies of the canonical root modules; edit `js/detector.js` and `js/scenarios.js`, then rerun the preparation command instead of editing generated copies.

## Syntax checks and tests

The detector test uses only Node's built-in `assert` and `perf_hooks` modules plus the local detector module. Run the requested detector suite:

```sh
node tests/detector.test.js
```

Check syntax for all web, test, service-worker, and extension JavaScript:

```sh
npm run check
```

Run the full built-in test suite or both checks together:

```sh
npm test
npm run verify
```

On Windows PowerShell, if `npm.ps1` is blocked by execution policy, use `npm.cmd run check`, `npm.cmd test`, or `npm.cmd run verify`.

## Project links

- Live demo: <https://callguard-roan.vercel.app/>
- Source repository: <https://github.com/SumedhPatil1507/callguard-ai>
