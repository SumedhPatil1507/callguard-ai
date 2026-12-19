# CallGuard AI

**A local-first scam-awareness checker for messages, links, and call transcripts.**

[Live demo](https://callguard-roan.vercel.app/) · [GitHub repository](https://github.com/SumedhPatil1507/callguard-ai)

<details>
<summary>45–60 second silent demo (coming soon)</summary>

Placeholder slot: add the GIF or clip at [`docs/demo.gif`](docs/demo.gif).
</details>

CallGuard explains common pressure tactics, suspicious sender/link signals, and safer next steps. It is an awareness aid, not proof that a message is safe or a substitute for independent verification.

## Architecture & Trade-Offs

The web app and Manifest V3 extension share a bounded, deterministic core: [`js/detector.js`](js/detector.js) scores behavioral hooks and [`js/link-inspector.js`](js/link-inspector.js) inspects URLs, sender domains, and UPI payloads. Both are dependency-free at runtime and bundled locally.

| Choice | Engineering trade-off |
| --- | --- |
| Local rules instead of a remote LLM API | Typical checks are sub-millisecond in the current benchmark, with no per-message server or inference cost. The core works offline, produces inspectable reasons, and keeps typed, pasted, and selected message text on-device. Rule coverage is narrower than a model's open-ended language understanding. |
| Static client-side link inspection | Detects structural warning signs such as punycode, raw IPs, deceptive subdomains, shorteners, and sender/display-name mismatches without contacting a reputation service. It does not resolve live DNS, check domain reputation, verify DKIM, or prove who sent an email. |
| Browser capabilities for speech and OCR | Keeps the main text-checking path small and local. Optional speech recognition and first-use OCR have browser/network boundaries described below. |

### Platform boundaries and privacy

- A browser page, PWA, or extension cannot intercept live cellular calls. CallGuard can analyze text the user provides, such as a transcript, or use optional microphone transcription while open; mobile operating systems restrict background cellular-call capture.
- Browser `SpeechRecognition` support varies and microphone access requires a secure context (HTTPS, or localhost) and user permission. A browser's speech provider may process audio outside the device; CallGuard does not control that service.
- Message analysis and link inspection make no network request. The static link inspector does not perform DNS, DKIM, or reputation lookups. Selected text in the extension is handed to the side panel through temporary Chrome session storage and then removed.
- Optional screenshot OCR uses Tesseract.js and may download its engine and language data on first use. Images are processed in the browser and are not uploaded by CallGuard. QR decoding uses `BarcodeDetector` when available.

## Evaluation

Latest run of `node eval/evaluate.js`: **123 labeled examples** (93 scam, 30 benign), threshold score ≥ 21.

| Precision | Recall | FNR | FPR | p50 latency | p95 latency | p99 latency |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 100% | 100% | 0% | 0% | 0.1050 ms | 0.9937 ms | 4.1290 ms |

The dataset covers digital-arrest/authority, bank/KYC, courier/customs, UPI/screen-share/APK, sextortion, deceptive links, voice transcripts, Hinglish/multilingual scams, and hard benign messages. These figures describe the checked-in dataset, not expected performance on every real-world message.

Run local verification from the repository root:

```powershell
npm.cmd run check
node tests/detector.test.js
node --test tests/production.test.js
node --test tests/sw.test.js
node eval/evaluate.js
node eval/calibrate-weights.js
```

The GitHub Actions workflow also syntax-checks JavaScript files and runs the detector, production, service-worker, and evaluation checks on pushes and pull requests.

## Run and install the PWA

Requirements: Node.js 18+ for checks; Python 3 for a local static server. No `npm install` is needed.

```powershell
python -m http.server 8000
```

Open `http://localhost:8000`, or use the Vercel HTTPS demo. In a supported browser, choose **Install app** (or **Add to Home Screen** on mobile). Core text analysis and the cached app shell are available offline. External reporting portals and first-use OCR downloads need a connection. When app-shell files change, bump the semantic cache name in `sw.js`.

## Load the Chrome/Edge extension

Prepare the self-contained extension copy from the repository root:

```powershell
node extension/prepare.js
```

In Chrome, open `chrome://extensions`; in Edge, open `edge://extensions`. Enable **Developer mode**, choose **Load unpacked**, and select the `extension/` folder. Select text on a page and choose **Check with CallGuard AI**, or open the side panel from the toolbar. Edit canonical shared files under root `js/` and `css/`, then rerun `node extension/prepare.js` to refresh generated extension copies.

For store-review notes and permission justifications, see [`extension/STORE_LISTING.md`](extension/STORE_LISTING.md).

## Publish

Push a reviewed commit to the configured production branch to trigger Vercel when Git integration is enabled:

```powershell
git add -A
git diff --cached
git commit -m "Describe the changes"
git push origin main
```

Confirm the matching commit has a successful deployment in the Vercel project dashboard. If deploying manually from a linked project, use `npx vercel deploy --prod`.
