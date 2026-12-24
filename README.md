# CallGuard AI

**A local-first scam-awareness checker for messages, links, and call transcripts.**

[Live demo](https://callguard-roan.vercel.app/) · [GitHub repository](https://github.com/SumedhPatil1507/callguard-ai)

45–60 second silent demo: recording in progress.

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
- Optional screenshot OCR uses locally hosted Tesseract.js assets on the app origin. Images are processed in the browser and are not uploaded by CallGuard. QR decoding uses `BarcodeDetector` when available. See [local OCR setup](docs/LOCAL_OCR.md).

## Evaluation

CallGuard keeps the development regression examples separate from the holdout evaluation:

- `eval/dataset.json` has **123 tuning/regression examples** (93 scam, 30 benign). These examples informed rule development and are useful for catching regressions; they are not an independent performance estimate. Its current result is 100% precision, 100% recall, 0% FNR, and 0% FPR at score ≥ 21.
- `eval/blind-dataset.json` has **80 new synthetic holdout examples** (40 scam, 40 benign), written after the current rules were frozen and not used to author them. Scenarios reflect public reports of authority impersonation, payroll and invoice diversion, account phishing, remote-access lures, and related hard benign cases. They are illustrative, not a random sample of incoming messages.

Latest holdout run: **18 TP, 7 FP, 22 FN, 33 TN**. At score ≥ 21, precision is **72.0%**, recall **45.0%**, FNR **55.0%**, and FPR **17.5%**. In this local run, latency was p50 **0.35 ms**, p95 **5.41 ms**, and p99 **15.73 ms**; timing varies by machine and load.

| Holdout category | Samples (scam / benign) | TP / FP / FN / TN | Precision | Recall | FNR | FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Account and identity | 10 (5 / 5) | 2 / 2 / 3 / 3 | 50.0% | 40.0% | 60.0% | 40.0% |
| Authority and public service | 10 (5 / 5) | 3 / 0 / 2 / 5 | 100.0% | 60.0% | 40.0% | 0.0% |
| Business payment changes | 10 (5 / 5) | 2 / 2 / 3 / 3 | 50.0% | 40.0% | 60.0% | 40.0% |
| Delivery and service | 10 (5 / 5) | 2 / 0 / 3 / 5 | 100.0% | 40.0% | 60.0% | 0.0% |
| Links and sender domains | 10 (5 / 5) | 2 / 2 / 3 / 3 | 50.0% | 40.0% | 60.0% | 40.0% |
| Personal safety and blackmail | 10 (5 / 5) | 2 / 0 / 3 / 5 | 100.0% | 40.0% | 60.0% | 0.0% |
| Tech support and remote access | 10 (5 / 5) | 1 / 1 / 4 / 4 | 50.0% | 20.0% | 80.0% | 20.0% |
| Voice and multilingual | 10 (5 / 5) | 4 / 0 / 1 / 5 | 100.0% | 80.0% | 20.0% | 0.0% |

The holdout currently **fails** the 10% FPR/FNR quality gate. That result is published as observed and has not been used to tune the detector. Pattern references include [India's I4C digital-arrest advisory](https://cybercrime.gov.in/pdf/Advisories/ADVISORYTAU-ADV-003DigitalArrest06.03.2025.pdf), [IC3 business email compromise guidance](https://www.ic3.gov/CrimeInfo/BEC), and the [FTC tech-support scam guide](https://consumer.ftc.gov/articles/how-spot-avoid-and-report-tech-support-scams).

Run either set from the repository root:

```powershell
node eval/evaluate.js
node eval/evaluate.js --dataset eval/blind-dataset.json
```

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

Open `http://localhost:8000`, or use the Vercel HTTPS demo. In a supported browser, choose **Install app** (or **Add to Home Screen** on mobile). Core text analysis and the cached app shell are available offline. Screenshot OCR is optional and uses same-origin files; see [local OCR setup](docs/LOCAL_OCR.md). When app-shell files change, bump the semantic cache name in `sw.js`.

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
