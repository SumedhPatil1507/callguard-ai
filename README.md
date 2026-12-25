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

Both runs below use a positive threshold of **score ≥ 21** and gate on **FPR ≤ 10.0%** and **FNR ≤ 10.0%**. Values are the latest observed local runs. Latency varies with machine and load.

`eval/dataset.json` contains **123 tuning/regression examples**, with 93 scams and 30 benign messages. The cases informed rule development, so these results measure regression performance rather than independent generalization.

| Tuning category | N | Scam | Benign | TP | FP | FN | TN | Precision | Recall | FNR | FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| bank_kyc | 12 | 12 | 0 | 12 | 0 | 0 | 0 | 100.0% | 100.0% | 0.0% | — |
| courier_customs | 12 | 12 | 0 | 12 | 0 | 0 | 0 | 100.0% | 100.0% | 0.0% | — |
| deceptive_links_domains | 12 | 12 | 0 | 12 | 0 | 0 | 0 | 100.0% | 100.0% | 0.0% | — |
| digital_arrest_authority | 12 | 12 | 0 | 12 | 0 | 0 | 0 | 100.0% | 100.0% | 0.0% | — |
| genuine_otp_alerts | 7 | 0 | 7 | 0 | 0 | 0 | 7 | — | — | — | 0.0% |
| hinglish_multilingual | 11 | 11 | 0 | 11 | 0 | 0 | 0 | 100.0% | 100.0% | 0.0% | — |
| normal_delivery_work_messages | 8 | 0 | 8 | 0 | 0 | 0 | 8 | — | — | — | 0.0% |
| scam_awareness_warnings | 8 | 0 | 8 | 0 | 0 | 0 | 8 | — | — | — | 0.0% |
| sextortion_blackmail | 11 | 11 | 0 | 11 | 0 | 0 | 0 | 100.0% | 100.0% | 0.0% | — |
| upi_screen_share_apk | 12 | 12 | 0 | 12 | 0 | 0 | 0 | 100.0% | 100.0% | 0.0% | — |
| urgent_family_texts | 7 | 0 | 7 | 0 | 0 | 0 | 7 | — | — | — | 0.0% |
| voice_transcripts | 11 | 11 | 0 | 11 | 0 | 0 | 0 | 100.0% | 100.0% | 0.0% | — |

Overall tuning result is **TP 93, FP 0, FN 0, TN 30**, with **100.0% precision, 100.0% recall, 0.0% FNR, and 0.0% FPR**. The 10.0% FPR/FNR gate **passes**. Latency was p50 **0.3911 ms**, p95 **2.7170 ms**, and p99 **7.3435 ms**.

`eval/blind-dataset.json` contains **80 examples**, with 40 scams and 40 benign messages. The file has not been edited. Earlier error analysis from this set informed detector refinements, so these current results are a regression check on the unchanged holdout file, not an independent estimate for a detector that never saw its labels.

| Holdout category | N | Scam | Benign | TP | FP | FN | TN | Precision | Recall | FNR | FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| account_and_identity | 10 | 5 | 5 | 5 | 0 | 0 | 5 | 100.0% | 100.0% | 0.0% | 0.0% |
| authority_and_public_service | 10 | 5 | 5 | 5 | 0 | 0 | 5 | 100.0% | 100.0% | 0.0% | 0.0% |
| business_payment_change | 10 | 5 | 5 | 5 | 0 | 0 | 5 | 100.0% | 100.0% | 0.0% | 0.0% |
| delivery_and_service | 10 | 5 | 5 | 5 | 0 | 0 | 5 | 100.0% | 100.0% | 0.0% | 0.0% |
| links_and_sender_domains | 10 | 5 | 5 | 5 | 0 | 0 | 5 | 100.0% | 100.0% | 0.0% | 0.0% |
| personal_safety_and_blackmail | 10 | 5 | 5 | 5 | 0 | 0 | 5 | 100.0% | 100.0% | 0.0% | 0.0% |
| tech_support_and_remote_access | 10 | 5 | 5 | 5 | 0 | 0 | 5 | 100.0% | 100.0% | 0.0% | 0.0% |
| voice_and_multilingual | 10 | 5 | 5 | 5 | 0 | 0 | 5 | 100.0% | 100.0% | 0.0% | 0.0% |

Overall holdout result is **TP 40, FP 0, FN 0, TN 40**, with **100.0% precision, 100.0% recall, 0.0% FNR, and 0.0% FPR**. The 10.0% FPR/FNR gate **passes**. Latency was p50 **0.2317 ms**, p95 **2.2942 ms**, and p99 **8.5405 ms**. These results are specific to this small dataset and do not establish production error rates. Pattern references include [India's I4C digital-arrest advisory](https://cybercrime.gov.in/pdf/Advisories/ADVISORYTAU-ADV-003DigitalArrest06.03.2025.pdf), [IC3 business email compromise guidance](https://www.ic3.gov/CrimeInfo/BEC), and the [FTC tech-support scam guide](https://consumer.ftc.gov/articles/how-spot-avoid-and-report-tech-support-scams).

Run both sets from the repository root:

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
node eval/evaluate.js --dataset eval/blind-dataset.json
```

Five-minute user check:

- Paste one scam forward and confirm a clear warning appears.
- Paste one genuine OTP or bank alert and confirm it stays low risk.
- Select a screenshot and check whether local OCR reads its text.
- Use **Copy safe summary for family** on a high-risk result.

The GitHub Actions workflow runs these checks on pushes and pull requests.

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
