# CallGuard AI (`callguard-ai`)

## Project Overview

`callguard-ai` is a browser-based scam awareness tool. It checks suspicious messages and call transcripts for the pressure tactics scammers use to rush or isolate people before they can verify a request. Its focus is **The Hook**: urgent deadlines, secrecy demands, authority and digital-arrest or bank-KYC impersonation, and pressure to send money, share an OTP, or install remote-access software.

Paste a suspicious message or call transcript to get a risk rating, an explanation of the warning signs, and calm, numbered next steps. Analysis runs locally in the browser. The result is a screening aid: it cannot prove a message is safe or identify every scam.

## Features

- Detects weighted authority, urgency, payment or credential, and secrecy signals.
- Normalizes common obfuscation and typos, while limiting analysis to 8,000 characters.
- Reduces false alarms for benign urgency and suppresses warning phrases used as protective advice or clearly framed scam examples.
- Includes examples for digital-arrest, bank KYC, cloned-relative emergencies, benign courier updates, and empty input.
- Renders pasted content as text, with accessible risk badges, plain-English explanations, keyboard shortcuts, and practical safety steps.
- Works offline after the app shell has been cached by the service worker.

## Live Demo & Repository

- Live demo: [https://callguard-roan.vercel.app/](https://callguard-roan.vercel.app/)
- Public GitHub repository: [SumedhPatil1507/callguard-ai](https://github.com/SumedhPatil1507/callguard-ai)

## Who It Is Built For & UX Design

The interface is calm, high contrast, and written in plain English for people who may be scared, rushed, or less familiar with technology: elderly parents, first-time smartphone users, students, and job seekers. Keyboard shortcuts are **Ctrl/Cmd + Enter** to analyze and **Esc** to clear. Text labels and badges identify each risk tier without relying on color. Results include plain-English **Why this was flagged** explanations and numbered **What to do right now** guidance.

## Architecture, Reliability & Security

- Zero-build static HTML, CSS, and vanilla JavaScript. There are no external runtime dependencies, fonts, icons, or network calls in message analysis.
- The detector applies deterministic weighted rules for scam hooks, normalizes common obfuscation and typos, suppresses matches in protective advice and clearly framed scam examples, and analyzes at most 8,000 characters.
- The UI inserts dynamic content with `textContent`, helping prevent pasted text from being interpreted as HTML or script.
- A service worker caches the app shell after a successful first load on HTTPS or localhost. Analysis then runs in the browser and does not depend on a remote service.
- `vercel.json` configures static serving and security headers, including a restrictive Content Security Policy, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Permissions-Policy`.

## Test Scenarios & Local Verification

Built-in examples cover a digital-arrest scam, a bank KYC scam, a cloned-relative emergency, a benign courier delivery reminder, and empty input. Detector checks also exercise benign urgency, obfuscated text, protective advice, unexpected input, and bounded processing.

With Node.js installed, run these commands from the repository root:

```sh
node --check js/detector.js js/ui.js js/scenarios.js
node tests/detector.test.js
```

To run the full built-in verification suite, including presets and UI regression checks:

```sh
node tests/run-tests.js
```

For a local browser preview, serve the repository root with a static server, such as `python -m http.server 8000`, then open <http://localhost:8000>.

## Disclaimer

`callguard-ai` supports scam awareness and rapid verification. It does not replace official law enforcement, cybercrime portals, or bank security teams. Verify unexpected requests using contact details obtained independently from a trusted source.
