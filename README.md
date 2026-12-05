# CallGuard AI

CallGuard AI is **Fraud Shield - Stage 02: The Hook**, a zero-build scam-message checker built solo for PromptWars x Quad Bengaluru. It helps people pause when a message or call uses urgency, authority claims, secrecy, payment requests, verification codes, or remote-access tools.

## What it does

Paste a suspicious message or call transcript to receive a deterministic screening result, plain-English reasons, and calm next steps. The starter detector is an informational aid. It can miss scams or flag legitimate messages, so users should verify unexpected requests independently.

The example presets cover a fake digital arrest, a bank KYC and remote-access demand, a cloned-relative emergency, a routine courier window, and an empty-input prompt.

## Architecture and reliability

- `index.html`, `css/style.css`, and `js/` make up a semantic HTML, CSS, and vanilla JavaScript app. There is no build step, package install, framework, or third-party runtime dependency.
- `js/detector.js` is a pure local module with browser and CommonJS exports. It reads no DOM, makes no network requests, caps analysis at 8,000 characters, and applies deterministic weighted rules.
- `js/scenarios.js` contains local, immutable example messages. `js/ui.js` renders dynamic strings with `textContent`, replaces result nodes on every evaluation, and provides keyboard and screen-reader support.
- `sw.js` caches the app shell after the first successful load on HTTPS or localhost. The detector continues to run locally when offline; no API or remote service is a single point of failure.
- `vercel.json` configures clean static URLs, revalidation caching, and security headers. The content security policy limits scripts and styles to the site itself, disallows framing, and blocks inline script execution.

The app loads no remote fonts, icon libraries, images, or scripts. Typography uses the system font stack and status symbols are text characters.

## Security headers

Vercel applies these headers to all routes:

- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: strict-origin-when-cross-origin`
- `Permissions-Policy: camera=(), microphone=(), geolocation=()`
- `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; base-uri 'self'; form-action 'self'; frame-ancestors 'none'`
- `Cache-Control: public, max-age=0, must-revalidate`

## Verification and performance

Run the dependency-free detector and preset checks with Node.js 18 or later:

```sh
node tests/run-tests.js
```

The runner checks high-risk scam presets, benign urgency, obfuscation, unexpected values, injection-like text, truncation, and repeated-call performance. The current verification run passed 58 assertions. It processed a 100,000-character adversarial input in **5.36 ms** and completed **10,000 consecutive analyses in 234.90 ms**. These are local measurements; runtime and device speed can change the result.

The existing regression tests for detector, scenario, and UI behavior are under `tests/`. They use Node's built-in test and assertion modules.

## Run locally

Serve the project directory from a local static server. For example, with Python installed:

```sh
python -m http.server 8000
```

Open `http://localhost:8000` in a browser. The service worker is available on localhost; opening `index.html` directly with a `file:` URL still allows local analysis but does not install offline caching.

Run the focused verification suite from the project directory:

```sh
node tests/run-tests.js
```

Run the separate DOM and detector regression tests with Node's test runner:

```sh
node --test tests/detector.test.js tests/scenarios.test.js tests/ui.test.js
```

## Deploy to Vercel

Import `SumedhPatil1507/callguard-ai` in Vercel and use the **Other** framework preset. Set the project root to the repository root, leave the build command empty, and set the output directory to `.`. Deploy the static files directly; there is no build output to generate.

After deployment, open the production URL and confirm that the checker and presets work, the security headers are present, and the service worker finishes caching the app shell. Then reload once with the browser offline to verify the cached page and local detector still work.

## Final submission checklist

- [ ] Confirm `git rev-parse --show-toplevel` points to `callguard-ai`, then push `main` and confirm GitHub shows the latest commit.
- [ ] Deploy on Vercel; verify the production URL, security headers, presets, and offline reload.
- [ ] Prepare and publish the LinkedIn project post with a working demo link.
- [ ] Complete the Hack2Skill submission and confirm it is received before **2:00 PM IST**.
