# CallGuard AI browser extension

This Manifest V3 extension adds a toolbar side panel and a **Check with CallGuard AI** context-menu action for selected text. It has no host permissions or network requests. Detection calls the same `js/detector.js`, `js/link-inspector.js`, and `js/scenarios.js` maintained by the main app; do not edit the generated copies under `extension/js/`.

## Prepare and load

From the repository root, regenerate the package-local shared assets after changing the canonical detector, link inspector, scenarios, or stylesheet:

```sh
node extension/prepare.js
```

Then open `chrome://extensions` in Chrome or `edge://extensions` in Edge, enable **Developer mode**, choose **Load unpacked**, and select the `extension/` directory. Select text on a page and choose **Check with CallGuard AI**, or click the extension toolbar button to open the panel.

Selected text is capped at 8,000 characters and handed to the panel through `chrome.storage.session`, which holds the handoff in memory for the current browser session. The panel removes the consumed handoff and runs the detector locally. Pasted text and optional browser speech recognition stay in the panel; speech recognition availability and audio handling depend on the browser.
