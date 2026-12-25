# Optional local OCR assets

Screenshot OCR is lazy-loaded after a user selects an image. It is configured to use only same-origin files under `/vendor/tesseract/`; the app does not load Tesseract code or trained data from a CDN. The vendored runtime and language data are not present in this checkout, so OCR stays unavailable until these local assets are provisioned. Text analysis and QR reading remain available, and the page asks the user to type the message.

## Set up a local copy

Use the version already expected by the page and obtain the matching core package:

```sh
npm install --no-save --package-lock=false tesseract.js@7.0.0
mkdir -p vendor/tesseract/core vendor/tesseract/lang-data
cp node_modules/tesseract.js/dist/tesseract.min.js vendor/tesseract/
cp node_modules/tesseract.js/dist/worker.min.js vendor/tesseract/
cp node_modules/tesseract.js-core/tesseract-core*.wasm.js vendor/tesseract/core/
```

Place the English compressed language file at:

```text
vendor/tesseract/lang-data/eng.traineddata.gz
```

The trained data is a large binary file and is intentionally not included in this repository. For a deployed site, provision it as a same-origin build artifact or use Git LFS if the repository and deployment limits allow it. Keep the paths above unchanged, or update `js/ui.js` and the CSP in `vercel.json` and `index.html` together. Without this file, screenshot OCR reports that local OCR assets are unavailable.

Tesseract.js documents the `workerPath`, `corePath`, and `langPath` options and requires the core directory to include all four WASM JavaScript builds. See the [Tesseract.js API documentation](https://github.com/naptha/tesseract.js/blob/master/docs/api.md#create-worker) and [local installation guide](https://github.com/naptha/tesseract.js/blob/master/docs/local-installation.md). The local paths in this app keep runtime script and model requests on the app's own origin.
