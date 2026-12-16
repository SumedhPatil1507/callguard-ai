"use strict";

/**
 * Copy canonical site assets into the self-contained extension package.
 * Detection rules are maintained only in the root js/ modules.
 */
const fs = require("node:fs");
const path = require("node:path");

const extensionRoot = __dirname;
const repositoryRoot = path.resolve(extensionRoot, "..");
const copies = [
  [path.join(repositoryRoot, "js", "detector.js"), path.join(extensionRoot, "js", "detector.js")],
  [path.join(repositoryRoot, "js", "link-inspector.js"), path.join(extensionRoot, "js", "link-inspector.js")],
  [path.join(repositoryRoot, "js", "scenarios.js"), path.join(extensionRoot, "js", "scenarios.js")],
  [path.join(repositoryRoot, "css", "style.css"), path.join(extensionRoot, "css", "style.css")]
];

copies.forEach(function (entry) {
  fs.mkdirSync(path.dirname(entry[1]), { recursive: true });
  fs.copyFileSync(entry[0], entry[1]);
});

process.stdout.write("Prepared extension copies from canonical js/ and css/ assets.\n");
