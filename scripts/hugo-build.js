"use strict";

const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");

// Die Formulare binden das selbst gehostete ALTCHA-Widget ein (scripts/vendor-altcha.js kopiert es vor dem
// Build nach assets/vendor/altcha). Ohne diese Dateien würde Hugo die Formularseiten nicht bauen.
const root = path.resolve(__dirname, "..");
for (const file of ["assets/vendor/altcha/altcha.min.js", "assets/vendor/altcha/pbkdf2.js"]) {
  if (!fs.existsSync(path.join(root, file))) {
    console.error(`${file} fehlt; zuerst «npm run vendor:altcha» ausführen (npm run build macht das selbst).`);
    process.exit(1);
  }
}

const args = process.argv.slice(2);
const result = spawnSync("hugo", args.length > 0 ? args : ["--gc", "--minify", "--cleanDestinationDir"], {
  env: process.env,
  stdio: "inherit",
});

if (result.error) {
  console.error(result.error.message);
  process.exit(1);
}

process.exit(result.status === null ? 1 : result.status);
