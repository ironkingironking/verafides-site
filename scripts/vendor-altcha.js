"use strict";

// Das ALTCHA-Widget (npm-Paket «altcha», Version aus package-lock.json) liegt eingecheckt in der Website, damit
// es von verafides.ch selbst ausgeliefert wird (kein CDN, keine externe Anfrage) und auch ein reiner
// Hugo-Build (Netlify-Vorschau) die Formularseiten bauen kann.
//
//   assets/vendor/altcha/altcha.min.js   Widget (Build «external»: ohne eingebettete Worker und Styles)
//   assets/vendor/altcha/pbkdf2.js       Web Worker für PBKDF2/SHA-256
//   static/vendor/altcha/LICENSE.txt     MIT-Lizenz des Widgets
//
//   node scripts/vendor-altcha.js          kopiert aus node_modules (nach einem Update von «altcha», dann committen)
//   node scripts/vendor-altcha.js --check  prüft nur, dass die eingecheckten Dateien zum installierten Paket
//                                          passen (läuft in npm run build)
//
// Der Build schreibt bewusst nichts: Ein verändertes Arbeitsverzeichnis auf dem Server hält den Deploy-Timer an.

const fs = require("fs");
const path = require("path");

const root = path.resolve(__dirname, "..");
const pkgDir = path.join(root, "node_modules", "altcha");
const pkgFile = path.join(pkgDir, "package.json");
const checkOnly = process.argv.includes("--check");

const copies = [
  ["dist/external/altcha.min.js", "assets/vendor/altcha/altcha.min.js"],
  ["dist/workers/pbkdf2.js", "assets/vendor/altcha/pbkdf2.js"],
  ["LICENSE.txt", "static/vendor/altcha/LICENSE.txt"],
];

function fail(message) {
  console.error(message);
  process.exit(1);
}

if (!fs.existsSync(pkgFile)) {
  if (!checkOnly) fail("node_modules/altcha fehlt; bitte zuerst npm ci ausführen.");
  // Ohne installiertes Paket (z. B. Build ohne devDependencies) genügt, dass die Dateien da sind
  const missing = copies.map(([, to]) => to).filter((to) => !fs.existsSync(path.join(root, to)));
  if (missing.length) fail(`ALTCHA-Dateien fehlen: ${missing.join(", ")}`);
  console.log("ALTCHA-Widget vorhanden (Paket nicht installiert, Abgleich übersprungen).");
  process.exit(0);
}

const { version } = JSON.parse(fs.readFileSync(pkgFile, "utf8"));
const stale = [];

for (const [from, to] of copies) {
  const source = path.join(pkgDir, from);
  const target = path.join(root, to);
  if (!fs.existsSync(source)) fail(`ALTCHA ${version}: ${from} fehlt im Paket.`);
  const wanted = fs.readFileSync(source);
  const current = fs.existsSync(target) ? fs.readFileSync(target) : null;
  if (current && current.equals(wanted)) continue;
  if (checkOnly) {
    stale.push(to);
    continue;
  }
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, wanted);
  console.log(`${to} aktualisiert`);
}

if (stale.length) {
  fail(`ALTCHA ${version}: eingecheckte Dateien passen nicht zum installierten Paket (${stale.join(", ")}).\n` +
    "Bitte «npm run vendor:altcha» ausführen und die Dateien committen.");
}

console.log(`ALTCHA-Widget ${version} ${checkOnly ? "geprüft" : "bereitgestellt"}.`);
