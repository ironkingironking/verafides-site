"use strict";

// Kopiert das ALTCHA-Widget (npm-Paket «altcha», Version aus package-lock.json) in die Website, damit es von
// verafides.ch selbst ausgeliefert wird: kein CDN, keine externe Anfrage. Läuft vor jedem Build.
//
//   assets/vendor/altcha/altcha.min.js   Widget (Build «external»: ohne eingebettete Worker und Styles)
//   assets/vendor/altcha/pbkdf2.js       Web Worker für PBKDF2/SHA-256
//   static/vendor/altcha/LICENSE.txt     MIT-Lizenz des Widgets
//
// Beide Ordner sind Build-Ergebnis und nicht eingecheckt (.gitignore).

const fs = require("fs");
const path = require("path");

const root = path.resolve(__dirname, "..");
const pkgDir = path.join(root, "node_modules", "altcha");
const pkgFile = path.join(pkgDir, "package.json");

if (!fs.existsSync(pkgFile)) {
  console.error("node_modules/altcha fehlt; bitte zuerst npm ci ausführen.");
  process.exit(1);
}

const { version } = JSON.parse(fs.readFileSync(pkgFile, "utf8"));
const copies = [
  ["dist/external/altcha.min.js", "assets/vendor/altcha/altcha.min.js"],
  ["dist/workers/pbkdf2.js", "assets/vendor/altcha/pbkdf2.js"],
  ["LICENSE.txt", "static/vendor/altcha/LICENSE.txt"],
];

for (const [from, to] of copies) {
  const source = path.join(pkgDir, from);
  const target = path.join(root, to);
  if (!fs.existsSync(source)) {
    console.error(`ALTCHA ${version}: ${from} fehlt im Paket.`);
    process.exit(1);
  }
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.copyFileSync(source, target);
}

console.log(`ALTCHA-Widget ${version} lokal bereitgestellt.`);
