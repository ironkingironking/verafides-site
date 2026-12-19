"use strict";

// Persistenter Speicher für den Spamschutz (SQLite, eine Datei, kein eigener Dienst).
//
//   used_tokens   einmal verwendete ALTCHA-Challenges, bis zu ihrem Ablauf
//   rate_events   Ereignisse je Schlüssel für die Limits (gleitendes Zeitfenster)
//
// Schlüssel sind HMAC-Werte (siehe antispam.js), nie IP- oder E-Mail-Adressen im Klartext. Jeder Eintrag
// trägt seinen Ablaufzeitpunkt und wird danach gelöscht; nichts bleibt länger als das grösste Zeitfenster.
// better-sqlite3 arbeitet synchron: Prüfen und Eintragen laufen in einer Transaktion ohne Unterbrechung,
// auch bei parallelen Anfragen. BEGIN IMMEDIATE sperrt zusätzlich gegen einen zweiten Prozess.

const fs = require("fs");
const path = require("path");

const SCHEMA = `
CREATE TABLE IF NOT EXISTS used_tokens (
  id TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS used_tokens_expires ON used_tokens (expires_at);
CREATE TABLE IF NOT EXISTS rate_events (
  key TEXT NOT NULL,
  ts INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS rate_events_key_ts ON rate_events (key, ts);
CREATE INDEX IF NOT EXISTS rate_events_expires ON rate_events (expires_at);
`;

const CLEANUP_INTERVAL_MS = 5 * 60 * 1000;

function openDatabase(file) {
  // Erst hier laden: Fehlt das native Modul, bleibt der Rest der API (CMS, MCP) erreichbar,
  // nur die Formulare antworten mit «vorübergehend nicht verfügbar».
  const Database = require("better-sqlite3");
  if (file !== ":memory:") fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const db = new Database(file, { fileMustExist: false });
  if (file !== ":memory:") {
    db.pragma("journal_mode = WAL");
    db.pragma("synchronous = NORMAL");
    try {
      fs.chmodSync(file, 0o600);
    } catch (_) {
      // Rechte setzen ist eine Härtung, kein Muss (z. B. auf Dateisystemen ohne chmod)
    }
  }
  db.pragma("busy_timeout = 2000");
  // Gelöschte Einträge mit Nullen überschreiben, damit abgelaufene Pseudonyme nicht in freien Seiten liegen bleiben
  db.pragma("secure_delete = ON");
  db.exec(SCHEMA);
  return db;
}

// windows: [{ max, windowMs, label }]
function createStore({ file, now = () => Date.now(), cleanupIntervalMs = CLEANUP_INTERVAL_MS } = {}) {
  const db = openDatabase(file || ":memory:");

  const insertToken = db.prepare("INSERT INTO used_tokens (id, expires_at) VALUES (?, ?) ON CONFLICT(id) DO NOTHING");
  const countEvents = db.prepare("SELECT COUNT(*) AS n FROM rate_events WHERE key = ? AND ts > ?");
  const nthEvent = db.prepare("SELECT ts FROM rate_events WHERE key = ? AND ts > ? ORDER BY ts ASC LIMIT 1 OFFSET ?");
  const insertEvent = db.prepare("INSERT INTO rate_events (key, ts, expires_at) VALUES (?, ?, ?)");
  const deleteLatest = db.prepare(
    "DELETE FROM rate_events WHERE rowid = (SELECT rowid FROM rate_events WHERE key = ? ORDER BY ts DESC, rowid DESC LIMIT 1)"
  );
  // In Stücken löschen, damit ein grosser Rückstand den Dienst nicht lange blockiert
  const deleteTokens = db.prepare(
    "DELETE FROM used_tokens WHERE id IN (SELECT id FROM used_tokens WHERE expires_at <= ? LIMIT ?)"
  );
  const deleteEvents = db.prepare(
    "DELETE FROM rate_events WHERE rowid IN (SELECT rowid FROM rate_events WHERE expires_at <= ? LIMIT ?)"
  );

  function check(key, windows, at) {
    let retryAfterMs = 0;
    let blockedBy = null;
    let blocked = false;
    for (const window of windows) {
      const since = at - window.windowMs;
      const { n } = countEvents.get(key, since);
      if (n >= window.max) {
        blocked = true;
        // Frei wird das Fenster, sobald das (n - max + 1)-älteste Ereignis herausfällt
        const row = nthEvent.get(key, since, n - window.max);
        const wait = row ? row.ts + window.windowMs - at : window.windowMs;
        if (wait >= retryAfterMs) {
          retryAfterMs = wait;
          blockedBy = window.label || null;
        }
      }
    }
    return { blocked, retryAfterMs, blockedBy };
  }

  // Mehrere Zähler auf einmal (z. B. Anschluss und Netz): Nur wenn keiner voll ist, zählt das Ereignis bei allen.
  // Abgewiesene Versuche zählen nicht.
  const hitTransaction = db.transaction((entries, at) => {
    let result = { allowed: true, retryAfterMs: 0, blockedBy: null };
    for (const { key, windows } of entries) {
      const c = check(key, windows, at);
      if (c.blocked && (result.allowed || c.retryAfterMs > result.retryAfterMs)) {
        // Name des Limits (Teil vor dem Doppelpunkt, nie das Pseudonym) und Fenster, z. B. «contact_5/15m»
        const name = key.includes(":") ? key.slice(0, key.indexOf(":")).toLowerCase() : "";
        result = { allowed: false, retryAfterMs: Math.max(1000, c.retryAfterMs), blockedBy: [name, c.blockedBy].filter(Boolean).join("_") || null };
      }
    }
    if (!result.allowed) return result;
    for (const { key, windows } of entries) {
      const longest = Math.max(...windows.map((w) => w.windowMs));
      insertEvent.run(key, at, at + longest);
    }
    return result;
  });

  function consumeOnce(id, expiresAtMs) {
    return insertToken.run(String(id), Math.max(Number(expiresAtMs) || 0, now())).changes === 1;
  }

  // entries: [{ key, windows }]
  function hitMany(entries) {
    const usable = entries.filter((e) => e && e.key && Array.isArray(e.windows) && e.windows.length > 0);
    if (usable.length === 0) return { allowed: true, retryAfterMs: 0, blockedBy: null };
    return hitTransaction.immediate(usable.map((e) => ({ key: String(e.key), windows: e.windows })), now());
  }

  const hit = (key, windows) => hitMany([{ key, windows }]);

  // Das letzte Ereignis eines Zählers zurücknehmen (z. B. wenn die Mail, für die es gezählt wurde, nicht rausging)
  function release(key) {
    return deleteLatest.run(String(key)).changes === 1;
  }

  // Löscht Abgelaufenes stückweise; gibt die Zahl der gelöschten Einträge zurück (synchron, für Tests)
  function cleanup(batch = 2000) {
    const at = now();
    let total = 0;
    for (const statement of [deleteTokens, deleteEvents]) {
      let n;
      do {
        n = statement.run(at, batch).changes;
        total += n;
      } while (n === batch);
    }
    return total;
  }

  // Im Betrieb: ein Stück je Durchlauf der Ereignisschleife, dazwischen kommen Anfragen dran
  function cleanupInBackground(batch = 2000) {
    const at = now();
    const step = (statement, next) => {
      try {
        if (!db.open) return;
        if (statement.run(at, batch).changes === batch) return setImmediate(() => step(statement, next));
        if (next) setImmediate(() => step(next, null));
      } catch (err) {
        console.error("[antispam] Aufräumen fehlgeschlagen:", err.code || err.message);
      }
    };
    step(deleteTokens, deleteEvents);
  }

  let timer = null;
  if (cleanupIntervalMs > 0) {
    timer = setInterval(() => cleanupInBackground(), cleanupIntervalMs);
    timer.unref();
  }

  function close() {
    if (timer) clearInterval(timer);
    timer = null;
    if (db.open) db.close();
  }

  return { consumeOnce, hit, hitMany, release, cleanup, close, db };
}

module.exports = { createStore };
