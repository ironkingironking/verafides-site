"use strict";

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { solveChallenge } = require("altcha-lib");
const { deriveKey } = require("altcha-lib/algorithms/pbkdf2");
const { createStore } = require("./antispam-store");
const {
  createAntispam,
  parseLimits,
  normalizeIp,
  normalizeEmailForKey,
  trustProxySetting,
} = require("./antispam");

const SECRET = "test-secret-0123456789-abcdefghijklmnopqrstuvwxyz";
const quiet = { warn() {}, error() {}, log() {} };
const FAST = { ALTCHA_COST: "1", ALTCHA_COUNTER_MIN: "1", ALTCHA_COUNTER_MAX: "40" };

function antispam(overrides = {}, options = {}) {
  return createAntispam({
    env: { NODE_ENV: "production", ANTISPAM_SECRET: SECRET, ...FAST, ...overrides },
    logger: quiet,
    dbPath: ":memory:",
    ...options,
  });
}

async function solvedPayload(spam, form) {
  const challenge = await spam.issueChallenge(form);
  const solution = await solveChallenge({ challenge, deriveKey });
  return Buffer.from(JSON.stringify({ challenge, solution })).toString("base64");
}

const decode = (payload) => JSON.parse(Buffer.from(payload, "base64").toString("utf8"));
const encode = (obj) => Buffer.from(JSON.stringify(obj)).toString("base64");

// ── Konfiguration ─────────────────────────────────────────────────────────────

test("Limits: mehrere Fenster, Einheiten und ungültige Angaben", () => {
  assert.deepStrictEqual(parseLimits("5/15m, 3/24h").map((w) => [w.max, w.windowMs]), [
    [5, 15 * 60 * 1000],
    [3, 24 * 60 * 60 * 1000],
  ]);
  assert.strictEqual(parseLimits("10/1h")[0].label, "10/1h");
  for (const bad of ["", "5", "5/0m", "0/1h", "5/15x", "abc", "5/30d"]) {
    assert.throws(() => parseLimits(bad), undefined, bad);
  }
});

test("Ungültiges Limit in der Umgebung: Grundeinstellung gilt, Schutz bleibt", () => {
  const warnings = [];
  const spam = createAntispam({
    env: { NODE_ENV: "production", ANTISPAM_SECRET: SECRET, RATE_LIMIT_CONTACT: "viele" },
    logger: { ...quiet, warn: (m) => warnings.push(m) },
    dbPath: ":memory:",
  });
  assert.strictEqual(spam.limits.CONTACT[0].max, 5);
  assert.ok(warnings.some((m) => m.includes("RATE_LIMIT_CONTACT")));
  spam.close();
});

test("Produktion ohne Schlüssel: Formulare gesperrt; Entwicklung: zufälliger Schlüssel", () => {
  for (const env of [{}, { NODE_ENV: "production" }, { ANTISPAM_SECRET: "zu-kurz" }, { ANTISPAM_SECRET: "generate_a_long_random_secret_with_many_chars" }]) {
    const spam = createAntispam({ env, logger: quiet, dbPath: ":memory:" });
    assert.strictEqual(spam.ready, false, JSON.stringify(env));
    assert.match(spam.problems.join(), /ANTISPAM_SECRET/);
    spam.close();
  }
  const dev = createAntispam({ env: { NODE_ENV: "development" }, logger: quiet, dbPath: ":memory:" });
  assert.strictEqual(dev.ready, true);
  dev.close();
});

test("Speicher nicht verfügbar: Formulare gesperrt", () => {
  const blocker = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "antispam-")), "datei");
  fs.writeFileSync(blocker, "kein Ordner");
  const spam = createAntispam({ env: { ANTISPAM_SECRET: SECRET }, logger: quiet, dbPath: path.join(blocker, "x.sqlite") });
  assert.strictEqual(spam.ready, false);
  assert.match(spam.problems.join(), /Speicher/);
});

test("trust proxy: Grundeinstellung loopback, abschaltbar, Hop-Zahl", () => {
  assert.deepStrictEqual(trustProxySetting({}), ["loopback"]);
  assert.deepStrictEqual(trustProxySetting({ TRUST_PROXY: "loopback, 10.0.0.2" }), ["loopback", "10.0.0.2"]);
  assert.strictEqual(trustProxySetting({ TRUST_PROXY: "false" }), false);
  assert.strictEqual(trustProxySetting({ TRUST_PROXY: "1" }), 1);
});

// ── Adressen ──────────────────────────────────────────────────────────────────

test("IPv4 einzeln, IPv4 in IPv6 als IPv4, IPv6 je /64", () => {
  assert.strictEqual(normalizeIp("203.0.113.7").bucket, "4:203.0.113.7");
  assert.strictEqual(normalizeIp("::ffff:203.0.113.7").bucket, "4:203.0.113.7");
  assert.strictEqual(normalizeIp("::ffff:cb00:7107").bucket, "4:203.0.113.7");
  const a = normalizeIp("2001:db8:1:2:aaaa::1");
  const b = normalizeIp("2001:0DB8:0001:0002:bbbb:cccc:dddd:eeee");
  const c = normalizeIp("2001:db8:1:3::1");
  assert.strictEqual(a.bucket, "6:2001:0db8:0001:0002::/64");
  assert.strictEqual(a.net, "6:2001:0db8:0001::/48");
  assert.strictEqual(c.net, a.net, "anderes /64, gleiches /48");
  assert.strictEqual(normalizeIp("203.0.113.7").net, null);
  assert.strictEqual(a.bucket, b.bucket);
  assert.notStrictEqual(a.bucket, c.bucket);
  assert.strictEqual(normalizeIp("[2001:db8:1:2::5]").bucket, a.bucket);
  assert.strictEqual(normalizeIp("fe80::1%eth0").bucket, "6:fe80:0000:0000:0000::/64");
  assert.strictEqual(normalizeIp("::1").loopback, true);
  assert.strictEqual(normalizeIp("127.0.0.1").loopback, true);
  assert.strictEqual(normalizeIp("::ffff:127.0.0.1").loopback, true);
  assert.strictEqual(normalizeIp("2001:db8::1").loopback, false);
  for (const bad of ["", "unbekannt", "999.1.1.1", "1.2.3", "2001:db8::1::2", null]) {
    assert.strictEqual(normalizeIp(bad), null, String(bad));
  }
});

test("E-Mail-Schlüssel: Gross-/Kleinschreibung und +Zusatz zählen nicht", () => {
  assert.strictEqual(normalizeEmailForKey(" Anna.Muster+news@Example.CH "), "anna.muster@example.ch");
  assert.strictEqual(normalizeEmailForKey("anna@example.ch"), "anna@example.ch");
  assert.strictEqual(normalizeEmailForKey("A.n.Na+x@GoogleMail.com"), "anna@gmail.com");
  assert.strictEqual(normalizeEmailForKey("anna.muster@example.ch."), "anna.muster@example.ch");
});

// ── Speicher ──────────────────────────────────────────────────────────────────

test("Speicher: einmalige Verwendung, gleitende Fenster, Ablauf und Aufräumen", () => {
  let clock = Date.parse("2026-12-18T10:00:00Z");
  const store = createStore({ file: ":memory:", now: () => clock, cleanupIntervalMs: 0 });
  assert.strictEqual(store.consumeOnce("a", clock + 1000), true);
  assert.strictEqual(store.consumeOnce("a", clock + 1000), false);

  const windows = parseLimits("1/30m,3/24h");
  assert.strictEqual(store.hit("k", windows).allowed, true);
  const second = store.hit("k", windows);
  assert.strictEqual(second.allowed, false);
  assert.strictEqual(second.retryAfterMs, 30 * 60 * 1000);
  clock += 30 * 60 * 1000 + 1;
  assert.strictEqual(store.hit("k", windows).allowed, true);
  clock += 31 * 60 * 1000;
  assert.strictEqual(store.hit("k", windows).allowed, true);
  clock += 31 * 60 * 1000;
  const fourth = store.hit("k", windows);
  assert.strictEqual(fourth.allowed, false, "drei je 24 Stunden");
  assert.strictEqual(fourth.blockedBy, "3/24h");
  assert.ok(fourth.retryAfterMs > 20 * 60 * 60 * 1000);
  assert.strictEqual(store.hit("anderer", windows).allowed, true, "Schlüssel sind getrennt");

  clock += 25 * 60 * 60 * 1000;
  assert.ok(store.cleanup() >= 4);
  assert.strictEqual(store.db.prepare("SELECT COUNT(*) AS n FROM rate_events").get().n, 0);
  assert.strictEqual(store.db.prepare("SELECT COUNT(*) AS n FROM used_tokens").get().n, 0);
  assert.strictEqual(store.hit("k", windows).allowed, true);
  store.close();
});

test("Speicher: mehrere Zähler zählen nur gemeinsam; letzte Zählung lässt sich zurücknehmen", () => {
  const store = createStore({ file: ":memory:", cleanupIntervalMs: 0 });
  const one = parseLimits("1/1h");
  const three = parseLimits("3/1h");
  assert.strictEqual(store.hit("A:x", one).allowed, true);
  const both = store.hitMany([{ key: "B:y", windows: three }, { key: "A:x", windows: one }]);
  assert.strictEqual(both.allowed, false);
  assert.strictEqual(both.blockedBy, "a_1/1h", "Name des Limits, nie das Pseudonym");
  assert.strictEqual(store.db.prepare("SELECT COUNT(*) AS n FROM rate_events WHERE key = 'B:y'").get().n, 0, "B wurde nicht gezählt");
  assert.strictEqual(store.release("A:x"), true);
  assert.strictEqual(store.hit("A:x", one).allowed, true, "nach dem Zurücknehmen wieder frei");
  assert.strictEqual(store.release("gibt-es-nicht"), false);
  store.close();
});

test("Aufräumen in Stücken löscht alles Abgelaufene", () => {
  let clock = Date.now();
  const store = createStore({ file: ":memory:", now: () => clock, cleanupIntervalMs: 0 });
  const w = parseLimits("100000/1h");
  for (let i = 0; i < 2500; i += 1) store.hit(`K:${i % 7}`, w);
  clock += 2 * 60 * 60 * 1000;
  assert.strictEqual(store.cleanup(1000), 2500);
  store.close();
});

test("Speicher bleibt über einen Neustart erhalten und enthält keine Klartext-Adressen", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "antispam-"));
  const file = path.join(dir, "antispam.sqlite");
  const env = { NODE_ENV: "production", ANTISPAM_SECRET: SECRET, ...FAST, RATE_LIMIT_CONTACT: "1/15m" };
  const req = { ip: "198.51.100.23" };
  const first = createAntispam({ env, logger: quiet, dbPath: file });
  assert.strictEqual(first.limitIp("CONTACT", req).allowed, true);
  assert.strictEqual(first.limitRecipient("NEWSLETTER_RECIPIENT", "person@example.ch").allowed, true);
  const payload = await solvedPayload(first, "contact");
  assert.deepStrictEqual(await first.verifyChallenge(payload, "contact"), { ok: true });
  first.close();

  const second = createAntispam({ env, logger: quiet, dbPath: file });
  assert.strictEqual(second.limitIp("CONTACT", req).allowed, false, "Limit gilt nach dem Neustart weiter");
  assert.strictEqual(second.limitRecipient("NEWSLETTER_RECIPIENT", "person@example.ch").allowed, false);
  assert.strictEqual((await second.verifyChallenge(payload, "contact")).reason, "used");
  second.close();

  const raw = fs.readFileSync(file).toString("latin1") + (fs.existsSync(`${file}-wal`) ? fs.readFileSync(`${file}-wal`).toString("latin1") : "");
  assert.ok(!raw.includes("198.51.100.23"), "keine IP im Klartext");
  assert.ok(!raw.includes("person@example.ch"), "keine E-Mail im Klartext");
  assert.strictEqual(fs.statSync(file).mode & 0o077, 0, "nur für den Dienst lesbar");

  // Abgelaufenes wird gelöscht und mit Nullen überschrieben (secure_delete)
  const later = createStore({ file, now: () => Date.now() + 8 * 24 * 60 * 60 * 1000, cleanupIntervalMs: 0 });
  const stored = [
    ...later.db.prepare("SELECT key AS k FROM rate_events").all(),
    ...later.db.prepare("SELECT id AS k FROM used_tokens").all(),
  ].map((row) => row.k);
  assert.ok(stored.length >= 3);
  assert.strictEqual(later.db.pragma("secure_delete", { simple: true }), 1);
  assert.strictEqual(later.cleanup(), stored.length);
  later.db.pragma("wal_checkpoint(TRUNCATE)");
  later.close();
  const bytes = fs.readFileSync(file).toString("latin1");
  assert.deepStrictEqual(stored.filter((k) => bytes.includes(k)), [], "keine Reste abgelaufener Einträge in der Datei");
});

// ── ALTCHA ────────────────────────────────────────────────────────────────────

test("Challenge: an den Zweck gebunden, zeitlich begrenzt, signiert", async () => {
  const spam = antispam();
  const challenge = await spam.issueChallenge("newsletter-subscribe");
  assert.strictEqual(challenge.parameters.algorithm, "PBKDF2/SHA-256");
  assert.deepStrictEqual(challenge.parameters.data, { form: "newsletter-subscribe" });
  assert.ok(challenge.parameters.expiresAt > Date.now() / 1000 + 19 * 60);
  assert.ok(challenge.parameters.expiresAt < Date.now() / 1000 + 21 * 60);
  assert.match(challenge.signature, /^[0-9a-f]{64}$/);
  spam.close();
});

test("Gültige Lösung wird genau einmal angenommen", async () => {
  const spam = antispam();
  const payload = await solvedPayload(spam, "contact");
  assert.deepStrictEqual(await spam.verifyChallenge(payload, "contact"), { ok: true });
  assert.deepStrictEqual(await spam.verifyChallenge(payload, "contact"), { ok: false, reason: "used" });
  spam.close();
});

test("Parallele Anfragen mit derselben Lösung: genau eine kommt durch", async () => {
  const spam = antispam();
  const payload = await solvedPayload(spam, "report");
  const results = await Promise.all(Array.from({ length: 12 }, () => spam.verifyChallenge(payload, "report")));
  assert.strictEqual(results.filter((r) => r.ok).length, 1);
  assert.strictEqual(results.filter((r) => r.reason === "used").length, 11);
  spam.close();
});

test("Abgewiesen: fehlend, kaputt, anderer Zweck, verändert, falsche Lösung, fremder Schlüssel, abgelaufen", async () => {
  const spam = antispam();
  assert.strictEqual((await spam.verifyChallenge(undefined, "contact")).reason, "missing");
  assert.strictEqual((await spam.verifyChallenge("", "contact")).reason, "missing");
  assert.strictEqual((await spam.verifyChallenge(["a"], "contact")).reason, "malformed");
  assert.strictEqual((await spam.verifyChallenge("%%%kein-base64", "contact")).reason, "malformed");
  assert.strictEqual((await spam.verifyChallenge(encode({ foo: 1 }), "contact")).reason, "malformed");
  assert.strictEqual((await spam.verifyChallenge("x".repeat(9000), "contact")).reason, "malformed");
  assert.strictEqual((await spam.verifyChallenge(encode({ challenge: null, solution: null, test: true }), "contact")).reason, "malformed");

  const forNewsletter = await solvedPayload(spam, "newsletter-subscribe");
  assert.strictEqual((await spam.verifyChallenge(forNewsletter, "contact")).reason, "wrong_form");
  // Eine am falschen Ort verwendete Lösung ist damit nicht verbraucht
  assert.deepStrictEqual(await spam.verifyChallenge(forNewsletter, "newsletter-subscribe"), { ok: true });

  const tampered = decode(await solvedPayload(spam, "newsletter-subscribe"));
  tampered.challenge.parameters.data.form = "contact";
  assert.strictEqual((await spam.verifyChallenge(encode(tampered), "contact")).reason, "invalid");

  const longer = decode(await solvedPayload(spam, "contact"));
  longer.challenge.parameters.expiresAt += 3600;
  assert.strictEqual((await spam.verifyChallenge(encode(longer), "contact")).reason, "invalid");

  const wrongSolution = decode(await solvedPayload(spam, "contact"));
  wrongSolution.solution.derivedKey = "00".repeat(32);
  assert.strictEqual((await spam.verifyChallenge(encode(wrongSolution), "contact")).reason, "invalid");

  const cheap = decode(await solvedPayload(spam, "contact"));
  cheap.challenge.parameters.algorithm = "SHA-256";
  assert.strictEqual((await spam.verifyChallenge(encode(cheap), "contact")).reason, "invalid");

  const unsigned = decode(await solvedPayload(spam, "contact"));
  delete unsigned.challenge.signature;
  assert.strictEqual((await spam.verifyChallenge(encode(unsigned), "contact")).reason, "invalid");

  const other = antispam({ ANTISPAM_SECRET: `${SECRET}-anders` });
  assert.strictEqual((await spam.verifyChallenge(await solvedPayload(other, "contact"), "contact")).reason, "invalid");
  other.close();

  const past = antispam({}, { now: () => Date.now() - 2 * 60 * 60 * 1000 });
  assert.strictEqual((await spam.verifyChallenge(await solvedPayload(past, "contact"), "contact")).reason, "expired");
  past.close();
  spam.close();
});

// ── Signierte Links ───────────────────────────────────────────────────────────

test("Signierte Links: Zweck, Ablauf und Veränderung werden erkannt", () => {
  let clock = Date.now();
  const spam = antispam({}, { now: () => clock });
  const token = spam.signToken("newsletter-unsubscribe", { u: "abc" }, 3600);
  assert.deepStrictEqual(spam.readToken("newsletter-unsubscribe", token), { u: "abc" });
  assert.strictEqual(spam.readToken("anderer-zweck", token), null);
  const [body, mac] = token.split(".");
  const forged = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(body, "base64url")), d: { u: "xyz" } })).toString("base64url");
  assert.strictEqual(spam.readToken("newsletter-unsubscribe", `${forged}.${mac}`), null);
  assert.strictEqual(spam.readToken("newsletter-unsubscribe", `${body}.${mac}x`), null);
  assert.strictEqual(spam.readToken("newsletter-unsubscribe", "kaputt"), null);
  assert.strictEqual(spam.readToken("newsletter-unsubscribe", undefined), null);
  clock += 3601 * 1000;
  assert.strictEqual(spam.readToken("newsletter-unsubscribe", token), null);
  spam.close();
});

test("Sicherheitsprotokoll: keine Inhalte, gedrosselt", () => {
  const lines = [];
  const spam = antispam({}, { logger: { ...quiet, warn: (m) => lines.push(m) } });
  for (let i = 0; i < 30; i += 1) spam.securityLog("challenge_rejected", { form: "contact", reason: "invalid <script>" });
  assert.strictEqual(lines.length, 20);
  assert.match(lines[0], /^\[antispam\] challenge_rejected form=contact reason=invalid__script_$/);
  spam.close();
});
