"use strict";

// Alle Formulare über HTTP, mit nachgebautem Listmonk (lokaler HTTP-Server) und aufgezeichnetem Mailversand.
// Es geht keine Nachricht an echte Empfänger und keine Anfrage an einen echten Dienst.

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const express = require("express");
const { solveChallenge } = require("altcha-lib");
const { deriveKey } = require("altcha-lib/algorithms/pbkdf2");
const { mountForms, resolveContactForm, isEmail } = require("./forms");
const { createAntispam, trustProxySetting } = require("./antispam");

const SECRET = "forms-test-secret-0123456789-abcdefghijklmnopqrstuvwxyz";
const LIST_UUID = "11111111-2222-4333-8444-555555555555";
const LIST_ID = 7;
const OTHER_UUID = "99999999-2222-4333-8444-555555555555";
const quiet = { warn() {}, error() {}, log() {} };

// ── Nachgebautes Listmonk ─────────────────────────────────────────────────────

function startListmonk() {
  const state = { subscribers: [], calls: [], created: [], down: false, nextId: 100 };
  const app = express();
  app.use(express.json());
  const authorized = (req) => req.get("authorization") === "token api-user:api-token";
  const find = (field, value) => state.subscribers.filter((s) => s[field] === value);
  const view = (s) => ({
    id: s.id,
    uuid: s.uuid,
    email: s.email,
    name: s.name,
    status: s.status,
    lists: [
      ...s.lists.map((l) => ({ id: LIST_ID, uuid: LIST_UUID, name: "Opt-in list", subscription_status: l })),
      ...(s.otherLists || []),
    ],
  });
  app.use((req, res, next) => {
    state.calls.push(`${req.method} ${req.path}`);
    if (state.down) return res.status(500).json({ message: "kaputt" });
    return next();
  });
  app.get("/api/subscribers", (req, res) => {
    if (!authorized(req)) return res.status(403).end();
    const m = String(req.query.query || "").match(/^subscribers\.(email|uuid) = '((?:[^']|'')*)'$/);
    if (!m) return res.status(400).json({ message: "query" });
    const rows = find(m[1], m[2].replaceAll("''", "'")).filter((s) => !s.hiddenFromSearch);
    res.json({ data: { results: rows.map(view), total: 0, per_page: 2, page: 1 } });
  });
  // Wie Listmonk v6: Admin-API legt an; bei Double-Opt-in-Listen ohne Vorbestätigung geht die Opt-in-Mail raus.
  // Gibt es die Adresse schon, antwortet Listmonk mit 409.
  app.post("/api/subscribers", async (req, res) => {
    if (!authorized(req)) return res.status(403).end();
    const { email, name, status, lists, preconfirm_subscriptions: preconfirm } = req.body;
    if (!lists || lists[0] !== LIST_ID || status !== "enabled" || preconfirm !== false) return res.status(400).end();
    if (find("email", email).length) return res.status(409).json({ message: "E-mail already exists." });
    // Wie Postgres: NUL im Text ist ein Fehler
    if (String(name).includes("\u0000")) return res.status(500).json({ message: "invalid byte sequence" });
    if (state.failCreate) return res.status(500).json({ message: "kaputt" });
    if (state.slowCreateMs) await new Promise((r) => setTimeout(r, state.slowCreateMs));
    const id = state.nextId++;
    state.subscribers.push({ id, uuid: `00000000-0000-4000-8000-${String(id).padStart(12, "0")}`, email, name, status, lists: ["unconfirmed"] });
    state.calls.push(`optin-mail ${email}`);
    state.created.push({ email, name });
    res.json({ data: { id } });
  });
  app.put("/api/subscribers/lists", (req, res) => {
    if (!authorized(req)) return res.status(403).end();
    const { ids, action, target_list_ids: targets, status } = req.body;
    if (targets[0] !== LIST_ID) return res.status(400).end();
    for (const sub of state.subscribers.filter((s) => ids.includes(s.id))) {
      if (action === "unsubscribe") sub.lists = sub.lists.map(() => "unsubscribed");
      if (action === "add") sub.lists = [status];
    }
    res.json({ data: true });
  });
  app.post("/api/subscribers/:id/optin", (req, res) => {
    if (!authorized(req)) return res.status(403).end();
    const sub = state.subscribers.find((s) => s.id === Number(req.params.id));
    state.calls.push(`optin-mail ${sub && sub.email}`);
    res.json({ data: true });
  });
  return new Promise((resolve) => {
    const server = app.listen(0, "127.0.0.1", () => resolve({ state, server, url: `http://127.0.0.1:${server.address().port}` }));
  });
}

function addSubscriber(listmonk, email, listStatus, status = "enabled") {
  const id = listmonk.state.nextId++;
  const sub = { id, uuid: `aaaaaaaa-0000-4000-8000-${String(id).padStart(12, "0")}`, email, name: "", status, lists: listStatus ? [listStatus] : [] };
  listmonk.state.subscribers.push(sub);
  return sub;
}

// ── Testumgebung ──────────────────────────────────────────────────────────────

async function setup(envOverrides = {}, options = {}) {
  const listmonk = await startListmonk();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "forms-test-"));
  const eventsDir = path.join(dir, "events");
  fs.mkdirSync(eventsDir);
  fs.writeFileSync(path.join(eventsDir, "2099-03-06-einkehrtag.md"), `---\ntitle: "Einkehrtag"\ndate: 2099-03-06T09:30:00+01:00\nend: 2099-03-06T17:00:00+01:00\nlocation: "Kloster, Musterweg 1, 8840 Einsiedeln"\nregistration_enabled: true\n---\nText\n`);
  const env = {
    NODE_ENV: "production",
    ANTISPAM_SECRET: SECRET,
    ALTCHA_COST: "1",
    ALTCHA_COUNTER_MIN: "1",
    ALTCHA_COUNTER_MAX: "40",
    LISTMONK_BASE_URL: listmonk.url,
    LISTMONK_API_USERNAME: "api-user",
    LISTMONK_API_TOKEN: "api-token",
    LISTMONK_LIST_UUID: LIST_UUID,
    LISTMONK_LIST_ID: String(LIST_ID),
    CONTACT_TO_EMAIL: "redaktion@example.org",
    PUBLIC_SITE_URL: "https://verafides.example",
    ...envOverrides,
  };
  const mails = [];
  const logs = [];
  const logger = { warn: (...a) => logs.push(a.join(" ")), error: (...a) => logs.push(a.join(" ")), log() {} };
  const mailer = options.sendMail || (async (mail) => {
    mails.push(mail);
  });
  if (options.verify) mailer.verify = options.verify;
  const antispam = createAntispam({ env, logger: quiet, dbPath: path.join(dir, "antispam.sqlite") });
  const app = express();
  app.set("trust proxy", trustProxySetting(env));
  app.use(express.urlencoded({ extended: false }));
  const forms = mountForms(app, { env, logger, antispam, sendMail: mailer, eventsDir, minResponseMs: options.minResponseMs || 0 });
  const server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  const close = async () => {
    await new Promise((r) => server.close(r));
    await new Promise((r) => listmonk.server.close(r));
    antispam.close();
  };
  return { base, mails, logs, listmonk, antispam, close, env, idle: forms.idle };
}

let ipCounter = 10;
const nextIp = () => `198.51.100.${ipCounter++}`;

async function solve(ctx, form, ip) {
  const res = await fetch(`${ctx.base}/api/altcha/challenge?form=${form}`, { headers: { "X-Forwarded-For": ip } });
  assert.strictEqual(res.status, 200, `Challenge für ${form}`);
  const challenge = await res.json();
  const solution = await solveChallenge({ challenge, deriveKey });
  return Buffer.from(JSON.stringify({ challenge, solution })).toString("base64");
}

async function post(ctx, route, fields, { ip = "203.0.113.1", json = true, altcha } = {}) {
  const body = new URLSearchParams({ ...fields });
  if (altcha) body.set("altcha", altcha);
  const headers = { "X-Forwarded-For": ip, "Content-Type": "application/x-www-form-urlencoded" };
  if (json) headers.Accept = "application/json";
  const startedAt = Date.now();
  const res = await fetch(`${ctx.base}${route}`, { method: "POST", body, headers, redirect: "manual" });
  const text = await res.text();
  const ms = Date.now() - startedAt;
  // Newsletter-Änderungen laufen nach der Antwort im Hintergrund; für die Prüfungen danach abwarten
  await ctx.idle();
  let data = null;
  try {
    data = JSON.parse(text);
  } catch (_) {
    data = null;
  }
  return { status: res.status, headers: res.headers, data, text, ms };
}

// Sendet ein Formular mit frisch gelöster Challenge
async function submit(ctx, route, form, fields, options = {}) {
  const ip = options.ip || nextIp();
  return post(ctx, route, { form, ...fields }, { ...options, ip, altcha: await solve(ctx, form, ip) });
}

const CONTACT = { name: "Anna Muster", email: "anna@example.ch", subject: "Frage", message: "Grüezi, eine Frage." };
const MEMBERSHIP = { name: "Beat Muster", email: "beat@example.ch", membership_type: "Aktivmitgliedschaft", subject: "Mitgliedschaftsanfrage" };
const REGISTRATION = { first_name: "Carla", last_name: "Muster", email: "carla@example.ch", event: "Einkehrtag", persons: "2", subject: "Anmeldung Veranstaltung", elapsed: "1" };
const REPORT = {
  first_name: "Dora",
  last_name: "Muster",
  email: "dora@example.ch",
  message: "Sachverhalt",
  share_permission: "Nein, die Meldung soll anonym weitergegeben werden.",
  reported_elsewhere: "nein",
  report_type: "liturgical-abuse",
};

// ── Hilfsfunktionen ───────────────────────────────────────────────────────────

test("Formularerkennung und E-Mail-Prüfung", () => {
  assert.strictEqual(resolveContactForm({ form: "report" }), "report");
  assert.strictEqual(resolveContactForm({ form: "unbekannt", event: "X" }), "registration");
  assert.strictEqual(resolveContactForm({ report_type: "liturgical-abuse" }), "report");
  assert.strictEqual(resolveContactForm({ subject: "Mitgliedschaftsanfrage" }), "membership");
  assert.strictEqual(resolveContactForm({ subject: "Frage" }), "contact");
  assert.ok(isEmail("o'brien+news@example.co.uk"));
  assert.ok(isEmail("anna.muster@sub.example.ch"));
  assert.ok(isEmail("x@xn--zrich-kva.ch"));
  assert.ok(isEmail("max@zürich.ch"));
  for (const bad of ["", "a@b", "a b@example.ch", "a@example.ch\r\nBcc: x@y.ch", "<a@example.ch>", "a@exa'mple.ch", `${"a".repeat(65)}@example.ch`,
    "victim@gmail.com.", ".a@example.ch", "a.@example.ch", "a..b@example.ch", "a@@example.ch", "a@example..ch", "a@-example.ch", "a@example.c", "a@example.123", "a\u0000@example.ch", "\"a\"@example.ch", "a@ex_ample.ch"]) {
    assert.ok(!isEmail(bad), bad);
  }
});

// ── Challenge-Endpunkt ────────────────────────────────────────────────────────

test("Challenge-Endpunkt: unbekanntes Formular, kein Cache, Limit je IP", async () => {
  const ctx = await setup({ RATE_LIMIT_CHALLENGE: "3/5m" });
  try {
    const unknown = await fetch(`${ctx.base}/api/altcha/challenge?form=admin`);
    assert.strictEqual(unknown.status, 400);
    const ip = nextIp();
    for (let i = 0; i < 3; i += 1) {
      const ok = await fetch(`${ctx.base}/api/altcha/challenge?form=contact`, { headers: { "X-Forwarded-For": ip } });
      assert.strictEqual(ok.status, 200);
      assert.strictEqual(ok.headers.get("cache-control"), "no-store");
      assert.strictEqual((await ok.json()).parameters.data.form, "contact");
    }
    const limited = await fetch(`${ctx.base}/api/altcha/challenge?form=contact`, { headers: { "X-Forwarded-For": ip } });
    assert.strictEqual(limited.status, 429);
    assert.ok(Number(limited.headers.get("retry-after")) > 0);
    // Vorne eingeschleuste Adressen zählen nicht: Express nimmt die vom Proxy angehängte (letzte)
    const spoofed = await fetch(`${ctx.base}/api/altcha/challenge?form=contact`, { headers: { "X-Forwarded-For": `1.2.3.4, ${ip}` } });
    assert.strictEqual(spoofed.status, 429);
    const other = await fetch(`${ctx.base}/api/altcha/challenge?form=contact`, { headers: { "X-Forwarded-For": `${ip}, ${nextIp()}` } });
    assert.strictEqual(other.status, 200);
  } finally {
    await ctx.close();
  }
});

// ── Kontaktformular ───────────────────────────────────────────────────────────

test("Kontakt: gültige Challenge sendet genau eine Mail; JSON und klassisches Absenden", async () => {
  const ctx = await setup();
  try {
    const ok = await submit(ctx, "/api/contact", "contact", CONTACT);
    assert.strictEqual(ok.status, 200);
    assert.deepStrictEqual(ok.data, { ok: true, redirect: "/danke/" });
    assert.strictEqual(ctx.mails.length, 1);
    assert.strictEqual(ctx.mails[0].to, "redaktion@example.org");
    assert.strictEqual(ctx.mails[0].replyTo, "anna@example.ch");
    assert.match(ctx.mails[0].html, /Neue Kontaktanfrage/);

    const classic = await submit(ctx, "/api/contact", "contact", CONTACT, { json: false });
    assert.strictEqual(classic.status, 303);
    assert.strictEqual(classic.headers.get("location"), "/danke/");
    assert.strictEqual(ctx.mails.length, 2);
  } finally {
    await ctx.close();
  }
});

test("Kontakt: ohne, mit kaputter oder fremder Challenge keine Mail", async () => {
  const ctx = await setup();
  try {
    const missing = await post(ctx, "/api/contact", { form: "contact", ...CONTACT });
    assert.strictEqual(missing.status, 400);
    assert.strictEqual(missing.data.code, "challenge_missing");
    assert.match(missing.data.message, /redaktion@verafides\.ch/);

    const html = await post(ctx, "/api/contact", { form: "contact", ...CONTACT }, { json: false });
    assert.strictEqual(html.status, 400);
    assert.match(html.text, /Sicherheitsprüfung fehlt/);
    assert.match(html.text, /mailto:redaktion@verafides\.ch/);
    assert.match(html.text, /href="\/kontakt\/"/);

    const broken = await post(ctx, "/api/contact", { form: "contact", ...CONTACT }, { altcha: "unsinn" });
    assert.strictEqual(broken.data.code, "challenge_malformed");

    const ip = nextIp();
    const newsletterChallenge = await solve(ctx, "newsletter-subscribe", ip);
    const wrong = await post(ctx, "/api/contact", { form: "contact", ...CONTACT }, { ip, altcha: newsletterChallenge });
    assert.strictEqual(wrong.status, 403);
    assert.strictEqual(wrong.data.code, "challenge_wrong_form");

    // Formular als «Kontakt» ausgestellt, als «Mitgliedschaft» gesendet
    const crossed = await post(ctx, "/api/contact", { ...MEMBERSHIP, form: "membership" }, { ip, altcha: await solve(ctx, "contact", ip) });
    assert.strictEqual(crossed.data.code, "challenge_wrong_form");
    assert.strictEqual(ctx.mails.length, 0);
  } finally {
    await ctx.close();
  }
});

test("Kontakt: abgelaufene Challenge wird abgewiesen, Eingaben bleiben (JSON-Antwort)", async () => {
  const ctx = await setup();
  try {
    const past = createAntispam({ env: { ...ctx.env }, logger: quiet, dbPath: ":memory:", now: () => Date.now() - 3 * 60 * 60 * 1000 });
    const challenge = await past.issueChallenge("contact");
    past.close();
    const solution = await solveChallenge({ challenge, deriveKey });
    const altcha = Buffer.from(JSON.stringify({ challenge, solution })).toString("base64");
    const res = await post(ctx, "/api/contact", { form: "contact", ...CONTACT }, { altcha });
    assert.strictEqual(res.status, 400);
    assert.strictEqual(res.data.code, "challenge_expired");
    assert.strictEqual(ctx.mails.length, 0);
  } finally {
    await ctx.close();
  }
});

test("Kontakt: Mehrfachübermittlung und parallele Anfragen mit derselben Lösung", async () => {
  const ctx = await setup();
  try {
    const ip = nextIp();
    const altcha = await solve(ctx, "contact", ip);
    const first = await post(ctx, "/api/contact", { form: "contact", ...CONTACT }, { ip, altcha });
    assert.strictEqual(first.status, 200);
    const replay = await post(ctx, "/api/contact", { form: "contact", ...CONTACT }, { ip, altcha });
    assert.strictEqual(replay.status, 409);
    assert.strictEqual(replay.data.code, "challenge_used");

    const parallelIp = nextIp();
    const shared = await solve(ctx, "contact", parallelIp);
    const results = await Promise.all(
      Array.from({ length: 10 }, () => post(ctx, "/api/contact", { form: "contact", ...CONTACT }, { ip: parallelIp, altcha: shared }))
    );
    assert.strictEqual(results.filter((r) => r.status === 200).length, 1);
    assert.strictEqual(results.filter((r) => r.status === 409).length, 9);
    assert.strictEqual(ctx.mails.length, 2);
  } finally {
    await ctx.close();
  }
});

test("Kontakt: Honeypot gibt scheinbar Erfolg, sendet aber nichts", async () => {
  const ctx = await setup();
  try {
    const res = await post(ctx, "/api/contact", { form: "contact", ...CONTACT, website: "https://spam.example" });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.data.redirect, "/danke/");
    const classic = await post(ctx, "/api/contact", { form: "membership", ...MEMBERSHIP, website: "x" }, { json: false });
    assert.strictEqual(classic.status, 303);
    assert.strictEqual(classic.headers.get("location"), "/danke/mitgliedschaft/");
    assert.strictEqual(ctx.mails.length, 0);
  } finally {
    await ctx.close();
  }
});

test("Kontakt: fünf je IP in 15 Minuten; IPv6 zählt je /64; andere Adresse frei", async () => {
  const ctx = await setup();
  try {
    const ip = nextIp();
    for (let i = 0; i < 5; i += 1) {
      assert.strictEqual((await submit(ctx, "/api/contact", "contact", CONTACT, { ip })).status, 200, `Einsendung ${i + 1}`);
    }
    const sixth = await submit(ctx, "/api/contact", "contact", CONTACT, { ip });
    assert.strictEqual(sixth.status, 429);
    assert.strictEqual(sixth.data.code, "rate_limited");
    assert.match(sixth.data.message, /in etwa 15 Minuten/);
    assert.ok(Number(sixth.headers.get("retry-after")) > 800);
    assert.strictEqual((await submit(ctx, "/api/contact", "contact", CONTACT, { ip: nextIp() })).status, 200);

    for (let i = 1; i <= 5; i += 1) {
      assert.strictEqual((await submit(ctx, "/api/contact", "contact", CONTACT, { ip: `2001:db8:a:b::${i}` })).status, 200);
    }
    assert.strictEqual((await submit(ctx, "/api/contact", "contact", CONTACT, { ip: "2001:db8:a:b:ffff::9" })).status, 429);
    assert.strictEqual((await submit(ctx, "/api/contact", "contact", CONTACT, { ip: "2001:db8:a:c::1" })).status, 200);
    assert.strictEqual(ctx.mails.length, 12);
  } finally {
    await ctx.close();
  }
});

test("Formularübergreifendes Limit zählt auch abgewiesene Versuche", async () => {
  const ctx = await setup({ RATE_LIMIT_SUBMIT_ANY: "3/15m" });
  try {
    const ip = nextIp();
    for (let i = 0; i < 3; i += 1) {
      assert.strictEqual((await post(ctx, "/api/contact", { form: "contact", ...CONTACT }, { ip })).data.code, "challenge_missing");
    }
    const blocked = await submit(ctx, "/api/newsletter-subscribe", "newsletter-subscribe", { email: "x@example.ch", privacy: "on" }, { ip });
    assert.strictEqual(blocked.status, 429);
    assert.deepStrictEqual(ctx.listmonk.state.calls, []);
  } finally {
    await ctx.close();
  }
});

test("IPv6: zusätzliches Limit je /48, damit viele /64 eines Kunden es nicht vervielfachen", async () => {
  const ctx = await setup({ RATE_LIMIT_SUBMIT_ANY_NET: "3/15m" });
  try {
    for (let i = 1; i <= 3; i += 1) {
      assert.strictEqual((await submit(ctx, "/api/contact", "contact", CONTACT, { ip: `2001:db8:77:${i}::1` })).status, 200);
    }
    const fourth = await submit(ctx, "/api/contact", "contact", CONTACT, { ip: "2001:db8:77:4::1" });
    assert.strictEqual(fourth.status, 429, "viertes /64 im selben /48");
    assert.strictEqual((await submit(ctx, "/api/contact", "contact", CONTACT, { ip: "2001:db8:78:1::1" })).status, 200, "anderes /48");
    assert.strictEqual((await submit(ctx, "/api/contact", "contact", CONTACT, { ip: "198.51.100.200" })).status, 200, "IPv4 unberührt");
  } finally {
    await ctx.close();
  }
});

test("Tageslimit zählt nur Einsendungen mit gelöster Challenge; billige Versuche sperren nur kurz", async () => {
  const ctx = await setup({ RATE_LIMIT_SUBMIT_VERIFIED: "2/24h", RATE_LIMIT_SUBMIT_ANY: "8/15m" });
  try {
    const ip = nextIp();
    for (let i = 0; i < 5; i += 1) {
      assert.strictEqual((await post(ctx, "/api/contact", { form: "contact", ...CONTACT }, { ip })).data.code, "challenge_missing");
    }
    assert.strictEqual((await submit(ctx, "/api/contact", "contact", CONTACT, { ip })).status, 200);
    assert.strictEqual((await submit(ctx, "/api/newsletter-subscribe", "newsletter-subscribe", { email: "t@example.ch", privacy: "on" }, { ip })).status, 200);
    const third = await submit(ctx, "/api/contact", "contact", CONTACT, { ip });
    assert.strictEqual(third.status, 429);
    assert.ok(Number(third.headers.get("retry-after")) > 20 * 60 * 60, "Tagesfenster");
    assert.ok(ctx.logs.length === 0 || !ctx.logs.some((l) => l.includes(ip)), "keine IP im Protokoll");
  } finally {
    await ctx.close();
  }
});

test("Unlesbare Client-Adresse: gemeinsamer Zähler statt keinem Limit", async () => {
  const ctx = await setup({ RATE_LIMIT_CONTACT: "1/15m" });
  try {
    assert.strictEqual((await submit(ctx, "/api/contact", "contact", CONTACT, { ip: "unsinn-1" })).status, 200);
    const second = await submit(ctx, "/api/contact", "contact", CONTACT, { ip: "unsinn-2" });
    assert.strictEqual(second.status, 429);
  } finally {
    await ctx.close();
  }
});

test("Newsletter: Gmail-Varianten derselben Adresse teilen sich das Mail-Limit", async () => {
  const ctx = await setup();
  try {
    for (const email of ["leserin@gmail.com", "le.ser.in@gmail.com", "Leserin+x@googlemail.com"]) {
      assert.strictEqual((await submit(ctx, "/api/newsletter-subscribe", "newsletter-subscribe", { email, privacy: "on" })).status, 200);
    }
    assert.strictEqual(optinMails(ctx).length, 1);
  } finally {
    await ctx.close();
  }
});

test("Kontakt: Pflichtfelder, Längen und SMTP-Fehler (kein Scheinerfolg)", async () => {
  const ctx = await setup();
  try {
    const noMessage = await submit(ctx, "/api/contact", "contact", { ...CONTACT, message: "" });
    assert.strictEqual(noMessage.status, 400);
    assert.strictEqual(noMessage.data.code, "invalid_input");
    const badMail = await submit(ctx, "/api/contact", "contact", { ...CONTACT, email: "kein-mail" });
    assert.match(badMail.data.message, /gültige E-Mail/);
    const tooLong = await submit(ctx, "/api/contact", "contact", { ...CONTACT, message: "x".repeat(10001) });
    assert.match(tooLong.data.message, /zu lang/);
    assert.strictEqual(ctx.mails.length, 0);
  } finally {
    await ctx.close();
  }
  const failing = await setup({}, {
    sendMail: async () => {
      throw Object.assign(new Error("550 <anna@example.ch> rejected"), { code: "EENVELOPE", responseCode: 550 });
    },
  });
  try {
    const res = await submit(failing, "/api/contact", "contact", CONTACT);
    assert.strictEqual(res.status, 502);
    assert.strictEqual(res.data.ok, false);
    assert.strictEqual(res.data.code, "delivery_failed");
    const classic = await submit(failing, "/api/contact", "contact", CONTACT, { json: false });
    assert.strictEqual(classic.status, 502);
    assert.match(classic.text, /Übermittlung fehlgeschlagen/);
  } finally {
    await failing.close();
  }
});

test("Produktion ohne Sicherheitskonfiguration: keine Einsendung, keine Challenge", async () => {
  const ctx = await setup({ ANTISPAM_SECRET: "" });
  try {
    const challenge = await fetch(`${ctx.base}/api/altcha/challenge?form=contact`);
    assert.strictEqual(challenge.status, 503);
    const res = await post(ctx, "/api/contact", { form: "contact", ...CONTACT }, { altcha: "egal" });
    assert.strictEqual(res.status, 503);
    assert.strictEqual(res.data.code, "unavailable");
    const nl = await post(ctx, "/api/newsletter-subscribe", { form: "newsletter-subscribe", email: "a@example.ch", privacy: "on" }, { altcha: "egal" });
    assert.strictEqual(nl.status, 503);
    assert.strictEqual(ctx.mails.length, 0);
    assert.deepStrictEqual(ctx.listmonk.state.calls, []);
  } finally {
    await ctx.close();
  }
});

// ── Mitgliedschaft, Anmeldung, Meldung ────────────────────────────────────────

test("Mitgliedschaft: eigene Vorlage, Danke-Seite, fünf je IP und Stunde", async () => {
  const ctx = await setup();
  try {
    const ip = nextIp();
    for (let i = 0; i < 5; i += 1) {
      const res = await submit(ctx, "/api/contact", "membership", MEMBERSHIP, { ip });
      assert.strictEqual(res.data.redirect, "/danke/mitgliedschaft/");
    }
    assert.strictEqual((await submit(ctx, "/api/contact", "membership", MEMBERSHIP, { ip })).status, 429);
    assert.strictEqual(ctx.mails.length, 5);
    assert.strictEqual(ctx.mails[0].subject, "Mitgliedschaftsanfrage");
    assert.match(ctx.mails[0].html, /Aktivmitgliedschaft/);
    const missing = await submit(ctx, "/api/contact", "membership", { ...MEMBERSHIP, membership_type: "" });
    assert.strictEqual(missing.status, 400);
  } finally {
    await ctx.close();
  }
});

test("Anmeldung: Eingangsbestätigung nur für offenen Termin und höchstens fünf je Adresse und Tag", async () => {
  const ctx = await setup({ RATE_LIMIT_REGISTRATION_RECIPIENT: "2/24h" });
  try {
    const first = await submit(ctx, "/api/contact", "registration", REGISTRATION);
    assert.strictEqual(first.data.redirect, "/danke/");
    assert.strictEqual(ctx.mails.length, 2);
    assert.strictEqual(ctx.mails[0].subject, "Anmeldung: Einkehrtag");
    assert.match(ctx.mails[0].text, /Anzahl Personen: 2/);
    assert.strictEqual(ctx.mails[1].to, "carla@example.ch");
    assert.match(ctx.mails[1].subject, /Anmeldung erhalten: Einkehrtag/);
    assert.doesNotMatch(ctx.mails[1].text, /Carla/, "keine Eingaben in der Bestätigung");

    await submit(ctx, "/api/contact", "registration", { ...REGISTRATION, email: "Carla+2@Example.ch" });
    assert.strictEqual(ctx.mails.length, 4);
    const third = await submit(ctx, "/api/contact", "registration", REGISTRATION);
    assert.strictEqual(third.status, 200, "Anmeldung geht an die Redaktion");
    assert.strictEqual(ctx.mails.length, 5, "aber keine weitere Bestätigung");
    assert.match(ctx.mails[4].text, /keine weitere Bestätigung/);

    const unknownEvent = await submit(ctx, "/api/contact", "registration", { ...REGISTRATION, email: "eva@example.ch", event: "Gibt es nicht" });
    assert.strictEqual(unknownEvent.status, 200);
    assert.strictEqual(ctx.mails.length, 6);
    assert.match(ctx.mails[5].text, /nicht in den Termin-Dateien/);

    const noName = await submit(ctx, "/api/contact", "registration", { ...REGISTRATION, first_name: "", last_name: "" });
    assert.strictEqual(noName.status, 400);
  } finally {
    await ctx.close();
  }
});

test("Anmeldung: zehn je IP und Stunde; schnelles Ausfüllen allein ist kein Ablehnungsgrund mehr", async () => {
  const ctx = await setup({ RATE_LIMIT_REGISTRATION_RECIPIENT: "100/24h" });
  try {
    const ip = nextIp();
    for (let i = 0; i < 10; i += 1) {
      assert.strictEqual((await submit(ctx, "/api/contact", "registration", { ...REGISTRATION, elapsed: "0" }, { ip })).status, 200);
    }
    assert.strictEqual((await submit(ctx, "/api/contact", "registration", REGISTRATION, { ip })).status, 429);
  } finally {
    await ctx.close();
  }
});

test("Meldung liturgischer Missbräuche: Pflichtangaben, Vorlage, fünf je IP und Stunde", async () => {
  const ctx = await setup();
  try {
    const needsOutcome = await submit(ctx, "/api/contact", "report", { ...REPORT, reported_elsewhere: "ja" });
    assert.strictEqual(needsOutcome.status, 400);
    assert.match(needsOutcome.data.message, /Ergebnis/);
    const ip = nextIp();
    for (let i = 0; i < 5; i += 1) {
      assert.strictEqual((await submit(ctx, "/api/contact", "report", REPORT, { ip })).status, 200);
    }
    assert.strictEqual((await submit(ctx, "/api/contact", "report", REPORT, { ip })).status, 429);
    assert.strictEqual(ctx.mails[0].subject, "Meldung liturgische Missbräuche");
    assert.match(ctx.mails[0].html, /anonym/);
  } finally {
    await ctx.close();
  }
});

// ── Newsletter ────────────────────────────────────────────────────────────────

const optinMails = (ctx) => ctx.listmonk.state.calls.filter((c) => c.startsWith("optin-mail"));

test("Newsletter: neue Adresse bekommt eine Opt-in-Mail, Wiederholung innert 30 Minuten keine", async () => {
  const ctx = await setup();
  try {
    const first = await submit(ctx, "/api/newsletter-subscribe", "newsletter-subscribe", { email: "Neu@Example.ch", name: "Neu", privacy: "on" });
    assert.strictEqual(first.status, 200);
    assert.strictEqual(first.data.ok, true);
    assert.deepStrictEqual(optinMails(ctx), ["optin-mail neu@example.ch"]);
    assert.strictEqual(ctx.listmonk.state.subscribers[0].lists[0], "unconfirmed", "Double-Opt-in: erst unbestätigt");

    const again = await submit(ctx, "/api/newsletter-subscribe", "newsletter-subscribe", { email: "neu@example.ch", privacy: "on" });
    assert.strictEqual(again.status, 200);
    assert.deepStrictEqual(again.data, first.data, "gleiche Antwort");
    assert.strictEqual(optinMails(ctx).length, 1, "keine zweite Bestätigungsmail innert 30 Minuten");
  } finally {
    await ctx.close();
  }
});

test("Newsletter: Antwort verrät nicht, ob eine Adresse eingetragen ist; Bestätigte werden nicht angeschrieben", async () => {
  const ctx = await setup();
  try {
    addSubscriber(ctx.listmonk, "bestaetigt@example.ch", "confirmed");
    addSubscriber(ctx.listmonk, "offen@example.ch", "unconfirmed");
    const gone = addSubscriber(ctx.listmonk, "abgemeldet@example.ch", "unsubscribed");
    addSubscriber(ctx.listmonk, "gesperrt@example.ch", "unsubscribed", "blocklisted");
    addSubscriber(ctx.listmonk, "andere-liste@example.ch", null);

    const answers = [];
    for (const email of ["bestaetigt@example.ch", "offen@example.ch", "abgemeldet@example.ch", "gesperrt@example.ch", "andere-liste@example.ch", "unbekannt@example.ch"]) {
      const res = await submit(ctx, "/api/newsletter-subscribe", "newsletter-subscribe", { email, privacy: "on" });
      assert.strictEqual(res.status, 200, email);
      answers.push(res.text);
    }
    assert.strictEqual(new Set(answers).size, 1, "identische Antworten");
    assert.deepStrictEqual(optinMails(ctx).sort(), [
      "optin-mail abgemeldet@example.ch",
      "optin-mail andere-liste@example.ch",
      "optin-mail offen@example.ch",
      "optin-mail unbekannt@example.ch",
    ]);
    assert.strictEqual(gone.lists[0], "unconfirmed", "früher Abgemeldete werden erst nach erneuter Bestätigung wieder Abonnenten");
  } finally {
    await ctx.close();
  }
});

test("Newsletter: höchstens drei Bestätigungsmails je Empfänger und Tag", async () => {
  const ctx = await setup({ RATE_LIMIT_NEWSLETTER_RECIPIENT: "3/24h" });
  try {
    addSubscriber(ctx.listmonk, "geduldig@example.ch", "unconfirmed");
    for (let i = 0; i < 5; i += 1) {
      assert.strictEqual((await submit(ctx, "/api/newsletter-subscribe", "newsletter-subscribe", { email: i % 2 ? "Geduldig+x@example.ch" : "geduldig@example.ch", privacy: "on" })).status, 200);
    }
    assert.strictEqual(optinMails(ctx).length, 3);
  } finally {
    await ctx.close();
  }
});

test("Newsletter: Fehler nach der Antwort verraten nichts, werden protokolliert und geben das Limit frei", async () => {
  const ctx = await setup();
  try {
    // Steht nur auf einer anderen Liste und dem API-Benutzer fehlt subscribers:get_all: Die Suche findet die
    // Adresse nicht, das Anlegen kollidiert (409).
    const hidden = addSubscriber(ctx.listmonk, "versteckt@example.ch", null);
    hidden.hiddenFromSearch = true;
    const known = await submit(ctx, "/api/newsletter-subscribe", "newsletter-subscribe", { email: "versteckt@example.ch", privacy: "on" });
    const fresh = await submit(ctx, "/api/newsletter-subscribe", "newsletter-subscribe", { email: "frisch@example.ch", privacy: "on" });
    assert.strictEqual(known.status, 200);
    assert.strictEqual(known.text, fresh.text, "gleiche Antwort wie für eine neue Adresse");
    assert.ok(ctx.logs.some((l) => /subscribers:get_all und lists:get_all/.test(l)), "Hinweis auf fehlende Rechte im Protokoll");
    assert.ok(!ctx.logs.some((l) => l.includes("versteckt@")), "keine Adresse im Protokoll");

    // Listmonk scheitert beim Anlegen: Antwort wie immer, Limit wieder frei, der nächste Versuch geht durch
    ctx.listmonk.state.failCreate = true;
    const failed = await submit(ctx, "/api/newsletter-subscribe", "newsletter-subscribe", { email: "pech@example.ch", privacy: "on" });
    assert.strictEqual(failed.text, fresh.text);
    ctx.listmonk.state.failCreate = false;
    await submit(ctx, "/api/newsletter-subscribe", "newsletter-subscribe", { email: "pech@example.ch", privacy: "on" });
    assert.ok(ctx.listmonk.state.created.some((c) => c.email === "pech@example.ch"), "zweiter Versuch nicht vom Limit blockiert");
  } finally {
    await ctx.close();
  }
});

test("Newsletter: Steuerzeichen im Namen werden entfernt (kein Fehler nur für neue Adressen)", async () => {
  const ctx = await setup();
  try {
    addSubscriber(ctx.listmonk, "bekannt@example.ch", "unconfirmed");
    const fresh = await submit(ctx, "/api/newsletter-subscribe", "newsletter-subscribe", { email: "neu@example.ch", name: "An\u0000na\u0007\u202e", privacy: "on" });
    const known = await submit(ctx, "/api/newsletter-subscribe", "newsletter-subscribe", { email: "bekannt@example.ch", name: "An\u0000na", privacy: "on" });
    assert.strictEqual(fresh.status, 200);
    assert.strictEqual(fresh.text, known.text);
    assert.deepStrictEqual(ctx.listmonk.state.created, [{ email: "neu@example.ch", name: "Anna" }]);
    assert.ok(!ctx.logs.some((l) => /nicht ausgeführt/.test(l)));
  } finally {
    await ctx.close();
  }
});

test("Newsletter: Antwortzeit hängt nicht davon ab, ob Listmonk oder der Mailversand lange brauchen", async () => {
  const ctx = await setup({}, { minResponseMs: 300 });
  try {
    ctx.listmonk.state.slowCreateMs = 1500;
    addSubscriber(ctx.listmonk, "bestaetigt@example.ch", "confirmed");
    const ip = nextIp();
    const altcha = await solve(ctx, "newsletter-subscribe", ip);
    const started = Date.now();
    const res = await fetch(`${ctx.base}/api/newsletter-subscribe`, {
      method: "POST",
      body: new URLSearchParams({ form: "newsletter-subscribe", email: "langsam@example.ch", privacy: "on", altcha }),
      headers: { Accept: "application/json", "X-Forwarded-For": ip },
    });
    await res.text();
    const slow = Date.now() - started;
    await ctx.idle();
    const confirmed = await submit(ctx, "/api/newsletter-subscribe", "newsletter-subscribe", { email: "bestaetigt@example.ch", privacy: "on" });
    assert.ok(slow >= 290 && slow < 1000, `neue Adresse: ${slow} ms`);
    assert.ok(confirmed.ms >= 290 && confirmed.ms < 1000, `bestätigte Adresse: ${confirmed.ms} ms`);
    assert.ok(ctx.listmonk.state.created.some((c) => c.email === "langsam@example.ch"));
  } finally {
    await ctx.close();
  }
});

test("Newsletter: Entscheid nur über LISTMONK_LIST_ID, auch wenn LISTMONK_LIST_UUIDS weitere Listen nennt", async () => {
  const ctx = await setup({ LISTMONK_LIST_UUID: "", LISTMONK_LIST_UUIDS: `${LIST_UUID},${OTHER_UUID}` });
  try {
    const sub = addSubscriber(ctx.listmonk, "treu@example.ch", "confirmed");
    sub.otherLists = [{ id: 8, uuid: OTHER_UUID, name: "Andere", subscription_status: "unsubscribed" }];
    const res = await submit(ctx, "/api/newsletter-subscribe", "newsletter-subscribe", { email: "treu@example.ch", privacy: "on" });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(sub.lists[0], "confirmed", "bleibt bestätigt");
    assert.deepStrictEqual(ctx.listmonk.state.calls.filter((c) => c.startsWith("optin-mail") || c.startsWith("PUT")), []);
  } finally {
    await ctx.close();
  }
});

test("Newsletter: Einwilligung, gültige Adresse, Listmonk-Ausfall (kein Scheinerfolg), kein Aufruf ohne Prüfung", async () => {
  const ctx = await setup();
  try {
    const noConsent = await submit(ctx, "/api/newsletter-subscribe", "newsletter-subscribe", { email: "a@example.ch" });
    assert.strictEqual(noConsent.status, 400);
    assert.match(noConsent.data.message, /Datenschutzerklärung/);
    const badMail = await submit(ctx, "/api/newsletter-subscribe", "newsletter-subscribe", { email: "a@b", privacy: "on" });
    assert.strictEqual(badMail.status, 400);
    const unchecked = await post(ctx, "/api/newsletter-subscribe", { form: "newsletter-subscribe", email: "a@example.ch", privacy: "on" });
    assert.strictEqual(unchecked.data.code, "challenge_missing");
    assert.deepStrictEqual(ctx.listmonk.state.calls, [], "Listmonk erst nach bestandener Prüfung");

    ctx.listmonk.state.down = true;
    const down = await submit(ctx, "/api/newsletter-subscribe", "newsletter-subscribe", { email: "a@example.ch", privacy: "on" });
    assert.strictEqual(down.status, 502);
    assert.strictEqual(down.data.ok, false);
    assert.strictEqual(down.data.code, "newsletter_unavailable");
  } finally {
    await ctx.close();
  }
});

test("Abmeldung: Bestätigungslink nur an eingetragene Adressen, gleiche Antwort für alle", async () => {
  const ctx = await setup();
  try {
    const sub = addSubscriber(ctx.listmonk, "leser@example.ch", "confirmed");
    const known = await submit(ctx, "/api/newsletter-unsubscribe", "newsletter-unsubscribe", { email: "Leser@example.ch" });
    const unknown = await submit(ctx, "/api/newsletter-unsubscribe", "newsletter-unsubscribe", { email: "fremd@example.ch" });
    assert.strictEqual(known.status, 200);
    assert.strictEqual(known.text, unknown.text);
    assert.strictEqual(sub.lists[0], "confirmed", "noch nicht abgemeldet");
    assert.strictEqual(ctx.mails.length, 1);
    assert.strictEqual(ctx.mails[0].to, "leser@example.ch");
    const link = ctx.mails[0].text.match(/https:\/\/verafides\.example(\/api\/newsletter-unsubscribe\/confirm\?token=\S+)/)[1];
    assert.ok(!link.includes("leser"), "keine Adresse im Link");

    // Linkvorschau/Virenscanner: GET zeigt nur die Schaltfläche
    const page = await fetch(`${ctx.base}${link}`, { headers: { "X-Forwarded-For": nextIp() } });
    assert.strictEqual(page.status, 200);
    const html = await page.text();
    assert.match(html, /Abmeldung bestätigen/);
    assert.strictEqual(page.headers.get("referrer-policy"), "no-referrer");
    assert.strictEqual(sub.lists[0], "confirmed");

    const token = decodeURIComponent(link.split("token=")[1]);
    const confirm = await post(ctx, "/api/newsletter-unsubscribe/confirm", { token }, { ip: nextIp() });
    assert.strictEqual(confirm.status, 200);
    assert.strictEqual(confirm.data.title, "Abmeldung bestätigt");
    assert.strictEqual(sub.lists[0], "unsubscribed");

    const tampered = await post(ctx, "/api/newsletter-unsubscribe/confirm", { token: `${token.slice(0, -2)}xx` }, { ip: nextIp(), json: false });
    assert.strictEqual(tampered.status, 400);
    assert.match(tampered.text, /ungültig oder abgelaufen/);

    // Ein zweites Mal ist harmlos
    assert.strictEqual((await post(ctx, "/api/newsletter-unsubscribe/confirm", { token }, { ip: nextIp() })).status, 200);
  } finally {
    await ctx.close();
  }
});

test("Abmeldung: höchstens eine Bestätigungsmail je 30 Minuten, ohne Prüfung kein Listmonk-Aufruf, Fehler sichtbar", async () => {
  const ctx = await setup();
  try {
    addSubscriber(ctx.listmonk, "leser@example.ch", "confirmed");
    await submit(ctx, "/api/newsletter-unsubscribe", "newsletter-unsubscribe", { email: "leser@example.ch" });
    await submit(ctx, "/api/newsletter-unsubscribe", "newsletter-unsubscribe", { email: "leser@example.ch" });
    assert.strictEqual(ctx.mails.length, 1);

    const callsBefore = ctx.listmonk.state.calls.length;
    const unchecked = await post(ctx, "/api/newsletter-unsubscribe", { form: "newsletter-unsubscribe", email: "leser@example.ch" });
    assert.strictEqual(unchecked.data.code, "challenge_missing");
    assert.strictEqual(ctx.listmonk.state.calls.length, callsBefore);

    ctx.listmonk.state.down = true;
    const down = await submit(ctx, "/api/newsletter-unsubscribe", "newsletter-unsubscribe", { email: "leser@example.ch" });
    assert.strictEqual(down.status, 502);
  } finally {
    await ctx.close();
  }
});

test("Abmeldung: Mailserver nicht erreichbar → Fehler für alle Adressen gleich; Versandfehler danach verrät nichts", async () => {
  let reachable = false;
  let sendFails = true;
  const sent = [];
  const ctx = await setup({}, {
    verify: async () => {
      if (!reachable) throw Object.assign(new Error("connect"), { code: "ECONNREFUSED" });
    },
    sendMail: async (mail) => {
      if (sendFails) throw Object.assign(new Error("timeout"), { code: "ETIMEDOUT" });
      sent.push(mail);
    },
  });
  try {
    addSubscriber(ctx.listmonk, "leser@example.ch", "confirmed");
    const knownDown = await submit(ctx, "/api/newsletter-unsubscribe", "newsletter-unsubscribe", { email: "leser@example.ch" });
    const unknownDown = await submit(ctx, "/api/newsletter-unsubscribe", "newsletter-unsubscribe", { email: "fremd@example.ch" });
    assert.strictEqual(knownDown.status, 502);
    assert.strictEqual(knownDown.data.code, "delivery_failed");
    assert.strictEqual(knownDown.text, unknownDown.text);
    assert.ok(!ctx.listmonk.state.calls.length, "ohne Mailserver keine Listmonk-Abfrage");
  } finally {
    await ctx.close();
  }

  // Server erreichbar, aber der Versand selbst scheitert: gleiche Antwort, Limit wieder frei
  reachable = true;
  const ctx2 = await setup({}, {
    verify: async () => {},
    sendMail: async (mail) => {
      if (sendFails) throw Object.assign(new Error("timeout"), { code: "ETIMEDOUT" });
      sent.push(mail);
    },
  });
  try {
    addSubscriber(ctx2.listmonk, "leser@example.ch", "confirmed");
    const known = await submit(ctx2, "/api/newsletter-unsubscribe", "newsletter-unsubscribe", { email: "leser@example.ch" });
    const unknown = await submit(ctx2, "/api/newsletter-unsubscribe", "newsletter-unsubscribe", { email: "fremd@example.ch" });
    assert.strictEqual(known.status, 200);
    assert.strictEqual(known.text, unknown.text);
    assert.ok(ctx2.logs.some((l) => /Abmelde-Bestätigung nicht gesendet: ETIMEDOUT/.test(l)));
    sendFails = false;
    await submit(ctx2, "/api/newsletter-unsubscribe", "newsletter-unsubscribe", { email: "leser@example.ch" });
    assert.strictEqual(sent.length, 1, "zweiter Versuch nicht vom Limit blockiert");
  } finally {
    await ctx2.close();
  }
});
