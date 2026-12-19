"use strict";

// Formulare von verafides.ch: Kontakt, Mitgliedschaft, Veranstaltungsanmeldung, Meldung liturgischer
// Missbräuche, Newsletter-Anmeldung und -Abmeldung. Jeder Endpunkt läuft zuerst durch antispam.guard()
// (Honeypot, ALTCHA, Limits); erst danach werden Mails gesendet oder Listmonk aufgerufen.
//
// Antworten: Schickt der Browser «Accept: application/json» (Formular-Skript), kommt JSON zurück und die
// Eingaben bleiben im Formular stehen. Sonst (klassisches Absenden) Weiterleitung bzw. eine einfache Seite.

const fs = require("fs");
const path = require("path");
const { createAntispam } = require("./antispam");
const { createListmonk, subscribeAction } = require("./listmonk");
const { createMailer, describeMailError } = require("./mailer");

const THANK_YOU_PATH = "/danke/";
const MEMBERSHIP_THANK_YOU_PATH = "/danke/mitgliedschaft/";
const NEWSLETTER_PATH = "/unterstuetzen/informiert-bleiben/";
const DEFAULT_TO_EMAIL = "redaktion@verafides.ch";
const EVENTS_DIR = path.join(__dirname, "..", "content", "events");
const UNSUBSCRIBE_TOKEN_TTL_SECONDS = 3 * 24 * 60 * 60;
const UNSUBSCRIBE_CONFIRM_PATH = "/api/newsletter-unsubscribe/confirm";
const MAX_PERSONS = 10;

const FORM_PAGES = {
  contact: "/kontakt/",
  membership: "/unterstuetzen/mitglied-werden/",
  registration: "/aktuelles/termine/",
  report: "/aktuelles/liturgische-missbraeuche/",
  "newsletter-subscribe": NEWSLETTER_PATH,
  "newsletter-unsubscribe": NEWSLETTER_PATH,
};
const CONTACT_FORMS = ["contact", "membership", "registration", "report"];

// ── Hilfen ────────────────────────────────────────────────────────────────────

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

// Steuerzeichen (ausser Zeilenumbruch und Tab), einzelne UTF-16-Hälften, Richtungszeichen und unsichtbare
// Trenner entfernen.
// Listmonk/Postgres lehnt z. B. ein NUL-Zeichen mit einem Fehler ab; weil der Name nur beim Anlegen einer neuen
// Adresse mitgeht, würde ein solcher Fehler verraten, ob eine Adresse schon eingetragen ist.
const UNWANTED = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2028\u2029\u2066-\u2069\ufeff]/g;
function clean(value) {
  const wellFormed = typeof value.toWellFormed === "function" ? value.toWellFormed() : value.replace(/[\ud800-\udfff]/g, "\ufffd");
  return wellFormed.replace(UNWANTED, "");
}
const text = (body, name) => (typeof body[name] === "string" ? clean(body[name]).trim() : "");
const oneLine = (value) => value.replace(/[\r\n\t]+/g, " ").replace(/\s{2,}/g, " ").trim();
const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// Bewusst streng: keine Kommentare, Anführungszeichen, Gruppen oder Leerzeichen (die verwirren Adressparser),
// keine Punkte am Rand oder doppelt, Domain aus gültigen Labels mit Endung aus Buchstaben (oder xn--…).
function isEmail(value) {
  if (typeof value !== "string" || value.length > 254 || /[\u0000-\u001f\u007f-\u009f\s]/.test(value)) return false;
  const at = value.indexOf("@");
  if (at < 1 || at !== value.lastIndexOf("@")) return false;
  const local = value.slice(0, at);
  const labels = value.slice(at + 1).split(".");
  if (local.length > 64 || !/^[^<>()[\]\\,;:"]+$/.test(local) || /^\.|\.$|\.\./.test(local)) return false;
  if (labels.length < 2 || !labels.every((l) => /^[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?$/u.test(l))) return false;
  return /^(?:\p{L}{2,}|xn--[a-z0-9-]{2,})$/iu.test(labels[labels.length - 1]);
}

function wantsJson(req) {
  return String(req.get("accept") || "").toLowerCase().includes("application/json");
}

function renderPage(title, bodyHtml, backPath = "/", backLabel = "Zurück") {
  return `<!doctype html>
<html lang="de-CH">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex">
    <title>${escapeHtml(title)} · Vera Fides</title>
    <style>
      body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 0; background: #f8fafc; color: #0f172a; font-size: 1.0625rem; }
      main { max-width: 680px; margin: 48px auto; background: #fff; border: 1px solid #e2e8f0; border-radius: 14px; padding: 24px; }
      h1 { margin: 0 0 12px; font-size: 1.4rem; }
      p { margin: 0 0 18px; line-height: 1.55; }
      a { color: #0f172a; text-underline-offset: 3px; }
      button { font: inherit; border: 0; border-radius: 8px; background: #0f172a; color: #fff; padding: 10px 18px; cursor: pointer; }
      button:focus-visible, a:focus-visible { outline: 3px solid #2563eb; outline-offset: 2px; }
      @media (max-width: 720px) { main { margin: 16px; } }
    </style>
  </head>
  <body>
    <main>
      <h1>${escapeHtml(title)}</h1>
      ${bodyHtml}
      <p><a href="${escapeHtml(backPath)}">${escapeHtml(backLabel)}</a></p>
    </main>
  </body>
</html>`;
}

// Fliesstext mit Absätzen; die Kontaktadresse wird zum mailto-Link
function paragraphs(message, contactEmail) {
  return String(message)
    .split(/\n{2,}/)
    .map((part) => {
      let html = escapeHtml(part);
      if (contactEmail) {
        const safe = escapeHtml(contactEmail);
        html = html.replaceAll(safe, `<a href="mailto:${safe}">${safe}</a>`);
      }
      return `<p>${html}</p>`;
    })
    .join("\n      ");
}

function waitText(retryAfterMs) {
  const minutes = Math.max(1, Math.ceil((retryAfterMs || 0) / 60000));
  if (minutes === 1) return "in etwa einer Minute";
  if (minutes < 90) return `in etwa ${minutes} Minuten`;
  return `in etwa ${Math.round(minutes / 60)} Stunden`;
}

function errorInfo(code, { contactEmail, retryAfterMs, message }) {
  const mail = `Sie erreichen uns auch per E-Mail an ${contactEmail}.`;
  const reload = "Bitte laden Sie die Seite neu und senden Sie das Formular noch einmal.";
  switch (code) {
    case "challenge_missing":
      return { status: 400, title: "Sicherheitsprüfung fehlt", message: `Das Formular wurde ohne die automatische Sicherheitsprüfung gesendet. Sie braucht JavaScript im Browser. ${reload}\n\n${mail}` };
    case "challenge_expired":
      return { status: 400, title: "Sicherheitsprüfung abgelaufen", message: `Die automatische Sicherheitsprüfung ist abgelaufen. Bitte senden Sie das Formular noch einmal; mit der Zurück-Taste Ihres Browsers kommen Sie zu Ihren Eingaben.\n\n${mail}` };
    case "challenge_used":
      return { status: 409, title: "Bereits gesendet", message: `Diese Sicherheitsprüfung wurde bereits verwendet; das Formular ist vermutlich schon gesendet worden. Falls nicht: ${reload}` };
    case "challenge_malformed":
    case "challenge_invalid":
    case "challenge_wrong_form":
      return { status: code === "challenge_malformed" ? 400 : 403, title: "Sicherheitsprüfung nicht bestanden", message: `Die automatische Sicherheitsprüfung konnte nicht bestätigt werden. ${reload}\n\n${mail}` };
    case "rate_limited":
      return { status: 429, title: "Zu viele Anfragen", message: `Von Ihrem Anschluss sind in kurzer Zeit viele Einsendungen eingegangen. Bitte versuchen Sie es ${waitText(retryAfterMs)} noch einmal.\n\n${mail}` };
    case "invalid_input":
      return { status: 400, title: "Angaben unvollständig", message: message || "Bitte prüfen Sie Ihre Angaben." };
    case "delivery_failed":
      return { status: 502, title: "Übermittlung fehlgeschlagen", message: `Ihre Angaben konnten wegen eines technischen Problems nicht übermittelt werden. Bitte versuchen Sie es später noch einmal.\n\n${mail}` };
    case "newsletter_unavailable":
      return { status: 502, title: "Newsletter derzeit nicht erreichbar", message: `Der Newsletter-Dienst ist momentan nicht erreichbar. Ihre Anfrage wurde nicht verarbeitet. Bitte versuchen Sie es später noch einmal.\n\n${mail}` };
    case "link_invalid":
      return { status: 400, title: "Link ungültig oder abgelaufen", message: "Dieser Bestätigungslink ist ungültig oder abgelaufen. Auf der Newsletter-Seite können Sie die Abmeldung erneut anfordern. Jeder Newsletter enthält ausserdem einen direkten Abmeldelink." };
    case "unavailable":
    default:
      return { status: 503, title: "Formular vorübergehend nicht verfügbar", message: `Das Formular ist wegen eines technischen Problems vorübergehend nicht verfügbar. Ihre Angaben wurden nicht übermittelt.\n\n${mail}` };
  }
}

// ── Veranstaltungen ───────────────────────────────────────────────────────────
// Termine kommen aus content/events/. Eine Bestätigung an die angemeldete Person geht nur für einen echten,
// noch offenen Termin hinaus und enthält keine Eingaben aus dem Formular, damit sich das Formular nicht zum
// Versand beliebiger Texte an fremde Adressen missbrauchen lässt.

function loadEvents(eventsDir) {
  let files = [];
  try {
    files = fs.readdirSync(eventsDir).filter((f) => f.endsWith(".md") && !f.startsWith("_"));
  } catch (_) {
    return [];
  }
  return files.map((file) => {
    const raw = fs.readFileSync(path.join(eventsDir, file), "utf8");
    const front = (raw.match(/^---\r?\n([\s\S]*?)\r?\n---/) || [])[1] || "";
    const get = (key) => {
      const m = front.match(new RegExp(`^${key}:[ \\t]*(.+)$`, "m"));
      return m ? m[1].trim().replace(/^(["'])(.*)\1$/, "$2") : "";
    };
    return {
      slug: file.replace(/\.md$/, ""),
      title: get("title"),
      start: new Date(get("date")),
      end: new Date(get("end") || get("date")),
      location: get("location"),
      draft: get("draft") === "true",
      registration: get("registration_enabled") === "true",
    };
  });
}

// Titel (so verlinkt die Termin-Seite) oder Dateiname; offen = Anmeldung aktiv und Termin noch nicht vorbei
function findEvent(eventsDir, name, nowMs) {
  const ev = loadEvents(eventsDir).find((e) => !e.draft && (e.title === name || e.slug === name));
  if (!ev) return null;
  const endMs = ev.end.getTime();
  return { ...ev, open: ev.registration && Number.isFinite(endMs) && endMs >= nowMs };
}

function formatEventDate(date) {
  if (!Number.isFinite(date.getTime())) return "";
  const day = new Intl.DateTimeFormat("de-CH", { timeZone: "Europe/Zurich", day: "numeric", month: "long", year: "numeric" }).format(date);
  const time = new Intl.DateTimeFormat("de-CH", { timeZone: "Europe/Zurich", hour: "2-digit", minute: "2-digit" }).format(date);
  return `${day}, ${time} Uhr`;
}

// Anzahl Personen einer Anmeldung: ganze Zahl von 1 bis 10. Leer (älteres Formular) = keine Angabe.
function parsePersons(value) {
  const raw = String(value === undefined || value === null ? "" : value).trim();
  if (!raw) return null;
  const n = Number.parseInt(raw, 10);
  if (!Number.isFinite(n) || n < 1) return 1;
  return Math.min(n, MAX_PERSONS);
}
const personsLabel = (n) => (n === 1 ? "1 Person" : `${n} Personen`);

function registrationConfirmation(ev, persons) {
  const when = formatEventDate(ev.start);
  const lines = [
    "Guten Tag",
    "",
    "Vielen Dank für Ihre Anmeldung. Wir haben sie für folgende Veranstaltung erhalten:",
    "",
    ev.title,
    when,
    ev.location,
    persons ? `Angemeldet: ${personsLabel(persons)}` : "",
    "",
    "Bei Fragen antworten Sie einfach auf diese E-Mail.",
    "",
    "Freundliche Grüsse",
    "Verein Vera Fides",
    "https://verafides.ch",
  ].filter((l, i, all) => l !== "" || all[i - 1] !== "");
  const html = `<p>Guten Tag</p>
<p>Vielen Dank für Ihre Anmeldung. Wir haben sie für folgende Veranstaltung erhalten:</p>
<p><strong>${escapeHtml(ev.title)}</strong>${when ? `<br>${escapeHtml(when)}` : ""}${ev.location ? `<br>${escapeHtml(ev.location)}` : ""}${persons ? `<br>Angemeldet: ${personsLabel(persons)}` : ""}</p>
<p>Bei Fragen antworten Sie einfach auf diese E-Mail.</p>
<p>Freundliche Grüsse<br>Verein Vera Fides<br><a href="https://verafides.ch">verafides.ch</a></p>`;
  return { subject: `Anmeldung erhalten: ${ev.title}`, text: lines.join("\n"), html };
}

// Welches der vier Formulare hinter /api/contact steckt. Neue Formulare senden «form»; ältere Seiten aus dem
// Browser-Cache werden wie bisher erkannt (und scheitern dann ohnehin an der fehlenden Sicherheitsprüfung).
function resolveContactForm(body) {
  const declared = text(body, "form");
  if (CONTACT_FORMS.includes(declared)) return declared;
  const subject = text(body, "subject").toLowerCase();
  if (text(body, "report_type") === "liturgical-abuse" || (subject.includes("liturg") && subject.includes("missbrauch"))) return "report";
  if (text(body, "event")) return "registration";
  if (subject.includes("mitglied")) return "membership";
  return "contact";
}

// Pflichtfelder und Längen; → { values } oder { error }
function readFields(body, spec) {
  const values = {};
  for (const [name, rule] of Object.entries(spec)) {
    let value = text(body, name);
    if (rule.oneLine) value = oneLine(value);
    if (rule.required && !value) return { error: rule.missing || "Bitte füllen Sie alle Pflichtfelder aus." };
    if (value.length > rule.max) return { error: `Das Feld «${rule.label}» ist zu lang (höchstens ${rule.max} Zeichen).` };
    values[name] = value;
  }
  return { values };
}

const NAME = { max: 120, oneLine: true };
const EMAIL = { max: 254, oneLine: true, required: true, label: "E-Mail", missing: "Bitte geben Sie Ihre E-Mail-Adresse an." };

const CONTACT_SPECS = {
  contact: {
    name: { ...NAME, required: true, label: "Name" },
    email: EMAIL,
    subject: { max: 200, oneLine: true, required: true, label: "Betreff" },
    message: { max: 10000, required: true, label: "Nachricht" },
  },
  membership: {
    name: { ...NAME, required: true, label: "Name" },
    email: EMAIL,
    address: { max: 300, oneLine: true, label: "Adresse" },
    membership_type: { max: 60, oneLine: true, required: true, label: "Mitgliedschaft" },
    message: { max: 5000, label: "Nachricht" },
  },
  registration: {
    first_name: { ...NAME, label: "Vorname" },
    last_name: { ...NAME, label: "Name" },
    name: { ...NAME, label: "Name" },
    email: EMAIL,
    phone: { max: 40, oneLine: true, label: "Telefon" },
    event: { max: 200, oneLine: true, required: true, label: "Veranstaltung", missing: "Bitte wählen Sie die Veranstaltung über die Terminseite aus." },
    persons: { max: 4, oneLine: true, label: "Anzahl Personen" },
    message: { max: 2000, label: "Bemerkung" },
  },
  report: {
    first_name: { ...NAME, required: true, label: "Vorname" },
    last_name: { ...NAME, required: true, label: "Name" },
    email: EMAIL,
    address: { max: 300, oneLine: true, label: "Adresse" },
    phone: { max: 40, oneLine: true, label: "Telefon" },
    message: { max: 20000, required: true, label: "Sachverhalt" },
    share_permission: { max: 200, oneLine: true, required: true, label: "Weitergabe" },
    reported_elsewhere: { max: 10, oneLine: true, required: true, label: "Bereits gemeldet" },
    reported_outcome: { max: 10000, label: "Ergebnis der bisherigen Meldung" },
  },
};

// ── Einbinden ─────────────────────────────────────────────────────────────────

function mountForms(app, options = {}) {
  const env = options.env || process.env;
  const logger = options.logger || console;
  const antispam = options.antispam || createAntispam({ env, logger });
  const listmonk = options.listmonk || createListmonk({ env });
  const sendMail = options.sendMail || createMailer(env);
  const eventsDir = options.eventsDir || EVENTS_DIR;
  const now = options.now || (() => Date.now());
  const configuredPadding = Number.parseInt(String(env.NEWSLETTER_MIN_RESPONSE_MS ?? ""), 10);
  const minResponseMs = options.minResponseMs ?? (Number.isInteger(configuredPadding) && configuredPadding >= 0 ? configuredPadding : 1500);
  const siteUrl = String(env.PUBLIC_SITE_URL || "https://verafides.ch").replace(/\/+$/, "");
  const contactTo = env.CONTACT_TO_EMAIL || DEFAULT_TO_EMAIL;
  const contactEmail = env.PUBLIC_CONTACT_EMAIL || DEFAULT_TO_EMAIL;

  if (!listmonk.ready) logger.warn(`[newsletter] nicht eingerichtet, es fehlt: ${listmonk.problems.join(", ")}`);
  for (const warning of listmonk.warnings || []) logger.warn(`[newsletter] ${warning}`);

  // Gleich lange Antwortzeiten, damit die Dauer nicht verrät, ob eine Adresse eingetragen ist
  async function padResponse(startedAt) {
    const wait = minResponseMs - (Date.now() - startedAt);
    if (wait > 0) await sleep(wait);
  }

  // Newsletter: Was von der Adresse abhängt (Listmonk ändern, Mail senden), läuft nach der Antwort im
  // Hintergrund. Sonst verrieten Dauer oder Fehler, ob eine Adresse eingetragen ist. Vorher geprüft wird nur,
  // was für alle Adressen gleich ist: Listmonk antwortet (Suche) und der Mailserver ist erreichbar.
  const pending = new Set();
  function background(task) {
    const run = Promise.resolve()
      .then(task)
      .catch((err) => logger.error(`[newsletter] Hintergrundaufgabe: ${err.message}`))
      .finally(() => pending.delete(run));
    pending.add(run);
  }
  async function idle() {
    while (pending.size) await Promise.allSettled([...pending]);
  }

  // Erreichbarkeit des Mailservers (Verbindung + Anmeldung, ohne Empfänger), eine Minute zwischengespeichert
  let mailState = { at: 0, ok: true, running: null };
  function mailReachable() {
    if (typeof sendMail.verify !== "function") return Promise.resolve(true);
    if (mailState.running) return mailState.running;
    if (mailState.at && Date.now() - mailState.at < 60 * 1000) return Promise.resolve(mailState.ok);
    mailState.running = Promise.resolve()
      .then(() => sendMail.verify())
      .then(
        () => true,
        (err) => {
          logger.error(`[mail] SMTP-Server nicht erreichbar: ${describeMailError(err)}`);
          return false;
        }
      )
      .then((ok) => {
        mailState = { at: Date.now(), ok, running: null };
        return ok;
      });
    return mailState.running;
  }

  function release(limitName, email) {
    try {
      antispam.releaseRecipient(limitName, email);
    } catch (err) {
      logger.error("[newsletter] Zähler nicht zurückgesetzt:", err.code || err.message);
    }
  }

  function sendError(req, res, form, code, extra = {}) {
    const info = errorInfo(code, { contactEmail, ...extra });
    res.set("Cache-Control", "no-store");
    if (code === "rate_limited" && extra.retryAfterMs) res.set("Retry-After", String(Math.ceil(extra.retryAfterMs / 1000)));
    if (wantsJson(req)) {
      return res.status(info.status).json({ ok: false, code, title: info.title, message: info.message });
    }
    return res.status(info.status).type("html").send(renderPage(info.title, paragraphs(info.message, contactEmail), FORM_PAGES[form] || "/", "Zurück zum Formular"));
  }

  function sendSuccess(req, res, form, { redirect, title, message }) {
    res.set("Cache-Control", "no-store");
    if (wantsJson(req)) return res.json({ ok: true, redirect, title, message });
    if (redirect) return res.redirect(303, redirect);
    return res.status(200).type("html").send(renderPage(title, paragraphs(message, contactEmail), FORM_PAGES[form] || "/"));
  }

  const NEWSLETTER_SUBSCRIBED = {
    title: "Vielen Dank",
    message:
      "Falls Ihre Anmeldung noch bestätigt werden muss, erhalten Sie in den nächsten Minuten eine E-Mail mit einem Bestätigungslink. Erst nach der Bestätigung sind Sie für den Newsletter eingetragen.\n\nBitte prüfen Sie auch den Spam-Ordner. Eine weitere Bestätigungs-E-Mail senden wir frühestens nach 30 Minuten.",
  };
  const NEWSLETTER_UNSUBSCRIBE_REQUESTED = {
    title: "Abmeldung angefordert",
    message:
      "Falls diese Adresse für unseren Newsletter eingetragen ist, haben wir Ihnen eine E-Mail mit einem Bestätigungslink geschickt. Erst mit diesem Link wird die Abmeldung wirksam; so kann niemand fremde Adressen abmelden.\n\nJeder Newsletter enthält ausserdem einen direkten Abmeldelink.",
  };

  // Honeypot ausgefüllt: so tun, als sei alles gut gegangen, aber nichts tun
  const handlersFor = (form) => ({
    honeypot: (req, res) => {
      if (form === "newsletter-subscribe") return sendSuccess(req, res, form, NEWSLETTER_SUBSCRIBED);
      if (form === "newsletter-unsubscribe") return sendSuccess(req, res, form, NEWSLETTER_UNSUBSCRIBE_REQUESTED);
      return sendSuccess(req, res, form, { redirect: form === "membership" ? MEMBERSHIP_THANK_YOU_PATH : THANK_YOU_PATH });
    },
    reject: (req, res, code, extra) => sendError(req, res, form, code, extra),
  });

  const guards = {};
  for (const form of [...CONTACT_FORMS, "newsletter-subscribe", "newsletter-unsubscribe"]) {
    guards[form] = antispam.guard(form, handlersFor(form));
  }

  // ── Challenge ──
  app.get("/api/altcha/challenge", wrap(antispam.challengeHandler));

  // ── Kontakt, Mitgliedschaft, Anmeldung, Meldung ──
  app.post(
    "/api/contact",
    (req, res, next) => guards[resolveContactForm(req.body || {})](req, res, next),
    wrap(async (req, res) => {
      const form = req.antispam.form;
      const body = req.body || {};
      const read = readFields(body, CONTACT_SPECS[form]);
      if (read.error) return sendError(req, res, form, "invalid_input", { message: read.error });
      const v = read.values;
      if (!isEmail(v.email)) return sendError(req, res, form, "invalid_input", { message: "Bitte geben Sie eine gültige E-Mail-Adresse an." });

      const safe = (value) => escapeHtml(value || "(nicht angegeben)");
      let subject;
      let html;
      let mailText;
      let event = null;
      let persons = null;
      let confirmRegistration = false;

      if (form === "registration") {
        const name = oneLine([v.first_name, v.last_name].filter(Boolean).join(" ")) || v.name;
        if (!name) return sendError(req, res, form, "invalid_input", { message: "Bitte geben Sie Vorname und Name an." });
        persons = parsePersons(v.persons);
        const personsText = persons ? String(persons) : "";
        event = findEvent(eventsDir, v.event, now());
        if (event && event.open) {
          try {
            confirmRegistration = antispam.limitRecipient("REGISTRATION_RECIPIENT", v.email).allowed;
          } catch (err) {
            logger.error("[forms] Limit der Eingangsbestätigung nicht prüfbar:", err.code || err.message);
          }
          if (!confirmRegistration) antispam.securityLog("recipient_limited", { form });
        }
        const eventNote = !event
          ? "Hinweis: Dieser Termin steht nicht in den Termin-Dateien; keine Bestätigung verschickt."
          : !event.open
            ? "Hinweis: Anmeldung für diesen Termin ist geschlossen oder vorbei; keine Bestätigung verschickt."
            : confirmRegistration
              ? "Die angemeldete Person hat eine automatische Eingangsbestätigung erhalten."
              : "Hinweis: Für diese Adresse sind heute schon mehrere Anmeldungen eingegangen; keine weitere Bestätigung verschickt.";
        subject = `Anmeldung: ${v.event}`;
        html = `<h2>Neue Veranstaltungsanmeldung</h2>
<p><strong>Name:</strong> ${safe(name)}<br>
<strong>E-Mail:</strong> ${safe(v.email)}<br>
<strong>Telefon:</strong> ${safe(v.phone)}<br>
<strong>Anzahl Personen:</strong> ${safe(personsText)}<br>
<strong>Event:</strong> ${safe(v.event)}</p>
<p><strong>Bemerkung:</strong><br>${safe(v.message)}</p>
<p><em>${escapeHtml(eventNote)}</em></p>`;
        mailText = `Neue Veranstaltungsanmeldung\n\nName: ${name}\nE-Mail: ${v.email}\nTelefon: ${v.phone || "-"}\nAnzahl Personen: ${personsText || "-"}\nEvent: ${v.event}\nBemerkung: ${v.message || "-"}\n\n${eventNote}`;
      } else if (form === "membership") {
        subject = "Mitgliedschaftsanfrage";
        html = `<h2>Neue Mitgliedschaftsanfrage</h2>
<p><strong>Name:</strong> ${safe(v.name)}<br>
<strong>E-Mail:</strong> ${safe(v.email)}<br>
<strong>Mitgliedschaft:</strong> ${safe(v.membership_type)}<br>
<strong>Adresse:</strong> ${safe(v.address)}</p>
<p><strong>Nachricht:</strong><br>${safe(v.message)}</p>`;
        mailText = `Neue Mitgliedschaftsanfrage\n\nName: ${v.name}\nE-Mail: ${v.email}\nMitgliedschaft: ${v.membership_type || "-"}\nAdresse: ${v.address || "-"}\nNachricht: ${v.message || "-"}`;
      } else if (form === "report") {
        if (v.reported_elsewhere === "ja" && !v.reported_outcome) {
          return sendError(req, res, form, "invalid_input", { message: "Bitte schildern Sie kurz das Ergebnis Ihrer bisherigen Meldung." });
        }
        subject = "Meldung liturgische Missbräuche";
        html = `<h2>Neue Meldung: Liturgische Missbräuche</h2>
<p><strong>Vorname:</strong> ${safe(v.first_name)}<br>
<strong>Name:</strong> ${safe(v.last_name)}<br>
<strong>E-Mail:</strong> ${safe(v.email)}<br>
<strong>Adresse:</strong> ${safe(v.address)}<br>
<strong>Telefon:</strong> ${safe(v.phone)}</p>
<p><strong>Sachverhalt:</strong><br>${safe(v.message)}</p>
<p><strong>Weitergabe der Personalien:</strong><br>${safe(v.share_permission)}</p>
<p><strong>Bereits an andere Stelle gemeldet:</strong><br>${safe(v.reported_elsewhere)}</p>
<p><strong>Ergebnis der bisherigen Meldung:</strong><br>${safe(v.reported_outcome)}</p>`;
        mailText = `Neue Meldung: Liturgische Missbräuche\n\nVorname: ${v.first_name}\nName: ${v.last_name}\nE-Mail: ${v.email}\nAdresse: ${v.address || "-"}\nTelefon: ${v.phone || "-"}\n\nSachverhalt:\n${v.message || "-"}\n\nWeitergabe der Personalien:\n${v.share_permission || "-"}\n\nBereits an andere Stelle gemeldet:\n${v.reported_elsewhere || "-"}\n\nErgebnis der bisherigen Meldung:\n${v.reported_outcome || "-"}`;
      } else {
        subject = v.subject;
        html = `<h2>Neue Kontaktanfrage</h2>
<p><strong>Name:</strong> ${safe(v.name)}<br>
<strong>E-Mail:</strong> ${safe(v.email)}<br>
<strong>Betreff:</strong> ${safe(v.subject)}</p>
<p><strong>Nachricht:</strong><br>${safe(v.message)}</p>`;
        mailText = `Neue Kontaktanfrage\n\nName: ${v.name}\nE-Mail: ${v.email}\nBetreff: ${v.subject}\nNachricht: ${v.message || "-"}`;
      }

      try {
        await sendMail({ to: contactTo, replyTo: v.email, subject, html, text: mailText });
      } catch (err) {
        logger.error(`[forms] Versand fehlgeschlagen form=${form}: ${describeMailError(err)}`);
        return sendError(req, res, form, "delivery_failed");
      }

      // Eingangsbestätigung an die angemeldete Person; ein Fehler hier hält die Anmeldung nicht auf
      if (confirmRegistration) {
        try {
          await sendMail({ to: v.email, replyTo: contactTo, ...registrationConfirmation(event, persons) });
        } catch (err) {
          logger.error(`[forms] Eingangsbestätigung fehlgeschlagen: ${describeMailError(err)}`);
        }
      }

      return sendSuccess(req, res, form, { redirect: form === "membership" ? MEMBERSHIP_THANK_YOU_PATH : THANK_YOU_PATH });
    })
  );

  // ── Newsletter: Anmeldung ──
  // Double-Opt-in bleibt Pflicht. Bestätigte Abonnenten bekommen keine Mail, unbestätigte höchstens eine je
  // 30 Minuten und drei je Tag. Die Antwort ist immer dieselbe und verrät nicht, ob die Adresse bekannt ist.
  app.post(
    "/api/newsletter-subscribe",
    guards["newsletter-subscribe"],
    wrap(async (req, res) => {
      const form = "newsletter-subscribe";
      const body = req.body || {};
      const startedAt = Date.now();
      if (!listmonk.ready) return sendError(req, res, form, "newsletter_unavailable");
      const email = oneLine(text(body, "email")).toLowerCase();
      if (!isEmail(email)) return sendError(req, res, form, "invalid_input", { message: "Bitte geben Sie eine gültige E-Mail-Adresse an." });
      if (!text(body, "privacy")) {
        return sendError(req, res, form, "invalid_input", { message: "Bitte bestätigen Sie, dass Sie die Datenschutzerklärung akzeptieren." });
      }
      const name = oneLine(text(body, "name")).slice(0, 100);

      if (!(await mailReachable())) {
        await padResponse(startedAt);
        return sendError(req, res, form, "newsletter_unavailable");
      }
      let subscriber;
      try {
        subscriber = await listmonk.findByEmail(email);
      } catch (err) {
        logger.error(`[newsletter] Anmeldung: ${err.message}`);
        await padResponse(startedAt);
        return sendError(req, res, form, "newsletter_unavailable");
      }
      const action = subscribeAction(subscriber, listmonk.listEntries(subscriber));
      if (action !== "none") {
        let allowed = false;
        try {
          allowed = antispam.limitRecipient("NEWSLETTER_RECIPIENT", email).allowed;
        } catch (err) {
          logger.error("[newsletter] Limit nicht prüfbar:", err.code || err.message);
          await padResponse(startedAt);
          return sendError(req, res, form, "unavailable");
        }
        if (!allowed) {
          antispam.securityLog("recipient_limited", { form });
        } else {
          background(async () => {
            try {
              if (action === "create") {
                await listmonk.createSubscriber(email, name);
              } else {
                if (action === "add" || action === "resubscribe") await listmonk.addUnconfirmed(subscriber.id);
                await listmonk.sendOptin(subscriber.id);
              }
            } catch (err) {
              // Nichts ging hinaus: Zählung zurücknehmen, damit ein neuer Versuch nicht am Limit scheitert
              release("NEWSLETTER_RECIPIENT", email);
              logger.error(`[newsletter] Anmeldung nicht ausgeführt: ${err.message}`);
              if (err.status === 409) {
                logger.error("[newsletter] Die Adresse existiert in Listmonk, ist für den API-Benutzer aber unsichtbar: Rechte subscribers:get_all und lists:get_all prüfen.");
              }
            }
          });
        }
      }

      await padResponse(startedAt);
      return sendSuccess(req, res, form, NEWSLETTER_SUBSCRIBED);
    })
  );

  // ── Newsletter: Abmeldung von Hand ──
  // Das Formular meldet niemanden direkt ab: Es schickt der eingetragenen Adresse einen Bestätigungslink.
  // Die personalisierten Abmeldelinks und der One-Click-Abmeldeweg (RFC 8058) in jedem Newsletter laufen
  // weiter direkt über Listmonk, ohne Sicherheitsprüfung.
  app.post(
    "/api/newsletter-unsubscribe",
    guards["newsletter-unsubscribe"],
    wrap(async (req, res) => {
      const form = "newsletter-unsubscribe";
      const body = req.body || {};
      const startedAt = Date.now();
      if (!listmonk.ready) return sendError(req, res, form, "newsletter_unavailable");
      const email = oneLine(text(body, "email")).toLowerCase();
      if (!isEmail(email)) return sendError(req, res, form, "invalid_input", { message: "Bitte geben Sie eine gültige E-Mail-Adresse an." });

      if (!(await mailReachable())) {
        await padResponse(startedAt);
        return sendError(req, res, form, "delivery_failed");
      }
      let subscriber;
      try {
        subscriber = await listmonk.findByEmail(email);
      } catch (err) {
        logger.error(`[newsletter] Abmeldung: ${err.message}`);
        await padResponse(startedAt);
        return sendError(req, res, form, "newsletter_unavailable");
      }

      const active = subscriber && listmonk.listEntries(subscriber).some((l) => l.subscription_status !== "unsubscribed");
      if (active) {
        let allowed = false;
        try {
          allowed = antispam.limitRecipient("UNSUBSCRIBE_RECIPIENT", email).allowed;
        } catch (err) {
          logger.error("[newsletter] Limit nicht prüfbar:", err.code || err.message);
          await padResponse(startedAt);
          return sendError(req, res, form, "unavailable");
        }
        if (!allowed) {
          antispam.securityLog("recipient_limited", { form });
        } else {
          const token = antispam.signToken("newsletter-unsubscribe", { u: subscriber.uuid }, UNSUBSCRIBE_TOKEN_TTL_SECONDS);
          const link = `${siteUrl}${UNSUBSCRIBE_CONFIRM_PATH}?token=${encodeURIComponent(token)}`;
          background(async () => {
            try {
              await sendMail({
                to: email,
                replyTo: contactTo,
                subject: "Abmeldung vom Newsletter bestätigen",
                text: [
                  "Guten Tag",
                  "",
                  "Auf verafides.ch wurde die Abmeldung dieser Adresse vom Newsletter des Vereins Vera Fides angefordert.",
                  "Mit diesem Link bestätigen Sie die Abmeldung (gültig drei Tage):",
                  "",
                  link,
                  "",
                  "Haben Sie die Abmeldung nicht angefordert, können Sie diese E-Mail ignorieren. Sie bleiben dann eingetragen.",
                  "",
                  "Freundliche Grüsse",
                  "Verein Vera Fides",
                  "https://verafides.ch",
                ].join("\n"),
                html: `<p>Guten Tag</p>
<p>Auf verafides.ch wurde die Abmeldung dieser Adresse vom Newsletter des Vereins Vera Fides angefordert.</p>
<p><a href="${escapeHtml(link)}">Abmeldung bestätigen</a> (Link gültig drei Tage)</p>
<p>Haben Sie die Abmeldung nicht angefordert, können Sie diese E-Mail ignorieren. Sie bleiben dann eingetragen.</p>
<p>Freundliche Grüsse<br>Verein Vera Fides<br><a href="https://verafides.ch">verafides.ch</a></p>`,
              });
            } catch (err) {
              release("UNSUBSCRIBE_RECIPIENT", email);
              logger.error(`[newsletter] Abmelde-Bestätigung nicht gesendet: ${describeMailError(err)}`);
            }
          });
        }
      }

      await padResponse(startedAt);
      return sendSuccess(req, res, form, NEWSLETTER_UNSUBSCRIBE_REQUESTED);
    })
  );

  // ── Newsletter: Bestätigungslink der Abmeldung ──
  // GET zeigt nur eine Schaltfläche (Linkvorschauen und Virenscanner rufen Links auf und dürfen dabei
  // niemanden abmelden); abgemeldet wird erst mit dem POST.
  function confirmPreflight(req, res) {
    res.set({ "Cache-Control": "no-store", "X-Robots-Tag": "noindex", "Referrer-Policy": "no-referrer" });
    const form = "newsletter-unsubscribe";
    if (!antispam.ready || !listmonk.ready) return { done: sendError(req, res, form, "unavailable") };
    let limit;
    try {
      limit = antispam.limitIp("UNSUBSCRIBE_CONFIRM", req);
    } catch (err) {
      logger.error("[newsletter] Limit nicht prüfbar:", err.code || err.message);
      return { done: sendError(req, res, form, "unavailable") };
    }
    if (!limit.allowed) {
      antispam.securityLog("rate_limited", { form, limit: "unsubscribe_confirm" });
      return { done: sendError(req, res, form, "rate_limited", { retryAfterMs: limit.retryAfterMs }) };
    }
    const token = typeof req.query.token === "string" ? req.query.token : text(req.body || {}, "token");
    const data = antispam.readToken("newsletter-unsubscribe", token);
    if (!data || typeof data.u !== "string") {
      antispam.securityLog("link_invalid", { form });
      return { done: sendError(req, res, form, "link_invalid") };
    }
    return { token, uuid: data.u };
  }

  app.get(UNSUBSCRIBE_CONFIRM_PATH, (req, res) => {
    const check = confirmPreflight(req, res);
    if (check.done) return check.done;
    return res.status(200).type("html").send(
      renderPage(
        "Abmeldung bestätigen",
        `<p>Möchten Sie sich vom Newsletter des Vereins Vera Fides abmelden?</p>
      <form method="post" action="${UNSUBSCRIBE_CONFIRM_PATH}">
        <input type="hidden" name="token" value="${escapeHtml(check.token)}">
        <p><button type="submit">Abmeldung bestätigen</button></p>
      </form>`,
        NEWSLETTER_PATH,
        "Abbrechen"
      )
    );
  });

  app.post(
    UNSUBSCRIBE_CONFIRM_PATH,
    wrap(async (req, res) => {
      const check = confirmPreflight(req, res);
      if (check.done) return check.done;
      try {
        const subscriber = await listmonk.findByUuid(check.uuid);
        if (subscriber && listmonk.listEntries(subscriber).some((l) => l.subscription_status !== "unsubscribed")) {
          await listmonk.unsubscribe(subscriber.id);
        }
      } catch (err) {
        logger.error(`[newsletter] Abmeldung per Link: ${err.message}`);
        return sendError(req, res, "newsletter-unsubscribe", "newsletter_unavailable");
      }
      return sendSuccess(req, res, "newsletter-unsubscribe", {
        title: "Abmeldung bestätigt",
        message: "Sie sind vom Newsletter des Vereins Vera Fides abgemeldet und erhalten keine weiteren Ausgaben.",
      });
    })
  );

  return { antispam, listmonk, idle };
}

module.exports = {
  mountForms,
  resolveContactForm,
  isEmail,
  parsePersons,
  renderPage,
  FORM_PAGES,
};
