"use strict";

// Bot- und Spamschutz für alle Formulare von verafides.ch.
//
// - ALTCHA (Open-Source-Kern, altcha-lib): Der Server stellt signierte Challenges aus (an den Formularzweck
//   gebunden, zeitlich begrenzt), der Browser löst sie im Hintergrund (Proof of Work, kein Bilderrätsel),
//   der Server prüft die Lösung und nimmt jede Challenge nur einmal an.
// - Limits je IP (IPv6 je /64), je Formular, formularübergreifend und je Empfängeradresse.
// - Gespeichert werden nur HMAC-Werte mit serverseitigem Schlüssel, nie IP- oder E-Mail-Adressen im Klartext,
//   und nur bis zum Ablauf des grössten Zeitfensters (höchstens 24 Stunden in der Grundeinstellung).
// - Ohne Schlüssel oder Speicher nimmt die API in Produktion keine Formulare an (503), statt ungeschützt
//   weiterzumachen. Als Produktion gilt alles ausser NODE_ENV=development oder NODE_ENV=test.
//
// Kryptografie nur aus altcha-lib und node:crypto (HMAC-SHA-256, HKDF); hier wird nichts selbst erfunden.

const crypto = require("crypto");
const net = require("net");
const path = require("path");
const { createChallenge, verifySolution, randomInt } = require("altcha-lib");
const { deriveKey } = require("altcha-lib/algorithms/pbkdf2");
const { createStore } = require("./antispam-store");

const ALGORITHM = "PBKDF2/SHA-256";
const MAX_PAYLOAD_LENGTH = 8192;
const MIN_SECRET_LENGTH = 32;
const USED_TOKEN_GRACE_MS = 5 * 60 * 1000;

// Formularzwecke: Jede Challenge gilt nur für den Zweck, für den sie ausgestellt wurde.
const FORMS = {
  contact: { limit: "CONTACT" },
  membership: { limit: "MEMBERSHIP" },
  registration: { limit: "REGISTRATION" },
  report: { limit: "REPORT" },
  "newsletter-subscribe": { limit: "NEWSLETTER_SUBSCRIBE" },
  "newsletter-unsubscribe": { limit: "NEWSLETTER_UNSUBSCRIBE" },
};

// Grundeinstellung der Limits; jede lässt sich mit RATE_LIMIT_<NAME>="5/15m,20/24h" ändern.
// Je IP heisst: IPv4-Adresse bzw. IPv6-/64. «_NET» gilt zusätzlich für das ganze IPv6-/48 (ein Kunde bekommt
// oft ein /56 oder /48 und könnte sonst jedes Limit mit Hunderten von /64 vervielfachen).
// Was ohne gelöste Rechenaufgabe zählt (Challenge-Abrufe, Einsendeversuche), sperrt nur kurz: Sonst könnte
// jemand an einem gemeinsamen Anschluss (Pfarrei, Schule) mit billigen Anfragen alle für einen Tag aussperren.
const DEFAULT_LIMITS = {
  CHALLENGE: "30/5m", // Challenges je IP
  CHALLENGE_NET: "120/5m",
  SUBMIT_ANY: "20/15m", // alle Einsendeversuche je IP, über alle Formulare, auch abgewiesene
  SUBMIT_ANY_NET: "60/15m",
  SUBMIT_VERIFIED: "100/24h", // Einsendungen mit gültiger Challenge je IP, über alle Formulare
  SUBMIT_VERIFIED_NET: "40/1h,300/24h",
  CONTACT: "5/15m",
  MEMBERSHIP: "5/1h",
  REGISTRATION: "10/1h",
  REPORT: "5/1h",
  NEWSLETTER_SUBSCRIBE: "10/1h",
  NEWSLETTER_UNSUBSCRIBE: "10/1h",
  NEWSLETTER_RECIPIENT: "1/30m,3/24h", // Bestätigungsmails je Empfänger
  UNSUBSCRIBE_RECIPIENT: "1/30m,3/24h", // Abmelde-Bestätigungen je Empfänger
  REGISTRATION_RECIPIENT: "5/24h", // Eingangsbestätigungen für Anmeldungen je Empfänger
  UNSUBSCRIBE_CONFIRM: "20/1h", // Bestätigungslinks der Abmeldung je IP
};

const UNIT_MS = { s: 1000, m: 60 * 1000, h: 60 * 60 * 1000, d: 24 * 60 * 60 * 1000 };

function parseLimits(text) {
  const windows = String(text || "")
    .split(",")
    .map((part) => part.trim())
    .filter(Boolean)
    .map((part) => {
      const m = part.match(/^(\d{1,6})\s*\/\s*(\d{1,6})\s*([smhd])$/i);
      if (!m) throw new Error(`Ungültiges Limit «${part}» (Beispiel: 5/15m)`);
      const max = Number(m[1]);
      const windowMs = Number(m[2]) * UNIT_MS[m[3].toLowerCase()];
      if (max < 1 || windowMs < 1000 || windowMs > 7 * UNIT_MS.d) throw new Error(`Limit «${part}» ausserhalb des Bereichs`);
      return { max, windowMs, label: `${max}/${m[2]}${m[3].toLowerCase()}` };
    });
  if (!windows.length) throw new Error("Leeres Limit");
  return windows;
}

function readLimits(env, warn) {
  const limits = {};
  for (const [name, fallback] of Object.entries(DEFAULT_LIMITS)) {
    const configured = env[`RATE_LIMIT_${name}`];
    try {
      limits[name] = parseLimits(configured === undefined || configured === "" ? fallback : configured);
    } catch (err) {
      warn(`RATE_LIMIT_${name}: ${err.message}; Grundeinstellung ${fallback} gilt`);
      limits[name] = parseLimits(fallback);
    }
  }
  return limits;
}

function readInt(env, name, fallback, min, max, warn) {
  const raw = env[name];
  if (raw === undefined || raw === "") return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min || n > max) {
    warn(`${name}=${raw} ungültig (erlaubt ${min}–${max}); Grundeinstellung ${fallback} gilt`);
    return fallback;
  }
  return n;
}

function isRelaxedMode(env) {
  const mode = String(env.NODE_ENV || "").trim().toLowerCase();
  return mode === "development" || mode === "test";
}

// Express «trust proxy»: Grundeinstellung loopback (Nginx auf demselben Server). Nur die Adressen vertrauter
// Proxys werden von rechts aus X-Forwarded-For entfernt; was der Aufrufer selbst vorne einträgt, zählt nicht.
function trustProxySetting(env = process.env) {
  const raw = String(env.TRUST_PROXY === undefined ? "loopback" : env.TRUST_PROXY).trim();
  if (raw === "" || raw === "false" || raw === "0") return false;
  if (/^\d+$/.test(raw)) return Number(raw);
  return raw.split(",").map((part) => part.trim()).filter(Boolean);
}

// ── IP-Adressen ───────────────────────────────────────────────────────────────

function expandIpv6(address) {
  let addr = address;
  let tailV4 = null;
  const v4 = addr.match(/(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (v4) {
    tailV4 = v4[1].split(".").map(Number);
    addr = addr.slice(0, -v4[1].length) + "0:0";
  }
  const [head, tail = null] = addr.split("::");
  const headParts = head ? head.split(":") : [];
  const tailParts = tail === null ? [] : tail ? tail.split(":") : [];
  const fill = tail === null ? 0 : 8 - headParts.length - tailParts.length;
  const groups = [...headParts, ...Array(Math.max(0, fill)).fill("0"), ...tailParts].map((g) => parseInt(g || "0", 16));
  if (groups.length !== 8 || groups.some((g) => !Number.isInteger(g) || g < 0 || g > 0xffff)) return null;
  if (tailV4) {
    groups[6] = tailV4[0] * 256 + tailV4[1];
    groups[7] = tailV4[2] * 256 + tailV4[3];
  }
  return groups;
}

// → { address, bucket, net, loopback } oder null. Bucket: IPv4 einzeln, IPv6 je /64 (ein Anschluss bekommt
// meist ein ganzes /64; einzelne Adressen daraus kann ein Angreifer beliebig wechseln). net: IPv6-/48 für die
// zusätzlichen «_NET»-Limits, bei IPv4 null.
function normalizeIp(raw) {
  let addr = String(raw || "").trim();
  if (!addr) return null;
  addr = addr.replace(/^\[|\]$/g, "").replace(/%.*$/, "");
  if (net.isIPv4(addr)) {
    return { address: addr, bucket: `4:${addr}`, net: null, loopback: addr.startsWith("127.") };
  }
  if (!net.isIPv6(addr)) return null;
  const groups = expandIpv6(addr.toLowerCase());
  if (!groups) return null;
  const isMapped = groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff;
  if (isMapped) {
    const v4 = [groups[6] >> 8, groups[6] & 255, groups[7] >> 8, groups[7] & 255].join(".");
    return { address: v4, bucket: `4:${v4}`, net: null, loopback: v4.startsWith("127.") };
  }
  const loopback = groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1;
  const hex = groups.map((g) => g.toString(16).padStart(4, "0"));
  return { address: addr, bucket: `6:${hex.slice(0, 4).join(":")}::/64`, net: `6:${hex.slice(0, 3).join(":")}::/48`, loopback };
}

// Schlüssel für die Limits einer Empfängeradresse: Gross-/Kleinschreibung und «+Zusatz» zählen nicht,
// damit name+1@…, name+2@… dasselbe Postfach nicht mehrfach anschreiben.
// Bei Gmail zählen auch Punkte im Namen nicht, und googlemail.com ist dasselbe Postfach.
function normalizeEmailForKey(email) {
  const lower = String(email || "").trim().toLowerCase();
  const at = lower.lastIndexOf("@");
  if (at < 1) return lower;
  let local = lower.slice(0, at).replace(/\+.*$/, "");
  let domain = lower.slice(at + 1).replace(/\.+$/, "");
  if (domain === "googlemail.com") domain = "gmail.com";
  if (domain === "gmail.com") local = local.replaceAll(".", "");
  return `${local}@${domain}`;
}

// ── Protokoll ─────────────────────────────────────────────────────────────────
// Nur Ereignis, Formular und Grund. Keine Adressen, keine Formularinhalte, keine Schlüssel.
// Höchstens 20 Zeilen je Ereignisart und Minute, damit eine Flut das Journal nicht füllt.

function createSecurityLog(logger = console, now = () => Date.now()) {
  const counts = new Map();
  let minute = Math.floor(now() / 60000);
  return function securityLog(event, fields = {}) {
    const current = Math.floor(now() / 60000);
    if (current !== minute) {
      for (const [key, n] of counts) {
        if (n > 20) logger.warn(`[antispam] ${key}: ${n - 20} weitere Meldungen in der letzten Minute unterdrückt`);
      }
      counts.clear();
      minute = current;
    }
    const n = (counts.get(event) || 0) + 1;
    counts.set(event, n);
    if (n > 20) return;
    const detail = Object.entries(fields)
      .filter(([, v]) => v !== undefined && v !== null && v !== "")
      .map(([k, v]) => `${k}=${String(v).replace(/[^\w./:-]/g, "_").slice(0, 60)}`)
      .join(" ");
    logger.warn(`[antispam] ${event}${detail ? ` ${detail}` : ""}`);
  };
}

// ── Hauptobjekt ───────────────────────────────────────────────────────────────

function defaultDbPath(env) {
  if (env.ANTISPAM_DB_PATH) return env.ANTISPAM_DB_PATH;
  // systemd: StateDirectory=verafides-api setzt STATE_DIRECTORY auf /var/lib/verafides-api
  const stateDir = String(env.STATE_DIRECTORY || "").split(":")[0];
  if (stateDir) return path.join(stateDir, "antispam.sqlite");
  return path.join(__dirname, "..", "data", "antispam.sqlite");
}

function createAntispam(options = {}) {
  const env = options.env || process.env;
  const logger = options.logger || console;
  const now = options.now || (() => Date.now());
  const relaxed = isRelaxedMode(env);
  const warn = (message) => logger.warn(`[antispam] ${message}`);
  const securityLog = createSecurityLog(logger, now);

  const limits = readLimits(env, warn);
  const challengeTtlSeconds = readInt(env, "ALTCHA_CHALLENGE_TTL", 20 * 60, 60, 24 * 60 * 60, warn);
  const cost = readInt(env, "ALTCHA_COST", 500, 1, 1000000, warn);
  let counterMin = readInt(env, "ALTCHA_COUNTER_MIN", 3000, 1, 0xffffffff, warn);
  let counterMax = readInt(env, "ALTCHA_COUNTER_MAX", 10000, 1, 0xffffffff, warn);
  if (counterMin > counterMax) [counterMin, counterMax] = [counterMax, counterMin];

  const problems = [];
  let secret = String(env.ANTISPAM_SECRET || "").trim();
  if (secret.length < MIN_SECRET_LENGTH || /^(generate|your|change)/i.test(secret)) {
    if (relaxed) {
      warn("ANTISPAM_SECRET fehlt; für diese Entwicklungs-/Testinstanz gilt ein zufälliger Schlüssel bis zum Neustart");
      secret = crypto.randomBytes(32).toString("hex");
    } else {
      problems.push("ANTISPAM_SECRET fehlt oder ist kürzer als 32 Zeichen");
      secret = "";
    }
  }

  let store = options.store || null;
  if (!store) {
    const file = options.dbPath || defaultDbPath(env);
    try {
      store = createStore({ file, now });
    } catch (err) {
      problems.push(`Speicher ${file} nicht verfügbar (${err.code || err.message})`);
    }
  }

  const ready = problems.length === 0;
  if (!ready) {
    logger.error(`[antispam] Formulare gesperrt: ${problems.join("; ")}. Formulare antworten mit 503, bis das behoben ist.`);
  }

  const derive = (label) => (secret ? Buffer.from(crypto.hkdfSync("sha256", secret, "verafides-antispam-v1", label, 32)) : null);
  const keys = {
    challenge: derive("altcha-challenge"),
    challengeKey: derive("altcha-derived-key"),
    rate: derive("rate-limit-id"),
    tokens: derive("signed-tokens"),
  };
  const hmacSignatureSecret = keys.challenge ? keys.challenge.toString("hex") : "";
  const hmacKeySignatureSecret = keys.challengeKey ? keys.challengeKey.toString("hex") : "";

  const pseudonym = (value) => crypto.createHmac("sha256", keys.rate).update(value).digest("base64url");

  // ── Client-Adresse ──
  const lastWarning = {};
  function warnHourly(kind, message) {
    if (relaxed || now() - (lastWarning[kind] || 0) < 60 * 60 * 1000) return;
    lastWarning[kind] = now();
    warn(message);
  }
  function clientBuckets(req) {
    const ip = normalizeIp(req.ip || (req.socket && req.socket.remoteAddress));
    if (!ip) {
      // Unlesbare Adresse (z. B. Unsinn in X-Forwarded-For, weil der Proxy den Header nur durchreicht): alle
      // solchen Anfragen teilen sich einen Zähler, damit sie nicht ohne Limit durchkommen.
      warnHourly("unreadable", "Anfrage mit unlesbarer Client-Adresse; gemeinsames Limit für alle solchen Anfragen");
      return { bucket: "unreadable", net: null };
    }
    if (ip.loopback) {
      // Kommt jede Anfrage von 127.0.0.1, gibt der Proxy die Adresse nicht weiter: Dann teilten sich alle
      // Besucher ein Limit und sperrten sich gegenseitig aus. Die IP-Limits ruhen, ALTCHA und die Limits je
      // Empfänger bleiben. Nginx muss X-Forwarded-For setzen (siehe docs/operations).
      warnHourly("loopback", "Anfrage ohne Client-Adresse (X-Forwarded-For fehlt?); IP-Limits ausgesetzt");
      return null;
    }
    return { bucket: ip.bucket, net: ip.net };
  }

  function entry(limitName, identity) {
    const windows = limits[limitName];
    if (!windows) throw new Error(`Unbekanntes Limit ${limitName}`);
    return { key: `${limitName}:${pseudonym(identity)}`, windows };
  }

  function hit(limitName, identity) {
    if (!identity) return { allowed: true, retryAfterMs: 0 };
    const e = entry(limitName, identity);
    return store.hit(e.key, e.windows);
  }

  // Mehrere IP-Limits auf einmal (alle oder keines wird gezählt), jeweils samt «_NET»-Limit fürs IPv6-/48
  function limitIp(limitNames, req) {
    const where = clientBuckets(req);
    if (!where) return { allowed: true, retryAfterMs: 0 };
    const entries = [];
    for (const name of [].concat(limitNames)) {
      entries.push(entry(name, `ip|${where.bucket}`));
      if (where.net && limits[`${name}_NET`]) entries.push(entry(`${name}_NET`, `net|${where.net}`));
    }
    return store.hitMany(entries);
  }
  const limitRecipient = (limitName, email) => hit(limitName, `rcpt|${normalizeEmailForKey(email)}`);
  // Zählung zurücknehmen, wenn die Mail, für die gezählt wurde, nicht hinausging
  const releaseRecipient = (limitName, email) => store.release(entry(limitName, `rcpt|${normalizeEmailForKey(email)}`).key);

  // ── ALTCHA ──
  async function issueChallenge(form) {
    return createChallenge({
      algorithm: ALGORITHM,
      cost,
      counter: randomInt(counterMax, counterMin),
      deriveKey,
      hmacSignatureSecret,
      hmacKeySignatureSecret,
      expiresAt: Math.floor(now() / 1000) + challengeTtlSeconds,
      data: { form },
    });
  }

  // → { ok: true } oder { ok: false, reason: missing|malformed|invalid|expired|wrong_form|used }
  async function verifyChallenge(raw, form) {
    if (raw === undefined || raw === null || raw === "") return { ok: false, reason: "missing" };
    if (typeof raw !== "string" || raw.length > MAX_PAYLOAD_LENGTH) return { ok: false, reason: "malformed" };
    let payload;
    try {
      payload = JSON.parse(Buffer.from(raw, "base64").toString("utf8"));
    } catch (_) {
      return { ok: false, reason: "malformed" };
    }
    const challenge = payload && payload.challenge;
    const params = challenge && challenge.parameters;
    // Nur selbst ausgestellte Challenges (kein Sentinel-, kein Testmodus-, kein v1-Format)
    if (!params || typeof params !== "object" || !payload.solution || typeof payload.solution !== "object" || payload.test) {
      return { ok: false, reason: "malformed" };
    }
    if (params.algorithm !== ALGORITHM) return { ok: false, reason: "invalid" };
    let result;
    try {
      result = await verifySolution({
        challenge: { parameters: params, signature: challenge.signature },
        solution: payload.solution,
        deriveKey,
        hmacSignatureSecret,
        hmacKeySignatureSecret,
      });
    } catch (_) {
      return { ok: false, reason: "invalid" };
    }
    if (result.expired) return { ok: false, reason: "expired" };
    if (!result.verified) return { ok: false, reason: "invalid" };
    // Ab hier sind die Parameter signiert und damit vertrauenswürdig
    if (!params.data || params.data.form !== form) return { ok: false, reason: "wrong_form" };
    if (!params.expiresAt || typeof params.nonce !== "string") return { ok: false, reason: "invalid" };
    // Einmalig: Der Eintrag entsteht atomar; von parallelen Anfragen mit derselben Lösung gewinnt genau eine
    if (!store.consumeOnce(`altcha:${params.nonce}`, params.expiresAt * 1000 + USED_TOKEN_GRACE_MS)) {
      return { ok: false, reason: "used" };
    }
    return { ok: true };
  }

  // GET /api/altcha/challenge?form=<Zweck>
  async function challengeHandler(req, res) {
    res.set({ "Cache-Control": "no-store", "X-Robots-Tag": "noindex" });
    const form = String(req.query.form || "");
    if (!Object.prototype.hasOwnProperty.call(FORMS, form)) return res.status(400).json({ error: "Unbekanntes Formular." });
    if (!ready) return res.status(503).json({ error: "Formulare sind vorübergehend nicht verfügbar." });
    try {
      const limit = limitIp("CHALLENGE", req);
      if (!limit.allowed) {
        securityLog("rate_limited", { limit: "challenge", form });
        res.set("Retry-After", String(Math.ceil(limit.retryAfterMs / 1000)));
        return res.status(429).json({ error: "Zu viele Anfragen. Bitte später erneut versuchen." });
      }
      return res.json(await issueChallenge(form));
    } catch (err) {
      logger.error("[antispam] Challenge fehlgeschlagen:", err.code || err.message);
      return res.status(503).json({ error: "Formulare sind vorübergehend nicht verfügbar." });
    }
  }

  // Gemeinsame Middleware aller Formular-Endpunkte. Reihenfolge: Honeypot, Konfiguration, formularübergreifendes
  // Limit, ALTCHA (Zweck, Ablauf, einmalig), Limit des Formulars. Erst danach darf der Endpunkt Mails senden,
  // Daten ändern oder Listmonk aufrufen.
  // handlers: { honeypot(req, res), reject(req, res, code, { retryAfterMs }) }
  function guard(form, handlers) {
    if (!FORMS[form]) throw new Error(`Unbekanntes Formular ${form}`);
    return async function antispamGuard(req, res, next) {
      const body = req.body || {};
      if (typeof body.website === "string" && body.website.trim() !== "") {
        securityLog("honeypot", { form });
        return handlers.honeypot(req, res);
      }
      if (!ready) {
        securityLog("unavailable", { form });
        return handlers.reject(req, res, "unavailable");
      }
      try {
        const any = limitIp("SUBMIT_ANY", req);
        if (!any.allowed) {
          securityLog("rate_limited", { form, limit: "submit_any" });
          return handlers.reject(req, res, "rate_limited", { retryAfterMs: any.retryAfterMs });
        }
        const check = await verifyChallenge(body.altcha, form);
        if (!check.ok) {
          securityLog("challenge_rejected", { form, reason: check.reason });
          return handlers.reject(req, res, `challenge_${check.reason}`);
        }
        const own = limitIp(["SUBMIT_VERIFIED", FORMS[form].limit], req);
        if (!own.allowed) {
          securityLog("rate_limited", { form, limit: String(own.blockedBy || "form") });
          return handlers.reject(req, res, "rate_limited", { retryAfterMs: own.retryAfterMs });
        }
      } catch (err) {
        logger.error("[antispam] Prüfung fehlgeschlagen:", err.code || err.message);
        return handlers.reject(req, res, "unavailable");
      }
      req.antispam = { form };
      return next();
    };
  }

  // ── Signierte Kurzzeit-Token (Bestätigungslinks) ──
  // Format: <base64url(JSON)>.<base64url(HMAC-SHA-256)>; der Zweck steckt im signierten Inhalt.
  function signToken(purpose, data, ttlSeconds) {
    if (!keys.tokens) throw new Error("ANTISPAM_SECRET fehlt");
    const body = Buffer.from(JSON.stringify({ p: purpose, x: Math.floor(now() / 1000) + ttlSeconds, d: data })).toString("base64url");
    const mac = crypto.createHmac("sha256", keys.tokens).update(body).digest("base64url");
    return `${body}.${mac}`;
  }

  function readToken(purpose, token) {
    if (!keys.tokens || typeof token !== "string" || token.length > 2048) return null;
    const [body, mac, extra] = token.split(".");
    if (!body || !mac || extra !== undefined) return null;
    const expected = crypto.createHmac("sha256", keys.tokens).update(body).digest();
    let given;
    try {
      given = Buffer.from(mac, "base64url");
    } catch (_) {
      return null;
    }
    if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) return null;
    let parsed;
    try {
      parsed = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    } catch (_) {
      return null;
    }
    if (!parsed || parsed.p !== purpose || !Number.isFinite(parsed.x) || parsed.x * 1000 < now()) return null;
    return parsed.d;
  }

  function close() {
    if (store && !options.store) store.close();
  }

  return {
    ready,
    problems,
    relaxed,
    limits,
    settings: { algorithm: ALGORITHM, cost, counterMin, counterMax, challengeTtlSeconds },
    challengeHandler,
    guard,
    issueChallenge,
    verifyChallenge,
    limitIp,
    limitRecipient,
    releaseRecipient,
    signToken,
    readToken,
    securityLog,
    close,
  };
}

module.exports = {
  createAntispam,
  parseLimits,
  normalizeIp,
  normalizeEmailForKey,
  trustProxySetting,
  isRelaxedMode,
  FORMS,
  DEFAULT_LIMITS,
  ALGORITHM,
};
