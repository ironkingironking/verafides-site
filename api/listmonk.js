"use strict";

// Zugriff auf Listmonk (Newsletter) über die interne Adresse (127.0.0.1:9000), nie über die öffentliche.
// An- und Abmeldungen laufen ausschliesslich über die API von verafides.ch und damit über den Spamschutz.
//
// Benötigte Rechte des API-Benutzers (Listmonk v6 → Benutzer → Rollen), geprüft gegen Listmonk v6.1.0:
//   Benutzerrolle: subscribers:get_all, subscribers:manage, subscribers:sql_query (Suche nach E-Mail bzw.
//                  UUID) und lists:get_all (nur lesen; ohne dieses Recht verweigert Listmonk das Eintragen von
//                  Adressen, die schon auf einer anderen Liste stehen, mit HTTP 403)
//   Listenrolle:   die Newsletter-Liste mit «Abrufen» und «Verwalten» (list:get, list:manage)
// Neue Adressen legt die Admin-API an (nicht /api/public/subscription). Deshalb kann die öffentliche
// Anmeldeseite von Listmonk ausgeschaltet bleiben; die Opt-in-Mail verschickt Listmonk trotzdem selbst.
//
// Fehlermeldungen von Listmonk werden nicht ins Protokoll übernommen: Sie können E-Mail-Adressen enthalten.

const DEFAULT_TIMEOUT_MS = 10000;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

class ListmonkError extends Error {
  constructor(step, status) {
    super(`Listmonk ${step} fehlgeschlagen${status ? ` (HTTP ${status})` : ""}`);
    this.step = step;
    this.status = status || null;
  }
}

function normalizeListUuids(value) {
  if (!value) return [];
  if (Array.isArray(value)) return value.map((v) => String(v).trim()).filter(Boolean);
  return String(value).split(",").map((v) => v.trim()).filter(Boolean);
}

// Für die SQL-Bedingung der Listmonk-Suche; die Adresse ist vorher schon als E-Mail geprüft.
function sqlString(value) {
  return `'${String(value).replaceAll("'", "''")}'`;
}

function createListmonk(options = {}) {
  const env = options.env || process.env;
  const fetchImpl = options.fetch || globalThis.fetch;
  const timeoutMs = options.timeoutMs || DEFAULT_TIMEOUT_MS;
  const baseUrl = String(options.baseUrl || env.LISTMONK_BASE_URL || "").replace(/\/+$/, "");
  const username = String(options.username || env.LISTMONK_API_USERNAME || "").trim();
  const token = String(options.token || env.LISTMONK_API_TOKEN || "").trim();
  const listUuids = normalizeListUuids(options.listUuids || env.LISTMONK_LIST_UUIDS || env.LISTMONK_LIST_UUID);
  const listId = Number.parseInt(String(options.listId || env.LISTMONK_LIST_ID || ""), 10);

  const problems = [];
  if (!baseUrl) problems.push("LISTMONK_BASE_URL");
  if (!username || !token) problems.push("LISTMONK_API_USERNAME/LISTMONK_API_TOKEN");
  if (!Number.isInteger(listId) || listId < 1) problems.push("LISTMONK_LIST_ID");
  const ready = problems.length === 0;
  // An- und Abmeldung arbeiten mit genau einer Liste (LISTMONK_LIST_ID). Die UUIDs dienen nur noch dazu,
  // den Eintrag dieser Liste beim Abonnenten zu erkennen.
  const warnings = listUuids.length > 1
    ? ["LISTMONK_LIST_UUIDS nennt mehrere Listen; An- und Abmeldung betreffen nur LISTMONK_LIST_ID"]
    : [];

  async function call(step, method, urlPath, body, { auth = true } = {}) {
    const headers = { Accept: "application/json" };
    if (auth) headers.Authorization = `token ${username}:${token}`;
    if (body !== undefined) headers["Content-Type"] = "application/json";
    let response;
    try {
      response = await fetchImpl(`${baseUrl}${urlPath}`, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (_) {
      throw new ListmonkError(step, null);
    }
    if (!response.ok) {
      await response.text().catch(() => "");
      throw new ListmonkError(step, response.status);
    }
    // Listmonk leitet abgelaufene Sitzungen u. ä. auf HTML-Seiten um; nur JSON gilt als Antwort
    const text = await response.text();
    try {
      return text ? JSON.parse(text) : {};
    } catch (_) {
      throw new ListmonkError(step, response.status);
    }
  }

  async function findOne(step, condition) {
    const query = new URLSearchParams({ per_page: "2", page: "1", query: condition });
    const json = await call(step, "GET", `/api/subscribers?${query}`);
    const results = json && json.data && Array.isArray(json.data.results) ? json.data.results : null;
    if (!results) throw new ListmonkError(step, null);
    return results.find((row) => row && Number.isInteger(row.id)) || null;
  }

  // Eintrag dieses Newsletters beim Abonnenten. Entschieden wird nur über LISTMONK_LIST_ID, weil auch nur diese
  // Liste geändert wird (sonst könnte der Zustand einer anderen Liste einen Bestätigten zurückstufen).
  function listEntries(subscriber) {
    if (!subscriber || !Array.isArray(subscriber.lists)) return [];
    return subscriber.lists.filter((l) => l && l.id === listId);
  }

  return {
    ready,
    problems,
    warnings,
    listId,
    listUuids,
    listEntries,

    findByEmail(email) {
      return findOne("Suche", `subscribers.email = ${sqlString(String(email).toLowerCase())}`);
    },

    findByUuid(uuid) {
      if (!UUID_RE.test(String(uuid))) return Promise.resolve(null);
      return findOne("Suche", `subscribers.uuid = ${sqlString(String(uuid).toLowerCase())}`);
    },

    // Neue Adresse anlegen, unbestätigt. Bei Listen mit Double-Opt-in verschickt Listmonk selbst die
    // Bestätigungsmail; eingetragen ist die Person erst nach dem Klick. HTTP 409 heisst: Die Adresse gibt es
    // schon, der API-Benutzer sieht sie aber nicht (Recht subscribers:get_all fehlt) – das ist ein Fehler.
    createSubscriber(email, name) {
      return call("Anmeldung", "POST", "/api/subscribers", {
        email: String(email).toLowerCase(),
        name: name || "",
        status: "enabled",
        lists: [listId],
        preconfirm_subscriptions: false,
      });
    },

    // Bekannte Adresse wieder (unbestätigt) auf die Liste setzen; bestätigt wird erst per Opt-in-Mail
    addUnconfirmed(subscriberId) {
      return call("Listenänderung", "PUT", "/api/subscribers/lists", {
        ids: [subscriberId],
        action: "add",
        target_list_ids: [listId],
        status: "unconfirmed",
      });
    },

    sendOptin(subscriberId) {
      return call("Opt-in-Mail", "POST", `/api/subscribers/${subscriberId}/optin`, {});
    },

    unsubscribe(subscriberId) {
      return call("Abmeldung", "PUT", "/api/subscribers/lists", {
        ids: [subscriberId],
        action: "unsubscribe",
        target_list_ids: [listId],
      });
    },
  };
}

// Was eine Anmeldung auslöst. Bestätigte, gesperrte oder deaktivierte Abonnenten bekommen keine Mail.
//   create       neue Adresse, Listmonk schickt die Opt-in-Mail
//   add          Adresse bekannt, aber nicht auf dieser Liste
//   resubscribe  früher abgemeldet, wieder unbestätigt eintragen und Opt-in schicken
//   resend       eingetragen, aber noch nicht bestätigt: Opt-in erneut schicken
//   none         nichts tun
function subscribeAction(subscriber, entries) {
  if (!subscriber) return "create";
  if (subscriber.status === "blocklisted" || subscriber.status === "disabled") return "none";
  if (!entries.length) return "add";
  if (entries.every((l) => l.subscription_status === "confirmed")) return "none";
  if (entries.some((l) => l.subscription_status === "unsubscribed")) return "resubscribe";
  return "resend";
}

module.exports = { createListmonk, subscribeAction, normalizeListUuids, ListmonkError };
