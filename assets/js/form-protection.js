// Spamschutz der Formulare von verafides.ch (wird von Hugo mit den Adressen der Dateien befüllt).
//
// - Das ALTCHA-Widget löst im Hintergrund eine Rechenaufgabe, sobald jemand ins Formular klickt. Kein
//   Bilderrätsel, keine Cookies, kein externer Dienst: Widget, Worker und Challenge kommen von verafides.ch.
// - Gesendet wird per fetch. Bei einem Fehler bleiben alle Eingaben stehen und die Meldung erscheint im
//   Formular. Ist die Sicherheitsprüfung abgelaufen (langes Ausfüllen), holt das Skript still eine neue.
// - Ohne JavaScript zeigt das Formular einen Hinweis mit der E-Mail-Adresse (<noscript> im Partial).

import "{{ .widget }}";

const WORKER_URL = "{{ .worker }}";
const RETRY_CODES = ["challenge_expired", "challenge_invalid", "challenge_malformed", "challenge_missing"];
const TEXT = {
  verifying: "Einen Moment bitte, die Sicherheitsprüfung läuft …",
  sending: "Wird gesendet …",
  challenge: "Die automatische Sicherheitsprüfung ist fehlgeschlagen. Ihre Eingaben sind noch da; bitte versuchen Sie es noch einmal.",
  tooMany: "Von Ihrem Anschluss kamen in kurzer Zeit viele Anfragen. Ihre Eingaben sind noch da; bitte versuchen Sie es in einigen Minuten noch einmal.",
  unavailable: "Das Formular ist wegen eines technischen Problems vorübergehend nicht verfügbar. Ihre Eingaben wurden nicht übermittelt.",
  network: "Die Verbindung zum Server ist fehlgeschlagen. Ihre Eingaben sind noch da; bitte versuchen Sie es in einem Moment noch einmal.",
  unexpected: "Der Server hat unerwartet geantwortet. Ihre Eingaben sind noch da; bitte versuchen Sie es später noch einmal.",
};

const registry = globalThis.$altcha;
registry.algorithms.set("PBKDF2/SHA-256", () => new Worker(WORKER_URL));
registry.i18n.set("de", {
  ...(registry.i18n.get("en") || {}),
  ariaLinkLabel: "ALTCHA (offizielle Website, öffnet in neuem Tab)",
  cancel: "Abbrechen",
  close: "Prüfung schliessen",
  error: "Die Sicherheitsprüfung ist fehlgeschlagen. Bitte versuchen Sie es später noch einmal.",
  expired: "Die Sicherheitsprüfung ist abgelaufen. Bitte versuchen Sie es noch einmal.",
  footer: "Geschützt durch ALTCHA",
  label: "Sicherheitsprüfung",
  loading: "Wird geladen …",
  verificationRequired: "Sicherheitsprüfung erforderlich.",
  verified: "Geprüft",
  verifying: "Wird geprüft …",
  verify: "Prüfen",
  waitAlert: "Die Sicherheitsprüfung läuft, bitte einen Moment Geduld.",
});

function enhance(form) {
  const widget = form.querySelector("altcha-widget");
  if (!widget) return;
  const status = form.querySelector("[data-form-status]");
  const errorBox = form.querySelector("[data-form-error]");
  const successBox = form.querySelector("[data-form-success]");
  const button = form.querySelector('button[type="submit"]');
  const contact = status && status.dataset.contactUser ? `${status.dataset.contactUser}@${status.dataset.contactDomain}` : "";
  let busy = false;
  let payload = null;
  let widgetError = "";

  // Solange die Prüfung im Hintergrund läuft, markiert das Widget ein eigenes, unsichtbares Feld als Pflichtfeld.
  // Die Browserprüfung würde das Absenden dann still blockieren. Deshalb prüft das Skript die Felder selbst
  // (mit den Meldungen des Browsers) und lässt nur das Widget aus; ohne JavaScript bleibt alles wie gehabt.
  form.noValidate = true;
  const firstInvalidField = () =>
    Array.from(form.elements).find(
      (el) => !widget.contains(el) && typeof el.checkValidity === "function" && !el.checkValidity()
    );

  // Fehler beim Holen der Challenge (z. B. 429, 503) merken, um sie verständlich zu erklären
  const configureWidget = () => {
    if (typeof widget.configure !== "function") return;
    widget.configure({
      formatError: (err) => {
        widgetError = String((err && err.message) || "");
        return null;
      },
    });
  };
  configureWidget();
  widget.addEventListener("load", configureWidget);
  const challengeProblem = () => {
    const code = (widgetError.match(/responded with (\d{3})/) || [])[1];
    const base = code === "429" ? TEXT.tooMany : code === "503" ? TEXT.unavailable : TEXT.challenge;
    return contact ? `${base} Sie erreichen uns auch per E-Mail an ${contact}.` : base;
  };

  const state = () => (typeof widget.getState === "function" ? widget.getState() : "");
  const show = (el, message) => {
    if (!el) return;
    el.textContent = message || "";
    el.classList.toggle("hidden", !message);
  };
  const setStatus = (message) => {
    if (status) status.textContent = message || "";
  };
  const fail = (message) => {
    setStatus("");
    show(successBox, "");
    show(errorBox, message);
    if (errorBox) {
      errorBox.focus({ preventScroll: true });
      errorBox.scrollIntoView({ block: "nearest", behavior: "smooth" });
    }
  };
  // Jede Lösung gilt nur einmal: nach jedem Versand eine neue
  const discard = () => {
    payload = null;
    if (typeof widget.reset === "function") widget.reset();
  };

  widget.addEventListener("verified", (ev) => {
    payload = (ev.detail && ev.detail.payload) || null;
  });
  // Abgelaufen (Formular lange offen): Lösung verwerfen; beim Absenden wird eine neue Prüfung geholt, die
  // Eingaben bleiben. Nicht zurücksetzen: Geht die Uhr des Geräts vor, meldet das Widget «abgelaufen» schon
  // während der Rechnung, und ein Zurücksetzen bräche sie ab. Ob eine Lösung wirklich abgelaufen ist,
  // entscheidet der Server (Antwort challenge_expired → ein stiller neuer Versuch).
  widget.addEventListener("expired", () => {
    payload = null;
  });

  // Läuft die Rechnung schon, auf ihr Ende warten («abgelaufen» unterwegs ist kein Ende, siehe oben)
  function waitForWidget() {
    return new Promise((resolve) => {
      let timer = null;
      const finish = (value) => {
        clearTimeout(timer);
        widget.removeEventListener("statechange", onState);
        resolve(value);
      };
      const onState = (ev) => {
        const next = ev.detail && ev.detail.state;
        if (next === "verifying" || next === "expired") return;
        finish(next === "verified" ? (ev.detail && ev.detail.payload) || payload : null);
      };
      widget.addEventListener("statechange", onState);
      timer = setTimeout(() => finish(null), 120000);
    });
  }

  async function solve() {
    if (state() === "verified" && payload) return payload;
    if (state() === "verifying") return waitForWidget();
    if (typeof widget.verify !== "function") return null;
    if (state() !== "unverified") discard();
    const result = await widget.verify();
    return (result && result.payload) || null;
  }

  async function send(isRetry) {
    if (state() !== "verified") setStatus(TEXT.verifying);
    const solution = await solve();
    if (!solution) {
      const message = challengeProblem();
      widgetError = "";
      discard();
      return fail(message);
    }
    setStatus(TEXT.sending);
    const data = new FormData(form);
    data.set("altcha", solution);
    let response;
    try {
      response = await fetch(form.action, {
        method: "POST",
        body: new URLSearchParams(data),
        headers: { Accept: "application/json" },
        credentials: "same-origin",
      });
    } catch (_) {
      discard();
      return fail(TEXT.network);
    }
    discard();
    let answer = null;
    try {
      answer = await response.json();
    } catch (_) {
      answer = null;
    }
    if (!answer || typeof answer !== "object") return fail(TEXT.unexpected);
    if (answer.ok) {
      setStatus("");
      if (answer.redirect) {
        window.location.assign(answer.redirect);
        return undefined;
      }
      show(errorBox, "");
      show(successBox, [answer.title, answer.message].filter(Boolean).join(": "));
      form.querySelectorAll('input[type="email"]').forEach((input) => {
        input.value = "";
      });
      if (successBox) successBox.focus({ preventScroll: true });
      return undefined;
    }
    // Nichts wurde verarbeitet (Prüfung abgelaufen o. ä.): einmal still mit neuer Prüfung wiederholen
    if (!isRetry && RETRY_CODES.includes(answer.code)) return send(true);
    return fail(answer.message || TEXT.unexpected);
  }

  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (busy) return;
    const invalid = firstInvalidField();
    if (invalid) {
      invalid.reportValidity();
      return;
    }
    busy = true;
    show(errorBox, "");
    if (button) {
      button.disabled = true;
      button.setAttribute("aria-busy", "true");
    }
    try {
      await send(false);
    } finally {
      busy = false;
      if (button) {
        button.disabled = false;
        button.removeAttribute("aria-busy");
      }
    }
  });
}

document.querySelectorAll("form[data-protected-form]").forEach(enhance);
