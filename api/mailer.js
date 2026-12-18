"use strict";

// Versand über SMTP (mail.movena.ch:587, STARTTLS, Login aus SMTP_* in der .env).

const nodemailer = require("nodemailer");

function createTransport(env = process.env) {
  const host = env.SMTP_HOST || "mail.verafides.ch";
  const port = Number(env.SMTP_PORT) || 587;
  const secure = env.SMTP_SECURE === "true";
  // Feste Zeitlimits statt der Grundeinstellung von Nodemailer (bis 10 Minuten), damit eine hängende
  // Verbindung keine Anfrage minutenlang blockiert
  const transport = { host, port, secure, connectionTimeout: 15000, greetingTimeout: 10000, socketTimeout: 30000 };

  const smtpUser = String(env.SMTP_USER || "").trim();
  const smtpPass = String(env.SMTP_PASS || "").trim();
  if (smtpUser && smtpPass) {
    transport.auth = { user: smtpUser, pass: smtpPass };
    transport.requireTLS = !secure;
  }

  return nodemailer.createTransport(transport);
}

function createMailer(env = process.env) {
  async function sendMail({ to, replyTo, subject, html, text }) {
    const fromUser = String(env.SMTP_USER || "").trim() || "noreply@verafides.ch";
    const from = env.SMTP_FROM || `Verafides <${fromUser}>`;
    await createTransport(env).sendMail({ from, to, replyTo, subject, html, text });
  }
  // Verbindung und Anmeldung beim SMTP-Server prüfen, ohne etwas zu senden (unabhängig von Empfängern)
  sendMail.verify = () => createTransport(env).verify();
  return sendMail;
}

// Für das Protokoll: nur Fehlercode und SMTP-Antwortcode, nie die Antwort selbst (enthält oft Adressen).
function describeMailError(err) {
  if (!err) return "unbekannt";
  return [err.code, err.responseCode].filter(Boolean).join(" ") || "unbekannt";
}

module.exports = { createMailer, createTransport, describeMailError };
