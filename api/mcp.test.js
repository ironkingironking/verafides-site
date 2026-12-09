"use strict";

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const http = require("http");
const express = require("express");
const { mountMcp, handleMessage: handle, readToolset, createRateLimiter, normalizePath, TOOLS } = require("./mcp");

const NOW = Date.parse("2026-12-09T12:00:00+01:00");
const INDEX = {
  site: { name: "Vera Fides", description: "Katholischer Verein.", url: "https://verafides.ch/" },
  pages: [
    { kind: "seite", title: "Unsere Mission", url: "https://verafides.ch/ueber/mission/", path: "/ueber/mission/", description: "Die Mission.", text: "Glaubensverkündigung und Neuevangelisierung in der Schweiz." },
    { kind: "seite", title: "Häufige Fragen", url: "https://verafides.ch/faq/", path: "/faq/", description: "", text: "Wie werde ich Mitglied? Über das Formular." },
    { kind: "beitrag", title: "Alter Beitrag", url: "https://verafides.ch/aktuelles/a/", path: "/aktuelles/a/", description: "", text: "Erster Text.", date: "2026-05-13T09:00:00+02:00" },
    { kind: "beitrag", title: "Neuer Beitrag", url: "https://verafides.ch/aktuelles/b/", path: "/aktuelles/b/", description: "", text: "Zweiter Text.", date: "2026-11-16T09:00:00+01:00" },
    { kind: "termin", title: "Einkehrtag", url: "https://verafides.ch/unterstuetzen/termine/e/", path: "/unterstuetzen/termine/e/", description: "Ein Tag der Stille.", text: "Programm folgt.", date: "2027-03-06T09:30:00+01:00", end: "2027-03-06T17:00:00+01:00", location: "Kloster, Musterweg 1, 8840 Einsiedeln", registration: true },
    { kind: "termin", title: "Wallfahrt", url: "https://verafides.ch/unterstuetzen/termine/w/", path: "/unterstuetzen/termine/w/", description: "", text: "Stand vor Ort.", date: "2026-05-31T14:00:00+02:00", end: "2026-05-31T14:00:00+02:00", location: "Einsiedeln", registration: false },
  ],
};
const context = (loadIndex = () => INDEX, now = () => NOW) => ({ toolset: readToolset(loadIndex, now) });
const ctx = context();
const handleMessage = (message, c = ctx) => handle(message, c);
const call = (name, args = {}, c = ctx) =>
  handleMessage({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }, c);
const text = (answer) => answer.result.content[0].text;

test("initialize übernimmt eine bekannte Protokollversion und fällt sonst auf den Standard zurück", async () => {
  const known = await handleMessage({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26" } }, ctx);
  assert.strictEqual(known.result.protocolVersion, "2025-03-26");
  assert.ok(known.result.capabilities.tools);
  const unknown = await handleMessage({ jsonrpc: "2.0", id: 2, method: "initialize", params: { protocolVersion: "1999-01-01" } }, ctx);
  assert.strictEqual(unknown.result.protocolVersion, "2025-06-18");
});

test("Benachrichtigungen bekommen keine Antwort, unbekannte Methoden einen Fehler", async () => {
  assert.strictEqual(await handleMessage({ jsonrpc: "2.0", method: "notifications/initialized" }, ctx), null);
  assert.strictEqual((await handleMessage({ jsonrpc: "2.0", id: 3, method: "resources/list" }, ctx)).error.code, -32601);
  assert.strictEqual((await handleMessage({ id: 3, method: "ping" }, ctx)).error.code, -32600);
  assert.deepStrictEqual((await handleMessage({ jsonrpc: "2.0", id: 4, method: "ping" }, ctx)).result, {});
});

test("tools/list nennt nur lesende Werkzeuge", async () => {
  const { tools } = (await handleMessage({ jsonrpc: "2.0", id: 1, method: "tools/list" }, ctx)).result;
  assert.strictEqual(tools.length, TOOLS.length);
  for (const tool of tools) {
    assert.strictEqual(tool.annotations.readOnlyHint, true);
    assert.strictEqual(tool.inputSchema.type, "object");
  }
});

test("Termine: kommend, vergangen, Anmeldung nur bei offenem Termin", async () => {
  const upcoming = text(await call("verafides_events"));
  assert.match(upcoming, /Einkehrtag/);
  assert.match(upcoming, /6\. März 2027, 09:30 Uhr/);
  assert.match(upcoming, /Anmeldung: über die Terminseite/);
  assert.doesNotMatch(upcoming, /Wallfahrt/);
  const past = text(await call("verafides_events", { when: "past" }));
  assert.match(past, /Wallfahrt/);
  assert.doesNotMatch(past, /Einkehrtag|Anmeldung/);
  assert.strictEqual((await call("verafides_events", { when: "bald" })).error.code, -32602);
  const none = text(await call("verafides_events", {}, context(() => INDEX, () => Date.parse("2028-01-01"))));
  assert.match(none, /keine Termine angekündigt/);
});

test("Neuigkeiten: neueste zuerst, limit begrenzt", async () => {
  const all = text(await call("verafides_news"));
  assert.ok(all.indexOf("Neuer Beitrag") < all.indexOf("Alter Beitrag"));
  const one = text(await call("verafides_news", { limit: 1 }));
  assert.doesNotMatch(one, /Alter Beitrag/);
  assert.strictEqual((await call("verafides_news", { limit: 0 })).error.code, -32602);
});

test("Suche findet ohne Rücksicht auf Umlaute und Gross-/Kleinschreibung", async () => {
  const hit = text(await call("verafides_search", { query: "glaubensverkundigung" }));
  assert.match(hit, /Unsere Mission/);
  assert.match(hit, /https:\/\/verafides\.ch\/ueber\/mission\//);
  assert.match(text(await call("verafides_search", { query: "haufige fragen" })), /Häufige Fragen \(Seite\)/);
  assert.match(text(await call("verafides_search", { query: "xyzzy" })), /Keine Treffer/);
  assert.strictEqual((await call("verafides_search", { query: "" })).error.code, -32602);
  assert.strictEqual((await call("verafides_search", {})).error.code, -32602);
});

test("Seite lesen: Adresse oder Pfad, fremde Adressen und Unbekanntes werden abgelehnt", async () => {
  assert.match(text(await call("verafides_page", { url: "https://verafides.ch/ueber/mission/?x=1#y" })), /Neuevangelisierung/);
  assert.match(text(await call("verafides_page", { url: "faq" })), /Wie werde ich Mitglied/);
  const event = text(await call("verafides_page", { url: "/unterstuetzen/termine/e/" }));
  assert.match(event, /Wo: Kloster/);
  const missing = await call("verafides_page", { url: "/gibt-es-nicht/" });
  assert.strictEqual(missing.result.isError, true);
  assert.strictEqual((await call("verafides_page", { url: "https://example.org/faq/" })).error.code, -32602);
  assert.strictEqual(normalizePath("https://evil.example/ueber/"), "");
  assert.strictEqual(normalizePath("https://www.verafides.ch/FAQ"), "/faq/");
});

test("fehlender Index und unbekanntes Werkzeug", async () => {
  const down = await call("verafides_info", {}, context(() => null));
  assert.strictEqual(down.result.isError, true);
  assert.strictEqual((await call("verafides_loeschen")).error.code, -32602);
  assert.match(text(await call("verafides_info")), /Unsere Mission: https:\/\/verafides\.ch\/ueber\/mission\//);
});

test("HTTP: POST antwortet JSON, GET 405, kaputtes JSON -32700, Drosselung 429", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vf-mcp-"));
  const indexPath = path.join(dir, "mcp-index.json");
  fs.writeFileSync(indexPath, JSON.stringify(INDEX));
  const app = express();
  app.use(express.json());
  mountMcp(app, { indexPath, requestsPerMinute: 6, now: () => NOW });
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const url = `http://127.0.0.1:${server.address().port}/api/mcp`;
  const post = (body, raw) =>
    fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: raw ? body : JSON.stringify(body) });
  try {
    const init = await post({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18" } });
    assert.strictEqual(init.status, 200);
    assert.strictEqual(init.headers.get("access-control-allow-origin"), "*");
    assert.strictEqual((await init.json()).result.serverInfo.name, "verafides");

    assert.strictEqual((await post({ jsonrpc: "2.0", method: "notifications/initialized" })).status, 202);

    const toolCall = await post({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "verafides_events", arguments: {} } });
    assert.match((await toolCall.json()).result.content[0].text, /Einkehrtag/);

    const get = await fetch(url);
    assert.strictEqual(get.status, 405);

    const broken = await post("{nicht json", true);
    assert.strictEqual(broken.status, 400);
    assert.strictEqual((await broken.json()).error.code, -32700);

    const batch = await post([{ jsonrpc: "2.0", id: 5, method: "ping" }, { jsonrpc: "2.0", method: "notifications/initialized" }]);
    assert.strictEqual((await batch.json()).length, 1);

    assert.strictEqual((await post({ jsonrpc: "2.0", id: 7, method: "ping" })).status, 429);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Drosselung: zählt je Aufrufer, wächst nicht über die Grenze, ein Stapel zählt je Nachricht", async () => {
  const limited = createRateLimiter(2);
  assert.deepStrictEqual([limited("a", 0), limited("a", 1), limited("a", 2), limited("a", 3), limited("b", 3)], [false, false, true, true, false]);
  assert.strictEqual(limited("a", 61000), false);

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vf-mcp-"));
  fs.writeFileSync(path.join(dir, "i.json"), JSON.stringify(INDEX));
  const app = express();
  app.use(express.json());
  mountMcp(app, { indexPath: path.join(dir, "i.json"), requestsPerMinute: 3 });
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const post = (body, forwarded) =>
    fetch(`http://127.0.0.1:${server.address().port}/api/mcp`, { method: "POST", headers: { "Content-Type": "application/json", "X-Forwarded-For": forwarded }, body: JSON.stringify(body) });
  const ping = { jsonrpc: "2.0", id: 1, method: "ping" };
  try {
    // Nginx hängt die echte Adresse hinten an: vordere, frei gesetzte Einträge ändern den Zähler nicht
    const statuses = [];
    for (const spoof of ["1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"]) statuses.push((await post(ping, `${spoof}, 9.9.9.9`)).status);
    assert.deepStrictEqual(statuses, [200, 200, 200, 429]);
    assert.strictEqual((await post([ping, ping, ping, ping], "8.8.8.8")).status, 429);
    assert.strictEqual((await post([ping, ping], "7.7.7.7")).status, 200);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
