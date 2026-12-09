"use strict";

const test = require("node:test");
const assert = require("node:assert");
const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");
const http = require("http");
const express = require("express");
const { mountMcp } = require("./mcp");
const auth = require("./mcp-auth");
const edit = require("./mcp-edit");

const NOW = Date.parse("2026-12-09T12:00:00+01:00");
const SETTINGS = {
  issuer: "https://auth.example/realms/movena",
  resource: "https://verafides.ch/api/mcp/redaktion",
  scope: "verafides-mcp",
  group: "verafides-redaktion",
  githubToken: "x",
  repo: "owner/site",
};

const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const other = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: "jwk" }), kid: "k1", use: "sig" };
const fetchKeys = async (url) =>
  url.endsWith("openid-configuration")
    ? { issuer: SETTINGS.issuer, jwks_uri: `${SETTINGS.issuer}/protocol/openid-connect/certs` }
    : { keys: [jwk] };

function token(overrides = {}, key = privateKey, header = { alg: "RS256", kid: "k1", typ: "JWT" }) {
  const claims = {
    iss: SETTINGS.issuer, aud: [SETTINGS.resource], scope: "openid verafides-mcp", typ: "Bearer",
    exp: NOW / 1000 + 300, sub: "u1", email: "Redaktion@Example.org", email_verified: true, groups: ["tenant:movena", "verafides-redaktion"],
    ...overrides,
  };
  const enc = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const data = `${enc(header)}.${enc(claims)}`;
  return `${data}.${crypto.sign("RSA-SHA256", Buffer.from(data), key).toString("base64url")}`;
}

const verify = (t) => auth.verifyToken(t, SETTINGS, auth.createKeys(fetchKeys), NOW);
const rejects = (t, status) => assert.rejects(verify(t), (err) => err.status === status);

test("Token: gültig nur mit Signatur, Aussteller, Empfänger, Scope, Gruppe und Laufzeit", async () => {
  assert.deepStrictEqual(await verify(token()), { email: "redaktion@example.org", subject: "u1" });
  await rejects(token({}, other.privateKey), 401);
  await rejects(token({ iss: "https://evil.example/realms/movena" }), 401);
  await rejects(token({ aud: "https://suite.example/mcp" }), 401);
  await rejects(token({ exp: NOW / 1000 - 120 }), 401);
  await rejects(token({ nbf: NOW / 1000 + 600 }), 401);
  await rejects(token({ typ: "ID" }), 401);
  await rejects(token({}, privateKey, { alg: "none", kid: "k1" }), 401);
  await rejects(token({}, privateKey, { alg: "RS256", kid: "fremd" }), 401);
  await rejects("kein.token", 401);
  await rejects(token({ scope: "openid mcp" }), 403);
  await rejects(token({ groups: ["tenant:movena"] }), 403);
  await rejects(token({ groups: undefined }), 403);
  await rejects(token({ email_verified: false }), 403);
  await rejects(token({ email_verified: undefined }), 403);
  await rejects(token({ email: "" }), 403);
});

test("Kopfdaten: nur genannte Schlüssel ändern sich, mehrzeilige Werte werden ganz ersetzt", () => {
  const original = [
    "---", 'title: "Abgesagt: Vortrag"', "date: 2026-11-07T17:30:00.000+01:00", "location: Bern", "summary: >-",
    "  Zeile eins", "", "", "  Zeile zwei", "draft: false", "registration_enabled: true", "custom_field: bleibt", "---", "", "Text", "",
  ].join("\n");
  const fields = edit.readFields("events", { id: "x", summary: "Neu: «kurz»", registration_enabled: false }, false, NOW);
  const result = edit.buildDocument("events", original, fields);
  assert.match(result, /^summary: "Neu: «kurz»"$/m);
  assert.doesNotMatch(result, /Zeile eins|Zeile zwei/);
  assert.match(result, /^registration_enabled: false$/m);
  assert.match(result, /^custom_field: bleibt$/m);
  assert.match(result, /^title: "Abgesagt: Vortrag"$/m);
  assert.ok(result.endsWith("---\n\nText\n"));
  // Unverändert bleibt unverändert
  assert.strictEqual(edit.buildDocument("events", original, { front: {} }), original);
  // Entfernen
  const cleared = edit.buildDocument("events", original, edit.readFields("events", { id: "x", location: "Basel", end: "" }, false, NOW));
  assert.match(cleared, /^location: "Basel"$/m);
});

test("Eingaben: Pflichtfelder, Datumsformat, unbekannte Felder, Slug", () => {
  const bad = (kind, args, isNew = true) => assert.throws(() => edit.readFields(kind, args, isNew, NOW), (e) => e.invalidParams === true);
  bad("news", { body: "x" });
  bad("news", { title: "Titel" });
  bad("events", { title: "Titel", body: "x" });
  bad("events", { title: "Titel", body: "x", date: "2027-03-06 09:30" });
  bad("events", { title: "Titel", body: "x", date: "2027-03-06T09:30:00+01:00", registration_url: "javascript:alert(1)" });
  bad("news", { title: "Titel", body: "x", location: "Bern" });
  bad("news", { id: "x" }, false);
  bad("news", { title: "Titel", body: "x", draft: "ja" });
  for (const date of ["2026-02-30T10:00:00+01:00", "2026-04-31T10:00:00+02:00", "2026-13-01T10:00:00+01:00", "2026-05-01T24:00:00+02:00", "2026-05-01T10:60:00+02:00", "1999-05-01T10:00:00+02:00"]) {
    bad("news", { title: "Titel", body: "x", date });
  }
  assert.strictEqual(edit.readFields("news", { title: "Titel", body: "x", date: "2028-02-29T10:00+01:00" }, true, NOW).front.date, "2028-02-29T10:00:00+01:00");
  for (const body of ["<script>alert(1)</script>", "<SCRIPT src=x>", "<img src=x onerror=alert(1)>", "[x](javascript:alert(1))", "[x](java\tscript:alert(1))", "<iframe src=//evil>", "<a href='data:text/html,x'>x</a>"]) {
    bad("news", { title: "Titel", body });
  }
  bad("events", { id: "x", summary: "<script>x</script>" }, false);
  const harmless = 'Text mit <a href="https://www.youtube.com/watch?v=1" target="_blank" rel="noopener noreferrer">Link</a>, ![](/uploads/bild.jpeg) und {{< youtube id="1" >}}. Konzert: 19 Uhr.';
  assert.strictEqual(edit.readFields("news", { title: "Titel", body: harmless }, true, NOW).body, harmless);
  assert.throws(() => edit.buildDocument("news", "+++\ntitle = 'x'\n+++\nText\n", { front: { draft: "true" } }), (e) => e.invalidParams === true);
  const post = edit.readFields("news", { title: "  Grüsse   aus\nBern ", body: "Text" }, true, NOW);
  assert.strictEqual(post.title, "Grüsse aus Bern");
  assert.strictEqual(post.front.date, "2026-12-09T12:00:00+01:00");
  assert.strictEqual(post.front.draft, "false");
  assert.strictEqual(edit.slugify("Über Größe & Maß: Stille!"), "ueber-groesse-mass-stille");
  assert.strictEqual(edit.zurichIso(new Date("2026-07-01T10:00:00Z")), "2026-07-01T12:00:00+02:00");
});

// Nachgestelltes GitHub: merkt sich Dateien und Aufrufe
function fakeGithub(files = {}) {
  const calls = [];
  return {
    calls,
    files,
    async readFile(dir, id) {
      const text = files[`${dir}/${id}`];
      return text === undefined ? null : { text, sha: `sha-${id}` };
    },
    async propose(input) {
      calls.push(input);
      return { url: `https://github.com/owner/site/pull/${calls.length}`, number: calls.length };
    },
    async openProposals() {
      return calls.map((c, i) => ({ title: c.title, url: `https://github.com/owner/site/pull/${i + 1}`, created: "2026-12-09T11:00:00Z" }));
    },
  };
}

test("Vorschläge: neu, Änderung, doppelt, unbekannt, unverändert, Obergrenze", async () => {
  const github = fakeGithub({ "posts/2026-11-16-altes": "---\ntitle: \"Altes\"\ndate: 2026-11-16T09:00:00.000+01:00\ndraft: false\n---\nAlt\n" });
  const tools = edit.createEditToolset({ github, now: () => NOW, proposalsPerHour: 3 });
  const me = { email: "redaktion@example.org" };

  const created = await tools.call("verafides_propose_event", { title: "Einkehrtag in Einsiedeln", date: "2027-03-06T09:30:00+01:00", end: "2027-03-06T17:00:00+01:00", location: "Kloster, 8840 Einsiedeln", body: "Programm folgt." }, me);
  assert.match(created.text, /noch nicht öffentlich: https:\/\/github\.com\/owner\/site\/pull\/1/);
  const first = github.calls[0];
  assert.strictEqual(first.dir, "events");
  assert.strictEqual(first.id, "2027-03-06-0930-einkehrtag-in-einsiedeln");
  assert.match(first.branch, /^mcp\/20261209110000-einkehrtag-in-einsiedeln-[0-9a-f]{4}$/);
  assert.strictEqual(first.sha, undefined);
  assert.strictEqual(
    first.text,
    '---\ntitle: "Einkehrtag in Einsiedeln"\ndate: 2027-03-06T09:30:00+01:00\nlocation: "Kloster, 8840 Einsiedeln"\ndraft: false\nregistration_enabled: false\nend: 2027-03-06T17:00:00+01:00\n---\nProgramm folgt.\n'
  );
  assert.doesNotMatch(first.body + first.title + first.message, /redaktion@example\.org/);

  const changed = await tools.call("verafides_propose_news", { id: "2026-11-16-altes", body: "Neu" }, me);
  assert.match(changed.text, /pull\/2/);
  assert.strictEqual(github.calls[1].sha, "sha-2026-11-16-altes");
  assert.match(github.calls[1].text, /^title: "Altes"$/m);
  assert.ok(github.calls[1].text.endsWith("---\nNeu\n"));
  assert.match(github.calls[1].title, /Aktuelles: Altes \(Änderung\)/);
  github.files["posts/zitat"] = '---\ntitle: "Der \\"wahre\\" Glaube"\ndraft: false\n---\nText\n';
  await tools.call("verafides_propose_news", { id: "zitat", draft: true }, { email: "andere@example.org", subject: "u2" });
  assert.strictEqual(github.calls.pop().title, 'Aktuelles: Der "wahre" Glaube (Änderung)');

  const same = await tools.call("verafides_propose_news", { id: "2026-11-16-altes", draft: false, body: "Alt" }, me);
  assert.match(same.text, /Keine Änderung/);
  const unknown = await tools.call("verafides_propose_news", { id: "gibt-es-nicht", body: "x" }, me);
  assert.strictEqual(unknown.isError, true);
  github.files["posts/2026-12-09-doppelt"] = "---\ntitle: x\n---\n";
  const duplicate = await tools.call("verafides_propose_news", { title: "Doppelt", body: "x" }, me);
  assert.strictEqual(duplicate.isError, true);
  await assert.rejects(tools.call("verafides_propose_news", { id: "../../etc/passwd", body: "x" }, me), (e) => e.invalidParams === true);
  github.files["events/e1"] = "---\ntitle: T\ndate: 2026-11-07T17:30:00.000+01:00\n---\n";
  await assert.rejects(tools.call("verafides_propose_event", { id: "e1", end: "2020-01-01T00:00:00+01:00" }, me), (e) => e.invalidParams === true);
  assert.strictEqual(github.calls.length, 2);

  assert.match((await tools.call("verafides_propose_news", { title: "Dritter", body: "x" }, me)).text, /pull\/3/);
  const limited = await tools.call("verafides_propose_news", { title: "Vierter", body: "x" }, me);
  assert.strictEqual(limited.isError, true);
  assert.strictEqual(github.calls.length, 3);
  assert.match((await tools.call("verafides_proposals", {}, me)).text, /Einkehrtag in Einsiedeln/);
});

test("GitHub-Ablauf: Zweig, Datei, Pull Request; bei Fehler wird der Zweig entfernt", async () => {
  const seen = [];
  let failPull = false;
  const fetchImpl = async (url, init) => {
    const route = `${init.method} ${url.replace("https://api.github.com/repos/owner/site", "")}`;
    seen.push({ route, body: init.body ? JSON.parse(init.body) : null, auth: init.headers.Authorization });
    const answer = (status, json) => ({ status, json: async () => json });
    if (route === "GET /git/ref/heads/main") return answer(200, { object: { sha: "main-sha" } });
    if (route === "POST /git/refs") return answer(201, {});
    if (route.startsWith("PUT /contents/")) return answer(201, {});
    if (route === "POST /pulls") return failPull ? answer(422, {}) : answer(201, { html_url: "https://github.com/owner/site/pull/7", number: 7 });
    if (route.startsWith("DELETE /git/refs/")) return answer(204, null);
    return answer(404, {});
  };
  const github = edit.createGithub({ token: "geheim", repo: "owner/site", fetchImpl });
  assert.strictEqual(await github.readFile("posts", "fehlt"), null);
  const input = { dir: "events", id: "2027-03-06-0930-grüsse", text: "---\n---\n", branch: "mcp/x", message: "m", title: "t", body: "b" };
  assert.deepStrictEqual(await github.propose(input), { url: "https://github.com/owner/site/pull/7", number: 7 });
  const routes = seen.map((s) => s.route);
  assert.deepStrictEqual(routes.slice(1), [
    "GET /git/ref/heads/main", "POST /git/refs", "PUT /contents/content/events/2027-03-06-0930-gr%C3%BCsse.md", "POST /pulls",
  ]);
  assert.deepStrictEqual(seen[2].body, { ref: "refs/heads/mcp/x", sha: "main-sha" });
  assert.strictEqual(seen[3].body.branch, "mcp/x");
  assert.strictEqual(seen[4].body.base, "main");
  assert.ok(seen.every((s) => s.auth === "Bearer geheim"));
  failPull = true;
  seen.length = 0;
  await assert.rejects(github.propose(input), /Pull Request anlegen → 422/);
  assert.strictEqual(seen.at(-1).route, "DELETE /git/refs/heads/mcp/x");
});

test("HTTP: ohne Einstellungen kein Zugang; mit Einstellungen 401 samt Hinweis, 403, und Werkzeuge nach Anmeldung", async () => {
  assert.strictEqual(edit.settingsFromEnv({}), null);
  assert.strictEqual(edit.settingsFromEnv({ VERAFIDES_MCP_ISSUER: "https://a/realms/m", VERAFIDES_MCP_GROUP: "g" }), null);
  assert.strictEqual(edit.settingsFromEnv({ VERAFIDES_MCP_ISSUER: "http://a/realms/m", VERAFIDES_MCP_GROUP: "g", VERAFIDES_MCP_GITHUB_TOKEN: "t" }), null);
  assert.strictEqual(edit.settingsFromEnv({ VERAFIDES_MCP_ISSUER: "https://a/realms/m/", VERAFIDES_MCP_GROUP: "g", VERAFIDES_MCP_GITHUB_TOKEN: "t" }).issuer, "https://a/realms/m");

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vf-mcp-edit-"));
  fs.mkdirSync(path.join(dir, "content", "posts"), { recursive: true });
  fs.writeFileSync(path.join(dir, "content", "posts", "2026-11-16-altes.md"), '---\ntitle: "Altes"\ndate: 2026-11-16T09:00:00.000+01:00\ndraft: true\n---\nAlt\n');
  fs.writeFileSync(path.join(dir, "content", "posts", "_index.md"), "---\ntitle: Aktuelles\n---\n");
  fs.writeFileSync(path.join(dir, "index.json"), JSON.stringify({ site: {}, pages: [] }));
  const github = fakeGithub();

  const closed = express();
  closed.use(express.json());
  mountMcp(closed, { indexPath: path.join(dir, "index.json") });
  assert.strictEqual(edit.mountEditor(closed, { settings: null }), false);

  const app = express();
  app.use(express.json());
  mountMcp(app, { indexPath: path.join(dir, "index.json") });
  assert.strictEqual(
    edit.mountEditor(app, { settings: SETTINGS, getKey: auth.createKeys(fetchKeys), github, now: () => NOW, contentDir: path.join(dir, "content"), indexPath: path.join(dir, "index.json") }),
    true
  );
  const servers = [];
  const listen = async (a) => {
    const server = http.createServer(a);
    servers.push(server);
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    return `http://127.0.0.1:${server.address().port}`;
  };
  try {
    const closedBase = await listen(closed);
    const base = await listen(app);
    const rpc = (origin, route, body, bearer) =>
      fetch(`${origin}${route}`, { method: "POST", headers: { "Content-Type": "application/json", ...(bearer ? { Authorization: `Bearer ${bearer}` } : {}) }, body: JSON.stringify(body) });
    const list = { jsonrpc: "2.0", id: 1, method: "tools/list" };

    assert.strictEqual((await rpc(closedBase, "/api/mcp/redaktion", list)).status, 404);

    // Der öffentliche Zugang bleibt offen und kennt keine Schreibwerkzeuge
    const open = await (await rpc(base, "/api/mcp", list)).json();
    assert.ok(open.result.tools.every((t) => !/propose|content_/.test(t.name)));

    const anonymous = await rpc(base, "/api/mcp/redaktion", list);
    assert.strictEqual(anonymous.status, 401);
    assert.strictEqual(anonymous.headers.get("www-authenticate"), 'Bearer resource_metadata="https://verafides.ch/api/mcp/redaktion/.well-known/oauth-protected-resource"');
    assert.strictEqual((await fetch(`${base}/api/mcp/redaktion`)).status, 401);

    for (const route of ["/api/mcp/redaktion/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/api/mcp/redaktion"]) {
      const meta = await (await fetch(`${base}${route}`)).json();
      assert.deepStrictEqual(meta.authorization_servers, [SETTINGS.issuer]);
      assert.strictEqual(meta.resource, SETTINGS.resource);
      assert.deepStrictEqual(meta.scopes_supported, ["verafides-mcp"]);
    }

    const forged = await rpc(base, "/api/mcp/redaktion", list, token({}, other.privateKey));
    assert.strictEqual(forged.status, 401);
    assert.match(forged.headers.get("www-authenticate"), /error="invalid_token"/);
    assert.strictEqual((await rpc(base, "/api/mcp/redaktion", list, token({ groups: [] }))).status, 403);

    const tools = await (await rpc(base, "/api/mcp/redaktion", list, token())).json();
    const names = tools.result.tools.map((t) => t.name);
    assert.ok(names.includes("verafides_search") && names.includes("verafides_propose_event"));

    const call = async (name, args) =>
      (await (await rpc(base, "/api/mcp/redaktion", { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name, arguments: args } }, token())).json());
    const listed = await call("verafides_content_list", { kind: "news" });
    assert.match(listed.result.content[0].text, /id: 2026-11-16-altes\n {2}Altes · 2026-11-16T09:00:00\.000\+01:00 · Entwurf/);
    assert.doesNotMatch(listed.result.content[0].text, /_index/);
    const proposed = await call("verafides_propose_news", { title: "Neuer Beitrag", body: "Text" });
    assert.match(proposed.result.content[0].text, /pull\/1/);
    assert.strictEqual(github.calls[0].id, "2026-12-09-neuer-beitrag");
    assert.strictEqual((await call("verafides_propose_news", { title: "x" })).error.code, -32602);
  } finally {
    await Promise.all(servers.map((s) => new Promise((resolve) => s.close(resolve))));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
