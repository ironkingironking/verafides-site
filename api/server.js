"use strict";

require("dotenv").config();

const express = require("express");
const crypto = require("crypto");
const { execFile } = require("child_process");
const { mountMcp } = require("./mcp");
const { mountEditor } = require("./mcp-edit");
const { mountForms } = require("./forms");
const { trustProxySetting } = require("./antispam");

const app = express();
const PORT = process.env.PORT || 3001;

app.disable("x-powered-by");
// Nginx auf demselben Server hängt die Client-Adresse an X-Forwarded-For an. Vertraut wird nur ihm
// (TRUST_PROXY, Grundeinstellung loopback); was ein Aufrufer selbst in den Header schreibt, zählt nicht.
app.set("trust proxy", trustProxySetting(process.env));

// ── Body parsing ──────────────────────────────────────────────────────────────

app.use(express.urlencoded({ extended: false, limit: "100kb", parameterLimit: 100 }));
app.use(express.json());

// ── /api/deploy/verafides/:token ─────────────────────────────────────────────

let activeDeploy = null;

function safeTokenEquals(left, right) {
  const a = Buffer.from(String(left || ""), "utf8");
  const b = Buffer.from(String(right || ""), "utf8");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function runCommand(command, args, options = {}) {
  return new Promise((resolve, reject) => {
    execFile(command, args, {
      cwd: process.cwd(),
      env: process.env,
      maxBuffer: 1024 * 1024 * 2,
      timeout: options.timeout || 120000,
    }, (error, stdout, stderr) => {
      if (error) {
        error.stdout = stdout;
        error.stderr = stderr;
        reject(error);
        return;
      }
      resolve({ stdout, stderr });
    });
  });
}

async function ensureCleanTrackedWorktree() {
  await runCommand("git", ["diff", "--quiet"], { timeout: 30000 });
  await runCommand("git", ["diff", "--cached", "--quiet"], { timeout: 30000 });
}

async function deployVerafidesSite() {
  await ensureCleanTrackedWorktree();
  await runCommand("git", ["fetch", "--prune", "origin", "main"], { timeout: 120000 });
  await runCommand("git", ["merge", "--ff-only", "origin/main"], { timeout: 120000 });
  await runCommand("npm", ["ci"], { timeout: 180000 });
  await runCommand("npm", ["run", "build"], { timeout: 180000 });
}

app.post("/api/deploy/verafides/:token", async (req, res) => {
  const expectedToken = process.env.VERAFIDES_DEPLOY_TOKEN;
  if (!expectedToken || !safeTokenEquals(req.params.token, expectedToken)) {
    return res.status(404).send("Not found");
  }

  const payload = req.body || {};
  if (payload.deleted || payload.ref !== "refs/heads/main") {
    return res.status(202).json({ ok: true, skipped: true });
  }

  if (activeDeploy) {
    return res.status(409).json({ ok: false, error: "Deploy already running." });
  }

  activeDeploy = deployVerafidesSite();
  try {
    await activeDeploy;
    res.status(200).json({ ok: true });
  } catch (err) {
    console.error("[deploy] failed:", err.stderr || err.message);
    res.status(500).json({ ok: false, error: "Deploy failed. Check service logs." });
  } finally {
    activeDeploy = null;
  }
});

// ── Formulare und Spamschutz ─────────────────────────────────────────────────
// Kontakt, Mitgliedschaft, Anmeldung, Meldung, Newsletter: api/forms.js, Schutz: api/antispam.js (ALTCHA,
// Limits, Honeypot). Fehlt ANTISPAM_SECRET in Produktion, antworten die Formulare mit 503.

mountForms(app);

// ── /api/cms/auth ─────────────────────────────────────────────────────────────

const GITHUB_AUTHORIZE_URL = "https://github.com/login/oauth/authorize";
const GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token";
const STATE_MAX_AGE_MS = 10 * 60 * 1000;

function getOrigin(req) {
  const proto = (req.headers["x-forwarded-proto"] || "https").split(",")[0].trim();
  const host = (req.headers["x-forwarded-host"] || req.headers.host || "localhost:3001")
    .split(",")[0]
    .trim();
  return `${proto}://${host}`;
}

function signState(payloadB64, secret) {
  return crypto.createHmac("sha256", secret).update(payloadB64).digest("base64url");
}

function createOAuthState(secret) {
  const payload = { iat: Date.now(), nonce: crypto.randomBytes(16).toString("hex") };
  const payloadB64 = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  return `${payloadB64}.${signState(payloadB64, secret)}`;
}

function verifyOAuthState(state, secret) {
  if (!state || !state.includes(".")) throw new Error("Invalid OAuth state");
  const [payloadB64, signature] = state.split(".");
  const expected = signState(payloadB64, secret);
  const left = Buffer.from(signature);
  const right = Buffer.from(expected);
  if (left.length !== right.length || !crypto.timingSafeEqual(left, right)) {
    throw new Error("State signature mismatch");
  }
  const payload = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8"));
  if (!payload.iat || Date.now() - Number(payload.iat) > STATE_MAX_AGE_MS) {
    throw new Error("State expired");
  }
  return payload;
}

function renderCmsErrorPage(message) {
  const escaped = JSON.stringify(String(message || "Unknown error"));
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>CMS Auth Error</title>
    <style>
      body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 0; background: #0f172a; color: #e2e8f0; }
      main { max-width: 720px; margin: 4rem auto; padding: 0 1rem; }
      .card { background: #111827; border: 1px solid #334155; border-radius: 12px; padding: 1rem 1.25rem; }
      code { background: #1f2937; padding: 0.15rem 0.35rem; border-radius: 6px; }
    </style>
  </head>
  <body>
    <main>
      <div class="card">
        <h1>CMS OAuth is not configured</h1>
        <p>${escaped.slice(1, -1)}</p>
        <p>Set <code>GITHUB_CLIENT_ID</code>, <code>GITHUB_CLIENT_SECRET</code>, and <code>CMS_OAUTH_SECRET</code> in .env.</p>
      </div>
    </main>
  </body>
</html>`;
}

function renderCmsResultPage({ success, token, message }) {
  const statusText = success ? "Authorized" : "Authorization Error";
  const detailText = success
    ? "Authorization completed. You can close this window."
    : String(message || "Unknown authorization error.");
  const channelMessage = success
    ? `authorization:github:success:${JSON.stringify({ token, provider: "github" })}`
    : `authorization:github:error:${JSON.stringify(detailText)}`;

  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>${statusText}</title>
    <style>
      body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 0; background: #0f172a; color: #e2e8f0; display: grid; place-items: center; min-height: 100vh; }
      .card { max-width: 680px; margin: 1rem; background: #111827; border: 1px solid #334155; border-radius: 12px; padding: 1rem 1.25rem; }
      h1 { margin-top: 0; font-size: 1.2rem; }
      p { margin-bottom: 0; line-height: 1.45; white-space: pre-wrap; }
    </style>
  </head>
  <body>
    <div class="card">
      <h1 id="status"></h1>
      <p id="message"></p>
    </div>
    <script>
      (() => {
        document.getElementById("status").textContent = ${JSON.stringify(statusText)};
        document.getElementById("message").textContent = ${JSON.stringify(detailText)};
        const channelMessage = ${JSON.stringify(channelMessage)};
        try {
          if (window.opener && !window.opener.closed) {
            window.opener.postMessage(channelMessage, window.location.origin);
            window.close();
          }
        } catch (_) {}
      })();
    </script>
  </body>
</html>`;
}

app.get("/api/cms/auth", (req, res) => {
  const clientId = process.env.GITHUB_CLIENT_ID;
  const oauthSecret = process.env.CMS_OAUTH_SECRET;

  if (!clientId || !oauthSecret) {
    res.setHeader("Cache-Control", "no-store").status(500).type("html").send(
      renderCmsErrorPage("Missing server environment variables for GitHub OAuth.")
    );
    return;
  }

  const provider = String(req.query.provider || "github").toLowerCase();
  if (provider !== "github") return res.status(400).send("Unsupported provider");

  const scope = String(req.query.scope || "repo");
  const origin = getOrigin(req);
  const redirectUri = process.env.CMS_OAUTH_REDIRECT_URL || `${origin}/api/cms/callback`;
  const state = createOAuthState(oauthSecret);
  const authorizeUrl = `${GITHUB_AUTHORIZE_URL}?${new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    scope,
    state,
  })}`;

  const html = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Connecting to GitHub...</title>
    <style>
      body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 0; background: #0f172a; color: #e2e8f0; display: grid; place-items: center; min-height: 100vh; }
      p { opacity: 0.9; }
    </style>
  </head>
  <body>
    <p>Redirecting to GitHub login...</p>
    <script>
      (() => {
        const handshake = "authorizing:github";
        const authorizeUrl = ${JSON.stringify(authorizeUrl)};
        let started = false;
        const startAuth = () => { if (started) return; started = true; window.location.replace(authorizeUrl); };
        try {
          if (window.opener && !window.opener.closed) {
            window.opener.postMessage(handshake, window.location.origin);
            window.addEventListener("message", (e) => {
              if (e.origin === window.location.origin && e.data === handshake) startAuth();
            });
            setTimeout(startAuth, 1200);
          } else { startAuth(); }
        } catch (_) { startAuth(); }
      })();
    </script>
  </body>
</html>`;

  res.setHeader("Cache-Control", "no-store").status(200).type("html").send(html);
});

// ── /api/cms/callback ─────────────────────────────────────────────────────────

app.get("/api/cms/callback", async (req, res) => {
  const clientId = process.env.GITHUB_CLIENT_ID;
  const clientSecret = process.env.GITHUB_CLIENT_SECRET;
  const oauthSecret = process.env.CMS_OAUTH_SECRET;

  res.setHeader("Cache-Control", "no-store").type("html");

  if (!clientId || !clientSecret || !oauthSecret) {
    return res.status(500).send(
      renderCmsResultPage({
        success: false,
        message: "Missing server environment variables. Set GITHUB_CLIENT_ID, GITHUB_CLIENT_SECRET, and CMS_OAUTH_SECRET.",
      })
    );
  }

  const origin = getOrigin(req);
  const redirectUri = process.env.CMS_OAUTH_REDIRECT_URL || `${origin}/api/cms/callback`;

  try {
    if (req.query.error) {
      const desc = String(req.query.error_description || "");
      throw new Error(desc ? `${req.query.error}: ${desc}` : String(req.query.error));
    }

    const code = String(req.query.code || "");
    const state = String(req.query.state || "");
    if (!code) throw new Error("Missing OAuth code");
    verifyOAuthState(state, oauthSecret);

    const tokenResponse = await fetch(GITHUB_TOKEN_URL, {
      method: "POST",
      headers: { Accept: "application/json", "Content-Type": "application/json", "User-Agent": "verafides-cms-oauth" },
      body: JSON.stringify({ client_id: clientId, client_secret: clientSecret, code, state, redirect_uri: redirectUri }),
    });

    const tokenJson = await tokenResponse.json();
    if (!tokenResponse.ok || tokenJson.error || !tokenJson.access_token) {
      throw new Error(String(tokenJson.error_description || tokenJson.error || "Token exchange failed"));
    }

    res.status(200).send(renderCmsResultPage({ success: true, token: tokenJson.access_token }));
  } catch (err) {
    res.status(400).send(renderCmsResultPage({ success: false, message: err.message }));
  }
});

// ── MCP (KI-Assistenten) ──────────────────────────────────────────────────────
// /api/mcp: öffentlich, nur lesend. /api/mcp/redaktion: mit Movena-Anmeldung, Vorschläge als Pull Request;
// nur vorhanden, wenn VERAFIDES_MCP_ISSUER, _GROUP und _GITHUB_TOKEN gesetzt sind.

mountMcp(app);
console.log(`[api] MCP-Redaktionszugang: ${mountEditor(app) ? "eingerichtet" : "nicht eingerichtet"}`);

// ── Fehler ────────────────────────────────────────────────────────────────────
// Ohne Stacktrace an den Browser (NODE_ENV ist auf dem Server nicht gesetzt, Express zeigte sonst Details).

app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  const status = err && (err.type === "entity.too.large" ? 413 : err.type === "entity.parse.failed" ? 400 : err.status || err.statusCode);
  if (!status || status >= 500) console.error("[api] Fehler:", req.method, req.path, err && (err.code || err.message));
  const code = status && status >= 400 && status < 500 ? status : 500;
  res.status(code).type("text").send(code === 413 ? "Anfrage zu gross." : code < 500 ? "Ungültige Anfrage." : "Interner Fehler.");
});

// ── Start ─────────────────────────────────────────────────────────────────────

app.listen(PORT, "127.0.0.1", () => {
  console.log(`[api] listening on http://127.0.0.1:${PORT}`);
});
