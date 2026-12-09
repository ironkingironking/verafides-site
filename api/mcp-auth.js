"use strict";

// Wer am Redaktionszugang (/api/mcp/redaktion) anklopft: ein Zugriffstoken des Movena-Keycloak,
// ausgestellt für genau diesen Endpunkt. Gleiches Muster wie der MCP-Zugang der Movena Suite:
// Signatur gegen die veröffentlichten Schlüssel des Realms, Aussteller, Ablauf, Empfänger (aud),
// Scope und Gruppe. Ein Token für einen anderen Movena-Dienst öffnet hier nichts.

const crypto = require("crypto");

const LEEWAY_SECONDS = 30;
const JWKS_TTL_MS = 10 * 60 * 1000;
const JWKS_RETRY_MS = 60 * 1000;
const MAX_TOKEN_CHARS = 16384;

class AuthError extends Error {
  // status 401 = kein brauchbares Token, 403 = gültiges Token ohne Recht auf diesen Zugang
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

async function fetchJson(url) {
  const response = await fetch(url, { headers: { Accept: "application/json" }, signal: AbortSignal.timeout(10000) });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return response.json();
}

// Signaturschlüssel des Ausstellers, aus dessen eigener Schlüsselliste, mit Zwischenspeicher
function createKeys(fetchImpl = fetchJson) {
  let loadedAt = 0;
  let keys = new Map();
  let loading = null;

  async function load(issuer) {
    const config = await fetchImpl(`${issuer}/.well-known/openid-configuration`);
    const uri = config && typeof config.jwks_uri === "string" ? config.jwks_uri : "";
    if (!config || config.issuer !== issuer || !uri.startsWith(`${issuer}/`)) throw new Error("issuer metadata does not match");
    const found = new Map();
    const set = await fetchImpl(uri);
    for (const jwk of (set && set.keys) || []) {
      if (jwk.kty === "RSA" && (jwk.use || "sig") === "sig" && jwk.kid) {
        found.set(String(jwk.kid), crypto.createPublicKey({ key: { kty: "RSA", n: jwk.n, e: jwk.e }, format: "jwk" }));
      }
    }
    return found;
  }

  return async function getKey(issuer, kid, now = Date.now()) {
    const age = now - loadedAt;
    // Unbekannte Schlüssel-ID kann ein neuer Schlüssel sein: nachsehen, aber nicht bei jedem gefälschten Token
    if (age > JWKS_TTL_MS || (!keys.has(kid) && age > JWKS_RETRY_MS)) {
      if (!loading) {
        loading = load(issuer)
          .then((found) => { keys = found; })
          .catch(() => { if (age > JWKS_TTL_MS) keys = new Map(); })
          .finally(() => { loadedAt = now; loading = null; });
      }
      await loading;
    }
    return keys.get(kid) || null;
  };
}

const b64 = (value) => Buffer.from(String(value), "base64url");

function bearer(req) {
  const value = String(req.headers.authorization || "").trim();
  if (!/^bearer\s+\S/i.test(value)) throw new AuthError(401, "missing", "Bitte anmelden: Dieser Zugang braucht eine Anmeldung bei Movena.");
  return value.replace(/^bearer\s+/i, "").trim();
}

// settings: { issuer, resource, scope, group }
async function verifyToken(token, settings, getKey, now = Date.now()) {
  const invalid = new AuthError(401, "invalid", "Die Anmeldung ist ungültig oder abgelaufen. Bitte erneut anmelden.");
  let claims;
  try {
    if (token.length > MAX_TOKEN_CHARS) throw invalid;
    const parts = token.split(".");
    if (parts.length !== 3) throw invalid;
    const header = JSON.parse(b64(parts[0]).toString("utf8"));
    claims = JSON.parse(b64(parts[1]).toString("utf8"));
    if (!header || typeof header !== "object" || !claims || typeof claims !== "object" || header.alg !== "RS256") throw invalid;
    const key = await getKey(settings.issuer, String(header.kid || ""), now);
    if (!key) throw invalid;
    const ok = crypto.verify("RSA-SHA256", Buffer.from(`${parts[0]}.${parts[1]}`), key, b64(parts[2]));
    if (!ok) throw invalid;
  } catch (err) {
    throw invalid;
  }
  const seconds = now / 1000;
  const { exp, nbf = 0 } = claims;
  if (claims.iss !== settings.issuer || typeof exp !== "number" || exp + LEEWAY_SECONDS < seconds) throw invalid;
  if (typeof nbf !== "number" || nbf - LEEWAY_SECONDS > seconds) throw invalid;
  // Keycloak kennzeichnet Zugriffstoken mit "Bearer"; ein ID-Token ("ID") gilt dem Client, nicht diesem Endpunkt
  if (![undefined, null, "Bearer", "at+jwt"].includes(claims.typ)) throw invalid;
  const audiences = typeof claims.aud === "string" ? [claims.aud] : Array.isArray(claims.aud) ? claims.aud : [];
  if (!audiences.includes(settings.resource)) throw invalid;
  if (!String(claims.scope || "").split(/\s+/).includes(settings.scope)) {
    throw new AuthError(403, "scope", "Diese Anmeldung gilt nicht für den Redaktionszugang von verafides.ch.");
  }
  const email = String(claims.email || "").trim().toLowerCase();
  if (!email || claims.email_verified === false) {
    throw new AuthError(403, "person", "Ihrer Anmeldung fehlt eine bestätigte E-Mail-Adresse.");
  }
  const groups = (Array.isArray(claims.groups) ? claims.groups : [])
    .filter((g) => typeof g === "string")
    .map((g) => g.trim().toLowerCase().replace(/^\//, ""));
  if (!groups.includes(settings.group.toLowerCase())) {
    throw new AuthError(403, "group", "Ihr Konto ist nicht für die Redaktion von verafides.ch freigeschaltet.");
  }
  return { email, subject: String(claims.sub || "") };
}

// RFC 9728: sagt dem Client, welcher Keycloak-Realm Tokens für diesen Endpunkt ausstellt
function metadataUrl(resource) {
  const url = new URL(resource);
  return `${url.origin}/.well-known/oauth-protected-resource${url.pathname.replace(/\/$/, "")}`;
}

function metadata(settings) {
  return {
    resource: settings.resource,
    authorization_servers: [settings.issuer],
    scopes_supported: [settings.scope],
    bearer_methods_supported: ["header"],
    resource_name: "Vera Fides Redaktion",
  };
}

function challenge(settings, error) {
  const base = `Bearer resource_metadata="${metadataUrl(settings.resource)}"`;
  if (error && error.status === 403) return `${base}, error="insufficient_scope", scope="${settings.scope}"`;
  if (error && error.code !== "missing") return `${base}, error="invalid_token"`;
  return base;
}

module.exports = { AuthError, createKeys, bearer, verifyToken, metadata, metadataUrl, challenge };
