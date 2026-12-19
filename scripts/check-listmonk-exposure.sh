#!/usr/bin/env bash
# Prüft von aussen, welche Listmonk-Wege die Website öffentlich anbietet.
#
#   bash scripts/check-listmonk-exposure.sh                     prüft https://verafides.ch
#   bash scripts/check-listmonk-exposure.sh http://127.0.0.1:8080
#
# Harmlos: nur GET und POSTs mit ungültiger Adresse («keine-adresse») und Null-UUIDs. Es entsteht kein
# Abonnent, es geht keine Mail hinaus. Vor dem Einspielen von ops/nginx/verafides-listmonk.conf zeigt das
# Skript den Ist-Zustand, danach muss es ohne «OFFEN» und ohne «FEHLT» durchlaufen (Exit-Code 0).
set -uo pipefail

base="${1:-https://verafides.ch}"
base="${base%/}"
zero=00000000-0000-0000-0000-000000000000
tmp="$(mktemp)"
trap 'rm -f "$tmp" "$tmp.h"' EXIT
problems=0

request() { # Methode Pfad [Daten [Content-Type]]
  local method="$1" path="$2" data="${3:-}" type="${4:-application/x-www-form-urlencoded}"
  local args=(-s -m 20 -o "$tmp" -D "$tmp.h" -w '%{http_code}' -X "$method")
  [ -n "$data" ] && args+=(-H "Content-Type: $type" --data-raw "$data")
  curl "${args[@]}" "$base$path"
}

# Antwort der Sperrregel aus ops/nginx/verafides-listmonk.conf
marker() { grep -q '^verafides-listmonk: gesperrt' "$tmp" && echo blocked; }
# Seiten von Listmonk binden immer dessen Stylesheet ein; so ist auch ein 404 von Listmonk erkennbar
from_listmonk() { grep -q '/public/static/\|<rss' "$tmp"; }

# Muss gesperrt sein: 403/404/405 oder Kennzeichen «blocked»
blocked() {
  local label="$1"; shift
  local code mark
  code="$(request "$@")"; mark="$(marker)"
  if [ "$mark" = blocked ]; then
    printf '  gesperrt  %-4s %s (%s, Nginx-Regel)\n' "$1" "$label" "$code"
  elif [ "$code" = 404 ] && from_listmonk; then
    printf '  gesperrt  %-4s %s (%s von Listmonk; Nginx lässt durch)\n' "$1" "$label" "$code"
  elif [ "$code" = 403 ] || [ "$code" = 404 ] || [ "$code" = 405 ]; then
    printf '  gesperrt  %-4s %s (%s)\n' "$1" "$label" "$code"
  else
    printf '  OFFEN     %-4s %s (HTTP %s): %s\n' "$1" "$label" "$code" "$(head -c 120 "$tmp" | tr -s '\n\r\t' ' ')"
    problems=$((problems + 1))
  fi
}

# Muss Listmonk erreichen (Inhalt egal, die UUIDs gibt es nicht)
allowed() {
  local label="$1"; shift
  local code mark
  code="$(request "$@")"; mark="$(marker)"
  if [ "$mark" != blocked ] && { from_listmonk || { [ "$code" = 200 ] && [ "$2" = /public/static/style.css ]; }; }; then
    printf '  erreicht  %-4s %s (HTTP %s von Listmonk)\n' "$1" "$label" "$code"
  else
    printf '  FEHLT     %-4s %s (HTTP %s%s)\n' "$1" "$label" "$code" "${mark:+, Nginx-Regel $mark}"
    problems=$((problems + 1))
  fi
}

echo "Listmonk-Wege auf $base"
echo "Anmeldung an der Website vorbei (muss gesperrt sein):"
blocked "öffentliches Anmeldeformular"        GET  /listmonk/subscription/form
blocked "öffentliches Anmeldeformular"        POST /listmonk/subscription/form "email=keine-adresse&l=$zero"
blocked "öffentliche Anmelde-API"             POST /listmonk/api/public/subscription "{\"email\":\"keine-adresse\",\"list_uuids\":[\"$zero\"]}" application/json
blocked "öffentliche Listen"                  GET  /listmonk/api/public/lists
blocked "Admin-API"                           GET  /listmonk/api/subscribers
blocked "Admin-Oberfläche"                    GET  /listmonk/admin/
blocked "Startseite Listmonk"                 GET  /listmonk/
blocked "Health-Check"                        GET  /listmonk/health
echo "Wege für Abonnentinnen und Abonnenten (müssen Listmonk erreichen):"
allowed "Opt-in-Seite"                        GET  "/listmonk/subscription/optin/$zero?l=$zero"
allowed "Opt-in-Bestätigung"                  POST "/listmonk/subscription/optin/$zero" "l=$zero&confirm=true"
allowed "persönliche Abmeldeseite"            GET  "/listmonk/subscription/$zero/$zero"
allowed "One-Click-Abmeldung (RFC 8058)"      POST "/listmonk/subscription/$zero/$zero" "List-Unsubscribe=One-Click"
allowed "Link aus Newsletter"                 GET  "/listmonk/link/$zero/$zero/$zero"
allowed "Newsletter im Browser"               GET  "/listmonk/campaign/$zero/$zero"
allowed "Statische Dateien"                   GET  /public/static/style.css
allowed "Archiv-RSS (wenn eingeschaltet)"      GET  /listmonk/archive.xml
allowed "Datenauskunft (Abmeldeseite)"        POST "/subscription/export/$zero" ""
allowed "Löschung (Abmeldeseite)"             POST "/subscription/wipe/$zero" "x=1"

if [ "$problems" -gt 0 ]; then
  echo "$problems Abweichung(en)."
  exit 1
fi
echo "Alles wie vorgesehen."
