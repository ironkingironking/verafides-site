#!/usr/bin/env bash
# Spielt ops/nginx/verafides-redirects.conf auf dem Server ein.
#
#   sudo bash scripts/install-nginx-redirects.sh            zeigt nur, was sich ändern würde
#   sudo bash scripts/install-nginx-redirects.sh --apply    spielt ein, prüft und lädt Nginx neu
#
# Das Skript sucht die eingespielte Kopie selbst: die eine Datei unter /etc/nginx, die die
# Weiterleitungen enthält und kein ganzer Server-Block ist. Findet es keine oder mehrere,
# ändert es nichts. Vor dem Einspielen sichert es die alte Datei nach /var/backups; schlägt
# «nginx -t» fehl, stellt es sie wieder her.
set -euo pipefail

apply=0
[ "${1:-}" = "--apply" ] && apply=1

src="$(cd "$(dirname "$0")/.." && pwd)/ops/nginx/verafides-redirects.conf"
marker='location = /ueber-uns/'

[ "$(id -u)" = 0 ] || { echo "Bitte mit sudo ausführen."; exit 1; }
[ -f "$src" ] || { echo "Quelle fehlt: $src"; exit 1; }

# Direkt aus dem Repo eingebunden: Die Datei ist schon aktuell, Nginx muss sie nur neu lesen.
if grep -rqsF "$src" /etc/nginx; then
  echo "Nginx bindet $src direkt ein."
  if [ "$apply" = 1 ]; then
    nginx -t
    systemctl reload nginx
    echo "Nginx neu geladen."
  else
    echo "Mit --apply wird Nginx geprüft und neu geladen."
  fi
  exit 0
fi

targets=()
while IFS= read -r file; do
  grep -qE '^\s*(server\s*\{|server_name\s)' "$file" || targets+=("$file")
done < <(grep -rlsF "$marker" /etc/nginx | sort -u)

if [ "${#targets[@]}" -ne 1 ]; then
  echo "Keine eindeutige eingespielte Kopie gefunden; nichts geändert."
  echo "Dateien unter /etc/nginx mit den Weiterleitungen:"
  grep -rlsF "$marker" /etc/nginx | sed 's/^/  /' || true
  echo "Stehen die Weiterleitungen direkt im Server-Block, dort von Hand nachführen."
  exit 1
fi
target="${targets[0]}"

if cmp -s "$src" "$target"; then
  echo "$target ist bereits aktuell."
  exit 0
fi

echo "Änderungen an $target:"
diff -u "$target" "$src" || true

if [ "$apply" != 1 ]; then
  echo
  echo "Nichts geändert. Mit --apply einspielen."
  exit 0
fi

backup="/var/backups/verafides-redirects.conf.$(date +%Y%m%d-%H%M%S)"
cp -p "$target" "$backup"
cat "$src" > "$target"
if ! nginx -t; then
  cat "$backup" > "$target"
  echo "nginx -t fehlgeschlagen; alte Datei wiederhergestellt ($backup)."
  exit 1
fi
systemctl reload nginx
echo "Eingespielt und Nginx neu geladen. Sicherung: $backup"
