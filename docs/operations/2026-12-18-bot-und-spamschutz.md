# Bot- und Spamschutz aller Formulare (ALTCHA, selbst gehostet)

Stand: 19.12.2026, live seit 19.12.2026 (main `f20b2c6`, Pull Request #20). Ersetzt Cloudflare Turnstile.
Schritte auf dem Server nur mit Freigabe des Owners.

## Was der Schutz tut

| Schicht | Wo | Was |
|---|---|---|
| ALTCHA (Proof of Work) | Browser, `assets/js/form-protection.js` | Sobald jemand ins Formular klickt, holt das Widget eine Challenge von `/api/altcha/challenge?form=<zweck>` und rechnet sie im Hintergrund (PBKDF2/SHA-256, ca. 0,3–1 s). Kein Bilderrätsel, keine Cookies, kein externer Dienst. Widget und Worker liegen unter `/vendor/altcha/` auf verafides.ch. |
| Prüfung vor jeder Wirkung | Server, `api/antispam.js` (`guard`) | Honeypot `website` → Sicherheitskonfiguration vorhanden → Limit aller Einsendeversuche je IP → Challenge (Signatur, Ablauf, Zweck, einmalig) → Tageslimit gelöster Einsendungen und Limit je Formular. Erst danach Mail, Listmonk-Aufruf oder Datenänderung. Eingaben werden von Steuer- und Richtungszeichen befreit, Adressen streng geprüft. Der Client-Zeitstempel `elapsed` wird nicht mehr ausgewertet. |
| Einmaligkeit | `api/antispam-store.js` (SQLite) | Jede gelöste Challenge gilt einmal (`INSERT … ON CONFLICT DO NOTHING`, auch bei parallelen Anfragen genau eine). |
| Rate-Limits | dito | Gleitende Fenster in `BEGIN IMMEDIATE`-Transaktionen; Schlüssel sind HMAC-Pseudonyme von IP (IPv6 je /64, zusätzlich je /48) bzw. E-Mail (klein, ohne `+Zusatz`, bei Gmail ohne Punkte), nie Klartext. Abgelaufenes wird stückweise gelöscht und überschrieben (`secure_delete`). |
| Newsletter | `api/forms.js`, `api/listmonk.js` | Double-Opt-in bleibt. Bestätigte und gesperrte Adressen bekommen nichts; Bestätigungsmails je Adresse höchstens 1/30 min und 3/24 h. Antwort und Antwortzeit (1,5 s) sind für alle Adressen gleich: Vorher geprüft wird nur, was für alle gleich ist (Listmonk antwortet, Mailserver erreichbar); Eintrag in Listmonk bzw. Mail laufen nach der Antwort im Hintergrund. Entschieden wird nur über die Liste `LISTMONK_LIST_ID`. Abmeldung über die Website nur per Bestätigungslink (3 Tage gültig, signiert, GET zeigt nur eine Schaltfläche). Personalisierte Abmeldelinks und One-Click (RFC 8058) laufen unverändert direkt über Listmonk. |
| Listmonk-Zugang | Nginx + Listmonk-Einstellung | Öffentliche Anmeldeseite in Listmonk aus, Nginx lässt nur Opt-in-, Abmelde-, Datenauskunfts-/Lösch-, Link-, Kampagnen-, Archiv- und Upload-Wege durch (`ops/nginx/verafides-listmonk.conf`). |

Fehlt in Produktion der Schlüssel oder der Speicher, nehmen die Formulare nichts an (HTTP 503 mit Hinweis auf
redaktion@verafides.ch). CMS, MCP und Deploy laufen weiter. Technische Fehler (SMTP, Listmonk) erscheinen als
Fehler, nie als Erfolg. Ohne JavaScript zeigt jedes Formular die E-Mail-Adresse als Alternative.

**Abwägung beim Newsletter:** Ist Listmonk erreichbar und der Mailserver bereit, antwortet die Website mit dem
neutralen Hinweis, bevor der Eintrag in Listmonk bzw. die Abmelde-Mail fertig ist. Scheitert dieser letzte
Schritt trotzdem (selten, z. B. Listmonk fällt genau dann aus), steht das im Journal
(`[newsletter] Anmeldung nicht ausgeführt: …` bzw. `[newsletter] Abmelde-Bestätigung nicht gesendet: …`), die
Zählung je Adresse wird zurückgenommen, und die Person bekommt keine Mail; ein neuer Versuch geht sofort. Würde
die Website diesen Fehler anzeigen, verriete sie, ob eine Adresse eingetragen ist (der Fehler tritt nur bei
Adressen auf, mit denen etwas geschieht). Die Opt-in-Mail selbst verschickt Listmonk über seinen eigenen
SMTP-Zugang; geprüft wird vorher der Mailserver der Website. Beide zeigen heute auf denselben Server.

Sicherheitsprotokoll: eine Zeile je Ereignis, `[antispam] <ereignis> form=<zweck> …` (`honeypot`, `unavailable`,
`rate_limited` mit Name des Limits, `challenge_rejected` mit Grund, `recipient_limited`). Nie IP, Adresse,
Inhalt oder Schlüssel.

Limits (Grundeinstellung, je IP; IPv6 je /64, dazu ein gemeinsames Limit je /48):

| Formular | Limit | Variable |
|---|---|---|
| Kontakt | 5 / 15 min | `RATE_LIMIT_CONTACT` |
| Mitgliedschaft | 5 / h | `RATE_LIMIT_MEMBERSHIP` |
| Veranstaltungsanmeldung | 10 / h (Eingangsbestätigung je Adresse 5 / 24 h) | `RATE_LIMIT_REGISTRATION`, `RATE_LIMIT_REGISTRATION_RECIPIENT` |
| Meldung liturgischer Missbräuche | 5 / h | `RATE_LIMIT_REPORT` |
| Newsletter an / ab | je 10 / h; Mails je Adresse 1 / 30 min und 3 / 24 h | `RATE_LIMIT_NEWSLETTER_*`, `RATE_LIMIT_*_RECIPIENT` |
| alle Einsendeversuche zusammen (auch abgewiesene) | 20 / 15 min; je /48: 60 / 15 min | `RATE_LIMIT_SUBMIT_ANY`, `…_NET` |
| Einsendungen mit gelöster Challenge, alle Formulare | 100 / 24 h; je /48: 40 / h, 300 / 24 h | `RATE_LIMIT_SUBMIT_VERIFIED`, `…_NET` |
| Challenge-Abruf | 30 / 5 min; je /48: 120 / 5 min | `RATE_LIMIT_CHALLENGE`, `…_NET` |
| Bestätigungsseite Abmeldung | 20 / h | `RATE_LIMIT_UNSUBSCRIBE_CONFIRM` |

Gemeinsame Anschlüsse (Pfarrei, Schule) teilen sich ein IP-Limit; das Formularlimit ist deshalb grosszügiger als
nötig, und eine einzelne Person stösst nicht daran. Was ohne gelöste Rechenaufgabe zählt (Challenge-Abrufe,
Einsendeversuche), sperrt höchstens 15 Minuten; ein Tagesfenster gilt nur für Einsendungen mit gelöster
Challenge. So kann niemand mit billigen Anfragen einen gemeinsamen Anschluss für einen Tag aussperren. Ein
IPv6-Kunde bekommt oft ein /56 oder /48; das /48-Limit verhindert, dass er jedes Limit mit vielen /64
vervielfacht. Unlesbare Client-Adressen teilen sich einen Zähler (mit stündlicher Warnung im Journal). Die Client-IP kommt aus `X-Forwarded-For`, aber nur vom
eigenen Nginx (`TRUST_PROXY=loopback`): Express nimmt den von Nginx angehängten, letzten Eintrag; vorne
eingeschleuste Adressen zählen nicht (getestet).

## Umgebungsvariablen (`/var/www/verafides/.env`)

| Variable | Pflicht | Bedeutung |
|---|---|---|
| `ANTISPAM_SECRET` | ja | ≥ 32 zufällige Zeichen, `openssl rand -base64 48`. Daraus werden getrennte Schlüssel abgeleitet (HKDF). Wechsel: offene Challenges, Abmeldelinks und Zähler verfallen, sonst nichts. |
| `ANTISPAM_DB_PATH` | nein | Pfad der SQLite-Datei. Ohne: `$STATE_DIRECTORY/antispam.sqlite` (systemd), sonst `data/antispam.sqlite`. |
| `TRUST_PROXY` | nein | Standard `loopback` (Nginx auf demselben Server). |
| `ALTCHA_CHALLENGE_TTL`, `ALTCHA_COST`, `ALTCHA_COUNTER_MIN/MAX` | nein | 1200 s, 500, 3000, 10000. |
| `RATE_LIMIT_*` | nein | siehe Tabelle oben, Format `5/15m,100/24h`. |
| `PUBLIC_SITE_URL`, `PUBLIC_CONTACT_EMAIL`, `NEWSLETTER_MIN_RESPONSE_MS` | nein | `https://verafides.ch`, `redaktion@verafides.ch`, `1500`. |
| `LISTMONK_LIST_ID` | ja (wie bisher) | An- und Abmeldung betreffen genau diese Liste. |
| `TURNSTILE_SITE_KEY`, `TURNSTILE_SECRET_KEY` | entfallen | Erst nach erfolgreicher Umstellung entfernen (Rückweg braucht sie). |

Alle übrigen Werte (SMTP, Listmonk-API, CMS, MCP, Deploy) bleiben unverändert. Keine Kommentare hinter Werten:
systemd liest sie als Teil des Werts.

## Serverkonfiguration

1. **Listmonk-API-Benutzer** (Listmonk-Admin per SSH-Tunnel, Benutzer → Rollen). Gegen Listmonk v6.1.0 geprüft:
   Benutzerrolle `subscribers:get_all`, `subscribers:manage`, `subscribers:sql_query`, `lists:get_all`;
   Listenrolle: die Newsletter-Liste mit «Abrufen» und «Verwalten». Ohne `lists:get_all` lehnt Listmonk das
   Eintragen von Adressen ab, die schon auf einer anderen Liste stehen (HTTP 403, die Website meldet dann einen
   Fehler). Neu angelegt wird über die Admin-API (`POST /api/subscribers`, ohne Vorbestätigung); Listmonk schickt
   die Opt-in-Mail selbst.
2. **Listmonk-Einstellung** Einstellungen → Allgemein → «Öffentliche Abonnementseite aktivieren» **aus**
   (`app.enable_public_subscription_page`). Geprüft: Danach liefern `/subscription/form` 404 und
   `/api/public/subscription` 400; Opt-in-Seite, persönliche Abmeldeseite und One-Click bleiben. Erst **nach** dem
   Neustart der neuen API ausschalten (die alte API meldet darüber an). Der List-Unsubscribe-Header
   (Einstellungen → Datenschutz) bleibt an.
3. **Nginx** `ops/nginx/verafides-listmonk.conf` ersetzt im HTTPS-Server-Block von verafides.ch die Blöcke
   `location /listmonk/`, `/listmonk/admin`, `/listmonk/api/` und `location /public/`. Mit Nginx 1.27 und
   Listmonk v6.1.0 lokal geprüft: Opt-in, Abmeldeseite, One-Click, Datenauskunft und Löschung, Links,
   Kampagnenansicht und Statics gehen durch; Anmeldeformular, alle `/listmonk/api/…`, Admin, Startseite und
   Health liefern 404 mit dem Text `verafides-listmonk: gesperrt`; andere Methoden 403. Das Snippet setzt bewusst
   kein `add_header`, sonst fielen auf diesen Wegen die Sicherheits-Header des Server-Blocks weg (geprüft mit
   Header und `error_page 404` auf Server-Ebene). Neu ist `location ~ "^/subscription/(export|wipe)/<uuid>$"`
   (nur POST): Listmonk schickt Datenauskunft und Löschung von der persönlichen Seite ohne `/listmonk` davor;
   heute laufen diese beiden Knöpfe deshalb ins Leere. Die Datenauskunft schickt Listmonk per Mail an die
   eingetragene Adresse selbst. Der nachgebaute heutige Stand liess `/listmonk/subscription/form` (GET 200, POST
   bis Listmonk), die Listmonk-Startseite und `/listmonk/health` durch.
   Live seit 19.12.2026 (Nginx 1.26.3) als eine Zeile `include /var/www/verafides/ops/nginx/verafides-listmonk.conf;`
   im Server-Block, wie schon die Weiterleitungen. Eine Änderung am Snippet im Repo wirkt deshalb erst nach
   `sudo nginx -t && sudo systemctl reload nginx` und nur, wenn sie vorher auf dem Server eingespielt ist.
4. **`/api/` muss `X-Forwarded-For` setzen**: `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`.
   Fehlt das, sehen alle Anfragen wie 127.0.0.1 aus; die API lässt die IP-Limits dann weg (die Limits je
   E-Mail-Adresse und die Challenge bleiben) und schreibt stündlich
   `[antispam] Anfrage ohne Client-Adresse (X-Forwarded-For fehlt?); IP-Limits ausgesetzt` ins Journal.
5. **systemd** (optional, empfohlen): `StateDirectory=verafides-api` und `StateDirectoryMode=0700` in
   `verafides-api.service` (Vorlage im Repo). Ohne bleibt die Datei in `/var/www/verafides/data/` (von Git
   ignoriert, nicht öffentlich, da Nginx nur `public/` ausliefert).

## Vorbereitung (nur lesend)

```bash
# Node auf dem Server: better-sqlite3 12.9.0 bringt fertige Binärdateien für Node 20–25 mit (kein Compiler nötig)
ssh alexadmin@78.46.219.23 'node --version'

# Heutige Listmonk-Wege von aussen (nur GET und POSTs mit ungültiger Adresse, legt nichts an)
bash scripts/check-listmonk-exposure.sh https://verafides.ch

# Setzt der /api/-Block X-Forwarded-For?
ssh alexadmin@78.46.219.23 "grep -n -A8 'location /api/' /etc/nginx/sites-available/verafides"
```

## Produktivschaltung (Owner, nach Freigabe)

**Erledigt am 19.12.2026**: live seit 17:09 (main `f20b2c6`), Listmonk-Anmeldeseite aus und Nginx-Snippet aktiv
seit 17:15. Die Schritte bleiben als Vorlage, etwa für einen neuen Server. Dabei gelernt:

- Auf dem Server läuft **kein Abfrage-Timer** mehr, und der GitHub-Workflow «Deploy Verafides» ist abgeschaltet.
  Ein Merge auf `main` ändert live nichts, bis jemand `scripts/deploy-if-changed.sh` startet.
- `npm ci` löscht zuerst `node_modules`. Die laufende API stürzt dabei ab, und systemd startet sie alle 5 s neu,
  auch mitten in der Installation. Bricht `npm ci` ab (z. B. weil die ssh-Sitzung endet), bleibt die API
  unten. Deshalb abgekoppelt deployen (Schritt 4) und die API erst danach neu starten (Schritt 5). Startet
  systemd die API, bevor die SQLite-Binärdatei da ist, sperrt sie die Formulare mit 503, bis zum Neustart.
- Der Listmonk-API-Benutzer hatte schon die Rolle «Super Admin», Schritt 2 entfiel. Eine schmale eigene Rolle
  (siehe «Serverkonfiguration» 1) wäre sicherer.

Reihenfolge einhalten: Zwischen Build und Neustart passen Formular und API nicht zusammen. Die Formulare melden
dann einen Fehler (nichts geht verloren, nichts wird still verworfen); das Fenster sollte unter zwei Minuten
bleiben.

```bash
# 1. Schlüssel setzen (auf dem Server, Wert erscheint nirgends sonst)
ssh alexadmin@78.46.219.23
cd /var/www/verafides
(umask 077; cp -p .env /home/alexadmin/verafides-env-backup-$(date +%Y%m%d-%H%M))
printf '\nANTISPAM_SECRET=%s\n' "$(openssl rand -hex 32)" >> .env   # Hex: sicher für systemd und «. ./.env»
grep -c '^ANTISPAM_SECRET=' .env        # muss 1 sein

# 2. Listmonk-Rolle des API-Benutzers ergänzen (Admin per Tunnel), siehe «Serverkonfiguration» 1.

# 3. Optional: StateDirectory
sudo systemctl edit verafides-api      # [Service] StateDirectory=verafides-api / StateDirectoryMode=0700
sudo systemctl daemon-reload

# 4. Pull Request mergen, dann auf dem Server einspielen (kein Timer). Abgekoppelt, damit ein Abbruch der
#    ssh-Sitzung npm ci nicht mittendrin beendet:
cd /var/www/verafides
setsid -f bash -c 'bash scripts/deploy-if-changed.sh > ~/verafides-deploy.log 2>&1; echo "exit $?" >> ~/verafides-deploy.log' < /dev/null
tail -f ~/verafides-deploy.log          # warten bis «[deploy] deployed …» und «exit 0», dann Ctrl-C

# 5. Erst danach die API neu starten
sudo systemctl restart verafides-api
journalctl -u verafides-api -n 30 --no-pager            # keine Zeile «[antispam] Formulare gesperrt: …»

# 6. Prüfen (lesend)
curl -s 'https://verafides.ch/api/altcha/challenge?form=contact' | head -c 120; echo   # JSON mit "parameters"
curl -s https://verafides.ch/kontakt/ | grep -c 'altcha-widget'                       # 1
# im Browser: Kontaktformular mit eigener Adresse absenden → /danke/, Mail bei redaktion@
# im Browser: Newsletter mit eigener Adresse → Bestätigungsmail; zweites Absenden → keine zweite Mail
journalctl -u verafides-api --since '-10 min' | grep -c 'IP-Limits ausgesetzt'          # 0, sonst Punkt 4

# 7. Listmonk: öffentliche Abonnementseite ausschalten (Serverkonfiguration 2). Entweder im Admin per Tunnel
#    oder über die API, die nur diesen einen Schlüssel ändert (UPDATE settings … WHERE key = …; ein PUT auf
#    /api/settings mit dem ganzen Objekt würde die maskierten Passwörter «•••» speichern):
#    PUT http://127.0.0.1:9000/api/settings/app.enable_public_subscription_page, Body: false
#    (Authorization: token <LISTMONK_API_USERNAME>:<LISTMONK_API_TOKEN>). Listmonk lädt sich danach selbst neu,
#    ausser es läuft eine Kampagne. /api/health verlangt in v6 eine Anmeldung (403 ohne).

# 8. Nginx: Snippet einbinden (live: eine include-Zeile statt der fünf alten Listmonk-Blöcke)
sudo cp /etc/nginx/sites-available/verafides /home/alexadmin/nginx-verafides-$(date +%Y%m%d-%H%M)
sudoedit /etc/nginx/sites-available/verafides            # include /var/www/verafides/ops/nginx/verafides-listmonk.conf;
sudo nginx -t && sudo systemctl reload nginx
bash /var/www/verafides/scripts/check-listmonk-exposure.sh https://verafides.ch   # «Alles wie vorgesehen.»

# 9. Nach einer Woche ohne Auffälligkeiten: TURNSTILE_* aus .env entfernen, Widget bei Cloudflare löschen.
```

## Rückweg

1. **Code**: Merge auf `main` per `git revert -m 1 f20b2c6` rückgängig machen (Pull Request oder direkter
   Push), dann wie Schritt 4 einspielen und wie Schritt 5 neu starten. Notfall ohne GitHub (Stand vor dem
   Merge: `dd7237b`):
   ```bash
   cd /var/www/verafides && git reset --hard dd7237b
   setsid -f bash -c 'npm ci > ~/verafides-deploy.log 2>&1 && npm run build >> ~/verafides-deploy.log 2>&1; echo "exit $?" >> ~/verafides-deploy.log' < /dev/null
   tail -f ~/verafides-deploy.log          # bis «exit 0»
   sudo systemctl restart verafides-api
   # danach den Revert auf main nachziehen, sonst spielt der nächste Deploy den Merge wieder ein
   ```
2. **Listmonk**: Öffentliche Abonnementseite wieder **ein** – die alte API meldet neue Adressen über
   `/api/public/subscription` an.
3. **Turnstile**: Die alte Version braucht `TURNSTILE_SITE_KEY`/`TURNSTILE_SECRET_KEY` (deshalb erst in Schritt 9
   entfernen).
4. **Nginx-Snippet** kann bleiben (die API spricht Listmonk intern an). Sonst Sicherung aus Schritt 8 zurück,
   `sudo nginx -t && sudo systemctl reload nginx`.
5. `ANTISPAM_SECRET` und die SQLite-Datei stören die alte Version nicht; die Datei kann jederzeit gelöscht werden
   (nur Zähler und verbrauchte Challenges).

## Widget aktualisieren

Das Widget liegt eingecheckt in `assets/vendor/altcha/` (Lizenz in `static/vendor/altcha/`), damit auch ein
reiner Hugo-Build (Netlify-Vorschau) die Formularseiten baut. `npm run build` prüft nur, dass die Dateien Byte
für Byte zum installierten Paket `altcha` passen, und schreibt nichts (ein verändertes Arbeitsverzeichnis liesse
`scripts/deploy-if-changed.sh` auf dem Server abbrechen). Nach einem Update von `altcha` in `package.json`: `npm install`,
`npm run vendor:altcha`, die geänderten Dateien committen. Fehlt das, bricht der Build mit einem Hinweis ab.

## Tests

- `npm test`: `api/antispam.test.js` (Limits, IPv4/IPv6, Speicher inkl. Neustart und Überschreiben, Challenge:
  gültig, abgelaufen, anderer Zweck, verändert, fremder Schlüssel, Algorithmus getauscht, Wiederverwendung,
  12 parallele Prüfungen → genau eine), `api/forms.test.js` (alle Formulare über HTTP mit nachgebautem Listmonk
  und aufgezeichnetem Mailversand: JSON und klassisch, Wiederholung 409, 10 parallele → eine Mail, Honeypot,
  Limits inkl. gefälschtem X-Forwarded-For, IPv6 /64 und /48, unlesbarer Adresse und Tageslimit nur nach
  gelöster Challenge, SMTP- und Listmonk-Ausfall, fehlender Schlüssel → 503, Newsletter in allen Zuständen mit
  gleicher Antwort und gleicher Antwortzeit, Fehler im Hintergrund mit Rücknahme der Zählung, Steuerzeichen im
  Namen, Gmail-Varianten, nur `LISTMONK_LIST_ID` entscheidet, Abmeldung mit Link).
- `npm run lint`: zusätzlich keine externen CAPTCHA-/Tracker-Adressen, keine fremden Skripte auf Formularseiten,
  jedes Formular an `/api/` hat ALTCHA mit passendem Zweck, Honeypot und `<noscript>`.
- Einmalig lokal (Skripte nicht im Repo): Chromium gegen die gebaute Website (Prüfung beim Klick ins Formular,
  leere Pflichtfelder, Fehleranzeige mit Fokus und erhaltenen Eingaben, Ablauf nach > 60 s, Geräteuhr 30 min
  vor- und nachgehend, Newsletter, Abmeldelink, Mobilansicht, ohne JavaScript, keine externen Anfragen); echtes
  Listmonk v6.1.0 in einem Netz ohne Internet mit SMTP-Attrappe (alle Newsletter-Zustände, Opt-in-Mail genau
  einmal, gleiche Antwortzeiten, NUL im Namen, Mailserver weg, Rechte des API-Benutzers, One-Click, Umgehung
  abgewiesen); Nginx 1.27 mit dem Snippet (Sperren, Sicherheits-Header, Datenauskunft und Löschung); `npm ci`,
  Build, Lint und Tests unter Node 20/npm 10.
