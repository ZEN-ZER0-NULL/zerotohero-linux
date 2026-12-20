# Eigener Sync-Server

Der Kurs läuft ohne Server: Alles bleibt im Browser. Wer auf mehreren Geräten lernen oder seinen Stand nicht nur im Browser haben will, betreibt diesen kleinen Server selbst. Er liefert den Kurs aus und gleicht den Lernstand jeder angemeldeten Person ab. Darin stecken Missionen, Karten, Proben, Lernplan, Lernzeit und alle Antworten.

| | |
| --- | --- |
| **Was läuft** | ein Container mit [PocketBase](https://pocketbase.io) 0.40.6 (Datenbank, Anmeldung, Backups) und dem fertig gebauten Kurs |
| **Daten** | eine SQLite-Datei im Ordner `data/` neben der Compose-Datei, nächtliche Backups in `data/backups/` |
| **Konten** | legst du als Betreiber an. Freie Registrierung gibt es nicht |
| **Wer sieht was** | jede Person nur ihren eigenen Stand; der Betreiber sieht unter `/_/` alles |
| **Ohne Anmeldung** | funktioniert der Kurs wie auf GitHub Pages, nur im Browser |

Inhalt: [Installation](#installation) · [Neben zerotohero-health](#neben-zerotohero-health-betreiben) · [Konten](#konten-verwalten) · [Update](#update) · [Backup und Wiederherstellen](#backup-und-wiederherstellen) · [Fehlersuche](#fehlersuche) · [Wie der Abgleich arbeitet](#wie-der-abgleich-arbeitet)

## Installation

Voraussetzungen: ein Linux-Rechner (PC, Server oder Raspberry Pi 4/5 mit 64-Bit-System) mit Docker und dem Compose-Plugin (`docker compose version` zeigt eine Version).

**1. Ordner und Dateien anlegen**

```bash
mkdir -p ~/zerotohero-linux && cd ~/zerotohero-linux
curl -fsSLO https://raw.githubusercontent.com/ZEN-ZER0-NULL/zerotohero-linux/main/server/docker-compose.yml
curl -fsSL https://raw.githubusercontent.com/ZEN-ZER0-NULL/zerotohero-linux/main/server/.env.example -o .env
mkdir -p data
```

**2. Einstellungen prüfen.** In `.env` stehen Benutzerkennung und Port. `id -u` und `id -g` zeigen deine Kennung; sie muss in `data/` schreiben dürfen. Der Port ist 8091, damit er nicht mit zerotohero-health (8090) kollidiert.

**3. Starten**

```bash
docker compose up -d
docker compose logs -f        # Ende mit Strg+C
```

Beim ersten Start legt PocketBase die Datenbank an und spielt das Schema ein (`Applied 1766200000_lernstand.js`). `docker compose ps` zeigt nach etwa einer halben Minute `healthy`.

**4. Betreiber-Konto anlegen**

```bash
docker compose exec linux pocketbase superuser upsert du@example.org 'ein-langes-passwort' --dir=/pb/pb_data
```

Mit diesem Konto meldest du dich unter `http://127.0.0.1:8091/_/` an. Es ist nur für die Verwaltung da, nicht zum Lernen.

**5. Von außen erreichbar machen, nur mit HTTPS.** Der Container lauscht nur auf `127.0.0.1`. Davor gehört ein Reverse Proxy mit HTTPS oder Tailscale, siehe nächster Abschnitt. Der Kurs braucht eine eigene Adresse (Subdomain oder eigener Port), weil er unter `/` liegt. Ein Unterpfad wie `/linux/` funktioniert nicht.

**6. Konto zum Lernen anlegen** (siehe [Konten verwalten](#konten-verwalten)) und im Kurs unter **Fortschritt → Abgleich mit diesem Server** anmelden. Beim ersten Anmelden wird der Stand im Browser mit dem auf dem Server zusammengeführt.

## Neben zerotohero-health betreiben

Beide Apps laufen in eigenen Containern mit eigenen Daten und teilen sich nur den Rechner, Docker und den Reverse Proxy. So lassen sie sich einzeln aktualisieren, sichern und abschalten, und ein Fehler in der einen trifft die andere nicht.

| | zerotohero-health | zerotohero-linux |
| --- | --- | --- |
| Ordner | `~/zerotohero-health` | `~/zerotohero-linux` |
| Container | `zerotohero-health` | `zerotohero-linux` |
| Port | `127.0.0.1:8090` | `127.0.0.1:8091` |
| Daten | `~/zerotohero-health/data` | `~/zerotohero-linux/data` |

**Mit Caddy** (holt HTTPS-Zertifikate selbst, die Namen müssen per DNS auf den Server zeigen). `/etc/caddy/Caddyfile`:

```
health.example.org {
	reverse_proxy 127.0.0.1:8090
}

linux.example.org {
	reverse_proxy 127.0.0.1:8091
}
```

Danach `sudo systemctl reload caddy`. Caddy ist hier ein Beispiel; nginx oder Traefik gehen genauso.

**Mit Tailscale** (nur für Geräte in deinem Tailnet, ohne offene Ports). Eine Tailnet-Adresse kann mehrere HTTPS-Ports bedienen:

```bash
sudo tailscale serve --bg --https=443  http://127.0.0.1:8090   # Health
sudo tailscale serve --bg --https=8443 http://127.0.0.1:8091   # Linux
tailscale serve status
```

Der Kurs ist dann unter `https://RECHNER.TAILNET.ts.net:8443` erreichbar. Die Befehlszeilen sind nicht gegen die aktuelle Tailscale-Version geprüft; `tailscale serve --help` zeigt die gültige Form.

## Konten verwalten

Alles unter `https://DEINE-ADRESSE/_/` mit dem Betreiber-Konto:

- **Anlegen:** Collections → `users` → New record. E-Mail, Passwort (zweimal) und `verified` an. Die Person meldet sich im Kurs unter Fortschritt an.
- **Passwort zurücksetzen:** den Datensatz öffnen, neues Passwort setzen. E-Mails verschickt der Server nicht.
- **Löschen:** Jede Person kann ihr Konto im Kurs selbst löschen (Fortschritt → Konto auf dem Server löschen). Als Betreiber löschst du den Datensatz in `users`. Lernstand und Antworten gehen mit.

Wer nur für sich und die Familie betreibt, braucht keine weiteren Formalitäten. Wer anderen Konten gibt, verarbeitet personenbezogene Daten (E-Mail, Lernstand). Die Vorlage in [zerotohero-health, docs/betrieb.md](https://github.com/ZEN-ZER0-NULL/zerotohero-health/blob/main/docs/betrieb.md) hilft beim Nachdenken; Lernstände sind anders als dort keine Gesundheitsdaten.

## Update

Bei jeder Änderung auf `main` baut GitHub Actions ein neues Image (`ghcr.io/zen-zer0-null/zerotohero-linux:latest`, Workflow `.github/workflows/image.yml`).

```bash
cd ~/zerotohero-linux
docker compose pull                 # neues Image holen
docker compose up -d                # Container mit dem neuen Image neu starten
docker compose logs --tail=50       # neue Migrationen stehen hier als „Applied …“
docker image prune -f               # alte Images aufräumen
```

Vor einem Update mit neuer Datenbank-Migration (steht in den Änderungen auf GitHub unter `server/pb_migrations/`) lohnt ein Backup von Hand, siehe unten. Der Lernstand im Browser bleibt bei jedem Update erhalten.

**Feste Version statt `latest`:** Für jeden Git-Tag `v1.2.3` gibt es das Image `:1.2.3`. In `docker-compose.yml` `image: ghcr.io/zen-zer0-null/zerotohero-linux:1.2.3` eintragen, dann ändert sich nichts ohne dein Zutun.

**Zurück auf eine ältere Version:** den alten Tag eintragen, `docker compose up -d`. Hat das neuere Image eine Migration eingespielt, vorher das Backup von davor wiederherstellen.

**Selbst bauen statt laden** (zum Beispiel für eigene Änderungen): Repo klonen, in `server/docker-compose.yml` die Zeile `image:` auskommentieren und `build:` einkommentieren, dann `cd server && docker compose up -d --build`.

Falls `docker compose pull` mit `denied` scheitert: Das Paket in der GitHub Container Registry ist noch privat. Im Repo unter Packages → zerotohero-linux → Package settings → Change visibility auf Public stellen (einmalig, nur der Inhaber des Repos).

## Backup und Wiederherstellen

**Automatisch:** jede Nacht um 03:00 UTC ein Backup in `data/backups/`, die letzten 7 bleiben. Ändern lässt sich das unter `/_/` → Settings → Backups, dort auch ein S3-Ziel.

**Von Hand:**

```bash
cd ~/zerotohero-linux
docker compose stop
tar czf ~/zerotohero-linux-$(date +%F).tar.gz data
docker compose start
```

Kopiere Backups auch auf ein anderes Gerät. Ein Backup auf derselben Platte hilft nicht, wenn die Platte ausfällt.

**Wiederherstellen:** unter `/_/` → Settings → Backups beim gewünschten Backup „Restore“. Oder von Hand:

```bash
cd ~/zerotohero-linux
docker compose down
mv data data.kaputt
mkdir data && tar xzf ~/zerotohero-linux-2026-12-20.tar.gz
docker compose up -d
```

Gelegentlich ein Backup probeweise wiederherstellen, etwa auf einem zweiten Rechner. Erst dann weißt du, dass es funktioniert.

## Fehlersuche

| Meldung oder Zeichen | Ursache und Lösung |
| --- | --- |
| `Bind for 127.0.0.1:8091 failed: port is already allocated` | Ein anderer Dienst nutzt den Port. In `.env` `LTH_PORT` ändern und den Reverse Proxy anpassen. |
| `permission denied` auf `/pb/pb_data` | `data/` gehört nicht der Kennung aus `.env`: `sudo chown -R 1000:1000 data` (deine Werte aus `id -u`/`id -g`). |
| Im Kurs fehlt der Abschnitt „Abgleich“ | Die Seite kommt nicht aus dem Container (etwa von GitHub Pages) oder aus dem Browser-Cache. Seite neu laden. |
| „E-Mail oder Passwort stimmen nicht“ | Konto unter `/_/` prüfen, `verified` an. |
| „Der Server ist gerade nicht erreichbar“ | `docker compose ps`, `docker compose logs`. Der Browser lernt offline weiter und gleicht beim nächsten Mal ab. |
| `unhealthy` | `docker compose logs`; meist eine fehlgeschlagene Migration nach einem Update. Backup von vorher wiederherstellen und auf GitHub ein Issue anlegen. |

## Wie der Abgleich arbeitet

Der Browser holt den Lernstand vom Server, führt ihn mit seinem eigenen zusammen (`src/scripts/zusammenfuehren.ts`) und schreibt das Ergebnis auf beide Seiten. Das passiert beim Öffnen jeder Seite, drei Sekunden nach jeder Änderung, beim Verlassen der Seite und alle fünf Minuten. Antworten werden nur angehängt, nie überschrieben.

Regeln beim Zusammenführen (Festlegungen, geprüft in `tests/sync.mjs`):

- Missionen, Prüfungen, Abzeichen, Proben: vereinigt. Ein echtes Bestehen schlägt ein übersprungenes.
- Karten: der Stand mit mehr Antworten, bei Gleichstand die spätere Fälligkeit.
- Lernplan: der zuletzt geänderte.
- Lernzeit je Tag: der höhere Wert je Gerät. Lernst du am selben Tag auf zwei Geräten, zählt nur das mit mehr Zeit.

Was nicht geht: Einen Lernplan oder Fortschritt **löschen**, während der Abgleich läuft. Das andere Gerät bringt ihn beim nächsten Abgleich zurück. „Fortschritt löschen“ meldet dich deshalb vorher ab. Auf dem Server löschst du mit „Konto löschen“.

Technik: Schema und Zugriffsregeln stehen in `server/pb_migrations/`. Freie Registrierung ist aus (`users.createRule = null`), jede Person liest und schreibt nur Datensätze mit ihrer eigenen ID, `cascadeDelete` löscht beim Konto alles mit. PocketBase-Updates erst nach einem Test hochsetzen (`PB_VERSION` im Dockerfile), wie bei zerotohero-health.
