# Arbeitsanweisungen für Claude

Kurs „0 to Hero – Linux“: interaktive Vorbereitung auf LPIC-1, LPIC-2 und LPIC-3 Security, auf Deutsch. Astro mit MDX, statisch auf GitHub Pages (`.github/workflows/deploy.yml`). Inhalt und Regeln für Beiträge stehen in `CONTRIBUTING.md`, die Tests in `tests/README.md`. Diese Datei ergänzt beides um den Arbeitsablauf und die Fallen, die beim Bauen aufgefallen sind.

## Mit dem Maintainer

- Antworten auf Deutsch, sachlich, ohne Füllwörter. Fakten zu Lernzielen, Programmen und Verhalten nachprüfen oder als nicht geprüft kennzeichnen.
- Commits als `ZEN-ZER0-NULL <198657640+ZEN-ZER0-NULL@users.noreply.github.com>`. In einem frischen Klon zuerst `git config user.name "ZEN-ZER0-NULL"` und `git config user.email "198657640+ZEN-ZER0-NULL@users.noreply.github.com"`. Am Ende jeder Commit-Nachricht die Attributionszeilen, die die Sitzung vorgibt.
- Commit-Nachrichten auf Deutsch: eine Betreffzeile, dann Stichpunkte. Direkt auf `main`, danach den Deploy prüfen (`gh run list -R ZEN-ZER0-NULL/zerotohero-linux -L 3`).
- Keine echten Prüfungsfragen, nichts von LPI abschreiben (siehe CONTRIBUTING).

## Stand

- LPIC-1: alle Akte fertig.
- LPIC-2: alle Akte fertig (Akt 0 bis 13, Topics 200 bis 212), dazu die Generalproben 201 (`l2-7-probe`) und 202 (`l2-13-probe`). Akt 7 nutzt das Modul `shell-wartung.ts` (Welt-Option `wartung`) mit dem erfundenen Autoconf-Projekt lagerist, Akt 8 das Modul `shell-dns.ts` (Welt-Option `dns`) mit werkstatt als BIND-Server (192.168.1.23) und srv1 (192.168.1.10) als zweitem Nameserver, Akt 9 die Module `shell-web.ts` (Welt-Option `web`: Apache, Squid, Nginx, curl, lagerist-web auf srv1:8080/8081) und `shell-tls.ts` (openssl), Akt 10 das Modul `shell-freigabe.ts` (Welt-Option `freigabe`: Samba auf werkstatt, srv1 mit Samba und NFS, dc1 als AD-DC 192.168.1.5).
- Akt 11 (Topic 210) nutzt das Modul `shell-clients.ts` (Welt-Option `clients`): dhcpd auf werkstatt mit den Clients laser, max-pc, drucker2 und scanner-h2 (Halle 2 hinter dem Relay 192.168.20.1), radvd, PAM mit pamtester, SSSD gegen srv1, LDAP auf srv1 (Admin cn=admin,dc=lab,dc=example,dc=org / Verzeichnis2026, tom und sabine Lager2026) und slapd auf werkstatt (Admin-Passwort geheim).
- Akt 12 (Topic 211) nutzt das Modul `shell-mail.ts` (Welt-Option `mail`): Postfix auf werkstatt (lab.example.org, max-pc 192.168.1.41 als Client), Dovecot mit Pigeonhole, LMTP-Übergabe, Benutzer lena (geheim), max (passwort), anna (Buero2026), tom (Lager2026), Beispielmails in ~/mails.
- Akt 13 (Topic 212) nutzt das Modul `shell-schutz.ts` (Welt-Option `schutz`): Router mit enp3s0 im Lagernetz 10.20.0.0/16 (Lagerrechner 10.20.0.50), iptables und ip6tables, vsftpd und Pure-FTPd mit /srv/ftp, sshd-Anmeldeprüfung mit Max' Schlüssel (~/max_id_ed25519.pub), fail2ban mit Angreifer 203.0.113.66 im auth.log, OpenVPN mit fertiger PKI in /etc/openvpn/easy-rsa.
- Lernbegleiter (Dezember 2026, Plan im Thread „Aufwand für Selfhost-Lern-App einschätzen“): Etappe 1 bis 4 fertig. Sicherung als Datei, `navigator.storage.persist()`, Lernzeit und Tagesübersicht in `Zustand.tage`, Antwortprotokoll im IndexedDB (`src/scripts/protokoll.ts`), Ausgangsplan `plan.basis` für Soll und Ist, Lotse auf der Startseite, Schwachstellen-Runde unter Wiederholen. Etappe 5 fertig: Sync-Server in `server/` (PocketBase 0.40.6, Port 8091 neben Health auf 8090, Image `ghcr.io/zen-zer0-null/zerotohero-linux` aus `.github/workflows/image.yml`, Anleitung `server/README.md`). Danach Alpha-Test.
- **Als Nächstes: Betatests von Kurs 2.** Danach LPIC-3.
- **Offen, nach der Alpha:** In Labor 0.2 (`l1-0-2`) fehlt das Anlegen der VM Schritt für Schritt für Windows (VirtualBox, Hyper-V) und macOS (UTM, VirtualBox). Für Linux mit virt-manager steht es (Karte 10), der Debian-Installer (Karten 11 bis 15) gilt für alle. Die VM wird auf Englisch installiert (`en_US.UTF-8`, Tastatur German), Muster in `<Labor>` müssen also englische Ausgaben annehmen. Danach den Hinweis „Kein Prüfungsstoff“ am Anfang der Mission anpassen.
- LPIC-3: nur geplant. Labore dort nur in echten VMs (siehe CONTRIBUTING, Abschnitt Labore). Vor dem ersten Akt prüfen, welche Version der Lernziele gilt: Die LPI-Übersichtsseite nannte im November 2026 andere Themen als das Wiki (303-300 v3.0).
- Zuordnung LPIC-2: Prüfung 201 = Topics 200 bis 206, Prüfung 202 = Topics 207 bis 212. In Texten nicht verwechseln.

## Ablauf für einen neuen Akt

1. Offizielle Lernziele 4.5 holen (Wiki `wiki.lpi.org/wiki/LPIC-202_Objectives_V4.5` bzw. `…201…`, Ersatz: `lpi.org/10xu`). Gewichte, Wissensgebiete und die Liste der Dateien, Begriffe und Werkzeuge notieren. Was im Entwurf 5.0 wegfällt oder umzieht, in den Missionen kennzeichnen. Nicht Geprüftes als nicht geprüft kennzeichnen.
2. Simulator erweitern: in der Regel ein neues Modul `src/scripts/shell-THEMA.ts` mit eigener Welt-Option (Muster: `shell-speicher.ts`, `shell-netzwerk.ts`). Jeden Ablauf mit `node tests/rep.mjs` durchspielen.
3. Missionen `src/missionen/l2-N-1.mdx` … mit Karten, Quiz, Zuordnung oder Reihenfolge, Lückentext, Terminal, Labor, Hinweis. Dazu Bosskampf `l2-N-boss.mdx` und Probe `l2-N-probe.mdx` (Lernziele des Akts plus passende LPIC-1-Wiederholung).
4. Fragen in `src/data/fragen.ts`: mindestens drei je Gewichtspunkt eines Lernziels.
5. Eintrag in `src/data/kampagne.ts` (ersetzt `geplanterAkt(…)`), Handbuchseiten in `src/scripts/shell-man.ts`, Pakete in `src/scripts/shell-pakete.ts`, Lösungen für jede Terminal-Aufgabe in `tests/loesungen.json`, Zeile in der Tabelle im README, Zustandsschlüssel und Modul in CONTRIBUTING.
6. Prüfen: `npm run build`, `npm run test:fragen`, `npm run test:e2e` (alle Missionen), Vergleichsfälle für neue Prüfprogramme in `tests/vergleich/faelle/` anlegen.
7. Commit, Push, Deploy und Action „Simulator gegen echte Systeme“ prüfen.

## Ein neues Simulator-Modul einhängen

In `src/scripts/shell.ts`, genau wie bei `shell-speicher.ts` und `shell-netzwerk.ts`:

- Import und Feld in `WeltOptionen`, Start in `neueWelt` (`if (o.x) xStarten(w, o.x)`).
- Befehle mit `Object.assign(befehle, xBefehle({ ...befehle }))` nach den Modulen, deren Befehle umhüllt werden. Die Reihenfolge entscheidet, wer wen umhüllt.
- Zustandsprüfung `zustandX(w, s)` in die Kette in `zustandStimmt`. Sie gibt `undefined` zurück, wenn der Schlüssel nicht zu ihr gehört.
- Programme brauchen eine Datei im Dateisystem (`/usr/sbin/…` oder `/usr/bin/…`). Liegt sie in `/usr/sbin`, gehört der Name in das Set `SBIN`, sonst findet die Shell den eingebauten Befehl nicht.
- Ohne Welt-Option muss alles wie vorher bleiben (Muster `mit(name, f)`), damit ältere Missionen nicht kippen.

## Fallen

- Jeder Befehl läuft auf einer Kopie der Welt (`structuredClone`). Nie Funktionen im Zustand speichern.
- Zustandsschlüssel: Präfixe dürfen sich nicht überschneiden. `zustandStart` beansprucht `rl|sysvlauf|unit|efi|startmodus|chroot|bind|gebootet|live|rootpw|iso` und gibt in anderen Welten `false` zurück. Darum heißen die Schlüssel in Akt 4 `isobild:` und `udfbild:`.
- Regex für Schnittstellen und Geräte mit `[\w.-]+`, nicht `\w+` (Namen wie `enp0s31f6.20`).
- Zustandsprüfungen in Terminal-Aufgaben bleiben erfüllt, sobald sie einmal galten. `befehl` zählt nur mit Rückgabecode 0, außer mit `auchFehler: true`. Beim Vergleich der Befehle wird ein führendes `sudo` entfernt.
- Fragen in Terminal-Aufgaben (`frage`, `antwort`) füllt `tests/e2e.py` in der Reihenfolge der Aufgaben aus `tests/loesungen.json`.
- MDX entfernt in Template-Literalen von Lückentexten zwei Leerzeichen Einrückung. Eingerückte Zeilen dort um zwei Leerzeichen mehr einrücken.
- Indexfilter wie `a.filter((x, i) => i !== idx + 1)` mit `idx = -1` schneiden das erste Argument ab. Immer `(idx < 0 || …)` prüfen.
- Dialoge (Passwortabfragen) laufen über `w.dialog`, Rückfragen wie `[y/N]` über `w.wartet`.
- Fragen in `fragen.ts`: Die richtige Antwort steht immer an Index 0, die Seite mischt. `tests/fragen.mjs` meldet richtige Antworten, die auffällig länger sind als die falschen. Solche Hinweise beheben, indem die falschen Antworten länger werden. IDs nie ändern.
- tar läuft in jeder Welt durch den Wrapper aus `shell-wartung.ts` (-d, -g, --exclude, Zeiten beim Auspacken, `Nicht im Archiv gefunden`, Bandgeräte). Optionen, die der Wrapper nicht kennt, gehen unverändert an das einfache tar aus `shell-text.ts`.
- patch begrenzt einen Hunk über die Zeilenzahlen im Kopf `@@ -a,b +c,d @@`. Leere Kontextzeilen in Patches, die als Template-Literal im Code stehen, brauchen ihr führendes Leerzeichen.
- Umleitungen öffnet die Shell, die die Zeile ausführt (`rootStart || w.root` in `einfachAusfuehren`): `sudo echo x > datei` scheitert wie echt, `sudo sh -c 'echo x > datei'` und Skripte unter sudo schreiben als root.
- Ein frisches Debian im Simulator hat weder gcc noch make noch patch (`which` findet sie trotzdem, weil die Befehle registriert sind). Wer bauen lässt, installiert build-essential oder setzt `wartung: { werkzeuge: true }`.
- Der Abgleich mit echten Systemen vergleicht Rückgabecodes. Fälle für `ip` laufen auf dem Kernel des Runners. Was von der Kernelversion abhängt, gehört nicht hinein.
- Ohne Zugriff auf Docker Hub lassen sich die Vergleichsfälle lokal in einem eigenen Netz-Namensraum gegen das installierte System laufen lassen: `sudo unshare -n python3 tests/vergleich/echt.py lokal /tmp/echt.json`, dann `node tests/vergleich/simulator.mjs debian /tmp/sim.json` und `node tests/vergleich/vergleiche.mjs /tmp/echt.json /tmp/sim.json`.

- sed im Simulator trennt Skripte an `;` nur außerhalb von `/RE/` und `s///` und kennt `\t` in der Ersetzung. Lösungen in `loesungen.json` dürfen das nutzen, `grep -A`/`-B` aber nicht (fehlt).
- In Zonendateien gilt eine Zeile, die mit Leerraum beginnt, für den Namen der Zeile davor, wie in echtem BIND. Wer NS-Einträge anhängt, schreibt `@ IN NS …`.
- `shell-dns.ts` hängt sich über `dnsHaken` in `frage()` aus `shell-netz.ts`: Der Haken beantwortet Fragen an werkstatt und srv1, bevor der normale Resolver greift. Ohne Welt-Option `dns` bleibt `frage()` unverändert.
- Zustände `dnszone:ZONE~…` vergleichen Namen ohne Punkt am Ende, Daten aber mit (`lab.example.org NS ns2.lab.example.org.`). `dnsfrage:` gibt die ganze Antwortzeile, also nicht mit `^` verankern.
- Private Namen (intern, local, lan …) über eine Weiterleitungszone scheitern mit `dnssec-validation auto` wie echt mit SERVFAIL, bis `validate-except` sie ausnimmt.
- BIND-Versionen im Simulator folgen dem Stand der Vergleichs-Action (Debian 12: 1:9.18.49-1~deb12u3, Alma 9: 9.16.50-12.el9_9.1, Ausgabe `9.16.50-RH`). Nach Sicherheitsupdates zieht die Action neuere Versionen; Abweichungen zeigt `named-checkconf -v` im Kopf der Gruppe dns. Nicht nachgebildet: Auf Red Hat liegen named-checkconf und dnssec-* in /usr/sbin, dnssec-* im Paket bind-dnssec-utils.
- In MDX-Fließtext (`<Merke>`, Absätze) sind `{` und `}` Ausdrücke. In Prosa als `\{ \}` schreiben oder in Backticks setzen. Einfache Anführungszeichen in Quiz-Texten mit `\'` maskieren.

- Symbolische Links sind Dateien mit dem Inhalt `-> ZIEL`. `shell-web.ts` löst sie mit `echt()` auch in Verzeichnisteilen auf (`/etc/httpd/modules`, `sites-enabled`). Neue Module, die Links lesen, brauchen dasselbe.
- In der Web-Welt laufen Prüfungen `http(…)` auf einer Kopie und schreiben nichts in die Protokolle. Aufgaben, die ein Protokoll lesen lassen, müssen den Aufruf mit curl selbst verlangen.
- Ab dem ersten `<VirtualHost *:80>` beantwortet Apache auch `localhost` mit dem ersten Host, wie echt. Auf Red Hat zeigt `http://localhost/` nach einer eigenen Datei in conf.d also diese Seite statt der Testseite.
- Der Simulator verschlüsselt Schlüssel nicht wirklich. Ohne `-noenc` fragt openssl nach einer Passphrase und startet den Befehl mit `-passout`/`-passin pass:…` neu, Apache startet mit einem verschlüsselten Schlüssel nicht (AH02564).
- Versionen für Apache, Nginx, Squid, OpenSSL und curl stehen als Konstanten in `shell-web.ts` und `shell-tls.ts` und als Pakete in `shell-pakete.ts` (Stand November 2026: Debian Apache 2.4.71, OpenSSL 3.0.22, Nginx 1.22.1, Squid 5.7, curl 7.88.1; Alma httpd 2.4.62, OpenSSL 3.5.9, Nginx 1.20.1, Squid 5.5, curl 7.76.1). Der Kopf der Vergleichsgruppe web zeigt die Versionen der Action. Auf Alma ist curl-minimal installiert, das Paket curl nicht nachinstallieren.

- `shell-freigabe.ts`: Neue SMB-Verbindungen lesen eine geänderte smb.conf sofort (wie ein neuer smbd-Kindprozess), solange sie fehlerfrei ist. Bei einem Fehler gilt die zuletzt geladene. Das Modul führt /proc/mounts selbst nach, wenn die Welt-Option `dsys` fehlt.
- Samba-Versionen folgen dem Kopf der Gruppe freigabe in der Vergleichs-Action (Stand 3. Dezember 2026: Debian 2:4.17.12+dfsg-0+deb12u4, Alma 4.24.5-2.el9). Nach Updates dort nachziehen.

- `shell-clients.ts`: Der Schlüssel `dhcp:` gehört `shell-netzwerk.ts`, Leases prüft `dhcplease:`. pam_unix vergleicht das Klartextpasswort aus dem Stand (`st.pw`) und akzeptiert den Hash aus der Ausgangswelt oder `pwHash`. Wer Passwörter für PAM-Prüfungen ändert, nimmt passwd oder chpasswd aus dem Modul. pamtester liest das Passwort aus stdin (`echo PW | pamtester …`), sonst Dialog.
- slapd: slapadd und slapindex setzen die Dateien in /var/lib/ldap auf root, dann startet slapd nicht (wie echt). Fehlt data.mdb, beginnt slapadd bzw. slapd mit leerer Datenbank. Hashes aus slappasswd merkt sich der Stand, damit olcRootPW mit Hash wieder auf das Passwort abgebildet werden kann.
- `ldapacl:` und `ldapbind:` enthalten DNs mit `=` und `,`. In Terminal-Aufgaben nie `&&` in Regex schreiben, weil `zustandStimmt` daran trennt.

- `shell-mail.ts`: Dovecot behandelt Verbindungen vom selben Rechner als sicher, Anmeldungen über localhost klappen ohne TLS auch mit `ssl = required`. Prüfungen mit `imap(…)` von max-pc (192.168.1.41) zeigen die TLS-Regeln.
- Postfix liest `hash:`-Tabellen aus dem Stand `st.pf.karten`, den postmap schreibt. Eine fehlende `.db` lässt smtpd mit 451 4.3.0 antworten, wie echt.
- sieve-test als root scheitert wie echt (`Couldn't drop privileges`). Aufgaben lassen es als lena laufen. doveconf mit unbekanntem Namen gibt nichts aus und endet mit 0.
- `ziel(…)` und `smtp(…)` laufen auf einer Kopie der Welt. Wer prüft, ob Sieve einsortiert, nimmt `stored mail into mailbox 'ORDNER'`, nicht nur den Ordnernamen (der steht auch in der Fehlermeldung).
- Mail-Versionen (Debian Postfix 3.7.11, Dovecot 2.3.19.1; Alma Postfix 3.5.25, Dovecot 2.3.16) sind nicht gegen die Action geprüft. Der Kopf der Gruppe mail zeigt die echten Versionen. Lokal geprüft gegen Postfix 3.8.6 und Dovecot 2.3.21 (13 von 13 gleich).

- `shell-schutz.ts`: Prüfungen `fw(…)`, `ftp(…)`, `vpnclient(…)` und `f2b:bann` laufen auf einer Kopie ohne Dialoge (`klon`). Die Ausgabe von `iptables -L/-S` und iptables-save ist gegen iptables 1.8.10 (lokal, `unshare -n`) abgeglichen, 1.8.9 auf Debian zeigt mit -n Protokollnamen statt Nummern (nicht gegen die Action geprüft). Nach einem Neustart sind die Regeln weg, außer netfilter-persistent ist installiert und rules.v4/v6 existieren.
- Schutz-Welten setzen `kern: {}`, sonst fehlt /proc/sys und `sysctl:` greift nicht. Regeln prüft der Schlüssel `ipt:TABELLE:KETTE~REGEX` (IPv6 `ip6t:`), nicht `iptables:`.
- Pure-FTPd: Debian legt NoAnonymous=yes an (nicht gegen ein echtes System geprüft). Der Prozess heißt nur `pure-ftpd (SERVER)`, die Optionen stehen im Journal (`Running: …`).
- Versionen in shell-pakete.ts für iptables, vsftpd, pure-ftpd, fail2ban, openvpn und easy-rsa sind nicht gegen die Action geprüft. easy-rsa 3.1.0 auf Debian legt bei build-client-full keine inline-Datei an (nicht geprüft).

- Lernhistorie: `speichern(z, true)` schreibt ohne `lth:change`, damit die Lernzeit nicht jede Minute alle Anzeigen neu zeichnet. Antworten gehen über `antwortMerken()` (Tagesübersicht synchron, Protokoll asynchron). Bestätigungen und die Station einer Probe zählen nicht, die Probe meldet jede Frage selbst.
- `planSetzen()` hält den Plan als Ausgangsplan fest. Nur das Abhaken einer Wiederholung lässt ihn stehen, jede andere Änderung der Einstellungen stellt ihn neu auf. Ältere Pläne ohne `basis` bekommen beim ersten `planStand()` einen.
- Im Skript der Startseite stehen Hilfsfunktionen als `const`. Aufrufe von `zeigen()` gehören ans Ende des Skripts, sonst greift der Bündler auf noch nicht belegte Namen zu.

- Sync: Der Kurs zeigt Anmeldung und Abgleich nur, wenn er mit `PUBLIC_SYNC=1` gebaut ist (im Dockerfile gesetzt). Lokal testen: `PUBLIC_SYNC=1 npm run build`, PocketBase-Binary laden und `pocketbase serve --http=127.0.0.1:8091 --migrationsDir=server/pb_migrations --publicDir=dist`. Docker-Builds scheitern in der Cloud-Umgebung am Proxy (wget im Container), der Workflow `image.yml` baut echt.
- Neue Felder im Lernstand brauchen eine Regel in `zusammenfuehren.ts` und einen Fall in `tests/sync.mjs`. Schemaänderungen nur als neue Datei in `server/pb_migrations/`, nie eine alte ändern.

## Testbefehle

| Befehl | Zweck |
|---|---|
| `node tests/rep.mjs 'BEFEHLE' '{WELT}'` | Befehle im Simulator abspielen, `#z ZUSTAND` prüft einen Zustand |
| `npm run test:fragen` | Prüfungsfragen prüfen |
| `npm run test:planer`, `npm run test:sync` | Lernplaner, Schwachstellen und Zusammenführen prüfen |
| `npm run build && npx astro preview --port 4321` | Seite bauen und lokal ausliefern |
| `CHROME=/usr/bin/google-chrome python3 tests/e2e.py [ID,ID,…]` | Missionen im Browser durchspielen, IDs mit Komma getrennt, ohne IDs alle (dauert einige Minuten) |
| `npm run test:vergleich` | Vergleichsfälle in Debian 12 per Docker |
