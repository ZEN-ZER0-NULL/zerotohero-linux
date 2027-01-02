<p align="center">
  <img src="docs/banner.svg" alt="0 to Hero – Linux: Dein Weg zu LPIC-1, LPIC-2 und LPIC-3 Security" width="100%">
</p>

<p align="center">
  <a href="https://zen-zer0-null.github.io/zerotohero-linux/"><img src="https://img.shields.io/badge/Zum_Kurs-starten-a070d0?style=for-the-badge&labelColor=0e0e0e" alt="Zum Kurs"></a>
</p>

<p align="center">
  <a href="#die-drei-kampagnen"><b>Kampagnen</b></a> ·
  <a href="#so-funktioniert-der-kurs"><b>So funktioniert der Kurs</b></a> ·
  <a href="#was-du-brauchst"><b>Was du brauchst</b></a> ·
  <a href="#mitmachen"><b>Mitmachen</b></a> ·
  <a href="#lizenz"><b>Lizenz</b></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Beta-LPIC--1_und_LPIC--2_komplett-6fdcb0?labelColor=0e0e0e" alt="Beta: LPIC-1 und LPIC-2 komplett">
  <img src="https://img.shields.io/badge/geplant-LPIC--3_bis_M%C3%A4rz_2027-e8b86b?labelColor=0e0e0e" alt="Geplant: LPIC-3 bis März 2027">
  <img src="https://img.shields.io/badge/kostenlos-ohne_Anmeldung-a070d0?labelColor=0e0e0e" alt="Kostenlos, ohne Anmeldung">
  <img src="https://img.shields.io/badge/Inhalte-CC_BY--SA_4.0-6a5d82?labelColor=0e0e0e" alt="Inhalte: CC BY-SA 4.0">
  <img src="https://img.shields.io/badge/Code-MIT-6a5d82?labelColor=0e0e0e" alt="Code: MIT">
</p>

<p align="center">
  <em>Ein kostenloser Kurs für alle, die Linux wirklich beherrschen wollen:<br>vom ersten Befehl bis zur Sicherheitszertifizierung.</em>
</p>

---

**0 to Hero – Linux** bereitet auf die drei Linux-Zertifikate des Linux Professional Institute (LPI) vor: **LPIC-1**, **LPIC-2** und **LPIC-3 Security**. Du übst in einem simulierten Terminal direkt im Browser und auf deinem eigenen Linux, jede Mission endet mit einer Prüfung, und alles Gelernte kommt in wachsenden Abständen zurück, bis es sitzt.

## Die drei Kampagnen

| Kampagne | Zertifikat | Prüfungen | Lernziele | Stand |
| :---: | --- | --- | :---: | :---: |
| 1 | LPIC-1 Linux Administrator | 101-500, 102-500 | v5.0 | fertig, in der Betaphase: Akt 0 bis 10, Generalproben 101 und 102 |
| 2 | LPIC-2 Linux Engineer | 201-450, 202-450 | v4.5 | fertig, in der Betaphase: Akt 0 bis 13 (Topics 200 bis 212), Generalproben 201 und 202. Stoff, der im angekündigten Entwurf 5.0 entfällt oder umzieht, ist in den Missionen gekennzeichnet |
| 3 | LPIC-3 Security | 303-300 | v3.0 | geplant bis März 2027, Lehrplan steht |

> [!IMPORTANT]
> **Betaphase:** Kampagne 1 und 2 sind vollständig spielbar und werden jetzt getestet. Wenn dir ein Fehler, eine unklare Erklärung oder ein Simulator auffällt, der sich anders verhält als ein echtes System, [öffne ein Issue](https://github.com/ZEN-ZER0-NULL/zerotohero-linux/issues).

Jede Prüfung hat 60 Fragen in 90 Minuten. Bestanden ist ab 500 auf einer Skala von 200 bis 800.

> [!NOTE]
> Für LPIC-2 gibt es im LPI-Wiki einen **Entwurf** der Version 5.0. Gültig ist weiterhin 4.5. Sobald das LPI 5.0 veröffentlicht, wird Kampagne 2 umgestellt.

<details>
<summary><strong>Kampagne 1: LPIC-1, alle Akte im Detail</strong></summary>

| Akt | Topic | Inhalt | Stand |
| :---: | :---: | --- | :---: |
| 0 | – | Das Ziel und die Lernmethode, dein Labor mit zwei VMs (Schritt für Schritt für Windows, macOS und Linux: VirtualBox, Hyper-V, UTM, KVM, Debian 12 und AlmaLinux 9, Snapshots, Plan B in der Cloud), Überleben im Terminal | ✅ |
| 1 | 101 | Hardware (lspci, lsusb, /proc, /sys, /dev, udev), Kernelmodule, Bootvorgang, Kernelparameter, dmesg und journalctl, Runlevel und Targets, Herunterfahren, Bosskampf, Probeprüfung | ✅ |
| 2 | 102 | Partitionierung, GRUB, Shared Libraries, dpkg und apt, rpm, dnf und zypper, Linux als VM-Gast, Bosskampf, Probeprüfung | ✅ |
| 3 | 103 | Shell und Variablen, Verlauf und man, Textfilter, Dateien und Platzhalter, find und Archive, Umleitungen und Pipes, Prozesse, Jobs, Prioritäten, reguläre Ausdrücke, vi im Simulator, Bosskampf, Probeprüfung | ✅ |
| 4 | 104 | Partitionieren mit fdisk, Dateisysteme, mount und fstab, systemd-Mount-Units, fsck und tune2fs, Rechte und umask, SUID/SGID/Sticky, harte und symbolische Links, FHS und locate, Bosskampf, **Generalprobe 101** | ✅ |
| 5 | 105 | Variablen und Umgebung, Startdateien und /etc/skel, Aliase und Funktionen, das erste Skript, test und if/case, Schleifen und read, Bosskampf, Probeprüfung mit Interleaving | ✅ |
| 6 | 106 | X11 und Wayland, xorg.conf.d und Logs, xhost, xauth und ssh -X, Desktops und Display-Manager, VNC, RDP, Spice, XDMCP, Barrierefreiheit mit gsettings, Bosskampf | ✅ |
| 7 | 107 | Konten und Kontodateien, Gruppen und Passwortregeln, cron, at und systemd-Timer, Locales, iconv und Zeitzonen, Bosskampf, Probeprüfung 106 und 107 | ✅ |
| 8 | 108 | Systemuhr und Hardware-Uhr, NTP mit chrony und ntpd, rsyslog, Journal und logrotate, Mail-Aliase und ~/.forward, Drucken mit CUPS, Bosskampf, Probeprüfung | ✅ |
| 9 | 109 | IPv4, CIDR und Subnetting, Ports, TCP/UDP/ICMP und IPv6, dauerhafte Konfiguration mit NetworkManager und ifupdown, ip und net-tools, Fehlersuche mit ping, traceroute, tracepath, nc und ss, DNS mit host, dig und getent, Bosskampf, Probeprüfung | ✅ |
| 10 | 110 | SUID-Audit, Konten, offene Ports mit ss, lsof, fuser und nmap, Anmeldespuren, ulimit und limits.conf, sudo und visudo, Dienste und Sockets abschalten, xinetd, TCP-Wrapper, /etc/nologin, OpenSSH mit Schlüsseln, Agent, known_hosts und Tunneln, GnuPG, Bosskampf, Generalprobe 102 | ✅ |

</details>

<details>
<summary><strong>Kampagne 2: LPIC-2, alle Akte im Detail</strong></summary>

| Akt | Topic | Inhalt | Stand |
| :---: | :---: | --- | :---: |
| 0 | – | Aufbau der Prüfungen 201 und 202, Version 4.5 und Entwurf 5.0, Netzwerk-Labor mit Router, Server und Client | ✅ |
| 1 | 200 | Last und CPU, Speicher und Swap, Platten-I/O mit iostat und iotop, Netzdurchsatz mit sar, iftop und iptraf-ng, Trends und Vorhersage mit sysstat, Überwachungssysteme, Bosskampf, Probeprüfung | ✅ |
| 2 | 201 | Kernelversionen und Abbilder, Quellcode und Patches, Konfigurieren und Bauen, Installieren mit initramfs und GRUB, DKMS, Module zur Laufzeit, sysctl und /proc, udev, Bosskampf, Probeprüfung | ✅ |
| 3 | 202 | SysV-init mit inittab, update-rc.d und chkconfig, systemd-Units mit Drop-ins und systemd-delta, BIOS und UEFI, ESP und efibootmgr, GRUB-Menü und GRUB-Shell, Rescue- und Emergency-Modus, Rettung aus dem Live-System mit chroot, SYSLINUX, PXE für BIOS und UEFI, hybride ISOs, Bosskampf, Probeprüfung | ✅ |
| 4 | 203 | fstab, /proc/mounts und Mount-Units, Swap mit Prioritäten, Superblock retten mit e2fsck -b, dumpe2fs, tune2fs und debugfs, Btrfs mit Subvolumes, Snapshots und btrfs-convert, ZFS im Überblick, XFS mit xfsdump, SMART mit smartctl und smartd, AutoFS und systemd-Automount, ISO 9660 und UDF, LUKS mit cryptsetup, Bosskampf, Probeprüfung | ✅ |
| 5 | 204 | RAID-Level, Software-RAID mit mdadm, /proc/mdstat und mdadm.conf, Plattentausch mit sfdisk und Wiederaufbau, hdparm, sdparm, nvme-cli, I/O-Scheduler, fstrim, iSCSI mit iscsiadm und CHAP, WWID, WWN und LUN, LVM mit PVs, VGs und LVs, Vergrößern und Verkleinern, Snapshots mit lvconvert --merge, vgchange, pvmove, Bosskampf, Probeprüfung | ✅ |
| 6 | 205 | ip und net-tools, Adressen mit Labels, VLAN, veth, MTU, Routen, ARP und ip neigh, WLAN mit rfkill, iw, iwconfig, iwlist und wpa_supplicant, zwei Netze und ip_forward, ss, lsof, tcpdump mit Filtern, nc, nmap, Fehlersuche auf Debian und Red Hat mit interfaces, ifcfg und NetworkManager, hosts.allow, mtr, Bosskampf, Probeprüfung | ✅ |
| 7 | 206 | Tarballs prüfen und auspacken, configure, make, make check und make install, -dev-Pakete, patch und diff, install, DESTDIR und make uninstall, Sicherungskonzept und Medien, Amanda, Bacula, Bareos und BackupPC, tar voll und inkrementell mit -g, tar -d, Bänder mit /dev/st0, /dev/nst0 und mt, dd, rsync über SSH, /etc/issue, issue.net, motd, wall, shutdown und /run/nologin, Bosskampf, Generalprobe 201 | ✅ |
| 8 | 207 | BIND als Cache mit acl, allow-recursion und forwarders, rndc, kill -HUP und logging, Zonendateien mit SOA und allen Eintragstypen, named-checkconf und named-checkzone, Rückwärtszonen, Wurzelserver, Delegation mit Glue, sekundärer Server mit NOTIFY und allow-transfer, named-compilezone und raw, named als einfacher Benutzer und mit bind-chroot, version none, TSIG, Split DNS mit Weiterleitungszonen, DNSSEC mit dnssec-keygen und dnssec-signzone, DANE, Bosskampf, Probeprüfung | ✅ |
| 9 | 208 | Apache auf Debian und Red Hat, virtuelle Hosts nach Name und Adresse, Require, .htaccess, htpasswd und Gruppen, Umleitungen, MPM und ihre Grenzen, mod_status, PHP mit mod_php und php-fpm, eigene CA mit openssl, CSR und SAN, mod_ssl, Zwischenzertifikate, SNI, SSLProtocol und Härten, Squid mit ACLs, http_access, Anmeldung und Cache, Nginx als Webserver und Reverse Proxy mit upstream, Bosskampf, Probeprüfung | ✅ |
| 10 | 209 | Samba mit smb.conf und testparm, Freigaben, smbpasswd und pdbedit, valid users, write list, force group, Masken, [homes], hosts allow, smbstatus und smbcontrol, smbclient, mount.cifs mit credentials und fstab, nmblookup, Mitglied einer AD-Domäne mit net ads join, idmap, winbind und samba-tool, NFS-Exporte mit exportfs, Squash-Optionen, rpcbind und rpcinfo, TCP Wrapper, NFS-Clients mit fstab, /proc/mounts und nfsstat, Bosskampf, Probeprüfung | ✅ |
| 11 | 210 | ISC-DHCP-Server mit dhcpd.conf, subnet, range, host und fixed-address, dhcpd -t, Leases und Journal, Relay-Netz mit giaddr und dhcrelay, radvd mit SLAAC und RDNSS, DHCPv6, PAM-Stapel mit Steuerflags und pamtester, pam_wheel, pam_listfile, pam_limits, pam_pwquality, nsswitch.conf, SSSD mit pam_sss und StartTLS, ldapsearch mit Filtern, ldapadd, ldapmodify, ldapdelete, ldappasswd, slapd mit cn=config, Schema und OIDs, slappasswd, slapcat, slapadd, ACLs mit olcAccess, olcLogLevel, olcDbIndex und slapindex, Bosskampf, Probeprüfung | ✅ |
| 12 | 211 | Postfix mit main.cf und master.cf, postconf, mydestination, mynetworks und Relay-Regeln, SMTP-Dialog von Hand, Warteschlange mit mailq, postqueue und postsuper, Aliase, virtuelle Adressen mit postmap, Maildir, Größengrenzen, STARTTLS, Submission und Relayhost, Sieve mit fileinto, redirect, discard, vacation, sievec und sieve-test, procmail, Dovecot mit mail_location, TLS, doveconf und doveadm, IMAP-Dialog, Courier, LMTP-Übergabe mit Sieve, Bosskampf, Probeprüfung | ✅ |
| 13 | 212 | Router mit ip_forward, MASQUERADE, SNAT, DNAT und REDIRECT, Paketfilter mit iptables und ip6tables, conntrack, LOG, iptables-save und iptables-restore, netfilter-persistent, private Adressbereiche, FTP aktiv und passiv, vsftpd mit anonymem Download, Upload und chroot, Pure-FTPd, sshd härten mit Schlüsseln, PermitRootLogin, AllowUsers und AllowGroups, SSH-Tunnel, nmap, nc, telnet, fail2ban, CERT, Bugtraq, OpenVAS, Snort, OpenVPN mit easy-rsa, Bosskampf, Generalprobe 202 | ✅ |

</details>

### Kampagne 3: LPIC-3 Security

Geplant bis **März 2027**. Der Lehrplan steht: Kryptografie (331), Rechnersicherheit (332), Zugriffskontrolle (333), Netzwerksicherheit (334) und Bedrohungen (335), dazu eine Generalprobe 303. Die Labore laufen dort in echten VMs.

## So funktioniert der Kurs

| | |
| --- | --- |
| **Kleine Schritte** | Eine Erklärung, ein Merksatz, sofort eine Frage. Ein Bildschirm pro Gedanke. |
| **Terminal im Browser** | Ein Simulator, der die Befehle aus den Missionen wie ein echtes System behandelt, inklusive Rechten, Pipes, Fehlermeldungen und Neustart. |
| **Eigenes Labor** | Aufgaben auf deiner eigenen VM. Ohne Labor geht es mit dem Simulator weiter. |
| **Wiederholen** | Karteikarten aus jeder Mission kommen nach 1, 3, 7, 14, 30 und 60 Tagen zurück, gemischt über alle Themen. Falsch beantwortete Prüfungsfragen auch. Läge eine Wiederholung nach dem Prüfungstermin, kommt sie am Vortag. |
| **Schwachstellen** | Eine eigene Runde mit Fragen zu den Lernzielen, die zuletzt am häufigsten danebengingen, gewichtet nach Prüfungsgewicht und gemischt mit leicht verwechselbaren Lernzielen (`src/data/verwechslung.ts`). |
| **Dein Stand heute** | Die Startseite zeigt Tage und Lerntage bis zur Prüfung, ob du im Plan bist, wann du zuletzt gelernt hast und was heute dran ist: erst fällige Karten, dann die Mission laut Plan, dann Schwachstellen. |
| **Lernplaner** | Lerntage und Minuten pro Lerntag angeben: Der Planer schlägt den frühesten realistischen Termin für 101, 102, 201 und 202 vor oder warnt, wenn ein fester Termin zu knapp ist (Dauer der Missionen geschätzt, siehe `src/scripts/dauer.ts`). Er verteilt die offenen Missionen, setzt Wiederholungen der Akte nach dem Abstand zur Prüfung (Cepeda et al. 2008) und exportiert den Plan als `.ics` für Outlook, Apple Kalender, Thunderbird oder Google Kalender. |
| **Probeprüfungen** | Zeitlimit wie in echt, gewichtet nach den offiziellen Lernzielen, Auswertung pro Lernziel. |
| **Bosskämpfe** | Fehlersuche anhand echter Meldungen: Ein System startet nicht, und du findest heraus, warum. |
| **Lernziel-Karte** | Zeigt pro Prüfung, wie viele der 60 Gewichtungspunkte du schon abgedeckt hast. |
| **Kein Konto, kein Tracking** | Fortschritt, Karten, Lernzeit und Antworten bleiben im Browser. Sicherung als Datei oder Code, Erinnerung nach einer Woche ohne Sicherung, installierbar als Web-App. |

## Warum so?

Die Methoden stützen sich auf Meta-Analysen der Lernforschung. Keine davon wurde mit Linux oder LPI-Prüfungen gemacht. Die Übertragung ist begründet, aber nicht nachgewiesen.

| Methode | Befund | Quelle |
| --- | --- | --- |
| Abrufen (Quizze) | g ≈ 0,50 in 222 Klassenzimmer-Studien | Yang et al. (2021), [doi:10.1037/bul0000309](https://doi.org/10.1037/bul0000309) |
| Verteiltes Abrufen | g = 0,74 gegenüber geballtem Abrufen. Wachsende Abstände nicht besser als gleiche (g = 0,03, n. s.) | Latimier et al. (2021), [doi:10.1007/s10648-020-09572-8](https://doi.org/10.1007/s10648-020-09572-8) |
| Mischen (Interleaving) | g = 0,42, stark heterogen (I² = 77 %), Vorsicht bei erklärenden Texten | Brunmair & Richter (2019), [doi:10.1037/bul0000209](https://doi.org/10.1037/bul0000209) |
| Segmentieren | kleine bis mittlere Effekte auf Behalten und Transfer, vor allem Multimedia | Rey et al. (2019), [doi:10.1007/s10648-018-9456-4](https://doi.org/10.1007/s10648-018-9456-4) |
| Lösungsbeispiele | mäßiger Effekt, nur Mathematik untersucht | Barbieri et al. (2023), [doi:10.1007/s10648-023-09745-1](https://doi.org/10.1007/s10648-023-09745-1) |

Fachliche Inhalte sind gegen die Handbuchseiten der Programme und die offiziellen Lernziele des LPI geprüft. Die Fragen sind selbst geschrieben, es sind keine echten Prüfungsfragen.

## Was du brauchst

Linux musst du nicht kennen. Was du mitbringen solltest, was die Prüfungen verlangen und welche Regeln gelten, steht im **[Missionsbriefing](https://zen-zer0-null.github.io/zerotohero-linux/briefing/)** vor dem Start. In Kürze:

- Grundlagen am Computer: Ordner, Downloads, Programme installieren.
- Kurze englische Texte lesen. Die Prüfung 303 (LPIC-3 Security) gibt es nur auf Englisch und Japanisch.
- Einen Computer, der zwei virtuelle Maschinen schafft (VirtualBox, UTM auf Macs mit Apple-Chip, virt-manager oder GNOME Boxes unter Linux).
- Eine VM mit **Debian 12** und eine mit **AlmaLinux 9** oder **Rocky Linux 9**. Mission 0.2 führt Schritt für Schritt durch die Einrichtung unter Windows, macOS (auch mit Apple-Chip) und Linux. Wer keinen passenden Rechner hat, findet dort einen Plan B in der Cloud.
- Ab Kampagne 2: ein kleines virtuelles Netz aus drei VMs. Ab Kampagne 3: ein abgeschottetes Labornetz.

## Mitmachen

Fehler gefunden, eine Erklärung unverständlich oder Lust, eine Mission zu schreiben? Beiträge sind willkommen. Wie eine Mission aufgebaut ist und welche Bausteine es gibt, steht in [CONTRIBUTING.md](CONTRIBUTING.md).

Am meisten hilft gerade:

- [ ] **Betatests von Kampagne 1 und 2.** Missionen durchspielen und melden, wo etwas hakt.
- [ ] **Feedback von Einsteigern.** Wo bist du hängen geblieben?
- [ ] **Prüfungserfahrung.** Wer die Prüfung abgelegt hat: Welche Themen kamen stärker dran als gedacht? (Bitte keine Prüfungsfragen weitergeben, das verbieten die Regeln des LPI.)
- [ ] LPIC-3 Security (geplant bis März 2027)
- [ ] **Labor-Aufgaben testen** auf anderen Distributionen und mit anderen Virtualisierern.

## Entstehung

> [!NOTE]
> Dieser Kurs entsteht mit Unterstützung von **Claude**, einer KI von Anthropic.

Idee, Ziele und Entscheidungen kommen von **ZEN-ZER0-NULL** ([@ZEN-ZER0-NULL](https://github.com/ZEN-ZER0-NULL)), der das Projekt betreut. Texte, Übungen und Simulator schreibt die KI, er prüft sie und gibt sie frei. In der Git-Historie steht er als Autor, Claude als Co-Autor. Auch so können Fehler drinstecken. Wenn dir etwas falsch vorkommt, [öffne ein Issue](https://github.com/ZEN-ZER0-NULL/zerotohero-linux/issues). Hinweise mit Quelle (Handbuchseite, Lernziel des LPI) helfen am meisten.

**0 to Hero – Linux** ist ein unabhängiges Projekt und gehört nicht zum Linux Professional Institute. LPIC ist eine Marke des LPI.

## Für Entwickler

<details>
<summary><strong>Lokal starten</strong></summary>

Voraussetzung: Node.js 22 oder neuer.

```bash
npm install
npm run dev
```

Die Seite läuft dann unter http://localhost:4321.
</details>

<details>
<summary><strong>Technik</strong></summary>

Statische Seite mit [Astro](https://astro.build) und MDX, ohne Server und ohne externe Dienste. Aufgebaut auf der Lern-Engine von ZEROTOHERO, dem Vorgänger dieses Kurses.

| Pfad | Inhalt |
| --- | --- |
| `src/missionen/` | eine MDX-Datei pro Mission |
| `src/data/lernziele.ts` | offizielle Lernziele mit Gewichtung, mit Quelle |
| `src/data/kampagne.ts` | Kampagnen, Akte, Missionen, Ränge |
| `src/data/fragen.ts` | Fragenpool der Probeprüfungen |
| `src/scripts/shell.ts` | der Terminal-Simulator |
| `src/scripts/engine.ts` | Fortschritt, Punkte, Wiederholsystem, Lernhistorie, Sicherung |
| `src/scripts/protokoll.ts` | Antwortprotokoll im IndexedDB |
| `src/scripts/schwaechen.ts` | Schwachstellen nach Lernziel |
| `src/scripts/sync.ts`, `zusammenfuehren.ts` | Abgleich mit dem eigenen Sync-Server |
| `server/` | Container, Datenbank-Schema und Anleitung für den Sync-Server |
| `src/components/` | Prüfungsbausteine: Quiz, Terminal, Labor, Probe, Zuordnung, Reihenfolge, Lückentext, Logdiagnose |

Die Seite wird über GitHub Actions automatisch auf GitHub Pages veröffentlicht.
</details>

<details>
<summary><strong>Eigene Kopie betreiben</strong></summary>

Repository forken, unter **Settings → Pages** als Quelle **GitHub Actions** wählen, fertig. Der Workflow setzt den Pfad der Seite selbst.
</details>

<details>
<summary><strong>Selbst hosten mit Abgleich zwischen Geräten</strong></summary>

Ein kleiner Container mit PocketBase liefert den Kurs aus und gleicht den Lernstand angemeldeter Personen ab, etwa zwischen Handy und PC. Läuft auch neben [zerotohero-health](https://github.com/ZEN-ZER0-NULL/zerotohero-health) auf demselben Rechner. Installation, Update, Backup und Wiederherstellen: [`server/README.md`](server/README.md).
</details>

## Lizenz

| Was | Lizenz |
| --- | --- |
| Inhalte (Missionen, Texte, Fragen) | [CC BY-SA 4.0](LICENSE-INHALTE.md): teilen und bearbeiten erlaubt, mit Quellenangabe und unter derselben Lizenz |
| Code | [MIT](LICENSE) |
| Schrift | Atkinson Hyperlegible, SIL Open Font License |

---

<p align="center">
  <sub>Ein Projekt von <a href="https://github.com/ZEN-ZER0-NULL"><b>ZEN-ZER0-NULL</b></a> · Wissen sollte kein Privileg sein.</sub>
</p>
