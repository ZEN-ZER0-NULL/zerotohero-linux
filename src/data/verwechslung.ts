// Verwechslungsgruppen: Lernziele mit ähnlichen Werkzeugen, Dateien oder Begriffen.
// Die Schwachstellen-Runde unter „Wiederholen“ mischt Fragen aus einer Gruppe, statt sie im Block abzufragen.
// Grundlage: Mischen hilft am meisten, wenn sich die Kategorien ähneln (Brunmair & Richter, 2019, Psychological
// Bulletin, 59 Studien, g ≈ 0,42; bei reinem Vokabellernen schadet es). Welche Lernziele hier zusammenstehen, ist
// eine Festlegung nach Inhalt, kein Studienergebnis. Ergänzen ist erwünscht.
export const VERWECHSLUNG: string[][] = [
  // LPIC-1
  ['101.2', '101.3'],                    // Startvorgang, Runlevel und Targets
  ['102.4', '102.5'],                    // dpkg/apt gegen rpm/yum/dnf/zypper
  ['103.2', '103.7'],                    // Filter gegen reguläre Ausdrücke (sed, grep)
  ['103.5', '103.6'],                    // Prozesse und Prioritäten (kill, nice, renice)
  ['104.1', '104.2', '104.3'],           // anlegen, prüfen, einhängen
  ['104.5', '104.6'],                    // Rechte und Links
  ['105.1', '105.2'],                    // Shell-Umgebung und Skripte
  ['107.1', '110.1'],                    // Benutzerkonten und Sicherheitsaufgaben (passwd, chage, usermod)
  ['109.2', '109.3', '109.4'],           // Netzwerk: einrichten, Fehler suchen, DNS-Client
  ['110.2', '110.3'],                    // Rechner absichern und verschlüsseln
  // LPIC-2
  ['200.1', '200.2'],                    // Ressourcen messen und planen
  ['201.1', '201.2', '201.3'],           // Kernel
  ['202.1', '202.2', '202.3'],           // Start, Wiederherstellung, Bootloader
  ['203.1', '203.2', '203.3'],           // Dateisysteme
  ['204.1', '204.2', '204.3'],           // RAID, Speichergeräte, LVM
  ['205.1', '205.2', '205.3'],           // Netzwerk
  ['207.1', '207.2', '207.3'],           // DNS-Server
  ['208.1', '208.2', '208.3', '208.4'],  // Apache, HTTPS, Squid, Nginx
  ['209.1', '209.2'],                    // Samba und NFS
  ['210.3', '210.4'],                    // LDAP-Client und OpenLDAP-Server
  ['211.1', '211.2', '211.3'],           // Mail: Server, Zustellung, Postfach
  ['212.1', '212.4'],                    // Router und Sicherheitsaufgaben (iptables, fail2ban)
  ['212.2', '212.3'],                    // Dienste-Zugang: FTP und SSH
  // über die Stufen hinweg
  ['109.4', '207.1'],                    // DNS: Client gegen Server
  ['108.3', '211.1'],                    // MTA-Grundlagen gegen Postfix
];

/** Lernziele, die mit diesem verwechselt werden können (ohne das Lernziel selbst). */
export function partner(ziel: string): string[] {
  return [...new Set(VERWECHSLUNG.filter((g) => g.includes(ziel)).flat())].filter((z) => z !== ziel);
}
