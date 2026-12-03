// Netzwerk-Clients verwalten (LPIC-2 Topic 210): ISC DHCP mit dhcpd.conf, Leases und Relay-Netz, radvd für IPv6,
// PAM mit Stapeln aus /etc/pam.d, pamtester, pam_pwquality, pam_listfile, pam_wheel, pam_limits und pam_sss,
// LDAP-Clients (ldapsearch, ldapadd, ldapmodify, ldapdelete, ldappasswd, ldapwhoami) gegen srv1 und gegen einen eigenen
// OpenLDAP-Server auf werkstatt (slapd mit cn=config, slapcat, slapadd, slapindex, slaptest, slappasswd, ACLs,
// olcLogLevel) sowie SSSD als Brücke zwischen LDAP, NSS und PAM. Ohne Welt-Option `clients` bleibt alles wie bisher.
import type { Welt } from './shell';
import { meta } from './shell-dateien';
import { ns, netzExtraSockets, type Sock } from './shell-netz';

type Ergebnis = { out: string; err?: string; code: number };
type B = (w: Welt, a: string[], stdin: string, root: boolean) => Ergebnis;
const ok = (out = ''): Ergebnis => ({ out, code: 0 });
const fehler = (err: string, code = 1): Ergebnis => ({ out: '', err, code });

export interface ClientsOptionen {
  dhcp?: boolean | 'labor'; // isc-dhcp-server installiert, dhcpd.conf aus dem Paket, Dienst steht ('labor': eingerichtet wie nach l2-11-1)
  radvd?: boolean;          // radvd installiert, ohne Konfiguration
  pam?: boolean;            // anna und tom als lokale Benutzer, pamtester installiert
  ldap?: boolean;           // ldap-utils installiert, srv1 mit gefülltem Verzeichnis
  slapd?: boolean | 'gefuellt'; // slapd auf werkstatt installiert (Verzeichnis nur mit der Basis, 'gefuellt': Daten wie srv1)
  boss?: boolean;           // Montag im Labor: Fehler in DHCP, slapd, sssd und PAM
}
interface Dienst { laeuft: boolean; enabled: boolean; pid: number; journal: { ms: number; text: string }[] }
interface Lease { ip: string; mac: string; name: string; start: number; ende: number; fest: boolean }
type Attrs = Record<string, string[]>;
interface Eintrag { dn: string; a: Attrs; op: Attrs }
interface LdapServer {
  name: string; suffix: string; rootdn: string; rootpw: string; eintraege: Eintrag[]; acl: string[]; loglevel: string;
  index: string[]; tls: boolean; laeuft: boolean; conn: number;
}
interface CStand {
  opt: ClientsOptionen;
  dhcp: { installiert: boolean; d: Dienst; leases: Lease[] };
  radvd: { installiert: boolean; d: Dienst; praefixe: string[]; rdnss: string[] };
  slapd: { installiert: boolean; d: Dienst; s: LdapServer | null };
  srv1: LdapServer;
  sssd: { installiert: boolean; d: Dienst; domaene: null | { name: string; uri: string; basis: string; tls: boolean; ca: string | null } };
  pw: Record<string, string>; ur?: Record<string, string>; hashes?: Record<string, string>;
}
type CW = Welt & { clients?: CStand };
const st = (w: Welt) => (w as CW).clients!;
export const clientsAktiv = (w: Welt) => !!(w as CW).clients;

let K: { pfad: (w: Welt, p: string) => string; installieren: (w: Welt, namen: string[]) => void; dialog: (w: Welt, prompt: string, weiter: (z: string) => string) => void; schreiben: (w: Welt, p: string, t: string, anh: boolean, root: boolean) => string | null };
export function clientsKern(k: typeof K) { K = k; }

const rh = (w: Welt) => w.distro !== 'debian';
const WERKSTATT = '192.168.1.23'; const SRV1 = '192.168.1.10';
export const DHCP_VERSION = '4.4.3-P1'; const SLAPD_VERSION = '2.5.13+dfsg-5';
const IFACE = 'enp0s31f6';

// ---------- Dateien ----------
function datei(w: Welt, p: string, c: string, mode = 0o644, owner = 'root', group = owner) {
  const teile = p.split('/').filter(Boolean);
  for (let i = 1; i < teile.length; i++) { const d = '/' + teile.slice(0, i).join('/'); if (!(d in w.fs)) { w.fs[d] = null; const m = meta(w, d); m.mode = 0o755; m.owner = 'root'; m.group = 'root'; } }
  w.fs[p] = c; const m = meta(w, p); m.mode = mode; m.owner = owner; m.group = group; m.mtime = w.uhr;
}
function ordner(w: Welt, p: string, mode = 0o755, owner = 'root', group = owner) {
  const teile = p.split('/').filter(Boolean);
  for (let i = 1; i <= teile.length; i++) { const d = '/' + teile.slice(0, i).join('/'); if (!(d in w.fs)) { w.fs[d] = null; const m = meta(w, d); m.mode = 0o755; m.owner = 'root'; m.group = 'root'; } }
  const m = meta(w, p); m.mode = mode; m.owner = owner; m.group = group;
}
const bin = (w: Welt, p: string) => { if (typeof w.fs[p] !== 'string') datei(w, p, '\u0007BIN:' + (40000 + p.length * 977), 0o755); };
const text = (w: Welt, p: string): string | null => { const t = w.fs[p]; return typeof t === 'string' ? t : null; };
const hat = (w: Welt, p: string) => typeof w.fs[p] === 'string';
const passwd = (w: Welt) => (text(w, '/etc/passwd') ?? '').split('\n').filter(Boolean).map((z) => z.split(':'));
const gruppen = (w: Welt) => (text(w, '/etc/group') ?? '').split('\n').filter(Boolean).map((z) => z.split(':'));
const shadow = (w: Welt) => (text(w, '/etc/shadow') ?? '').split('\n').filter(Boolean).map((z) => z.split(':'));
function gruppenVon(w: Welt, n: string): string[] {
  const u = passwd(w).find((z) => z[0] === n); if (!u) return [];
  const prim = gruppen(w).find((g) => g[2] === u[3])?.[0];
  return [...new Set([prim, ...gruppen(w).filter((g) => (g[3] ?? '').split(',').includes(n)).map((g) => g[0])].filter(Boolean) as string[])];
}
function dk(ms: number) { const d = new Date(ms + 3600000); const z = (x: number) => String(x).padStart(2, '0'); const M = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']; return `${M[d.getUTCMonth()]} ${z(d.getUTCDate())} ${z(d.getUTCHours())}:${z(d.getUTCMinutes())}:${z(d.getUTCSeconds())}`; }
const dienst = (): Dienst => ({ laeuft: false, enabled: true, pid: 0, journal: [] });
function journal(w: Welt, d: Dienst, prog: string, t: string) { for (const z of t.split('\n')) d.journal.push({ ms: w.uhr, text: `${prog}[${prog === 'systemd' ? 1 : d.pid || 4711}]: ${z}` }); }

// IPv4
const ipZahl = (ip: string) => ip.split('.').reduce((a, b) => a * 256 + Number(b), 0);
const zahlIp = (n: number) => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join('.');
const imNetz = (ip: string, netz: string, maske: string) => { const m = ipZahl(maske); return (ipZahl(ip) & m) >>> 0 === (ipZahl(netz) & m) >>> 0; };
const maskeBits = (m: string) => ipZahl(m).toString(2).replace(/0/g, '').length;

// =====================================================================================================
// DHCP: dhcpd.conf
// =====================================================================================================
const DHCPD_CONF_DEBIAN = `# dhcpd.conf
#
# Sample configuration file for ISC dhcpd
#
# Attention: If /etc/ltsp/dhcpd.conf exists, that will be used as
# configuration file instead of this file.
#

# option definitions common to all supported networks...
option domain-name "example.org";
option domain-name-servers ns1.example.org, ns2.example.org;

default-lease-time 600;
max-lease-time 7200;

# The ddns-updates-style parameter controls whether or not the server will
# attempt to do a DNS update when a lease is confirmed. We default to the
# behavior of the version 2 packages ('none', since DHCP v2 didn't
# have support for DDNS.)
ddns-update-style none;

# If this DHCP server is the official DHCP server for the local
# network, the authoritative directive should be uncommented.
#authoritative;

# Use this to send dhcp log messages to a different log file (you also
# have to hack syslog.conf to complete the redirection).
#log-facility local7;

# No service will be given on this subnet, but declaring it helps the
# DHCP server to understand the network topology.

#subnet 10.152.187.0 netmask 255.255.255.0 {
#}

# This is a very basic subnet declaration.

#subnet 10.254.239.0 netmask 255.255.255.224 {
#  range 10.254.239.10 10.254.239.20;
#  option routers rtr-239-0-1.example.org, rtr-239-0-2.example.org;
#}

# Hosts which require special configuration options can be listed in
# host statements.   If no address is specified, the address will be
# allocated dynamically (if possible), but the host-specific information
# will still come from the host declaration.

#host passacaglia {
#  hardware ethernet 0:0:c0:5d:bd:95;
#  filename "vmunix.passacaglia";
#  server-name "toccata.example.com";
#}

# Fixed IP addresses can also be specified for hosts.   These addresses
# should not also be listed as being available for dynamic assignment.
# Hosts for which fixed IP addresses have been specified can boot using
# BOOTP or DHCP.

#host fantasia {
#  hardware ethernet 08:00:07:26:c0:a5;
#  fixed-address fantasia.example.com;
#}
`;
const DHCPD_CONF_RH = `#
# DHCP Server Configuration file.
#   see /usr/share/doc/dhcp-server/dhcpd.conf.example
#   see dhcpd.conf(5) man page
#
`;
const DEFAULT_DHCP = `# Defaults for isc-dhcp-server (sourced by /etc/init.d/isc-dhcp-server)

# Path to dhcpd's config file (default: /etc/dhcp/dhcpd.conf).
#DHCPDv4_CONF=/etc/dhcp/dhcpd.conf
#DHCPDv6_CONF=/etc/dhcp/dhcpd6.conf

# Path to dhcpd's PID file (default: /var/run/dhcpd.pid).
#DHCPDv4_PID=/var/run/dhcpd.pid
#DHCPDv6_PID=/var/run/dhcpd6.pid

# Additional options to start dhcpd with.
#	Don't use options -cf or -pf here; use DHCPD_CONF/ DHCPD_PID instead
#OPTIONS=""

# On what interfaces should the DHCP server (dhcpd) serve DHCP requests?
#	Separate multiple interfaces with spaces, e.g. "eth0 eth1".
INTERFACESv4=""
INTERFACESv6=""
`;
interface DOpts { o: Record<string, string>; lease?: number; max?: number; denyUnknown?: boolean }
interface DSubnet { netz: string; maske: string; ranges: [string, string][]; opts: DOpts }
interface DHost { name: string; mac: string | null; ip: string | null; opts: DOpts }
export interface DModell { global: DOpts; subnets: DSubnet[]; hosts: DHost[]; warnungen: string[]; authoritative: boolean }
const OPT_IPS = new Set(['routers', 'domain-name-servers', 'broadcast-address', 'subnet-mask', 'ntp-servers', 'netbios-name-servers', 'time-servers', 'log-servers']);
const OPT_TEXT = new Set(['domain-name', 'host-name', 'domain-search', 'tftp-server-name', 'bootfile-name', 'root-path']);
const OPT_ZAHL = new Set(['time-offset', 'interface-mtu', 'default-ip-ttl', 'netbios-node-type']);
interface Tok { t: string; z: number; s: number; q?: boolean }
function dTokens(src: string): Tok[] {
  const out: Tok[] = []; const zeilen = src.split('\n');
  zeilen.forEach((l, zi) => {
    let i = 0;
    while (i < l.length) {
      const c = l[i];
      if (c === '#') break;
      if (/\s/.test(c)) { i++; continue; }
      if (c === '"') { const e = l.indexOf('"', i + 1); const v = l.slice(i + 1, e < 0 ? l.length : e); out.push({ t: v, z: zi + 1, s: i, q: true }); i = e < 0 ? l.length : e + 1; continue; }
      if ('{};,'.includes(c)) { out.push({ t: c, z: zi + 1, s: i }); i++; continue; }
      let j = i; while (j < l.length && !/[\s{};,"#]/.test(l[j])) j++;
      out.push({ t: l.slice(i, j), z: zi + 1, s: i }); i = j;
    }
  });
  return out;
}
export function dhcpLesen(src: string, datei2: string): { modell: DModell } | { fehler: string[]; parse: boolean } {
  const zeilen = src.split('\n'); const T = dTokens(src); let p = 0;
  const m: DModell = { global: { o: {} }, subnets: [], hosts: [], warnungen: [], authoritative: false };
  class F extends Error { constructor(public z: string[], public parse = true) { super('x'); } }
  const zeig = (t: Tok | undefined, msg: string) => { const tt = t ?? T[T.length - 1] ?? { t: '', z: zeilen.length, s: 0 }; const l = zeilen[tt.z - 1] ?? ''; const ende = Math.min(l.length, tt.s + tt.t.length + (tt.q ? 2 : 0)); return [`${datei2} line ${tt.z}: ${msg}`, l.slice(0, ende), ' '.repeat(Math.max(0, ende - 1)) + '^']; };
  const next = () => T[p++]; const peek = () => T[p];
  const semi = (host = false) => { const t = next(); if (t?.t !== ';') throw new F(zeig(t, host ? 'expecting semicolon.' : 'semicolon expected.')); };
  const ip = (t: Tok | undefined): string => {
    if (!t) throw new F(zeig(t, 'unexpected end of file'));
    const teile = t.t.split('.');
    if (teile.length === 4 && teile.every((x) => /^\d+$/.test(x))) { const gross = teile.find((x) => Number(x) > 255); if (gross) throw new F(zeig(t, `${gross} exceeds max (255) for precision.`)); return t.t; }
    return t.t; // Rechnernamen sind erlaubt
  };
  const zahl = (): number => { const t = next(); if (!t || !/^\d+$/.test(t.t)) { const e = zeig(t, 'expecting number.'); throw new F([...e, `${datei2} line ${t?.z ?? zeilen.length}: expecting a parameter or declaration`, zeilen[(t?.z ?? 1) - 1] ?? '']); } return Number(t.t); };
  const option = (o: DOpts, host: boolean) => {
    const nt = next(); if (!nt) throw new F(zeig(nt, 'unexpected end of file'));
    const n = nt.t.toLowerCase();
    if (!OPT_IPS.has(n) && !OPT_TEXT.has(n) && !OPT_ZAHL.has(n)) throw new F(zeig(nt, `unknown option dhcp.${n}`));
    const werte: string[] = [];
    if (OPT_TEXT.has(n)) {
      do { const t = next(); if (!t?.q) { throw new F(zeig(t ? { ...t, t: t.t.split('.')[0] + '.' } : t, host ? 'expecting semicolon.' : 'semicolon expected.')); } werte.push(`"${t.t}"`); } while (peek()?.t === ',' && next());
    } else if (OPT_ZAHL.has(n)) werte.push(String(zahl()));
    else { do { werte.push(ip(next())); } while (peek()?.t === ',' && next()); }
    semi(host); o.o[n] = werte.join(', ');
  };
  const parameter = (o: DOpts, t: Tok, host: boolean): boolean => {
    const k = t.t.toLowerCase();
    if (k === 'option') { option(o, host); return true; }
    if (k === 'default-lease-time') { o.lease = zahl(); semi(host); return true; }
    if (k === 'max-lease-time') { o.max = zahl(); semi(host); return true; }
    if (k === 'min-lease-time') { zahl(); semi(host); return true; }
    if (k === 'authoritative') { m.authoritative = true; semi(host); return true; }
    if (k === 'not') { next(); m.authoritative = false; semi(host); return true; }
    if (k === 'ddns-update-style' || k === 'log-facility' || k === 'server-name' || k === 'filename' || k === 'next-server' || k === 'server-identifier') { next(); semi(host); return true; }
    if (k === 'deny' || k === 'allow' || k === 'ignore') { const w2 = next(); if (w2?.t === 'unknown-clients') o.denyUnknown = k !== 'allow'; semi(host); return true; }
    return false;
  };
  const host = (name: string) => {
    const h: DHost = { name, mac: null, ip: null, opts: { o: {} } };
    const auf = next(); if (auf?.t !== '{') throw new F(zeig(auf, 'expecting left brace.'));
    for (;;) {
      const t = next(); if (!t) throw new F(zeig(T[T.length - 1], 'unexpected end of file'));
      if (t.t === '}') break;
      if (t.t === 'hardware') { const art = next(); if (art?.t !== 'ethernet') throw new F(zeig(art, 'expecting a network hardware type')); const mac = next(); h.mac = (mac?.t ?? '').toLowerCase(); semi(true); continue; }
      if (t.t === 'fixed-address') { h.ip = ip(next()); semi(true); continue; }
      if (parameter(h.opts, t, true)) continue;
      throw new F(zeig(t, 'expecting a parameter or declaration'));
    }
    m.hosts.push(h);
  };
  const block = (ziel: DOpts, subnet: DSubnet | null, tiefe: number) => {
    for (;;) {
      const t = next();
      if (!t) { if (tiefe === 0) return; throw new F(zeig(T[T.length - 1], 'unexpected end of file')); }
      if (t.t === '}') { if (tiefe === 0) throw new F(zeig(t, 'expecting a declaration')); return; }
      const k = t.t.toLowerCase();
      if (k === 'subnet') {
        const netz = ip(next()); const nm = next();
        if (nm?.t !== 'netmask') { const e = zeig(nm, 'Expecting netmask'); throw new F([...e, `${datei2} line ${nm?.z ?? 1}: expecting a declaration`, zeilen[(nm?.z ?? 1) - 1] ?? '']); }
        const maske = ip(next()); const auf = next(); if (auf?.t !== '{') throw new F(zeig(auf, 'expecting left brace.'));
        const s: DSubnet = { netz, maske, ranges: [], opts: { o: {} } }; m.subnets.push(s); block(s.opts, s, tiefe + 1); continue;
      }
      if (k === 'shared-network' || k === 'group' || k === 'pool') {
        if (k === 'shared-network') next();
        const auf = next(); if (auf?.t !== '{') throw new F(zeig(auf, 'expecting left brace.'));
        block(k === 'pool' && subnet ? subnet.opts : ziel, subnet, tiefe + 1); continue;
      }
      if (k === 'host') { const n = next(); if (subnet) m.warnungen.push('WARNING: Host declarations are global.  They are not limited to the scope you declared them in.'); host(n?.t ?? ''); continue; }
      if (k === 'range') {
        if (!subnet) throw new F(zeig(t, 'range declaration not allowed here.'));
        let a = next(); if (a?.t === 'dynamic-bootp') a = next();
        const x = ip(a); let y = x; if (peek()?.t !== ';') y = ip(next()); semi();
        for (const q of [x, y]) if (!imNetz(q, subnet.netz, subnet.maske)) throw new F([`bad range, address ${q} not in subnet ${subnet.netz} netmask ${subnet.maske}`], false);
        subnet.ranges.push([x, y]); continue;
      }
      if (parameter(ziel, t, false)) continue;
      // Unbekanntes Wort: dhcpd liest es als Parameter und erwartet dahinter ein Semikolon
      const n2 = next(); if (n2 && n2.t !== ';') { const n3 = peek(); throw new F(zeig(n3 && n3.z === n2.z ? n3 : n2, 'semicolon expected.')); }
    }
  };
  try { block(m.global, null, 0); } catch (e) { if (e instanceof F) return { fehler: [...m.warnungen, ...e.z], parse: e.parse }; throw e; }
  return { modell: m };
}
const DHCP_KOPF = `Internet Systems Consortium DHCP Server ${DHCP_VERSION}\nCopyright 2004-2022 Internet Systems Consortium.\nAll rights reserved.\nFor info, please visit https://www.isc.org/software/dhcp/`;
const DHCP_FUSS = `\nIf you think you have received this message due to a bug rather\nthan a configuration issue please read the section on submitting\nbugs on either our web page at www.isc.org or in the README file\nbefore submitting a bug.  These pages explain the proper\nprocess and the information we find helpful for debugging.\n\nexiting.`;
function dhcpPruefen(w: Welt, datei2: string): { text: string; ok: boolean; modell?: DModell } {
  const src = text(w, datei2);
  if (src === null) return { text: `${DHCP_KOPF}\nCan't open ${datei2}: No such file or directory\n${DHCP_FUSS}`, ok: false };
  const r = dhcpLesen(src, datei2);
  if ('fehler' in r) return { text: [DHCP_KOPF, ...r.fehler, ...(r.parse ? ['Configuration file errors encountered -- exiting'] : []), DHCP_FUSS].join('\n'), ok: false };
  return { text: [DHCP_KOPF, ...r.modell.warnungen, `Config file: ${datei2}`, 'Database file: /var/lib/dhcp/dhcpd.leases', 'PID file: /var/run/dhcpd.pid'].join('\n'), ok: true, modell: r.modell };
}

// Die Rechner im Labor, die beim Start des Servers nach einer Adresse fragen
const DHCP_CLIENTS = [
  { name: 'laser', mac: '52:54:00:1a:2b:40', netz: 'lokal' },
  { name: 'max-pc', mac: '52:54:00:1a:2b:41', netz: 'lokal' },
  { name: 'drucker2', mac: '52:54:00:1a:2b:50', netz: 'lokal' },
  { name: 'scanner-h2', mac: '52:54:00:20:00:07', netz: 'halle2' },
];
const HALLE2_RELAY = '192.168.20.1';
function dhcpVerteilen(w: Welt, m: DModell) {
  const s = st(w); const d = s.dhcp.d;
  const vergeben = new Set(s.dhcp.leases.map((l) => l.ip));
  const fest = new Set(m.hosts.map((h) => h.ip).filter(Boolean) as string[]);
  for (const c of DHCP_CLIENTS) {
    const via = c.netz === 'lokal' ? IFACE : HALLE2_RELAY;
    const netzIp = c.netz === 'lokal' ? WERKSTATT : HALLE2_RELAY;
    const sub = m.subnets.find((x) => imNetz(netzIp, x.netz, x.maske));
    journal(w, d, 'dhcpd', `DHCPDISCOVER from ${c.mac} via ${via}${sub ? '' : ': unknown network segment'}`);
    if (!sub) continue;
    const h = m.hosts.find((x) => x.mac === c.mac);
    let ipAdr: string | null = null; let istFest = false;
    if (h?.ip && imNetz(h.ip, sub.netz, sub.maske)) { ipAdr = h.ip; istFest = true; }
    else if (h || !sub.opts.denyUnknown) {
      const alt = s.dhcp.leases.find((l) => l.mac === c.mac && !l.fest && sub.ranges.some(([a, b]) => ipZahl(l.ip) >= Math.min(ipZahl(a), ipZahl(b)) && ipZahl(l.ip) <= Math.max(ipZahl(a), ipZahl(b))));
      if (alt) ipAdr = alt.ip;
      else for (const [a, b] of sub.ranges) { for (let n = Math.min(ipZahl(a), ipZahl(b)); n <= Math.max(ipZahl(a), ipZahl(b)) && !ipAdr; n++) { const q = zahlIp(n); if (!vergeben.has(q) && !fest.has(q)) ipAdr = q; } if (ipAdr) break; }
    }
    const netzText = `${zahlIp((ipZahl(sub.netz) & ipZahl(sub.maske)) >>> 0)}/${maskeBits(sub.maske)}`;
    if (!ipAdr) { d.journal[d.journal.length - 1].text += `: network ${netzText}: no free leases`; continue; }
    vergeben.add(ipAdr);
    const zusatz = c.netz === 'lokal' ? '' : '';
    const wer = `${c.mac} (${c.name})`;
    journal(w, d, 'dhcpd', `DHCPOFFER on ${ipAdr} to ${wer} via ${via}${zusatz}`);
    journal(w, d, 'dhcpd', `DHCPREQUEST for ${ipAdr} (${WERKSTATT}) from ${wer} via ${via}`);
    journal(w, d, 'dhcpd', `DHCPACK on ${ipAdr} to ${wer} via ${via}`);
    const dauer = (h?.opts.lease ?? sub.opts.lease ?? m.global.lease ?? 43200) * 1000;
    s.dhcp.leases = s.dhcp.leases.filter((l) => l.mac !== c.mac);
    if (!istFest) s.dhcp.leases.push({ ip: ipAdr, mac: c.mac, name: c.name, start: w.uhr, ende: w.uhr + dauer, fest: false });
    else s.dhcp.leases.push({ ip: ipAdr, mac: c.mac, name: c.name, start: w.uhr, ende: w.uhr + dauer, fest: true });
  }
  leasesSchreiben(w);
}
function leaseZeit(ms: number) { const d = new Date(ms); const z = (x: number) => String(x).padStart(2, '0'); return `${d.getUTCDay()} ${d.getUTCFullYear()}/${z(d.getUTCMonth() + 1)}/${z(d.getUTCDate())} ${z(d.getUTCHours())}:${z(d.getUTCMinutes())}:${z(d.getUTCSeconds())}`; }
function leasesSchreiben(w: Welt) {
  const s = st(w); const z = [`# The format of this file is documented in the dhcpd.leases(5) manual page.`, `# This lease file was written by isc-dhcp-${DHCP_VERSION}`, '', '# authoring-byte-order entry is generated, DO NOT DELETE', 'authoring-byte-order little-endian;', ''];
  for (const l of s.dhcp.leases.filter((x) => !x.fest)) z.push(`lease ${l.ip} {`, `  starts ${leaseZeit(l.start)};`, `  ends ${leaseZeit(l.ende)};`, `  cltt ${leaseZeit(l.start)};`, '  binding state active;', '  next binding state free;', '  rewind binding state free;', `  hardware ethernet ${l.mac};`, `  client-hostname "${l.name}";`, '}');
  datei(w, '/var/lib/dhcp/dhcpd.leases', z.join('\n') + '\n');
}
function dhcpStarten(w: Welt): string | null {
  const s = st(w); const d = s.dhcp.d; if (d.laeuft) return null;
  const conf = '/etc/dhcp/dhcpd.conf'; const r = dhcpPruefen(w, conf);
  d.pid = w.naechstePid++;
  const melden = (t: string) => journal(w, d, 'dhcpd', t);
  for (const z of r.text.split('\n').slice(4).filter((x) => x.trim() && !/^(If you think|than a|bugs on|before sub|process and)/.test(x))) melden(z);
  if (!r.ok) { journal(w, d, 'systemd', `${rh(w) ? 'dhcpd' : 'isc-dhcp-server'}.service: Failed with result 'exit-code'.`); return 'x'; }
  const m = r.modell!;
  const wunsch = rh(w) ? [] : ((text(w, '/etc/default/isc-dhcp-server') ?? '').match(/^INTERFACESv4="([^"]*)"/m)?.[1] ?? '').split(/\s+/).filter(Boolean);
  const ifs = ns(w).ifs; const kandidaten = (wunsch.length ? wunsch : Object.keys(ifs).filter((n) => n !== 'lo'));
  const bedient: string[] = [];
  for (const n of kandidaten) {
    const i = ifs[n]; if (!i) { melden(`Error getting hardware address for "${n}": No such device`); continue; }
    const a = i.addr[0]?.split('/')[0]; if (!a) continue;
    const sub = m.subnets.find((x) => imNetz(a, x.netz, x.maske));
    if (!sub) { if (wunsch.length || n === IFACE) melden(`No subnet declaration for ${n} (${a}).\n** Ignoring requests on ${n}.  If this is not what\n   you want, please write a subnet declaration\n   in your dhcpd.conf file for the network segment\n   to which interface ${n} is attached. **`); continue; }
    melden(`Listening on LPF/${n}/${i.mac}/${sub.netz}/${maskeBits(sub.maske)}`); melden(`Sending on   LPF/${n}/${i.mac}/${sub.netz}/${maskeBits(sub.maske)}`); bedient.push(n);
  }
  if (!bedient.includes(IFACE)) { melden('\nNot configured to listen on any interfaces!'); journal(w, d, 'systemd', `${rh(w) ? 'dhcpd' : 'isc-dhcp-server'}.service: Failed with result 'exit-code'.`); return 'x'; }
  for (const h of m.hosts) { if (!h.ip) continue; const sub = m.subnets.find((x) => imNetz(h.ip!, x.netz, x.maske)); if (sub && sub.ranges.some(([a, b]) => ipZahl(h.ip!) >= Math.min(ipZahl(a), ipZahl(b)) && ipZahl(h.ip!) <= Math.max(ipZahl(a), ipZahl(b)))) melden(`Dynamic and static leases present for ${h.ip}.\nRemove host declaration ${h.name} or remove ${h.ip}\nfrom the dynamic address pool for ${sub.netz}/${maskeBits(sub.maske)}`); }
  melden('Sending on   Socket/fallback/fallback-net'); melden('Server starting service.');
  d.laeuft = true;
  w.prozesse.push({ pid: d.pid, user: 'root', cmd: `/usr/sbin/dhcpd -4 -q -cf /etc/dhcp/dhcpd.conf ${bedient.join(' ')}`.replace(/ $/, ''), ppid: 1, ni: 0, tty: '?', stat: 'Ss', start: '08:30', cpu: 0, mem: 0.1, vsz: 12000, rss: 5000 });
  dhcpVerteilen(w, m);
  return null;
}
function dhcpAnhalten(w: Welt) { const d = st(w).dhcp.d; d.laeuft = false; w.prozesse = w.prozesse.filter((p) => !p.cmd.startsWith('/usr/sbin/dhcpd')); }

// =====================================================================================================
// radvd
// =====================================================================================================
const RADVD_IF = new Set(['advsendadvert', 'minrtradvinterval', 'maxrtradvinterval', 'advmanagedflag', 'advotherconfigflag', 'advdefaultlifetime', 'advlinkmtu', 'advcurhoplimit', 'advreachabletime', 'advretranstimer', 'ignoreifmissing', 'advdefaultpreference', 'advsourcelladdress', 'unicastonly', 'advhomeagentflag', 'mindelaybetweenras']);
const RADVD_PREFIX = new Set(['advonlink', 'advautonomous', 'advvalidlifetime', 'advpreferredlifetime', 'advrouteraddr', 'deprecateprefix', 'decrementlifetimes', 'base6to4interface']);
const RADVD_RDNSS = new Set(['advrdnsslifetime', 'flushrdnss']);
interface RModell { ifs: { name: string; senden: boolean; praefixe: { p: string; auto: boolean }[]; rdnss: string[] }[] }
export function radvdLesen(src: string, datei2: string): { modell: RModell } | { fehler: string } {
  const T = dTokens(src.replace(/\/\/.*$/gm, '')); let p = 0; const m: RModell = { ifs: [] };
  const err = (t?: Tok) => ({ fehler: `${datei2}:${t?.z ?? src.split('\n').length} error: syntax error` });
  const bool = (v: string) => v === 'on' || v === 'off';
  const wert = (k: string, v: string) => (/^adv(sendadvert|managedflag|otherconfigflag|onlink|autonomous|routeraddr|sourcelladdress|homeagentflag)$|^(ignoreifmissing|unicastonly|deprecateprefix|decrementlifetimes|flushrdnss)$/.test(k) ? bool(v) : /^(adv|min|max)/.test(k) ? /^(\d+|infinity|low|medium|high)$/.test(v) : true);
  while (p < T.length) {
    const t = T[p++]; if (t.t !== 'interface') return err(t);
    const name = T[p++]; if (!name || T[p++]?.t !== '{') return err(T[p - 1]);
    const i = { name: name.t, senden: false, praefixe: [] as { p: string; auto: boolean }[], rdnss: [] as string[] }; m.ifs.push(i);
    for (;;) {
      const x = T[p++]; if (!x) return err(T[T.length - 1]);
      if (x.t === '}') { if (T[p++]?.t !== ';') return err(T[p - 1]); break; }
      const k = x.t.toLowerCase();
      if (k === 'prefix' || k === 'rdnss' || k === 'route' || k === 'dnssl' || k === 'clients') {
        const args: string[] = []; while (T[p] && T[p].t !== '{') args.push(T[p++].t);
        if (T[p++]?.t !== '{') return err(T[p - 1]);
        if (k === 'prefix' && !/^[0-9a-f:]+\/\d+$/i.test(args[0] ?? '')) return err(x);
        const px = { p: args[0] ?? '', auto: true };
        for (;;) {
          const y = T[p++]; if (!y) return err(T[T.length - 1]);
          if (y.t === '}') { if (T[p++]?.t !== ';') return err(T[p - 1]); break; }
          const ky = y.t.toLowerCase(); const v = T[p++]; if (!v || T[p++]?.t !== ';') return err(T[p - 1] ?? v);
          const erlaubt = k === 'prefix' ? RADVD_PREFIX : k === 'rdnss' ? RADVD_RDNSS : null;
          if (erlaubt && !erlaubt.has(ky)) return err(y);
          if (!wert(ky, v.t.toLowerCase())) return err(v);
          if (k === 'prefix' && ky === 'advautonomous') px.auto = v.t.toLowerCase() === 'on';
        }
        if (k === 'prefix') i.praefixe.push(px); if (k === 'rdnss') i.rdnss.push(...args);
        continue;
      }
      if (!RADVD_IF.has(k)) return err(x);
      const v = T[p++]; if (!v || T[p++]?.t !== ';') return err(T[p - 1] ?? v);
      if (!wert(k, v.t.toLowerCase())) return err(v);
      if (k === 'advsendadvert') i.senden = v.t.toLowerCase() === 'on';
    }
  }
  return { modell: m };
}
const forwarding6 = (w: Welt) => (text(w, '/proc/sys/net/ipv6/conf/all/forwarding') ?? '0').trim();
function radvdStarten(w: Welt): string | null {
  const s = st(w); const d = s.radvd.d; if (d.laeuft) return null;
  d.pid = w.naechstePid++;
  const src = text(w, '/etc/radvd.conf');
  if (src === null) { journal(w, d, 'radvd', 'radvd.service: Failed with result \'exit-code\'.'.replace(/^/, '')); d.journal[d.journal.length - 1].text = `radvd[${d.pid}]: config file, /etc/radvd.conf, does not exist`; journal(w, d, 'systemd', 'radvd.service: Control process exited, code=exited, status=1/FAILURE'); return 'x'; }
  const r = radvdLesen(src, '/etc/radvd.conf');
  if ('fehler' in r) { journal(w, d, 'radvd', r.fehler); journal(w, d, 'radvd', 'exiting, failed to read config file'); journal(w, d, 'systemd', 'radvd.service: Control process exited, code=exited, status=1/FAILURE'); return 'x'; }
  journal(w, d, 'radvd', `version 2.19 started`);
  if (forwarding6(w) !== '1' && forwarding6(w) !== '2') journal(w, d, 'radvd', 'IPv6 forwarding seems to be disabled, but continuing anyway');
  s.radvd.praefixe = []; s.radvd.rdnss = [];
  for (const i of r.modell.ifs) {
    if (!ns(w).ifs[i.name]) { journal(w, d, 'radvd', `interface ${i.name} does not exist or is not set up properly, ignoring the interface`); continue; }
    if (!i.senden) continue;
    s.radvd.praefixe.push(...i.praefixe.filter((x) => x.auto).map((x) => x.p)); s.radvd.rdnss.push(...i.rdnss);
  }
  d.laeuft = true;
  w.prozesse.push({ pid: d.pid, user: 'radvd', cmd: '/usr/sbin/radvd --logmethod stderr_clean', ppid: 1, ni: 0, tty: '?', stat: 'S', start: '08:30', cpu: 0, mem: 0.0, vsz: 8000, rss: 2000 });
  return null;
}
/** SLAAC-Adresse aus Präfix und MAC (EUI-64). */
function slaac(praefix: string, mac: string) {
  const b = mac.split(':').map((x) => parseInt(x, 16)); b[0] ^= 2;
  const h = (x: number, y: number) => ((x << 8) | y).toString(16);
  const roh = praefix.split('/')[0]; const [l, r2] = roh.split('::'); const lg = l ? l.split(':') : []; const rg = r2 ? r2.split(':') : [];
  const g = [...lg, ...Array(Math.max(0, 8 - lg.length - rg.length)).fill('0'), ...rg].slice(0, 4).map((x) => parseInt(x || '0', 16).toString(16));
  const basis = g.join(':');
  return `${basis}:${h(b[0], b[1])}:${h(b[2], 0xff)}:${h(0xfe, b[3])}:${h(b[4], b[5])}`;
}

// =====================================================================================================
// LDAP: Schema, Filter, LDIF
// =====================================================================================================
const KLASSEN: Record<string, { muss: string[]; kann: string[]; sup?: string; struktur?: boolean }> = {
  top: { muss: ['objectclass'], kann: [] },
  dcobject: { muss: ['dc'], kann: ['description'] },
  organization: { muss: ['o'], kann: ['description', 'telephonenumber', 'l', 'st', 'street', 'postalcode', 'userpassword'], struktur: true },
  organizationalunit: { muss: ['ou'], kann: ['description', 'telephonenumber', 'l', 'userpassword'], struktur: true },
  person: { muss: ['sn', 'cn'], kann: ['userpassword', 'telephonenumber', 'description', 'seealso'], struktur: true },
  organizationalperson: { muss: [], kann: ['title', 'ou', 'l', 'st', 'street', 'postalcode', 'telephonenumber', 'facsimiletelephonenumber'], sup: 'person', struktur: true },
  inetorgperson: { muss: [], kann: ['mail', 'givenname', 'uid', 'displayname', 'employeenumber', 'mobile', 'homephone', 'roomnumber', 'manager', 'departmentnumber', 'jpegphoto', 'labeleduri', 'preferredlanguage', 'initials'], sup: 'organizationalperson', struktur: true },
  posixaccount: { muss: ['cn', 'uid', 'uidnumber', 'gidnumber', 'homedirectory'], kann: ['userpassword', 'loginshell', 'gecos', 'description'] },
  shadowaccount: { muss: ['uid'], kann: ['userpassword', 'shadowlastchange', 'shadowmin', 'shadowmax', 'shadowwarning', 'shadowinactive', 'shadowexpire', 'shadowflag', 'description'] },
  posixgroup: { muss: ['cn', 'gidnumber'], kann: ['userpassword', 'memberuid', 'description'], struktur: true },
  groupofnames: { muss: ['member', 'cn'], kann: ['businesscategory', 'seealso', 'owner', 'ou', 'o', 'description'], struktur: true },
  organizationalrole: { muss: ['cn'], kann: ['description', 'roleoccupant', 'telephonenumber', 'ou', 'l'], struktur: true },
  simplesecurityobject: { muss: ['userpassword'], kann: [] },
  device: { muss: ['cn'], kann: ['serialnumber', 'seealso', 'owner', 'ou', 'o', 'l', 'description'], struktur: true },
  iphost: { muss: ['cn', 'iphostnumber'], kann: ['l', 'description', 'manager'] },
  ieee802device: { muss: [], kann: ['macaddress'] },
};
const ATTR_NAMEN: Record<string, string> = Object.fromEntries(['namingContexts', 'supportedLDAPVersion', 'objectClass', 'dc', 'o', 'ou', 'cn', 'sn', 'givenName', 'uid', 'uidNumber', 'gidNumber', 'homeDirectory', 'loginShell', 'gecos', 'userPassword', 'mail', 'telephoneNumber', 'description', 'memberUid', 'member', 'displayName', 'title', 'l', 'st', 'street', 'postalCode', 'employeeNumber', 'mobile', 'homePhone', 'roomNumber', 'manager', 'departmentNumber', 'seeAlso', 'owner', 'businessCategory', 'roleOccupant', 'shadowLastChange', 'shadowMin', 'shadowMax', 'shadowWarning', 'shadowInactive', 'shadowExpire', 'shadowFlag', 'initials', 'labeledURI', 'preferredLanguage', 'jpegPhoto', 'facsimileTelephoneNumber', 'serialNumber', 'ipHostNumber', 'macAddress', 'structuralObjectClass', 'entryUUID', 'creatorsName', 'createTimestamp', 'entryCSN', 'modifiersName', 'modifyTimestamp'].map((x) => [x.toLowerCase(), x]));
const ZAHL_ATTR = new Set(['uidnumber', 'gidnumber', 'shadowlastchange', 'shadowmin', 'shadowmax', 'shadowwarning', 'shadowinactive', 'shadowexpire', 'shadowflag']);
const attrName = (a: string) => ATTR_NAMEN[a.toLowerCase()] ?? a;
const normDn = (dn: string) => dn.split(',').map((t) => { const i = t.indexOf('='); return i < 0 ? t.trim().toLowerCase() : `${t.slice(0, i).trim().toLowerCase()}=${t.slice(i + 1).trim().toLowerCase()}`; }).join(',');
const elternDn = (dn: string) => dn.split(',').slice(1).join(',').trim();
const unter = (dn: string, basis: string) => { const a = normDn(dn); const b = normDn(basis); return a === b || a.endsWith(',' + b); };
function klassenMit(oc: string[]): string[] { const out = new Set<string>(); for (const c of oc) { let k: string | undefined = c.toLowerCase(); while (k && !out.has(k)) { out.add(k); k = KLASSEN[k]?.sup; } } return [...out]; }

type Filter = { t: 'and' | 'or'; f: Filter[] } | { t: 'not'; f: Filter } | { t: 'eq' | 'ge' | 'le' | 'pres' | 'sub'; a: string; v: string };
function filterLesen(s: string): Filter | null {
  let i = 0; s = s.trim(); if (!s.startsWith('(')) s = `(${s})`;
  const eins = (): Filter | null => {
    if (s[i] !== '(') return null; i++;
    const c = s[i];
    if (c === '&' || c === '|') { i++; const f: Filter[] = []; while (s[i] === '(') { const x = eins(); if (!x) return null; f.push(x); } if (s[i] !== ')') return null; i++; return { t: c === '&' ? 'and' : 'or', f }; }
    if (c === '!') { i++; const x = eins(); if (!x || s[i] !== ')') return null; i++; return { t: 'not', f: x }; }
    const e = s.indexOf(')', i); if (e < 0) return null; const innen = s.slice(i, e); i = e + 1;
    const m = innen.match(/^([\w;.-]+)(>=|<=|~=|=)(.*)$/); if (!m) return null;
    if (m[2] === '>=') return { t: 'ge', a: m[1].toLowerCase(), v: m[3] }; if (m[2] === '<=') return { t: 'le', a: m[1].toLowerCase(), v: m[3] };
    if (m[3] === '*') return { t: 'pres', a: m[1].toLowerCase(), v: '' };
    if (m[3].includes('*')) return { t: 'sub', a: m[1].toLowerCase(), v: m[3] };
    return { t: 'eq', a: m[1].toLowerCase(), v: m[3] };
  };
  const f = eins(); return f && i === s.length ? f : null;
}
function passt(e: Eintrag, f: Filter): boolean {
  const werte = (a: string) => (e.a[a] ?? e.op[a] ?? []);
  switch (f.t) {
    case 'and': return f.f.every((x) => passt(e, x)); case 'or': return f.f.some((x) => passt(e, x)); case 'not': return !passt(e, f.f);
    case 'pres': return werte(f.a).length > 0;
    case 'eq': return werte(f.a).some((v) => v.toLowerCase() === f.v.toLowerCase());
    case 'ge': return werte(f.a).some((v) => (ZAHL_ATTR.has(f.a) ? Number(v) >= Number(f.v) : v.toLowerCase() >= f.v.toLowerCase()));
    case 'le': return werte(f.a).some((v) => (ZAHL_ATTR.has(f.a) ? Number(v) <= Number(f.v) : v.toLowerCase() <= f.v.toLowerCase()));
    case 'sub': { const re = new RegExp('^' + f.v.split('*').map((x) => x.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*') + '$', 'i'); return werte(f.a).some((v) => re.test(v)); }
  }
}
// LDIF lesen: Blöcke mit dn, Fortsetzungszeilen, :: base64, changetype
interface LdifBlock { dn: string; zeile: number; art: 'add' | 'modify' | 'delete' | 'modrdn'; attrs: [string, string][]; mods: { op: string; a: string; v: string[] }[] }
function b64(s: string) { const bytes = new TextEncoder().encode(s); let bin2 = ''; bytes.forEach((b) => (bin2 += String.fromCharCode(b))); return btoa(bin2); }
function unb64(s: string) { try { const bin2 = atob(s); return new TextDecoder().decode(Uint8Array.from(bin2, (c) => c.charCodeAt(0))); } catch { return s; } }
function ldifLesen(src: string, standardArt: 'add' | 'modify'): { bloecke: LdifBlock[] } | { fehler: string; zeile: number } {
  const roh = src.replace(/\r/g, '').split('\n'); const zeilen: { t: string; n: number }[] = [];
  roh.forEach((t, n) => { if (t.startsWith(' ') && zeilen.length && zeilen[zeilen.length - 1].t !== '') zeilen[zeilen.length - 1].t += t.slice(1); else if (!t.startsWith('#')) zeilen.push({ t, n: n + 1 }); });
  const bloecke: LdifBlock[] = []; let akt: { t: string; n: number }[] = [];
  const fertig = (): string | null => {
    if (!akt.length) return null;
    const paare: [string, string, number][] = [];
    for (const z of akt) { const m = z.t.match(/^([\w;.-]+)(::?)\s*(.*)$/); if (!m) { if (z.t === '-') { paare.push(['-', '', z.n]); continue; } return `${z.n}`; } paare.push([m[1], m[2] === '::' ? unb64(m[3]) : m[3], z.n]); }
    if (paare[0][0].toLowerCase() !== 'dn') return `${paare[0][2]}`;
    const b: LdifBlock = { dn: paare[0][1].trim(), zeile: paare[0][2], art: standardArt, attrs: [], mods: [] };
    let i = 1; if (paare[i]?.[0].toLowerCase() === 'changetype') { b.art = paare[i][1].trim().toLowerCase() as LdifBlock['art']; i++; }
    if (b.art === 'add') for (; i < paare.length; i++) { if (paare[i][0] !== '-') b.attrs.push([paare[i][0], paare[i][1]]); }
    else if (b.art === 'modify') {
      while (i < paare.length) { const [op, a] = paare[i]; i++; const mod = { op: op.toLowerCase(), a, v: [] as string[] }; while (i < paare.length && paare[i][0] !== '-') { mod.v.push(paare[i][1]); i++; } i++; b.mods.push(mod); }
    } else if (b.art === 'modrdn' || b.art === 'delete') { for (; i < paare.length; i++) b.attrs.push([paare[i][0], paare[i][1]]); }
    else return `${paare[1][2]}`;
    bloecke.push(b); akt = []; return null;
  };
  for (const z of zeilen) { if (z.t.trim() === '') { const e = fertig(); if (e) return { fehler: 'ldif', zeile: Number(e) }; } else akt.push(z); }
  const e = fertig(); if (e) return { fehler: 'ldif', zeile: Number(e) };
  return { bloecke };
}
function ldifAus(e: Eintrag, attrs: string[] | null, mitOp = false): string {
  const z = [e.dn === '' ? 'dn:' : zeileLdif('dn', e.dn)];
  const alle = Object.entries(e.a);
  const zeigen = (n: string) => !attrs || attrs.length === 0 || attrs.includes('*') || attrs.map((x) => x.toLowerCase()).includes(n);
  for (const [n, vs] of alle) if (zeigen(n)) for (const v of vs) z.push(zeileLdif(attrName(n), v));
  if (mitOp || attrs?.includes('+')) for (const [n, vs] of Object.entries(e.op)) for (const v of vs) z.push(zeileLdif(attrName(n), v));
  else if (attrs) for (const [n, vs] of Object.entries(e.op)) if (attrs.map((x) => x.toLowerCase()).includes(n)) for (const v of vs) z.push(zeileLdif(attrName(n), v));
  return z.join('\n');
}
function zeileLdif(n: string, v: string) {
  const sicher = /^[\x01-\x09\x0b\x0c\x0e-\x1f\x21-\x39\x3b\x3d-\x7f][\x01-\x09\x0b\x0c\x0e-\x7f]*$/.test(v) && !v.endsWith(' ');
  const roh = sicher || v === '' ? `${n}: ${v}` : `${n}:: ${b64(v)}`;
  if (roh.length <= 79) return roh;
  const teile = [roh.slice(0, 79)]; for (let i = 79; i < roh.length; i += 78) teile.push(' ' + roh.slice(i, i + 78)); return teile.join('\n');
}
const zeitstempel = (w: Welt) => new Date(w.uhr).toISOString().replace(/[-:T]/g, '').slice(0, 14) + 'Z';
function uuid(w: Welt, dn: string) { let h = 0; for (const c of dn + w.uhr) h = (h * 33 + c.charCodeAt(0)) >>> 0; const x = (n: number) => ((h * n) >>> 0).toString(16).padStart(8, '0'); return `${x(3)}-${x(5).slice(0, 4)}-1041-${x(7).slice(0, 4)}-${x(11)}${x(13).slice(0, 4)}`; }
function opAttrs(w: Welt, s: LdapServer, e: Eintrag, wer: string) {
  const ts = zeitstempel(w); const oc = (e.a.objectclass ?? []).map((x) => x.toLowerCase());
  const struktur = [...oc].reverse().find((c) => KLASSEN[c]?.struktur) ?? oc[0] ?? 'top';
  e.op = { structuralobjectclass: [Object.keys(KLASSEN).includes(struktur) ? ({ inetorgperson: 'inetOrgPerson', organizationalunit: 'organizationalUnit', posixgroup: 'posixGroup', groupofnames: 'groupOfNames', organizationalrole: 'organizationalRole' } as Record<string, string>)[struktur] ?? struktur : struktur], entryuuid: [uuid(w, e.dn)], creatorsname: [wer], createtimestamp: [ts], entrycsn: [`${ts.slice(0, -1)}.000000Z#000000#000#000000`], modifiersname: [wer], modifytimestamp: [ts] };
  void s;
}
function neuEintrag(dn: string, attrs: [string, string][]): Eintrag { const a: Attrs = {}; for (const [n, v] of attrs) (a[n.toLowerCase()] ??= []).push(v); return { dn, a, op: {} }; }
/** Prüft einen Eintrag gegen das Schema. Gibt [Code, Text, Zusatz] bei einem Fehler. */
function schemaPruefen(e: Eintrag): [number, string, string] | null {
  const oc = e.a.objectclass ?? []; if (!oc.length) return [65, 'Object class violation', 'no objectClass attribute'];
  for (const c of oc) if (!KLASSEN[c.toLowerCase()]) return [21, 'Invalid syntax', `objectClass: value #${oc.indexOf(c)} invalid per syntax`];
  const k = klassenMit(oc);
  if (!k.some((c) => KLASSEN[c]?.struktur)) return [65, 'Object class violation', 'no structural object class provided'];
  for (const c of k) for (const mu of KLASSEN[c].muss) if (!e.a[mu]?.length) { const orig = oc.find((x) => klassenMit([x]).includes(c)) ?? c; return [65, 'Object class violation', `object class '${orig}' requires attribute '${attrName(mu)}'`]; }
  const erlaubt = new Set(['objectclass', ...k.flatMap((c) => [...KLASSEN[c].muss, ...KLASSEN[c].kann])]);
  for (const n of Object.keys(e.a)) {
    if (!ATTR_NAMEN[n]) return [17, 'Undefined attribute type', `${n}: attribute type undefined`];
    if (!erlaubt.has(n)) return [65, 'Object class violation', `attribute '${attrName(n)}' not allowed`];
    if (ZAHL_ATTR.has(n)) { const i = e.a[n].findIndex((v) => !/^-?\d+$/.test(v)); if (i >= 0) return [21, 'Invalid syntax', `${attrName(n)}: value #${i} invalid per syntax`]; }
  }
  const rdn = e.dn.split(',')[0]; const ri = rdn.indexOf('='); const ra = rdn.slice(0, ri).trim().toLowerCase(); const rv = rdn.slice(ri + 1).trim();
  if (!(e.a[ra] ?? []).some((v) => v.toLowerCase() === rv.toLowerCase())) (e.a[ra] ??= []).push(rv);
  return null;
}

// ---------- ACL (olcAccess) ----------
type Recht = 'none' | 'disclose' | 'auth' | 'compare' | 'search' | 'read' | 'write' | 'manage';
const STUFE: Recht[] = ['none', 'disclose', 'auth', 'compare', 'search', 'read', 'write', 'manage'];
function aclRecht(s: LdapServer, ziel: Eintrag, attr: string, wer: string | null): Recht {
  if (wer && normDn(wer) === normDn(s.rootdn)) return 'manage';
  for (const roh of s.acl) {
    const z = roh.replace(/^\{\d+\}/, '').trim(); const m = z.match(/^to\s+(.+?)\s+(by\s+.*)$/i); if (!m) continue;
    const was = m[1]; let trifft = true;
    for (const teil of was.match(/(?:attrs|dn(?:\.\w+)?|filter)=(?:"[^"]*"|\S+)|\*/gi) ?? []) {
      if (teil === '*') continue;
      const [k, v0] = [teil.slice(0, teil.indexOf('=')).toLowerCase(), teil.slice(teil.indexOf('=') + 1).replace(/^"|"$/g, '')];
      if (k === 'attrs') { const liste = v0.toLowerCase().split(','); if (!liste.includes(attr) && !(attr === 'entry' && liste.includes('entry'))) trifft = false; }
      else if (k.startsWith('dn')) { const art = k.split('.')[1] ?? 'base'; if (art === 'base' || art === 'exact') { if (normDn(ziel.dn) !== normDn(v0)) trifft = false; } else if (art === 'one') { if (normDn(elternDn(ziel.dn)) !== normDn(v0)) trifft = false; } else if (!unter(ziel.dn, v0)) trifft = false; }
      else if (k === 'filter') { const f = filterLesen(v0); if (f && !passt(ziel, f)) trifft = false; }
    }
    if (!trifft) continue;
    for (const b of m[2].split(/\s+by\s+/i).map((x) => x.replace(/^by\s+/i, '').trim()).filter(Boolean)) {
      const bm = b.match(/^(\S+)\s+(\S+)/) ?? [b, b, 'read']; const wem = bm[1]; const recht = (bm[2] ?? 'read').toLowerCase() as Recht;
      let gilt = false;
      if (wem === '*') gilt = true;
      else if (wem === 'anonymous') gilt = !wer;
      else if (wem === 'users') gilt = !!wer;
      else if (wem === 'self') gilt = !!wer && normDn(wer) === normDn(ziel.dn);
      else if (/^dn(\.\w+)?=/i.test(wem)) { const v = wem.slice(wem.indexOf('=') + 1).replace(/^"|"$/g, ''); gilt = !!wer && (wem.toLowerCase().startsWith('dn.subtree') ? unter(wer, v) : normDn(wer) === normDn(v)); }
      else if (/^group(\.\w+)?=/i.test(wem)) { const v = wem.slice(wem.indexOf('=') + 1).replace(/^"|"$/g, ''); const g = s.eintraege.find((e) => normDn(e.dn) === normDn(v)); gilt = !!wer && !!g && (g.a.member ?? []).some((x) => normDn(x) === normDn(wer)); }
      if (gilt) return STUFE.includes(recht) ? recht : 'read';
    }
    return 'none';
  }
  return 'none';
}
const darf = (s: LdapServer, e: Eintrag, attr: string, wer: string | null, r: Recht) => STUFE.indexOf(aclRecht(s, e, attr, wer)) >= STUFE.indexOf(r);

// ---------- die beiden Server ----------
const SUFFIX = 'dc=lab,dc=example,dc=org';
const STD_ACL = ['{0}to attrs=userPassword by self write by anonymous auth by * none', '{1}to attrs=shadowLastChange by self write by * read', '{2}to * by * read'];
function eintragAus(w: Welt, s: LdapServer, ldif: string) { const r = ldifLesen(ldif, 'add'); if ('fehler' in r) return; for (const b of r.bloecke) { const e = neuEintrag(b.dn, b.attrs); schemaPruefen(e); opAttrs(w, s, e, s.rootdn); s.eintraege.push(e); } }
function srv1Server(w: Welt): LdapServer {
  const s: LdapServer = { name: 'srv1', suffix: SUFFIX, rootdn: `cn=admin,${SUFFIX}`, rootpw: 'Verzeichnis2026', eintraege: [], acl: [...STD_ACL], loglevel: 'stats', index: [], tls: true, laeuft: true, conn: 1000 };
  eintragAus(w, s, `dn: ${SUFFIX}
objectClass: top
objectClass: dcObject
objectClass: organization
o: Werkstatt
dc: lab

dn: ou=people,${SUFFIX}
objectClass: organizationalUnit
ou: people

dn: ou=groups,${SUFFIX}
objectClass: organizationalUnit
ou: groups

dn: uid=tom,ou=people,${SUFFIX}
objectClass: inetOrgPerson
objectClass: posixAccount
objectClass: shadowAccount
uid: tom
cn: Tom Krause
sn: Krause
givenName: Tom
mail: tom@lab.example.org
telephoneNumber: +49 30 1234-21
uidNumber: 5001
gidNumber: 5000
homeDirectory: /home/tom
loginShell: /bin/bash
userPassword: Lager2026

dn: uid=sabine,ou=people,${SUFFIX}
objectClass: inetOrgPerson
objectClass: posixAccount
objectClass: shadowAccount
uid: sabine
cn: Sabine Öztürk
sn: Öztürk
givenName: Sabine
mail: sabine@lab.example.org
telephoneNumber: +49 30 1234-22
uidNumber: 5002
gidNumber: 5000
homeDirectory: /home/sabine
loginShell: /bin/bash
userPassword: Lager2026

dn: uid=jonas,ou=people,${SUFFIX}
objectClass: inetOrgPerson
objectClass: posixAccount
uid: jonas
cn: Jonas Weber
sn: Weber
mail: jonas@lab.example.org
uidNumber: 5003
gidNumber: 5001
homeDirectory: /home/jonas
loginShell: /bin/bash
userPassword: Azubi2026

dn: cn=lager,ou=groups,${SUFFIX}
objectClass: posixGroup
cn: lager
gidNumber: 5000
memberUid: tom
memberUid: sabine

dn: cn=azubis,ou=groups,${SUFFIX}
objectClass: posixGroup
cn: azubis
gidNumber: 5001
memberUid: jonas
`);
  return s;
}
function lokalerServer(w: Welt, pw: string): LdapServer {
  const s: LdapServer = { name: 'werkstatt', suffix: SUFFIX, rootdn: `cn=admin,${SUFFIX}`, rootpw: pw, eintraege: [], acl: [...STD_ACL], loglevel: 'none', index: ['objectClass eq', 'cn,uid eq', 'uidNumber,gidNumber eq', 'member,memberUid eq'], tls: false, laeuft: false, conn: 1000 };
  eintragAus(w, s, `dn: ${SUFFIX}\nobjectClass: top\nobjectClass: dcObject\nobjectClass: organization\no: lab.example.org\ndc: lab\n`);
  return s;
}

// =====================================================================================================
// Start der Welt
// =====================================================================================================
const PAM_D: Record<string, string> = {
  'common-auth': `#
# /etc/pam.d/common-auth - authentication settings common to all services
#
# This file is included from other service-specific PAM config files,
# and should contain a list of the authentication modules that define
# the central authentication scheme for use on the system
# (e.g., /etc/shadow, LDAP, Kerberos, etc.).  The default is to use the
# traditional Unix authentication mechanisms.
#
# As of pam 1.0.1-6, this file is managed by pam-auth-update by default.
# To take advantage of this, it is recommended that you configure any
# local modules either before or after the default block, and use
# pam-auth-update to manage selection of other modules.  See
# pam-auth-update(8) for details.

# here are the per-package modules (the "Primary" block)
auth	[success=1 default=ignore]	pam_unix.so nullok
# here's the fallback if no module succeeds
auth	requisite			pam_deny.so
# prime the stack with a positive return value if there isn't one already;
# this avoids us returning an error just because nothing sets a success code
# since the modules above will each just jump around
auth	required			pam_permit.so
# and here are more per-package modules (the "Additional" block)
# end of pam-auth-update config
`,
  'common-account': `#
# /etc/pam.d/common-account - authorization settings common to all services
#
# This file is included from other service-specific PAM config files,
# and should contain a list of the authorization modules that define
# the central access policy for use on the system.  The default is to
# only deny service to users whose accounts are expired in /etc/shadow.
#
# As of pam 1.0.1-6, this file is managed by pam-auth-update by default.
# To take advantage of this, it is recommended that you configure any
# local modules either before or after the default block, and use
# pam-auth-update to manage selection of other modules.  See
# pam-auth-update(8) for details.
#

# here are the per-package modules (the "Primary" block)
account	[success=1 new_authtok_reqd=done default=ignore]	pam_unix.so
# here's the fallback if no module succeeds
account	requisite			pam_deny.so
# prime the stack with a positive return value if there isn't one already;
# this avoids us returning an error just because nothing sets a success code
# since the modules above will each just jump around
account	required			pam_permit.so
# and here are more per-package modules (the "Additional" block)
# end of pam-auth-update config
`,
  'common-password': `#
# /etc/pam.d/common-password - password-related modules common to all services
#
# This file is included from other service-specific PAM config files,
# and should contain a list of modules that define the services to be
# used to change user passwords.  The default is pam_unix.

# Explanation of pam_unix options:
# The "yescrypt" option enables
#hashed passwords using the yescrypt algorithm, introduced in Debian
#11.  Without this option, the default is Unix crypt.  Prior releases
#used the option "sha512"; if a shadow password hash will be shared
#between Debian 11 and older releases replace "yescrypt" with "sha512"
#for compatibility .  The "obscure" option replaces the old
#\`OBSCURE_CHECKS_ENAB' option in login.defs.  See the pam_unix manpage
#for other options.

# As of pam 1.0.1-6, this file is managed by pam-auth-update by default.
# To take advantage of this, it is recommended that you configure any
# local modules either before or after the default block, and use
# pam-auth-update to manage selection of other modules.  See
# pam-auth-update(8) for details.

# here are the per-package modules (the "Primary" block)
password	[success=1 default=ignore]	pam_unix.so obscure yescrypt
# here's the fallback if no module succeeds
password	requisite			pam_deny.so
# prime the stack with a positive return value if there isn't one already;
# this avoids us returning an error just because nothing sets a success code
# since the modules above will each just jump around
password	required			pam_permit.so
# and here are more per-package modules (the "Additional" block)
# end of pam-auth-update config
`,
  'common-session': `#
# /etc/pam.d/common-session - session-related modules common to all services
#
# This file is included from other service-specific PAM config files,
# and should contain a list of modules that define tasks to be performed
# at the start and end of interactive sessions.
#
# As of pam 1.0.1-6, this file is managed by pam-auth-update by default.
# To take advantage of this, it is recommended that you configure any
# local modules either before or after the default block, and use
# pam-auth-update to manage selection of other modules.  See
# pam-auth-update(8) for details.

# here are the per-package modules (the "Primary" block)
session	[default=1]			pam_permit.so
# here's the fallback if no module succeeds
session	requisite			pam_deny.so
# prime the stack with a positive return value if there isn't one already;
# this avoids us returning an error just because nothing sets a success code
# since the modules above will each just jump around
session	required			pam_permit.so
# and here are more per-package modules (the "Additional" block)
session	required	pam_unix.so
session	optional	pam_systemd.so
# end of pam-auth-update config
`,
  su: `#
# The PAM configuration file for the Shadow \`su' service
#

# This allows root to su without passwords (normal operation)
auth       sufficient pam_rootok.so

# Uncomment this to force users to be a member of group wheel
# before they can use \`su'. You can also add "group=foo"
# to the end of this line if you want to use a group other
# than the default "wheel" (but this may have side effect of
# denying "root" user, unless she's a member of "foo" or explicitly
# permitted earlier by e.g. "sufficient pam_rootok.so").
# (Replaces the \`SU_WHEEL_ONLY' option from login.defs)
# auth       required   pam_wheel.so

# Uncomment this if you want wheel members to be able to
# su without a password.
# auth       sufficient pam_wheel.so trust

# Uncomment this if you want members of a specific group to not
# be allowed to use su at all.
# auth       required   pam_wheel.so deny group=nosu

# Uncomment and edit /etc/security/time.conf if you need to set
# time restrainst on su usage.
# (Replaces the \`PORTTIME_CHECKS_ENAB' option from login.defs
# as well as /etc/porttime)
# account    requisite  pam_time.so

# This module parses environment configuration file(s)
# and also allows you to use an extended config
# file /etc/security/pam_env.conf.
#
# parsing /etc/environment needs "readenv=1"
session       required   pam_env.so readenv=1
# locale variables are also kept into /etc/default/locale in etch
# reading this file *in addition to /etc/environment* does not hurt
session       required   pam_env.so readenv=1 envfile=/etc/default/locale

# Defines the MAIL environment variable
# However, userdel also needs MAIL_DIR and MAIL_FILE variables
# in /etc/login.defs to make sure that removing a user
# also removes the user's mail spool file.
# See comments in /etc/login.defs
session    optional   pam_mail.so nopen

# Sets up user limits according to /etc/security/limits.conf
# (Replaces the use of /etc/limits in old login)
session    required   pam_limits.so

# The standard Unix authentication modules, used with
# NIS (man nsswitch) as well as normal /etc/passwd and
# /etc/shadow entries.
@include common-auth
@include common-account
@include common-session
`,
  login: `#
# The PAM configuration file for the Shadow \`login' service
#

# Enforce a minimal delay in case of failure (in microseconds).
# (Replaces the \`FAIL_DELAY' setting from login.defs)
# Note that other modules may require another minimal delay. (for example,
# to disable any delay, you should add the nodelay option to pam_unix)
auth       optional   pam_faildelay.so  delay=3000000

# Disallows other than root logins when /etc/nologin exists
# (Replaces the \`NOLOGINS_FILE' option from login.defs)
auth       requisite  pam_nologin.so

# This module parses environment configuration file(s)
# and also allows you to use an extended config
# file /etc/security/pam_env.conf.
session       required   pam_env.so readenv=1
session       required   pam_env.so readenv=1 envfile=/etc/default/locale

# Standard Un*x authentication.
@include common-auth

# This allows certain extra groups to be granted to a user
# based on things like time of day, tty, service, and user.
# Please edit /etc/security/group.conf to fit your needs
# (Replaces the \`CONSOLE_GROUPS' option in login.defs)
auth       optional   pam_group.so

# Sets up user limits according to /etc/security/limits.conf
# (Replaces the use of /etc/limits in old login)
session    required   pam_limits.so

# Prints the last login info upon successful login
# (Replaces the \`LASTLOG_ENAB' option from login.defs)
session    optional   pam_lastlog.so

# Prints the message of the day upon successful login.
session    optional   pam_motd.so motd=/run/motd.dynamic
session    optional   pam_motd.so noupdate

# Prints the status of the user's mailbox upon successful login
session    optional   pam_mail.so standard

# Create a new session keyring.
session    optional   pam_keyinit.so force revoke

# Standard Un*x account and session
@include common-account
@include common-session
@include common-password
`,
  sshd: `# PAM configuration for the Secure Shell service

# Standard Un*x authentication.
@include common-auth

# Disallow non-root logins when /etc/nologin exists.
account    required     pam_nologin.so

# Uncomment and edit /etc/security/access.conf if you need to set complex
# access limits that are hard to express in sshd_config.
# account  required     pam_access.so

# Standard Un*x authorization.
@include common-account

# Set the loginuid process attribute.
session    required     pam_loginuid.so

# Create a new session keyring.
session    optional     pam_keyinit.so force revoke

# Standard Un*x session setup and teardown.
@include common-session

# Print the message of the day upon successful login.
session    optional     pam_motd.so  motd=/run/motd.dynamic
session    optional     pam_motd.so noupdate

# Print the status of the user's mailbox upon successful login.
session    optional     pam_mail.so standard noenv # [1]

# Set up user limits from /etc/security/limits.conf.
session    required     pam_limits.so

# Read environment variables from /etc/environment and
# /etc/security/pam_env.conf.
session    required     pam_env.so # [1]
# In Debian 4.0 (etch), locale-related environment variables were moved to
# /etc/default/locale, so read that as well.
session    required     pam_env.so user_readenv=1 envfile=/etc/default/locale

# Standard Un*x password updating.
@include common-password
`,
  other: `#
# /etc/pam.d/other - specify the PAM fallback behaviour
#
# Note that this file is used for any unspecified service; for example
#if /etc/pam.d/cron  specifies no session modules but cron calls
#pam_open_session, the session module out of /etc/pam.d/other is
#used.  If you really want nothing to happen then use pam_permit.so or
#pam_deny.so as appropriate.

# We fall back to the system default in /etc/pam.d/common-*
#

@include common-auth
@include common-account
@include common-password
@include common-session
`,
  passwd: `#
# The PAM configuration file for the Shadow \`passwd' service
#

@include common-password
`,
};
const LIMITS_KURZ = `# /etc/security/limits.conf
#
#Each line describes a limit for a user in the form:
#
#<domain>        <type>  <item>  <value>
#
#<domain> can be: a user name, a group name with @group syntax, the wildcard *
#<type> can have the two values: "soft" and "hard" ("-" for both)
#<item> can be: core, data, fsize, memlock, nofile, rss, stack, cpu, nproc, as,
#        maxlogins, maxsyslogins, priority, locks, sigpending, msgqueue, nice, rtprio
#
#*               soft    core            0
#@student        hard    nproc           20
#@student        -       maxlogins       4

# End of file
`;
const LDAP_CONF = `#
# LDAP Defaults
#

# See ldap.conf(5) for details
# This file should be world readable but not world writable.

#BASE	dc=example,dc=com
#URI	ldap://ldap.example.com ldap://ldap-provider.example.com:666

#SIZELIMIT	12
#TIMELIMIT	15
#DEREF		never

# TLS certificates (needed for GnuTLS)
TLS_CACERT	/etc/ssl/certs/ca-certificates.crt
`;
const WERKSTATT_CA = '-----BEGIN CERTIFICATE-----\nMIIDHzCCAgegAwIBAgIUWerkstattLaborCA2026Lab0EwDQYJKoZIhvcNAQELBQAw\n(Werkstatt Labor CA, gekürzt)\n-----END CERTIFICATE-----\n';

export function clientsStarten(w: Welt, o: ClientsOptionen) {
  const s: CStand = { opt: o, dhcp: { installiert: false, d: dienst(), leases: [] }, radvd: { installiert: false, d: dienst(), praefixe: [], rdnss: [] }, slapd: { installiert: false, d: dienst(), s: null }, srv1: srv1Server(w), sssd: { installiert: false, d: dienst(), domaene: null }, pw: { lena: 'geheim', max: 'passwort', anna: 'Buero2026' } };
  (w as CW).clients = s;
  const hosts = text(w, '/etc/hosts') ?? '';
  if (!hosts.includes('srv1.lab.example.org')) w.fs['/etc/hosts'] = hosts + '192.168.1.10\tsrv1.lab.example.org srv1\n192.168.1.40\tlaser.lab.example.org laser\n192.168.1.41\tmax-pc.lab.example.org max-pc\n';
  if (!w.fs['/etc/hosts']!.includes('werkstatt.lab.example.org')) w.fs['/etc/hosts'] = w.fs['/etc/hosts']!.replace(/^(127\.0\.1\.1\s+)(\S+)/m, '$1werkstatt.lab.example.org $2');
  for (const [n, t] of Object.entries(PAM_D)) if (!hat(w, `/etc/pam.d/${n}`)) datei(w, `/etc/pam.d/${n}`, t);
  if (!hat(w, '/etc/security/limits.conf')) datei(w, '/etc/security/limits.conf', LIMITS_KURZ); ordner(w, '/etc/security/limits.d');
  ordner(w, '/etc/sysctl.d');
  datei(w, '/usr/local/share/ca-certificates/werkstatt-ca.crt', WERKSTATT_CA);
  datei(w, '/etc/ssl/certs/werkstatt-ca.pem', WERKSTATT_CA);
  for (const m of ['pam_unix', 'pam_deny', 'pam_permit', 'pam_rootok', 'pam_wheel', 'pam_listfile', 'pam_limits', 'pam_nologin', 'pam_env', 'pam_mail', 'pam_motd', 'pam_lastlog', 'pam_keyinit', 'pam_loginuid', 'pam_faildelay', 'pam_group', 'pam_succeed_if', 'pam_access', 'pam_time', 'pam_securetty', 'pam_systemd', 'pam_umask', 'pam_mkhomedir', 'pam_localuser']) bin(w, `/lib/x86_64-linux-gnu/security/${m}.so`);
  if (o.pam || o.boss) {
    for (const [n, uid, name] of [['anna', 1002, 'Anna Weber'], ['max', 1001, 'Max Brandt']] as const) {
      if (!passwd(w).some((z) => z[0] === n)) {
        w.fs['/etc/passwd'] = (text(w, '/etc/passwd') ?? '') + `${n}:x:${uid}:${uid}:${name},,,:/home/${n}:/bin/bash\n`;
        w.fs['/etc/group'] = (text(w, '/etc/group') ?? '') + `${n}:x:${uid}:\n`;
        ordner(w, `/home/${n}`, 0o750, n, n);
      }
      if (!shadow(w).some((z) => z[0] === n)) w.fs['/etc/shadow'] = (text(w, '/etc/shadow') ?? '') + `${n}:${pwHash(n, s.pw[n])}:20420:0:99999:7:::\n`;
    }
    if (!gruppen(w).some((g) => g[0] === 'wartung')) w.fs['/etc/group'] = (text(w, '/etc/group') ?? '') + 'wartung:x:1200:lena\n';
    K.installieren(w, ['pamtester']); bin(w, '/usr/bin/pamtester');
  }
  s.ur = Object.fromEntries(shadow(w).filter((z) => s.pw[z[0]]).map((z) => [z[0], z[1]]));
  if (o.dhcp || o.boss) dhcpInstallieren(w, true);
  if (o.radvd) radvdInstallieren(w);
  if (o.ldap || o.boss) ldapUtils(w);
  if (o.slapd || o.boss) { slapdInstallieren(w, 'geheim'); if (o.slapd === 'gefuellt' && s.slapd.s) s.slapd.s.eintraege = structuredClone(s.srv1.eintraege); slapdStarten(w); }
  if (o.boss) bossWelt(w);
}
const pwHash = (n: string, pw: string) => { let h = 7; for (const c of n + ':' + pw) h = (h * 131 + c.charCodeAt(0)) >>> 0; return `$y$j9T$${h.toString(36).padStart(8, 'q').slice(0, 8)}$${((h * 2654435761) >>> 0).toString(36)}Lb8xQ2mZ7rT4vW1nK3pS6dF9gH0jY5c`; };
const DHCPD_LABOR = `# dhcpd.conf für das Labor
option domain-name "lab.example.org";
option domain-name-servers 192.168.1.23;
default-lease-time 3600;
max-lease-time 7200;
authoritative;

subnet 192.168.1.0 netmask 255.255.255.0 {
  range 192.168.1.100 192.168.1.149;
  option routers 192.168.1.1;
}

host laser {
  hardware ethernet 52:54:00:1a:2b:40;
  fixed-address 192.168.1.40;
}
`;
function dhcpInstallieren(w: Welt, still = false) {
  const s = st(w); if (s.dhcp.installiert) return; s.dhcp.installiert = true;
  const labor = s.opt.dhcp === 'labor';
  datei(w, '/etc/dhcp/dhcpd.conf', labor ? DHCPD_LABOR : rh(w) ? DHCPD_CONF_RH : DHCPD_CONF_DEBIAN);
  if (!rh(w)) datei(w, '/etc/default/isc-dhcp-server', labor ? DEFAULT_DHCP.replace('INTERFACESv4=""', `INTERFACESv4="${IFACE}"`) : DEFAULT_DHCP);
  ordner(w, '/var/lib/dhcp'); leasesSchreiben(w);
  bin(w, '/usr/sbin/dhcpd'); if (!rh(w)) bin(w, '/usr/sbin/dhcp-lease-list');
  if (!rh(w)) { const r = dhcpStarten(w); void r; s.dhcp.d.enabled = true; } else s.dhcp.d.enabled = false;
  void still;
}
function radvdInstallieren(w: Welt) { const s = st(w); if (s.radvd.installiert) return; s.radvd.installiert = true; bin(w, '/usr/sbin/radvd'); bin(w, '/usr/sbin/radvdump'); s.radvd.d.enabled = !rh(w); if (!rh(w)) radvdStarten(w); }
function ldapUtils(w: Welt) {
  for (const p of ['ldapsearch', 'ldapadd', 'ldapmodify', 'ldapdelete', 'ldappasswd', 'ldapwhoami', 'ldapcompare', 'ldapmodrdn']) bin(w, `/usr/bin/${p}`);
  const conf = rh(w) ? '/etc/openldap/ldap.conf' : '/etc/ldap/ldap.conf'; if (!hat(w, conf)) datei(w, conf, LDAP_CONF);
}
function slapdInstallieren(w: Welt, pw: string) {
  const s = st(w); if (s.slapd.installiert) return; s.slapd.installiert = true;
  if (!passwd(w).some((z) => z[0] === 'openldap')) { w.fs['/etc/passwd'] = (text(w, '/etc/passwd') ?? '') + 'openldap:x:112:120:OpenLDAP Server Account,,,:/var/lib/ldap:/bin/false\n'; w.fs['/etc/group'] = (text(w, '/etc/group') ?? '') + 'openldap:x:120:\n'; }
  for (const p of ['/usr/sbin/slapd', '/usr/sbin/slapcat', '/usr/sbin/slapadd', '/usr/sbin/slapindex', '/usr/sbin/slaptest', '/usr/sbin/slappasswd', '/usr/sbin/slapacl', '/usr/sbin/slapauth', '/usr/sbin/slapdn', '/usr/sbin/slapmodify']) bin(w, p);
  ordner(w, '/etc/ldap/slapd.d', 0o750, 'openldap', 'openldap'); datei(w, '/etc/ldap/slapd.d/cn=config.ldif', '# AUTO-GENERATED FILE - DO NOT EDIT!! Use ldapmodify.\n', 0o600, 'openldap', 'openldap');
  ordner(w, '/etc/ldap/slapd.d/cn=config', 0o750, 'openldap', 'openldap'); ordner(w, '/etc/ldap/slapd.d/cn=config/cn=schema', 0o750, 'openldap', 'openldap');
  for (const f of ['cn=module{0}.ldif', 'cn=schema.ldif', 'olcDatabase={-1}frontend.ldif', 'olcDatabase={0}config.ldif', 'olcDatabase={1}mdb.ldif', 'cn=schema/cn={0}core.ldif', 'cn=schema/cn={1}cosine.ldif', 'cn=schema/cn={2}nis.ldif', 'cn=schema/cn={3}inetorgperson.ldif']) datei(w, `/etc/ldap/slapd.d/cn=config/${f}`, '# AUTO-GENERATED FILE - DO NOT EDIT!! Use ldapmodify.\n', 0o600, 'openldap', 'openldap');
  ordner(w, '/etc/ldap/schema'); for (const n of ['core', 'cosine', 'nis', 'inetorgperson', 'misc', 'dyngroup', 'collective', 'corba', 'duaconf', 'java', 'openldap', 'pmi', 'ppolicy']) { datei(w, `/etc/ldap/schema/${n}.schema`, `# ${n}.schema (gekürzt)\n`); datei(w, `/etc/ldap/schema/${n}.ldif`, `# ${n}.ldif (gekürzt)\ndn: cn=${n},cn=schema,cn=config\nobjectClass: olcSchemaConfig\ncn: ${n}\n`); }
  ordner(w, '/var/lib/ldap', 0o700, 'openldap', 'openldap'); datei(w, '/var/lib/ldap/data.mdb', '\u0007BIN:65536', 0o600, 'openldap', 'openldap'); datei(w, '/var/lib/ldap/lock.mdb', '\u0007BIN:8192', 0o600, 'openldap', 'openldap');
  datei(w, '/etc/default/slapd', 'SLAPD_CONF=\nSLAPD_USER="openldap"\nSLAPD_GROUP="openldap"\nSLAPD_PIDFILE=\nSLAPD_SERVICES="ldap:/// ldapi:///"\nSLAPD_SENTINEL_FILE=/etc/ldap/noslapd\nSLAPD_OPTIONS=""\n');
  s.slapd.s = lokalerServer(w, pw);
  ldapUtils(w);
}
function slapdStarten(w: Welt): string | null {
  const s = st(w); const d = s.slapd.d; const sv = s.slapd.s; if (!sv || d.laeuft) return null;
  d.pid = w.naechstePid++;
  journal(w, d, 'slapd', `@(#) $OpenLDAP: slapd 2.5.13+dfsg-5 (Feb  8 2023 01:57:20) $\n\tDebian OpenLDAP Maintainers <pkg-openldap-devel@lists.alioth.debian.org>`);
  if (!hat(w, '/var/lib/ldap/data.mdb')) { sv.eintraege = []; datei(w, '/var/lib/ldap/data.mdb', '\u0007BIN:65536', 0o600, 'openldap', 'openldap'); datei(w, '/var/lib/ldap/lock.mdb', '\u0007BIN:8192', 0o600, 'openldap', 'openldap'); }
  const m = meta(w, '/var/lib/ldap/data.mdb');
  if (m.owner !== 'openldap') {
    journal(w, d, 'slapd', `mdb_db_open: database "${sv.suffix}" cannot be opened: Permission denied (13). Restore from backup!`);
    journal(w, d, 'slapd', 'backend_startup_one (type=mdb, suffix="dc=lab,dc=example,dc=org"): bi_db_open failed! (13)');
    journal(w, d, 'slapd', 'slapd stopped.'); journal(w, d, 'systemd', 'slapd.service: Control process exited, code=exited, status=1/FAILURE');
    return 'x';
  }
  journal(w, d, 'slapd', 'slapd starting');
  d.laeuft = true; sv.laeuft = true;
  w.prozesse.push({ pid: d.pid, user: 'openldap', cmd: '/usr/sbin/slapd -h ldap:/// ldapi:/// -g openldap -u openldap -F /etc/ldap/slapd.d', ppid: 1, ni: 0, tty: '?', stat: 'Ssl', start: '08:30', cpu: 0, mem: 0.3, vsz: 1100000, rss: 9000 });
  return null;
}
function slapdAnhalten(w: Welt) { const s = st(w); s.slapd.d.laeuft = false; if (s.slapd.s) s.slapd.s.laeuft = false; w.prozesse = w.prozesse.filter((p) => !p.cmd.startsWith('/usr/sbin/slapd')); }
function bossWelt(w: Welt) {
  const s = st(w);
  // DHCP: Max hat die Leases verkürzt und dabei ein Semikolon verloren, Halle 2 fehlt
  w.fs['/etc/dhcp/dhcpd.conf'] = `# dhcpd.conf für das Labor (Max, Freitag)
option domain-name "lab.example.org";
option domain-name-servers 192.168.1.23;
default-lease-time 3600
max-lease-time 7200;
authoritative;

subnet 192.168.1.0 netmask 255.255.255.0 {
  range 192.168.1.100 192.168.1.149;
  option routers 192.168.1.1;
}

host laser {
  hardware ethernet 52:54:00:1a:2b:40;
  fixed-address 192.168.1.140;
}
`;
  datei(w, '/etc/default/isc-dhcp-server', DEFAULT_DHCP.replace('INTERFACESv4=""', `INTERFACESv4="${IFACE}"`));
  dhcpAnhalten(w); s.dhcp.d.journal = [];
  // slapd: Rücksicherung mit slapadd als root
  if (s.slapd.s) {
    eintragAus(w, s.slapd.s, `dn: ou=people,${SUFFIX}\nobjectClass: organizationalUnit\nou: people\n\ndn: uid=tom,ou=people,${SUFFIX}\nobjectClass: inetOrgPerson\nobjectClass: posixAccount\nuid: tom\ncn: Tom Krause\nsn: Krause\nuidNumber: 5001\ngidNumber: 5000\nhomeDirectory: /home/tom\nloginShell: /bin/bash\nuserPassword: Lager2026\n`);
    slapdAnhalten(w); s.slapd.d.journal = [];
    for (const p of ['/var/lib/ldap/data.mdb', '/var/lib/ldap/lock.mdb']) { const m = meta(w, p); m.owner = 'root'; m.group = 'root'; }
  }
  // su nur für die Gruppe wartung, aber mit Tippfehler im Gruppennamen
  w.fs['/etc/pam.d/su'] = (text(w, '/etc/pam.d/su') ?? '').replace('# auth       required   pam_wheel.so\n', 'auth       required   pam_wheel.so group=wartug\n');
}

// =====================================================================================================
// PAM
// =====================================================================================================
type PamErg = 'success' | 'auth_err' | 'user_unknown' | 'perm_denied' | 'ignore' | 'acct_expired' | 'new_authtok_reqd' | 'authinfo_unavail' | 'maxtries';
const PAM_TEXT: Record<string, string> = { auth_err: 'Legitimierungsfehler', user_unknown: 'Benutzer ist dem zugrundeliegenden Authentifizierungsmodul unbekannt', perm_denied: 'Zugriff verweigert', acct_expired: 'Benutzerkonto ist abgelaufen', new_authtok_reqd: 'Legitimierungszeichen abgelaufen', authinfo_unavail: 'Authentifizierungsdienst kann Authentifizierungsinformationen nicht abrufen', maxtries: 'Maximale Anzahl an Versuchen für den Dienst erreicht' };
interface PamZeile { typ: string; ctl: string; modul: string; args: string[]; datei: string; nr: number }
function pamZeilen(w: Welt, dienst: string, typ: string, tiefe = 0): PamZeile[] {
  const p = hat(w, `/etc/pam.d/${dienst}`) ? `/etc/pam.d/${dienst}` : '/etc/pam.d/other';
  const out: PamZeile[] = []; if (tiefe > 8) return out;
  (text(w, p) ?? '').split('\n').forEach((roh, i) => {
    const z = roh.replace(/#.*$/, '').trim(); if (!z) return;
    const inc = z.match(/^@include\s+(\S+)/); if (inc) { out.push(...pamZeilen(w, inc[1], typ, tiefe + 1)); return; }
    const m = z.match(/^-?(\w+)\s+(\[[^\]]*\]|\S+)\s+(\S+)\s*(.*)$/); if (!m || m[1].toLowerCase() !== typ) return;
    if (m[2] === 'include' || m[2] === 'substack') { out.push(...pamZeilen(w, m[3], typ, tiefe + 1)); return; }
    out.push({ typ, ctl: m[2], modul: m[3].replace(/^.*\//, ''), args: m[4].split(/\s+/).filter(Boolean), datei: p, nr: i + 1 });
  });
  return out;
}
interface PamAnfrage { user: string; pw: string | null; wer: string; tty?: string }
function ldapBenutzer(w: Welt, n: string): Eintrag | null {
  const s = st(w); const d = s.sssd.domaene; if (!d || !s.sssd.d.laeuft) return null;
  const sv = serverFuer(w, d.uri); if (!sv?.laeuft) return null;
  return sv.eintraege.find((e) => unter(e.dn, d.basis) && (e.a.objectclass ?? []).some((c) => c.toLowerCase() === 'posixaccount') && (e.a.uid ?? []).includes(n)) ?? null;
}
function modul(w: Welt, z: PamZeile, typ: string, q: PamAnfrage, melden: string[]): PamErg {
  const arg = (k: string) => z.args.find((x) => x.startsWith(k + '='))?.slice(k.length + 1);
  const pfad = `/lib/x86_64-linux-gnu/security/${z.modul}`;
  if (!hat(w, pfad) && !hat(w, `/usr/lib64/security/${z.modul}`)) { melden.push(`PAM unable to dlopen(${z.modul}): ${pfad}: cannot open shared object file: No such file or directory`); return 'perm_denied'; }
  const name = z.modul.replace(/\.so$/, '');
  const u = passwd(w).find((x) => x[0] === q.user);
  switch (name) {
    case 'pam_permit': return 'success';
    case 'pam_deny': return typ === 'auth' ? 'auth_err' : 'perm_denied';
    case 'pam_rootok': return q.wer === 'root' ? 'success' : 'auth_err';
    case 'pam_unix': {
      if (!u) return typ === 'account' && st(w).sssd.d.laeuft && nssLdap(w, 'passwd').some((y) => y.split(':')[0] === q.user) ? 'success' : 'user_unknown';
      const sh = shadow(w).find((x) => x[0] === q.user);
      if (typ === 'account') { const exp = Number(sh?.[7] || 0); if (exp && exp <= Math.floor(w.uhr / 86400000)) return 'acct_expired'; return 'success'; }
      if (typ !== 'auth') return 'success';
      if (!sh || sh[1].startsWith('!') || sh[1] === '*') return 'auth_err';
      if (sh[1] === '' && z.args.includes('nullok')) return 'success';
      return q.pw !== null && st(w).pw[q.user] === q.pw && (sh[1] === pwHash(q.user, q.pw) || sh[1] === st(w).ur?.[q.user]) ? 'success' : 'auth_err';
    }
    case 'pam_sss': case 'pam_ldap': {
      const e = ldapBenutzer(w, q.user); if (!e) return st(w).sssd.d.laeuft ? 'user_unknown' : 'authinfo_unavail';
      if (typ !== 'auth') return 'success';
      const d = st(w).sssd.domaene!;
      if (!d.tls) { melden.push(''); journal(w, st(w).sssd.d, 'sssd_be', `[sdap_auth_send] (0x0040): [RID#3] Insecure connection, please enable TLS for authentication or set ldap_auth_disable_tls_never_use_in_production`); return 'authinfo_unavail'; }
      return (e.a.userpassword ?? []).includes(q.pw ?? '\u0000') ? 'success' : 'auth_err';
    }
    case 'pam_wheel': {
      const g = arg('group') ?? 'wheel'; const drin = gruppenVon(w, q.wer).includes(g) || (g === 'wheel' && false);
      const deny = z.args.includes('deny');
      if (q.wer === 'root' && !z.args.includes('root_only')) return 'ignore';
      if (!gruppen(w).some((x) => x[0] === g)) return deny ? 'ignore' : 'perm_denied';
      if (deny) return drin ? 'perm_denied' : 'ignore';
      return drin ? (z.args.includes('trust') ? 'success' : 'ignore') : 'perm_denied';
    }
    case 'pam_listfile': {
      const item = arg('item'); const sense = arg('sense'); const f = arg('file'); const onerr = arg('onerr') ?? 'fail';
      const inhalt = f ? text(w, f) : null; if (inhalt === null) return onerr === 'succeed' ? 'success' : 'auth_err';
      const liste = inhalt.split('\n').map((x) => x.trim()).filter(Boolean);
      let wert: string[] = [];
      if (item === 'user') wert = [q.user]; else if (item === 'group') wert = gruppenVon(w, q.user); else if (item === 'shell') wert = [u?.[6] ?? '']; else if (item === 'tty') wert = [q.tty ?? 'pts/0']; else if (item === 'rhost') wert = ['localhost']; else return onerr === 'succeed' ? 'success' : 'auth_err';
      const treffer = wert.some((x) => liste.includes(x));
      return sense === 'allow' ? (treffer ? 'success' : 'auth_err') : (treffer ? 'auth_err' : 'success');
    }
    case 'pam_nologin': { const t = text(w, '/etc/nologin') ?? text(w, '/run/nologin'); if (t !== null && q.user !== 'root') { melden.push(t.trimEnd()); return typ === 'auth' ? 'auth_err' : 'perm_denied'; } return 'ignore'; }
    case 'pam_succeed_if': {
      const ausdr = z.args.filter((x) => !['quiet', 'quiet_success', 'quiet_fail', 'debug', 'use_uid'].includes(x));
      let i = 0; let alle = true;
      while (i < ausdr.length) {
        const [feld, op, wert] = [ausdr[i], ausdr[i + 1], ausdr[i + 2]]; i += 3; if (ausdr[i] === 'and') i++;
        const uid = Number(u?.[2] ?? -1);
        let r = false;
        if (feld === 'uid') { const n = Number(wert); r = op === '>=' ? uid >= n : op === '<=' ? uid <= n : op === '<' ? uid < n : op === '>' ? uid > n : op === 'eq' || op === '=' ? uid === n : op === 'ne' || op === '!=' ? uid !== n : false; }
        else if (feld === 'user') r = op === 'ingroup' ? gruppenVon(w, q.user).includes(wert) : op === 'notingroup' ? !gruppenVon(w, q.user).includes(wert) : op === 'in' ? wert.split(':').includes(q.user) : op === 'notin' ? !wert.split(':').includes(q.user) : op === '=' ? q.user === wert : op === '!=' ? q.user !== wert : false;
        else if (feld === 'shell') r = op === '=' ? u?.[6] === wert : u?.[6] !== wert;
        if (!r) alle = false;
      }
      return alle ? 'success' : 'auth_err';
    }
    default: return typ === 'auth' && ['pam_faildelay', 'pam_group', 'pam_env'].includes(name) ? 'ignore' : 'success';
  }
}
const STEUER: Record<string, Record<string, string>> = {
  required: { success: 'ok', new_authtok_reqd: 'ok', ignore: 'ignore', default: 'bad' },
  requisite: { success: 'ok', new_authtok_reqd: 'ok', ignore: 'ignore', default: 'die' },
  sufficient: { success: 'done', new_authtok_reqd: 'done', default: 'ignore' },
  optional: { success: 'ok', new_authtok_reqd: 'ok', default: 'ignore' },
};
/** Wertet einen PAM-Stapel aus wie libpam (ohne substack-Feinheiten). */
export function pamStapel(w: Welt, dienst: string, typ: string, q: PamAnfrage, melden: string[]): PamErg {
  const zeilen = pamZeilen(w, dienst, typ);
  let status: PamErg | null = null; let fehlerSchon = false;
  for (let i = 0; i < zeilen.length; i++) {
    const z = zeilen[i]; const r = modul(w, z, typ, q, melden);
    let tab = STEUER[z.ctl];
    if (!tab) { tab = {}; for (const p of z.ctl.replace(/^\[|\]$/g, '').split(/\s+/).filter(Boolean)) { const [k, v] = p.split('='); tab[k] = v; } }
    const akt = tab[r] ?? tab.default ?? 'ignore';
    if (akt === 'ignore') continue;
    if (akt === 'ok') { if (!fehlerSchon) status = r === 'ignore' ? status : 'success'; continue; }
    if (akt === 'done') { if (!fehlerSchon) { status = 'success'; break; } continue; }
    if (akt === 'bad') { if (!fehlerSchon) { status = r; fehlerSchon = true; } continue; }
    if (akt === 'die') { if (!fehlerSchon) status = r; fehlerSchon = true; break; }
    if (akt === 'reset') { status = null; fehlerSchon = false; continue; }
    if (/^\d+$/.test(akt)) { if (!fehlerSchon) status = 'success'; i += Number(akt); continue; }
  }
  if (status === null) return typ === 'auth' ? 'auth_err' : 'perm_denied';
  return status;
}
/** Grenzen aus limits.conf, die pam_limits für einen Benutzer setzt (null, wenn pam_limits im Dienst fehlt). */
function pamLimit(w: Welt, dienst: string, user: string, item: string): { soft: string; hard: string } | null {
  if (!pamZeilen(w, dienst, 'session').some((z) => z.modul === 'pam_limits.so')) return null;
  const dateien = ['/etc/security/limits.conf', ...Object.keys(w.fs).filter((p) => p.startsWith('/etc/security/limits.d/') && p.endsWith('.conf')).sort()];
  const g = gruppenVon(w, user); const r = { soft: '', hard: '' }; const rang = { soft: -1, hard: -1 };
  for (const p of dateien) for (const roh of (text(w, p) ?? '').split('\n')) {
    const z = roh.replace(/#.*$/, '').trim().split(/\s+/); if (z.length < 4 || z[2] !== item) continue;
    const dom = z[0]; const stufe = dom === user ? 3 : dom.startsWith('@') && g.includes(dom.slice(1)) ? 2 : dom === '*' ? 1 : 0; if (!stufe) continue;
    for (const art of z[1] === '-' ? ['soft', 'hard'] as const : z[1] === 'soft' || z[1] === 'hard' ? [z[1]] as const : []) if (stufe >= rang[art]) { rang[art] = stufe; r[art] = z[3]; }
  }
  const std: Record<string, [string, string]> = { nofile: ['1024', '1048576'], nproc: ['31438', '31438'], core: ['0', 'unlimited'], maxlogins: ['', ''] };
  return { soft: r.soft || std[item]?.[0] || 'unlimited', hard: r.hard || std[item]?.[1] || 'unlimited' };
}
// Passwortqualität (pam_pwquality bzw. pam_cracklib aus dem password-Stapel)
function pwQualitaet(w: Welt, dienst: string, user: string, alt: string | null, neu: string, root: boolean): string | null {
  const z = pamZeilen(w, dienst, 'password').find((x) => /^pam_(pwquality|cracklib)\.so$/.test(x.modul)); if (!z) return null;
  const conf = Object.fromEntries((text(w, '/etc/security/pwquality.conf') ?? '').split('\n').map((x) => x.replace(/#.*$/, '').trim()).filter((x) => x.includes('=')).map((x) => x.split('=').map((y) => y.trim())));
  const arg = (k: string) => z.args.find((x) => x.startsWith(k + '='))?.slice(k.length + 1) ?? conf[k];
  if (root && !z.args.includes('enforce_for_root')) return null;
  const minlen = Number(arg('minlen') ?? (z.modul === 'pam_cracklib.so' ? 9 : 8));
  const credit = (k: string, re: RegExp) => { const v = Number(arg(k) ?? 0); const n = (neu.match(re) ?? []).length; return v < 0 && n < -v ? `fewer:${k}:${-v}` : v > 0 ? Math.min(n, v) : 0; };
  const teile = [credit('dcredit', /\d/g), credit('ucredit', /[A-Z]/g), credit('lcredit', /[a-z]/g), credit('ocredit', /[^\w]/g)];
  const fehlt = teile.find((x) => typeof x === 'string') as string | undefined;
  if (alt !== null && neu === alt) return 'Das Passwort ist identisch mit dem alten Passwort';
  if (neu.length > 1 && neu === [...neu].reverse().join('')) return 'Das Passwort ist ein Palindrom';
  const bonus = teile.filter((x) => typeof x === 'number').reduce((a, b) => (a as number) + (b as number), 0) as number;
  if (neu.length + bonus < minlen) return `Das Passwort ist kürzer als ${minlen - bonus > neu.length ? Math.max(minlen - bonus, 6) : minlen} Zeichen`;
  if (fehlt) { const [, k, n] = fehlt.split(':'); return { dcredit: `Das Passwort enthält weniger als ${n} Ziffern`, ucredit: `Das Passwort enthält weniger als ${n} Großbuchstaben`, lcredit: `Das Passwort enthält weniger als ${n} Kleinbuchstaben`, ocredit: `Das Passwort enthält weniger als ${n} nicht-alphanumerische Zeichen` }[k]!; }
  if (/^(passwort|password|geheim|123456|qwertz|werkstatt)/i.test(neu)) return 'Das Passwort besteht den Wörterbuchtest nicht';
  if (neu.toLowerCase().includes(user.toLowerCase())) return 'Das Passwort enthält den Benutzernamen in irgendeiner Form';
  return null;
}
function passwortSetzen(w: Welt, n: string, pw: string) {
  st(w).pw[n] = pw;
  w.fs['/etc/shadow'] = shadow(w).map((x) => (x[0] === n ? (() => { const y = [...x]; while (y.length < 9) y.push(''); y[1] = pwHash(n, pw); y[2] = String(Math.floor(w.uhr / 86400000)); return y.join(':'); })() : x.join(':'))).join('\n') + '\n';
}

// =====================================================================================================
// LDAP-Werkzeuge
// =====================================================================================================
function serverFuer(w: Welt, uri: string): LdapServer | null {
  const s = st(w); const h = uri.replace(/^ldaps?:\/\//, '').replace(/^ldapi:\/\/\/?/, 'localhost').replace(/[:/].*$/, '').toLowerCase();
  if (['srv1', 'srv1.lab.example.org', SRV1].includes(h)) return s.srv1;
  if (['localhost', '127.0.0.1', 'werkstatt', 'werkstatt.lab.example.org', WERKSTATT, ''].includes(h)) return s.slapd.s && s.slapd.d.laeuft ? s.slapd.s : null;
  return null;
}
interface LOpts { x: boolean; H: string | null; b: string | null; D: string | null; w: string | null; W: boolean; LLL: number; s: string; f: string | null; Y: string | null; ZZ: boolean; c: boolean; rest: string[]; a: boolean; S: boolean; snew: string | null; r: boolean; n: boolean; Q?: boolean }
function lopts(a: string[]): LOpts {
  const o: LOpts = { x: false, H: null, b: null, D: null, w: null, W: false, LLL: 0, s: 'sub', f: null, Y: null, ZZ: false, c: false, rest: [], a: false, S: false, snew: null, r: false, n: false };
  for (let i = 0; i < a.length; i++) {
    const x = a[i];
    if (x === '-x') o.x = true; else if (x === '-H') o.H = a[++i]; else if (x === '-h') o.H = 'ldap://' + a[++i]; else if (x === '-b') o.b = a[++i]; else if (x === '-D') o.D = a[++i];
    else if (x === '-w') o.w = a[++i]; else if (x === '-W') o.W = true; else if (/^-L+$/.test(x)) o.LLL = x.length - 1; else if (x === '-s') o.s = a[++i]; else if (x === '-f') o.f = a[++i];
    else if (x === '-Y') o.Y = a[++i]; else if (x === '-ZZ' || x === '-Z') o.ZZ = true; else if (x === '-c') o.c = true; else if (x === '-a') o.a = true; else if (x === '-S') o.S = true; else if (x === '-s' ) o.snew = a[++i];
    else if (x === '-r') o.r = true; else if (x === '-n') o.n = true; else if (x === '-Q') o.Q = true; else if (x === '-v' || x === '-N') continue; else if (x === '-o') i++;
    else if (/^-[xLWZcanr]+$/.test(x)) { for (const c of x.slice(1)) { if (c === 'x') o.x = true; if (c === 'L') o.LLL++; if (c === 'W') o.W = true; if (c === 'Z') o.ZZ = true; if (c === 'c') o.c = true; if (c === 'a') o.a = true; if (c === 'n') o.n = true; if (c === 'r') o.r = true; } }
    else o.rest.push(x);
  }
  return o;
}
function ldapConf(w: Welt): Record<string, string> { const t = text(w, rh(w) ? '/etc/openldap/ldap.conf' : '/etc/ldap/ldap.conf') ?? ''; return Object.fromEntries(t.split('\n').map((z) => z.replace(/#.*$/, '').trim()).filter(Boolean).map((z) => { const m = z.match(/^(\S+)\s+(.*)$/); return m ? [m[1].toUpperCase(), m[2].trim()] : [z, '']; })); }
type Sitzung = { sv: LdapServer; wer: string | null; extern: boolean; uri: string };
/** Verbindet und meldet an. Rückgabe Sitzung oder Fehlerausgabe. */
function verbinden(w: Welt, o: LOpts, prog: string, pw: string | null, root: boolean): Sitzung | Ergebnis {
  const conf = ldapConf(w);
  const uri = o.H ?? conf.URI?.split(/\s+/)[0] ?? 'ldap://localhost';
  if (o.Y === 'EXTERNAL') {
    if (!uri.startsWith('ldapi')) return fehler(`SASL/EXTERNAL authentication started\nldap_sasl_interactive_bind: Unknown authentication method (-6)\n\tadditional info: SASL(-4): no mechanism available: `, 6);
    const s = st(w); if (!s.slapd.s || !s.slapd.d.laeuft) return fehler(`ldap_sasl_interactive_bind: Can't contact LDAP server (-1)`, 255);
    const kopf = `SASL/EXTERNAL authentication started\nSASL username: gidNumber=${root ? 0 : 1000}+uidNumber=${root ? 0 : 1000},cn=peercred,cn=external,cn=auth\nSASL SSF: 0`;
    return { sv: s.slapd.s, wer: root ? 'gidNumber=0+uidNumber=0,cn=peercred,cn=external,cn=auth' : `gidNumber=1000+uidNumber=1000,cn=peercred,cn=external,cn=auth`, extern: true, uri: o.Q ? '' : kopf };
  }
  if (!o.x) return fehler(`SASL/SCRAM-SHA-512 authentication started\nldap_sasl_interactive_bind: Invalid credentials (49)\n\tadditional info: SASL(-13): user not found: no secret in database`.replace(/.*\n/, '').replace(/^/, 'ldap_sasl_interactive_bind: Unknown authentication method (-6)\n\tadditional info: SASL(-4): no mechanism available: No worthy mechs found').split('\n').slice(0, 2).join('\n'), 6);
  const sv = serverFuer(w, uri);
  if (!sv || !sv.laeuft) return fehler(`ldap_${o.D || pw ? 'bind' : prog === 'ldapsearch' ? 'sasl_bind' : 'bind'}: Can't contact LDAP server (-1)`.replace('sasl_bind', 'sasl_bind(SIMPLE)'), 255);
  const caOk = () => /^(never|allow)$/i.test(conf.TLS_REQCERT ?? '') || (text(w, conf.TLS_CACERT ?? '/etc/ssl/certs/ca-certificates.crt') ?? '').includes('Werkstatt Labor CA');
  if (uri.startsWith('ldaps://') && !caOk()) return fehler(`ldap_sasl_bind(SIMPLE): Can't contact LDAP server (-1)\n\tadditional info: error:0A000086:SSL routines::certificate verify failed (self-signed certificate in certificate chain)`, 255);
  if (o.ZZ) {
    if (!sv.tls) return fehler('ldap_start_tls: Protocol error (2)\n\tadditional info: unsupported extended operation', 2);
    if (!caOk()) return fehler('ldap_start_tls: Connect error (-11)\n\tadditional info: error:0A000086:SSL routines::certificate verify failed (self-signed certificate in certificate chain)', 255);
  }
  if (o.D) {
    const p = pw ?? '';
    if (normDn(o.D) === normDn(sv.rootdn)) { if (p !== sv.rootpw) return fehler('ldap_bind: Invalid credentials (49)', 49); }
    else { const e = sv.eintraege.find((x) => normDn(x.dn) === normDn(o.D!)); if (!e || !(e.a.userpassword ?? []).some((v) => v === p || v === `{SSHA}${slappw(p)}`)) return fehler('ldap_bind: Invalid credentials (49)', 49); }
    logLdap(w, sv, `BIND dn="${o.D}" method=128`);
  }
  return { sv, wer: o.D, extern: false, uri };
}
function logLdap(w: Welt, sv: LdapServer, t: string) {
  if (sv.name !== 'werkstatt') return; const s = st(w); if (!/stats|256|any|-1/i.test(sv.loglevel)) return;
  sv.conn++; journal(w, s.slapd.d, 'slapd', `conn=${sv.conn} op=0 ${t}`);
}
const slappw = (p: string) => { let h = 5381; for (const c of p) h = (h * 33 + c.charCodeAt(0)) >>> 0; let roh = ''; let x = h; for (let i = 0; i < 24; i++) { x = (x * 1103515245 + 12345) >>> 0; roh += String.fromCharCode(x >>> 24); } return btoa(roh); };
// Auszüge aus den Schemata von OpenLDAP (je ein Attributtyp und eine Objektklasse, gekürzt)
const SCHEMA_PROBE: Record<string, Attrs> = {
  core: { olcattributetypes: ["{0}( 2.5.4.3 NAME ( 'cn' 'commonName' ) DESC 'RFC4519: common name(s) for which the entity is known by' SUP name )"], olcobjectclasses: ["{0}( 2.5.6.6 NAME 'person' DESC 'RFC2256: a person' SUP top STRUCTURAL MUST ( sn $ cn ) MAY ( userPassword $ telephoneNumber $ seeAlso $ description ) )"] },
  cosine: { olcattributetypes: ["{0}( 0.9.2342.19200300.100.1.3 NAME ( 'mail' 'rfc822Mailbox' ) DESC 'RFC1274: RFC822 Mailbox' EQUALITY caseIgnoreIA5Match SUBSTR caseIgnoreIA5SubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.26{256} )"] },
  nis: { olcattributetypes: ["{0}( 1.3.6.1.1.1.1.0 NAME 'uidNumber' DESC 'RFC2307: An integer uniquely identifying a user in an administrative domain' EQUALITY integerMatch ORDERING integerOrderingMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.27 SINGLE-VALUE )"], olcobjectclasses: ["{0}( 1.3.6.1.1.1.2.0 NAME 'posixAccount' DESC 'Abstraction of an account with POSIX attributes' SUP top AUXILIARY MUST ( cn $ uid $ uidNumber $ gidNumber $ homeDirectory ) MAY ( userPassword $ loginShell $ gecos $ description ) )"] },
  inetorgperson: { olcobjectclasses: ["{0}( 2.16.840.1.113730.3.2.2 NAME 'inetOrgPerson' DESC 'RFC2798: Internet Organizational Person' SUP organizationalPerson STRUCTURAL MAY ( audio $ businessCategory $ carLicense $ departmentNumber $ displayName $ employeeNumber $ employeeType $ givenName $ homePhone $ homePostalAddress $ initials $ jpegPhoto $ labeledURI $ mail $ manager $ mobile $ o $ pager $ photo $ roomNumber $ secretary $ uid $ userCertificate $ x500uniqueIdentifier $ preferredLanguage $ userSMIMECertificate $ userPKCS12 ) )"] },
};
function cnConfig(w: Welt, sv: LdapServer): Eintrag[] {
  const e = (dn: string, a: Attrs): Eintrag => ({ dn, a, op: {} });
  return [
    e('cn=config', { objectclass: ['olcGlobal'], cn: ['config'], olcargsfile: ['/var/run/slapd/slapd.args'], olcloglevel: [sv.loglevel], olcpidfile: ['/var/run/slapd/slapd.pid'], olctoolthreads: ['1'] }),
    e('cn=module{0},cn=config', { objectclass: ['olcModuleList'], cn: ['module{0}'], olcmodulepath: ['/usr/lib/ldap'], olcmoduleload: ['{0}back_mdb'] }),
    e('cn=schema,cn=config', { objectclass: ['olcSchemaConfig'], cn: ['schema'] }),
    ...['core', 'cosine', 'nis', 'inetorgperson'].map((n, i) => e(`cn={${i}}${n},cn=schema,cn=config`, { objectclass: ['olcSchemaConfig'], cn: [`{${i}}${n}`], ...SCHEMA_PROBE[n] })),
    e('olcDatabase={-1}frontend,cn=config', { objectclass: ['olcDatabaseConfig', 'olcFrontendConfig'], olcdatabase: ['{-1}frontend'], olcaccess: ['{0}to * by dn.exact=gidNumber=0+uidNumber=0,cn=peercred,cn=external,cn=auth manage by * break', '{1}to dn.exact="" by * read', '{2}to dn.base="cn=Subschema" by * read'], olcsizelimit: ['500'] }),
    e('olcDatabase={0}config,cn=config', { objectclass: ['olcDatabaseConfig'], olcdatabase: ['{0}config'], olcaccess: ['{0}to * by dn.exact=gidNumber=0+uidNumber=0,cn=peercred,cn=external,cn=auth manage by * break'], olcrootdn: ['cn=admin,cn=config'] }),
    e('olcDatabase={1}mdb,cn=config', { objectclass: ['olcDatabaseConfig', 'olcMdbConfig'], olcdatabase: ['{1}mdb'], olcdbdirectory: ['/var/lib/ldap'], olcsuffix: [sv.suffix], olcaccess: [...sv.acl], olclastmod: ['TRUE'], olcrootdn: [sv.rootdn], olcrootpw: [`{SSHA}${slappw(sv.rootpw)}`], olcdbcheckpoint: ['512 30'], olcdbindex: [...sv.index], olcdbmaxsize: ['1073741824'] }),
  ];
}
function cnConfigName(a: string) { const m: Record<string, string> = { olcloglevel: 'olcLogLevel', olcaccess: 'olcAccess', olcdbindex: 'olcDbIndex', olcsuffix: 'olcSuffix', olcrootdn: 'olcRootDN', olcrootpw: 'olcRootPW', olcdatabase: 'olcDatabase', olcdbdirectory: 'olcDbDirectory', olcmodulepath: 'olcModulePath', olcmoduleload: 'olcModuleLoad', olcargsfile: 'olcArgsFile', olcpidfile: 'olcPidFile', olctoolthreads: 'olcToolThreads', olclastmod: 'olcLastMod', olcdbcheckpoint: 'olcDbCheckpoint', olcdbmaxsize: 'olcDbMaxSize', olcsizelimit: 'olcSizeLimit', olcattributetypes: 'olcAttributeTypes', olcobjectclasses: 'olcObjectClasses' }; return m[a] ?? attrName(a); }
function suchen(w: Welt, ses: Sitzung, basis: string, scope: string, filter: Filter, attrs: string[]): { e: Eintrag[]; code: number; matched?: string } {
  const istConfig = unter(basis, 'cn=config');
  if (istConfig) {
    if (!ses.extern || !ses.wer?.startsWith('gidNumber=0+')) return { e: [], code: 32 };
    const alle = cnConfig(w, ses.sv); const b = alle.find((x) => normDn(x.dn) === normDn(basis)); if (!b) return { e: [], code: 32, matched: 'cn=config' };
    return { e: alle.filter((x) => (scope === 'base' ? x === b : scope === 'one' ? normDn(elternDn(x.dn)) === normDn(basis) : unter(x.dn, basis))).filter((x) => passt(x, filter)), code: 0 };
  }
  const sv = ses.sv;
  if (normDn(basis) === '' && scope === 'base') return { e: [{ dn: '', a: { objectclass: ['top', 'OpenLDAProotDSE'], namingcontexts: [sv.suffix], supportedldapversion: ['3'] }, op: {} }].filter((x) => passt(x, filter)), code: 0 };
  if (!unter(basis, sv.suffix) && normDn(basis) !== '') return { e: [], code: 32 };
  const b = sv.eintraege.find((x) => normDn(x.dn) === normDn(basis));
  if (!b) { let m = basis; while (m && !sv.eintraege.some((x) => normDn(x.dn) === normDn(m))) m = elternDn(m); return { e: [], code: 32, matched: m || undefined }; }
  const kand = sv.eintraege.filter((x) => (scope === 'base' ? x === b : scope === 'one' ? normDn(elternDn(x.dn)) === normDn(basis) : unter(x.dn, basis)));
  const wer = ses.wer;
  const sichtbar = kand.filter((x) => darf(sv, x, 'entry', wer, 'read') || aclRecht(sv, x, 'objectclass', wer) !== 'none').filter((x) => {
    // Filter nur auf Attributen auswerten, die durchsuchbar sind
    const kopie: Eintrag = { dn: x.dn, a: Object.fromEntries(Object.entries(x.a).filter(([n]) => darf(sv, x, n, wer, 'search'))), op: x.op };
    return passt(kopie, filter);
  }).map((x) => ({ dn: x.dn, a: Object.fromEntries(Object.entries(x.a).filter(([n]) => darf(sv, x, n, wer, 'read'))), op: x.op }));
  void attrs;
  logLdap(w, sv, `SRCH base="${basis}" scope=${scope === 'base' ? 0 : scope === 'one' ? 1 : 2} deref=0 filter="${filterText(filter)}"`);
  return { e: sichtbar, code: 0 };
}
function filterText(f: Filter): string { switch (f.t) { case 'and': return `(&${f.f.map(filterText).join('')})`; case 'or': return `(|${f.f.map(filterText).join('')})`; case 'not': return `(!${filterText(f.f)})`; case 'pres': return `(${f.a}=*)`; case 'ge': return `(${f.a}>=${f.v})`; case 'le': return `(${f.a}<=${f.v})`; default: return `(${f.a}=${f.v})`; } }
const ERR: Record<number, string> = { 0: 'Success', 8: 'Strong(er) authentication required', 16: 'No such attribute', 17: 'Undefined attribute type', 20: 'Type or value exists', 21: 'Invalid syntax', 32: 'No such object', 34: 'Invalid DN syntax', 49: 'Invalid credentials', 50: 'Insufficient access', 53: 'Server is unwilling to perform', 64: 'Naming violation', 65: 'Object class violation', 66: 'Operation not allowed on non-leaf', 68: 'Already exists' };
function aendernBlock(w: Welt, ses: Sitzung, b: LdifBlock): { code: number; info?: string; matched?: string } {
  const sv = ses.sv; const wer = ses.wer;
  if (unter(b.dn, 'cn=config')) {
    if (!ses.extern || !wer?.startsWith('gidNumber=0+')) return { code: 50 };
    if (b.art !== 'modify') return { code: 53, info: 'operation not supported within namingContext' };
    for (const m of b.mods) {
      const a = m.a.toLowerCase();
      if (normDn(b.dn) === 'cn=config' && a === 'olcloglevel') { if (m.op === 'delete') sv.loglevel = 'none'; else { const v = m.v.join(' '); if (!/^(none|any|stats|stats2|acl|trace|packets|args|conns|ber|filter|config|sync|shell|parse|-?\d+)( |$)/i.test(v)) return { code: 21, info: `olcLogLevel: value #0: <olcLogLevel> handler exited with 1!` }; sv.loglevel = v; } continue; }
      if (/olcdatabase=\{1\}mdb/i.test(b.dn)) {
        if (a === 'olcaccess') {
          const pruef = m.v.find((v) => !/^(\{\d+\})?\s*to\s+\S.*\s+by\s+\S+/i.test(v)); if (pruef) return { code: 80, info: `<olcAccess> handler exited with 1` };
          if (m.op === 'replace') sv.acl = m.v.map((v, i) => `{${i}}${v.replace(/^\{\d+\}/, '')}`);
          else if (m.op === 'add') { for (const v of m.v) { const pos = v.match(/^\{(\d+)\}/); const rein = v.replace(/^\{\d+\}/, ''); if (pos) sv.acl.splice(Number(pos[1]), 0, rein); else sv.acl.push(rein); } sv.acl = sv.acl.map((v, i) => `{${i}}${v.replace(/^\{\d+\}/, '')}`); }
          else if (m.op === 'delete') { if (!m.v.length) sv.acl = []; else for (const v of m.v) { const pos = v.match(/^\{(\d+)\}$/); if (pos) sv.acl.splice(Number(pos[1]), 1); } sv.acl = sv.acl.map((v, i) => `{${i}}${v.replace(/^\{\d+\}/, '')}`); }
          continue;
        }
        if (a === 'olcdbindex') { if (m.op === 'replace') sv.index = [...m.v]; else if (m.op === 'add') sv.index.push(...m.v); else sv.index = m.v.length ? sv.index.filter((x) => !m.v.includes(x)) : []; continue; }
        if (a === 'olcrootpw') { const v = m.v[0] ?? ''; sv.rootpw = v.startsWith('{SSHA}') ? (Object.entries(st(w).pw).find(([, p]) => `{SSHA}${slappw(p)}` === v)?.[1] ?? hashUmkehr(w, v) ?? v) : v; continue; }
        if (a === 'olcsuffix' || a === 'olcrootdn') { if (a === 'olcrootdn') sv.rootdn = m.v[0]; continue; }
      }
      return { code: 53, info: 'unwilling to perform' };
    }
    return { code: 0 };
  }
  if (!unter(b.dn, sv.suffix)) return { code: 32 };
  const vorhanden = sv.eintraege.find((x) => normDn(x.dn) === normDn(b.dn));
  if (b.art === 'add') {
    if (!wer) return { code: 8, info: 'modifications require authentication' };
    if (vorhanden) return { code: 68 };
    const eltern = sv.eintraege.find((x) => normDn(x.dn) === normDn(elternDn(b.dn)));
    if (!eltern) { let m = elternDn(b.dn); while (m && !sv.eintraege.some((x) => normDn(x.dn) === normDn(m))) m = elternDn(m); return { code: 32, matched: m }; }
    if (!darf(sv, eltern, 'children', wer, 'write') && !darf(sv, eltern, 'entry', wer, 'write')) return { code: 50, info: `no write access to parent` };
    const e = neuEintrag(b.dn, b.attrs); const f = schemaPruefen(e); if (f) return { code: f[0], info: f[2] };
    opAttrs(w, sv, e, wer); sv.eintraege.push(e); logLdap(w, sv, `ADD dn="${b.dn}"`); return { code: 0 };
  }
  if (!vorhanden) { let m = elternDn(b.dn); while (m && !sv.eintraege.some((x) => normDn(x.dn) === normDn(m))) m = elternDn(m); return { code: 32, matched: m }; }
  if (b.art === 'delete') {
    if (!wer) return { code: 8, info: 'modifications require authentication' };
    if (!darf(sv, vorhanden, 'entry', wer, 'write')) return { code: 50, info: 'no write access to entry' };
    if (sv.eintraege.some((x) => normDn(elternDn(x.dn)) === normDn(b.dn))) return { code: 66, info: 'subordinate objects must be deleted first' };
    sv.eintraege = sv.eintraege.filter((x) => x !== vorhanden); logLdap(w, sv, `DEL dn="${b.dn}"`); return { code: 0 };
  }
  if (b.art === 'modify') {
    if (!wer) return { code: 8, info: 'modifications require authentication' };
    const kopie: Eintrag = { dn: vorhanden.dn, a: JSON.parse(JSON.stringify(vorhanden.a)), op: vorhanden.op };
    for (const m of b.mods) {
      const a = m.a.toLowerCase();
      if (!darf(sv, vorhanden, a, wer, 'write')) return { code: 50, info: `no write access to parent`.replace('parent', `"${attrName(a)}"`).replace(/^no write access to "(.*)"$/, 'no write access to entry') };
      if (m.op === 'replace') { if (m.v.length) kopie.a[a] = [...m.v]; else delete kopie.a[a]; }
      else if (m.op === 'add') { const alt = kopie.a[a] ?? []; const doppelt = m.v.find((v) => alt.some((x) => x.toLowerCase() === v.toLowerCase())); if (doppelt) return { code: 20, info: `modify/add: ${attrName(a)}: value #0 already exists` }; kopie.a[a] = [...alt, ...m.v]; }
      else if (m.op === 'delete') { if (!kopie.a[a]) return { code: 16, info: `modify/delete: ${attrName(a)}: no such attribute` }; if (m.v.length) { kopie.a[a] = kopie.a[a].filter((x) => !m.v.includes(x)); if (!kopie.a[a].length) delete kopie.a[a]; } else delete kopie.a[a]; }
      else return { code: 2, info: `unknown modify operation` };
    }
    const f = schemaPruefen(kopie); if (f) return { code: f[0], info: f[2] };
    vorhanden.a = kopie.a; vorhanden.op.modifiersname = [wer]; vorhanden.op.modifytimestamp = [zeitstempel(w)];
    logLdap(w, sv, `MOD dn="${b.dn}"`); return { code: 0 };
  }
  return { code: 53, info: 'modrdn wird im Simulator nicht unterstützt' };
}
function hashUmkehr(w: Welt, v: string): string | null { const bek = st(w).hashes?.[v]; if (bek !== undefined) return bek; const kand = ['geheim', 'Verzeichnis2026', 'Ldap2026', 'Lager2026', 'Azubi2026', 'Start2026', 'Admin2026', ...Object.values(st(w).pw)]; return kand.find((p) => `{SSHA}${slappw(p)}` === v) ?? null; }
function ergebnisZeilen(prog: string, code: number, info?: string, matched?: string) { return [`${prog}: ${ERR[code] ?? 'Other (e.g., implementation specific) error'} (${code})`, ...(matched ? [`\tmatched DN: ${matched}`] : []), ...(info ? [`\tadditional info: ${info}`] : [])].join('\n'); }

// =====================================================================================================
// sssd
// =====================================================================================================
function sssdStarten(w: Welt): string | null {
  const s = st(w); const d = s.sssd.d; if (d.laeuft) return null; d.pid = w.naechstePid++;
  const p = '/etc/sssd/sssd.conf'; const t = text(w, p);
  const fail = (m: string) => { journal(w, d, 'sssd', m); journal(w, d, 'systemd', 'sssd.service: Main process exited, code=exited, status=4/NOPERMISSION'.replace('4/NOPERMISSION', m.includes('permissions') ? '4/NOPERMISSION' : '3/NOTIMPLEMENTED')); return 'x'; };
  if (t === null) return fail('SSSD couldn\'t load the configuration database [2]: No such file or directory.');
  const mm = meta(w, p); if (mm.owner !== 'root' || (mm.mode & 0o077)) return fail('File ownership and permissions check failed. Expected root:root and 0600.');
  const sek: Record<string, Record<string, string>> = {}; let akt = '';
  for (const roh of t.split('\n')) { const z = roh.replace(/[#;].*$/, '').trim(); if (!z) continue; const m = z.match(/^\[(.+)\]$/); if (m) { akt = m[1].trim(); sek[akt] = {}; continue; } const k = z.indexOf('='); if (k > 0 && akt) sek[akt][z.slice(0, k).trim().toLowerCase()] = z.slice(k + 1).trim(); }
  const dom = (sek.sssd?.domains ?? '').split(',').map((x) => x.trim()).filter(Boolean)[0];
  if (!dom) return fail('No domains configured, fatal error!');
  const ds = sek[`domain/${dom}`]; if (!ds) return fail(`Unable to load configuration for domain [${dom}]: [Domain not found]`);
  if ((ds.id_provider ?? '') !== 'ldap') return fail(`[confdb_get_domain_internal] (0x0010): Domain [${dom}] does not specify an ID provider, disabling!`);
  const uri = ds.ldap_uri ?? ''; const basis = ds.ldap_search_base ?? '';
  const tls = uri.startsWith('ldaps://') || /^(true|yes|1)$/i.test(ds.ldap_id_use_start_tls ?? '') || /^(true)$/i.test(ds.ldap_auth_disable_tls_never_use_in_production ?? '');
  const ca = ds.ldap_tls_cacert ?? null;
  s.sssd.domaene = { name: dom, uri, basis, tls: tls && (!!ca && (text(w, ca) ?? '').includes('Werkstatt Labor CA') || /^true$/i.test(ds.ldap_auth_disable_tls_never_use_in_production ?? '') || (text(w, '/etc/ssl/certs/ca-certificates.crt') ?? '').includes('Werkstatt Labor CA')), ca };
  journal(w, d, 'sssd', 'Starting up');
  const sv = serverFuer(w, uri); if (!sv?.laeuft) journal(w, d, 'sssd_be', `[sssd[be[${dom}]]] [sdap_sys_connect_done] (0x0020): sdap_async_connect_call request failed: [5]: Input/output error.`);
  if (sv && !sv.eintraege.some((e) => normDn(e.dn) === normDn(basis))) journal(w, d, 'sssd_be', `[sdap_get_generic_ext_done] (0x0040): Unexpected result from ldap: No such object(32), (null)`);
  d.laeuft = true;
  w.prozesse.push({ pid: d.pid, user: 'root', cmd: '/usr/sbin/sssd -i --logger=files', ppid: 1, ni: 0, tty: '?', stat: 'Ss', start: '08:30', cpu: 0, mem: 0.2, vsz: 90000, rss: 12000 });
  return null;
}
function nssLdap(w: Welt, art: 'passwd' | 'group'): string[] {
  const s = st(w); const nss = (text(w, '/etc/nsswitch.conf') ?? '').match(new RegExp(`^${art}:\\s*(.+)$`, 'm'))?.[1] ?? '';
  if (!/\bsss\b/.test(nss) || !s.sssd.d.laeuft || !s.sssd.domaene) return [];
  const d = s.sssd.domaene; const sv = serverFuer(w, d.uri); if (!sv?.laeuft) return [];
  const anon: Sitzung = { sv, wer: null, extern: false, uri: d.uri };
  const r = suchen(w, anon, d.basis, 'sub', { t: 'eq', a: 'objectclass', v: art === 'passwd' ? 'posixAccount' : 'posixGroup' }, []);
  if (art === 'passwd') return r.e.map((e) => `${e.a.uid?.[0]}:*:${e.a.uidnumber?.[0]}:${e.a.gidnumber?.[0]}:${e.a.cn?.[0] ?? ''}:${e.a.homedirectory?.[0]}:${e.a.loginshell?.[0] ?? '/bin/sh'}`);
  return r.e.map((e) => `${e.a.cn?.[0]}:*:${e.a.gidnumber?.[0]}:${(e.a.memberuid ?? []).join(',')}`);
}

// =====================================================================================================
// Befehle
// =====================================================================================================
export function clientsBefehle(alt: Record<string, B>): Record<string, B> {
  const b: Record<string, B> = {};
  const mit = (name: string, f: B): B => (w, a, i, r) => (clientsAktiv(w) ? f(w, a, i, r) : alt[name] ? alt[name](w, a, i, r) : fehler(`bash: ${name}: Befehl nicht gefunden`, 127));
  const nf = (n: string) => fehler(`bash: ${n}: Befehl nicht gefunden`, 127);

  // ---------- DHCP ----------
  b.dhcpd = mit('dhcpd', (w, a, _i, r) => {
    if (!hat(w, '/usr/sbin/dhcpd')) return nf('dhcpd');
    if (a.includes('--version')) return fehler(`isc-dhcpd-${DHCP_VERSION}`, 0);
    const ci = a.indexOf('-cf'); const conf = ci >= 0 ? K.pfad(w, a[ci + 1] ?? '') : '/etc/dhcp/dhcpd.conf';
    if (a.includes('-t') || a.includes('-T')) { const x = dhcpPruefen(w, conf); return x.ok ? { out: '', err: x.text, code: 0 } : fehler(x.text, 1); }
    if (!(r || w.root)) return fehler(`${DHCP_KOPF}\nCan't open lease database /var/lib/dhcp/dhcpd.leases: Permission denied --\n  check for failed database rewrite attempt!\nPlease read the dhcpd.leases manual page if you\ndon't know what to do about this.\n${DHCP_FUSS}`);
    return fehler('(Im Simulator: Starte den Server mit systemctl start ' + (rh(w) ? 'dhcpd' : 'isc-dhcp-server') + '.)');
  });
  b['dhcp-lease-list'] = mit('dhcp-lease-list', (w) => {
    if (!hat(w, '/usr/sbin/dhcp-lease-list')) return nf('dhcp-lease-list');
    const ls = st(w).dhcp.leases.filter((l) => !l.fest && l.ende > w.uhr);
    const zeit = (ms: number) => new Date(ms).toISOString().replace('T', ' ').slice(0, 19);
    return ok(['To get manufacturer names please download http://standards.ieee.org/regauth/oui/oui.txt to /usr/local/etc/oui.txt', 'Reading leases from /var/lib/dhcp/dhcpd.leases', 'MAC                IP              hostname       valid until         manufacturer        ', '===============================================================================================', ...ls.map((l) => `${l.mac}  ${l.ip.padEnd(15)} ${l.name.padEnd(14)} ${zeit(l.ende)} -NA-`)].join('\n'));
  });
  b.dhcrelay = mit('dhcrelay', (w, a, _i, r) => {
    if (!hat(w, '/usr/sbin/dhcrelay')) return nf('dhcrelay');
    if (!(r || w.root)) return fehler('Can\'t bind to dhcp server port: Permission denied');
    const ziel = a.filter((x) => !x.startsWith('-') && /^\d/.test(x)); if (!ziel.length) return fehler('Usage: dhcrelay [-4] [-d] [-q] [-a] [-D]\n                     [-A <length>] [-c <hops>]\n                     [-p <port> | -rp <relay-port>]\n                     [-pf <pid-file>] [--no-pid]\n                     [-m append|replace|forward|discard]\n                     [-i interface0 [ ... -i interfaceN]\n                     [-iu interface0 [ ... -iu interfaceN]\n                     [-id interface0 [ ... -id interfaceN]\n                     [-U interface] [-g <ip-address>]\n                     server0 [ ... serverN]');
    return ok(`Dropped all unnecessary capabilities.\nInternet Systems Consortium DHCP Relay Agent ${DHCP_VERSION}\nCopyright 2004-2022 Internet Systems Consortium.\nAll rights reserved.\nFor info, please visit https://www.isc.org/software/dhcp/\nListening on LPF/${IFACE}/3c:7c:3f:1a:2b:4d\nSending on   LPF/${IFACE}/3c:7c:3f:1a:2b:4d\nSending on   Socket/fallback`);
  });
  // ---------- radvd ----------
  b.radvd = mit('radvd', (w, a) => {
    if (!hat(w, '/usr/sbin/radvd')) return nf('radvd');
    if (a.includes('-v') || a.includes('--version')) return ok('Version: 2.19\n\nCompiled in settings:\n  default config file\t\t"/etc/radvd.conf"\n  default pidfile\t\t"/run/radvd.pid"\n  default logfile\t\t"/var/log/radvd.log"\n  default syslog facility\t24\nPlease send bug reports or suggestions to Reuben Hawkins <reubenhwk@gmail.com>.');
    const ci = a.findIndex((x) => x === '-C' || x === '--config'); const conf = ci >= 0 ? K.pfad(w, a[ci + 1] ?? '') : '/etc/radvd.conf';
    const zeit = `[${dk(w.uhr)}] radvd (${w.naechstePid})`;
    if (a.includes('-c') || a.includes('--configtest')) {
      const t = text(w, conf); if (t === null) return fehler(`${zeit}: can't open ${conf}: No such file or directory\n${zeit}: exiting, failed to read config file`);
      const r = radvdLesen(t, conf); if ('fehler' in r) return fehler(`${r.fehler}\n${zeit}: exiting, failed to read config file`);
      return { out: '', err: `${zeit}: config file, ${conf}, syntax ok`, code: 0 };
    }
    return fehler('(Im Simulator: Starte radvd mit systemctl start radvd.)');
  });
  b.radvdump = mit('radvdump', (w) => {
    if (!hat(w, '/usr/sbin/radvdump')) return nf('radvdump');
    const s = st(w); if (!s.radvd.d.laeuft || !s.radvd.praefixe.length) return ok('');
    return ok(['#', `# radvd configuration generated by radvdump 2.19`, `# based on Router Advertisement from fe80::3e7c:3fff:fe1a:2b4d`, `# received by interface ${IFACE}`, '#', '', `interface ${IFACE}`, '{', '\tAdvSendAdvert on;', '\t# Note: {Min,Max}RtrAdvInterval cannot be obtained with radvdump', '\tAdvManagedFlag off;', '\tAdvOtherConfigFlag off;', '\tAdvReachableTime 0;', '\tAdvRetransTimer 0;', '\tAdvCurHopLimit 64;', '\tAdvDefaultLifetime 1800;', '\tAdvHomeAgentFlag off;', '\tAdvDefaultPreference medium;', '\tAdvSourceLLAddress on;', '', ...s.radvd.praefixe.flatMap((p) => [`\tprefix ${p}`, '\t{', '\t\tAdvValidLifetime 86400;', '\t\tAdvPreferredLifetime 14400;', '\t\tAdvOnLink on;', '\t\tAdvAutonomous on;', '\t\tAdvRouterAddr off;', '\t}; # End of prefix definition', '']), ...s.radvd.rdnss.map((x) => `\tRDNSS ${x}\n\t{\n\t\tAdvRDNSSLifetime 900;\n\t}; # End of RDNSS definition\n`), '}; # End of interface definition'].join('\n'));
  });

  // ---------- PAM ----------
  b.pamtester = mit('pamtester', (w, a, stdin, r) => {
    if (!hat(w, '/usr/bin/pamtester')) return nf('pamtester');
    const v = a.includes('-v') || a.includes('--verbose'); const rest = a.filter((x) => !x.startsWith('-'));
    const [dienst, user, ...ops] = rest;
    if (!dienst || !user || !ops.length) return fehler('Usage: pamtester [-v] [-I name=value] service user operation [operation ...]', 1);
    const wer = r || w.root ? 'root' : 'lena';
    const kopf = v ? [`pamtester: invoking pam_start(${dienst}, ${user}, ...)`] : [];
    const lauf = (pw: string | null): string => {
      const out = [...kopf]; const melden: string[] = [];
      for (const op of ops) {
        if (v) out.push(`pamtester: performing operation - ${op}`);
        if (op === 'authenticate') {
          const e = pamStapel(w, dienst, 'auth', { user, pw, wer }, melden);
          out.push(...melden.splice(0).filter(Boolean));
          if (e !== 'success') { out.push(`pamtester: ${PAM_TEXT[e] ?? 'Legitimierungsfehler'}`); return out.join('\n') + '\u0000FEHLER'; }
          out.push('pamtester: successfully authenticated');
        } else if (op === 'acct_mgmt') {
          const e = pamStapel(w, dienst, 'account', { user, pw, wer }, melden);
          out.push(...melden.splice(0).filter(Boolean));
          if (e !== 'success') { out.push(`pamtester: ${PAM_TEXT[e] ?? 'Zugriff verweigert'}`); return out.join('\n') + '\u0000FEHLER'; }
          out.push('pamtester: account management done.');
        } else if (op === 'open_session') out.push('pamtester: successfully opened a session');
        else if (op === 'close_session') out.push('pamtester: session has successfully been closed.');
        else if (op === 'chauthtok') out.push('pamtester: successfully changed authentication token.');
        else return out.concat([`pamtester: invalid operation: ${op}`]).join('\n') + '\u0000FEHLER';
      }
      return out.join('\n');
    };
    if (stdin && ops.includes('authenticate')) { const t0 = lauf(stdin.split('\n')[0]); const f = t0.endsWith('\u0000FEHLER'); let t = f ? t0.slice(0, -7) : t0; t = t.includes('operation - authenticate\n') ? t.replace('operation - authenticate\n', 'operation - authenticate\nPasswort: ') : 'Passwort: ' + t; return f ? { out: '', err: t, code: 1 } : ok(t); }
    if (!ops.includes('authenticate')) { const t = lauf(null); return t.endsWith('\u0000FEHLER') ? fehler(t.slice(0, -7), 1) : ok(t); }
    K.dialog(w, (v ? kopf.join('\n') + '\npamtester: performing operation - authenticate\n' : '') + 'Passwort: ', (pw) => { const t = lauf(pw); const sauber = t.replace('\u0000FEHLER', '').split('\n').filter((z) => !(v && (z.startsWith('pamtester: invoking') || z === 'pamtester: performing operation - authenticate'))).join('\n'); w.letzterCode = t.endsWith('\u0000FEHLER') ? 1 : 0; return sauber; });
    return ok();
  });
  // passwd mit Passwortqualität und Klartext im Stand (für pam_unix im Simulator)
  b.passwd = (w, a, i, r) => {
    if (!clientsAktiv(w) || a.some((x) => x.startsWith('-'))) return alt.passwd(w, a, i, r);
    const root = r || w.root; const ich = root ? 'root' : 'lena'; const n = a[0] ?? ich;
    if (n !== ich && !root) return alt.passwd(w, a, i, r);
    if (!shadow(w).some((x) => x[0] === n)) return alt.passwd(w, a, i, r);
    const retry = Number(pamZeilen(w, 'passwd', 'password').find((x) => /pwquality|cracklib/.test(x.modul))?.args.find((x) => x.startsWith('retry='))?.slice(6) ?? 1);
    let versuch = 0;
    const neu = (altPw: string | null): string => {
      K.dialog(w, 'Geben Sie ein neues Passwort ein: ', (p1) => {
        const q = pwQualitaet(w, 'passwd', n, altPw, p1, root);
        if (q) { versuch++; if (versuch >= retry) { w.letzterCode = 10; return `Unsicheres Passwort: ${q}\npasswd: Bearbeitungssfehler des Legitimierungszeichens\npasswd: Passwort nicht geändert`; } neu(altPw); return `Unsicheres Passwort: ${q}`; }
        K.dialog(w, 'Geben Sie das neue Passwort erneut ein: ', (p2) => {
          if (p1 !== p2) { w.letzterCode = 10; return 'Die Passwörter stimmen nicht überein.\npasswd: Bearbeitungssfehler des Legitimierungszeichens\npasswd: Passwort nicht geändert'; }
          passwortSetzen(w, n, p1); return 'passwd: Passwort erfolgreich geändert';
        });
        return '';
      });
      return '';
    };
    if (root) { neu(null); return ok(); }
    K.dialog(w, 'Geben Sie das aktuelle Passwort ein: ', (p0) => { if (st(w).pw[n] !== p0) { w.letzterCode = 10; return 'passwd: Legitimierungsfehler\npasswd: Passwort nicht geändert'; } neu(p0); return ''; });
    return ok(`Ändern des Passworts für ${n}.`);
  };
  b.chpasswd = (w, a, i, r) => {
    const x = alt.chpasswd ? alt.chpasswd(w, a, i, r) : fehler('bash: chpasswd: Befehl nicht gefunden', 127);
    if (clientsAktiv(w) && x.code === 0 && (r || w.root)) for (const z of i.split('\n')) { const k = z.indexOf(':'); if (k > 0 && shadow(w).some((y) => y[0] === z.slice(0, k))) passwortSetzen(w, z.slice(0, k), z.slice(k + 1)); }
    return x;
  };
  // su über den PAM-Stapel für andere Benutzer als root
  b.su = (w, a, i, r) => {
    if (!clientsAktiv(w)) return alt.su(w, a, i, r);
    const user = a.find((x) => !x.startsWith('-') && a[a.indexOf(x) - 1] !== '-c') ?? 'root';
    const root = r || w.root;
    if (root || !passwd(w).some((z) => z[0] === user)) return alt.su(w, a, i, r);
    K.dialog(w, 'Passwort: ', (pw) => {
      const melden: string[] = []; const e = pamStapel(w, 'su', 'auth', { user, pw, wer: 'lena' }, melden);
      const e2 = e === 'success' ? pamStapel(w, 'su', 'account', { user, pw, wer: 'lena' }, melden) : e;
      if (e2 !== 'success') { w.letzterCode = 1; return [...melden.filter(Boolean), `su: ${PAM_TEXT[e2] ?? 'Legitimierungsfehler'}`].join('\n'); }
      const x = alt.su(w, a, i, true); w.letzterCode = x.code; return [x.err, x.out].filter(Boolean).join('\n');
    });
    return ok();
  };
  b['pam-auth-update'] = mit('pam-auth-update', (w, a, _i, r) => {
    if (!(r || w.root)) return fehler('pam-auth-update: Sie müssen root sein.');
    if (a.includes('--enable') || a.includes('--package') || a.includes('--force')) { pamAuthUpdate(w); return ok(); }
    return ok('(Im Simulator: pam-auth-update --package übernimmt die Profile aus /usr/share/pam-configs.)');
  });

  // ---------- LDAP-Clients ----------
  const ldapProg = (prog: string, f: (w: Welt, o: LOpts, pw: string | null, i: string, root: boolean) => Ergebnis): B => mit(prog, (w, a, i, r) => {
    if (!hat(w, `/usr/bin/${prog}`)) return nf(prog);
    const o = lopts(a);
    if (o.W) { K.dialog(w, 'Enter LDAP Password: ', (pw) => { const x = f(w, o, pw, i, r || w.root); w.letzterCode = x.code; return [x.out, x.err].filter(Boolean).join('\n'); }); return ok(); }
    return f(w, o, o.w, i, r || w.root);
  });
  b.ldapsearch = ldapProg('ldapsearch', (w, o, pw, _i, root) => {
    const ses = verbinden(w, o, 'ldapsearch', pw, root); if ('code' in ses) return ses;
    const conf = ldapConf(w); const basis = o.b ?? conf.BASE ?? '';
    let filterRoh = '(objectclass=*)'; let attrs: string[] = [];
    if (o.rest.length) { if (o.rest[0].startsWith('(') || /^[\w-]+[<>~]?=/.test(o.rest[0])) { filterRoh = o.rest[0]; attrs = o.rest.slice(1); } else attrs = o.rest; }
    const f = filterLesen(filterRoh); if (!f) return fehler('ldap_search_ext: Bad search filter (-7)', 249);
    const r = suchen(w, ses, basis, o.s === 'base' ? 'base' : o.s === 'one' ? 'one' : 'sub', f, attrs);
    const kopfExt = ses.extern ? ses.uri : '';
    const eintraege = r.e.map((e) => ldifAus(unter(e.dn, 'cn=config') ? { dn: e.dn, a: Object.fromEntries(Object.entries(e.a).map(([k, v]) => [cnConfigName(k).toLowerCase(), v])), op: {} } : e, attrs.length ? attrs : null).replace(/^(\w+)(::? )/gm, (m0, n: string, s2: string) => (unter(e.dn, 'cn=config') ? cnConfigName(n.toLowerCase()) + s2 : m0)));
    if (o.LLL >= 3) {
      const out = eintraege.map((x) => x + '\n').join('\n');
      if (r.code === 32) return { out: kopfExt, err: [`No such object (32)`, ...(r.matched ? [`Matched DN: ${r.matched}`] : [])].join('\n'), code: 32 };
      return ok([kopfExt, out.trimEnd()].filter(Boolean).join('\n'));
    }
    const kopf = ['# extended LDIF', '#', '# LDAPv3', `# base <${basis}>${o.b || conf.BASE ? '' : ' (default)'} with scope ${o.s === 'base' ? 'baseObject' : o.s === 'one' ? 'oneLevel' : 'subtree'}`, `# filter: ${filterRoh}`, `# requesting: ${attrs.length ? attrs.join(' ') + ' ' : 'ALL'}`, '#', ''];
    const teile = r.e.map((e, k) => `# ${e.dn.split(',')[0].split('=')[1] && normDn(e.dn) === normDn(SUFFIX) ? 'lab.example.org' : e.dn.split(',').slice(0, normDn(e.dn) === normDn(SUFFIX) ? 3 : -3).join(', ')}\n${eintraege[k]}\n`);
    const fuss = ['# search result', `search: 2`, `result: ${r.code} ${ERR[r.code]}`, ...(r.matched ? [`matchedDN: ${r.matched}`] : []), '', `# numResponses: ${r.e.length + 1}`, ...(r.e.length ? [`# numEntries: ${r.e.length}`] : [])];
    return { out: [kopfExt, [...kopf, ...teile, ...fuss].join('\n')].filter(Boolean).join('\n'), code: r.code };
  });
  const aendern = (prog: string, art: 'add' | 'modify') => ldapProg(prog, (w, o, pw, i, root) => {
    const ses = verbinden(w, o, prog, pw, root); if ('code' in ses) return ses;
    const quelle = o.f ? text(w, K.pfad(w, o.f)) : i;
    if (quelle === null) return fehler(`${prog}: ${o.f}: Datei oder Verzeichnis nicht gefunden`, 1);
    const l = ldifLesen(quelle, art === 'add' || o.a ? 'add' : 'modify');
    if ('fehler' in l) return fehler(`${prog}: invalid format (line ${l.zeile}) entry: ""`, 1);
    const out: string[] = ses.extern && ses.uri ? [ses.uri] : [];
    for (const b of l.bloecke) {
      out.push(b.art === 'add' ? `adding new entry "${b.dn}"` : b.art === 'delete' ? `deleting entry "${b.dn}"` : `modifying entry "${b.dn}"`);
      const r = aendernBlock(w, ses, b);
      if (r.code !== 0) { out.push(ergebnisZeilen(b.art === 'add' ? 'ldap_add' : b.art === 'delete' ? 'ldap_delete' : 'ldap_modify', r.code, r.info, r.matched)); if (!o.c) return { out: '', err: out.join('\n'), code: r.code }; }
      out.push('');
    }
    return ok(out.join('\n').replace(/\n$/, ''));
  });
  b.ldapadd = aendern('ldapadd', 'add'); b.ldapmodify = aendern('ldapmodify', 'modify');
  b.ldapdelete = ldapProg('ldapdelete', (w, o, pw, i, root) => {
    const ses = verbinden(w, o, 'ldapdelete', pw, root); if ('code' in ses) return ses;
    const dns = o.rest.length ? o.rest : i.split('\n').map((x) => x.trim()).filter(Boolean);
    for (const dn of dns) {
      if (o.r) { const unterE = ses.sv.eintraege.filter((x) => unter(x.dn, dn)).sort((x, y) => y.dn.split(',').length - x.dn.split(',').length); for (const e of unterE) { const r = aendernBlock(w, ses, { dn: e.dn, zeile: 0, art: 'delete', attrs: [], mods: [] }); if (r.code) return fehler(ergebnisZeilen('ldap_delete', r.code, r.info, r.matched), r.code); } continue; }
      const r = aendernBlock(w, ses, { dn, zeile: 0, art: 'delete', attrs: [], mods: [] });
      if (r.code) return fehler(ergebnisZeilen('ldap_delete', r.code, r.info, r.matched), r.code);
    }
    return ok();
  });
  b.ldapwhoami = ldapProg('ldapwhoami', (w, o, pw, _i, root) => { const ses = verbinden(w, o, 'ldapwhoami', pw, root); if ('code' in ses) return ses; return ok([ses.extern ? ses.uri : '', ses.wer ? `dn:${ses.wer}` : 'anonymous'].filter(Boolean).join('\n')); });
  b.ldappasswd = mit('ldappasswd', (w, a, _i, r) => {
    if (!hat(w, '/usr/bin/ldappasswd')) return nf('ldappasswd');
    const o = lopts(a); const si = a.indexOf('-s'); const neuPw = si >= 0 ? a[si + 1] : null; const ziel = o.rest.filter((x) => x !== neuPw)[0] ?? o.D;
    const tun = (bindPw: string | null, neu: string | null): Ergebnis => {
      const ses = verbinden(w, o, 'ldappasswd', bindPw, r || w.root); if ('code' in ses) return ses;
      const e = ses.sv.eintraege.find((x) => normDn(x.dn) === normDn(ziel ?? ''));
      if (!e) return fehler(`Result: No such object (32)`, 32);
      const istRoot = normDn(ses.wer ?? '') === normDn(ses.sv.rootdn); const selbst = normDn(ses.wer ?? '') === normDn(e.dn);
      if (!istRoot && !(selbst && darf(ses.sv, e, 'userpassword', ses.wer, 'write'))) return fehler('Result: Insufficient access (50)', 50);
      const pw = neu ?? Math.random().toString(36).slice(2, 10);
      e.a.userpassword = [pw]; logLdap(w, ses.sv, `EXT oid=1.3.6.1.4.1.4203.1.11.1`);
      return ok(neu ? '' : `New password: ${pw}`);
    };
    const mitBind = (neu: string | null) => { if (o.W) { K.dialog(w, 'Enter LDAP Password: ', (p) => { const x = tun(p, neu); w.letzterCode = x.code; return [x.out, x.err].filter(Boolean).join('\n'); }); return ok(); } return tun(o.w, neu); };
    if (o.S) { K.dialog(w, 'New password: ', (p1) => { K.dialog(w, 'Re-enter new password: ', (p2) => { if (p1 !== p2) { w.letzterCode = 1; return 'passwords do not match'; } const x = mitBind(p1); if (!o.W) { w.letzterCode = x.code; return [x.out, x.err].filter(Boolean).join('\n'); } return x.out; }); return ''; }); return ok(); }
    return mitBind(neuPw);
  });

  // ---------- slapd-Werkzeuge ----------
  const slap = (n: string, f: B): B => mit(n, (w, a, i, r) => { if (!hat(w, `/usr/sbin/${n}`)) return nf(n); if (!(r || w.root)) return fehler(n === 'slappasswd' ? '' : `${dk(w.uhr).replace(/^\w+ /, '')} could not stat config file "/etc/ldap/slapd.conf": Permission denied (13)`.replace(/^/, ''), 1); return f(w, a, i, r); });
  b.slappasswd = mit('slappasswd', (w, a) => {
    if (!hat(w, '/usr/sbin/slappasswd')) return nf('slappasswd');
    const merk = (p: string) => { const h = `{SSHA}${slappw(p)}`; if (clientsAktiv(w)) { const x = st(w); x.hashes = { ...(x.hashes ?? {}), [h]: p }; } return h; };
    const si = a.indexOf('-s'); if (si >= 0) return ok(merk(a[si + 1] ?? ''));
    K.dialog(w, 'New password: ', (p1) => { K.dialog(w, 'Re-enter new password: ', (p2) => { if (p1 !== p2) { w.letzterCode = 1; return 'Password values do not match'; } return merk(p1); }); return ''; });
    return ok();
  });
  b.slapcat = slap('slapcat', (w, a) => {
    const sv = st(w).slapd.s!; const ni = a.indexOf('-n'); const n = ni >= 0 ? a[ni + 1] : '1'; const li = a.indexOf('-l');
    let out: string;
    if (n === '0') out = cnConfig(w, sv).map((e) => ldifAus({ dn: e.dn, a: Object.fromEntries(Object.entries(e.a).map(([k, v]) => [k, v])), op: {} }, null).replace(/^(\w+)(::? )/gm, (_m, k: string, s2: string) => cnConfigName(k.toLowerCase()) + s2) + '\n').join('\n');
    else out = sv.eintraege.map((e) => ldifAus(e, null, true) + '\n').join('\n');
    if (li >= 0) { const p = K.pfad(w, a[li + 1] ?? ''); datei(w, p, out, 0o600); return ok(); }
    return ok(out.trimEnd() + '\n');
  });
  b.slapadd = slap('slapadd', (w, a, i) => {
    const sv = st(w).slapd.s!; const li = a.indexOf('-l'); const src = li >= 0 ? text(w, K.pfad(w, a[li + 1] ?? '')) : i;
    if (src === null) return fehler(`slapadd: could not open ${a[li + 1]}: Datei oder Verzeichnis nicht gefunden`);
    if (a.includes('-n') && a[a.indexOf('-n') + 1] === '0') return fehler('slapadd: (Im Simulator: cn=config nur mit ldapmodify -Y EXTERNAL ändern.)');
    const l = ldifLesen(src, 'add'); if ('fehler' in l) return fehler(`str2entry: entry -1 has no dn\nslapadd: could not parse entry (line=${l.zeile})`);
    if (!hat(w, '/var/lib/ldap/data.mdb')) { sv.eintraege = []; datei(w, '/var/lib/ldap/data.mdb', '\u0007BIN:65536', 0o600, 'root', 'root'); datei(w, '/var/lib/ldap/lock.mdb', '\u0007BIN:8192', 0o600, 'root', 'root'); }
    for (const b2 of l.bloecke) {
      if (sv.eintraege.some((x) => normDn(x.dn) === normDn(b2.dn))) return fehler(`=> mdb_tool_entry_put: id2entry_add failed: MDB_KEYEXIST: Key/data pair already exists (-30799)\n=> mdb_tool_entry_put: txn_aborted! MDB_KEYEXIST: Key/data pair already exists (-30799)\nslapadd: could not add entry dn="${b2.dn}" (line=${b2.zeile}): txn_aborted! MDB_KEYEXIST: Key/data pair already exists (-30799)\nClosing DB...`);
      if (!a.includes('-u')) { const e = neuEintrag(b2.dn, b2.attrs.filter(([k]) => !/^(structuralObjectClass|entryUUID|creatorsName|createTimestamp|entryCSN|modifiersName|modifyTimestamp)$/i.test(k))); const f = schemaPruefen(e); if (f) return fehler(`slapadd: dn="${b2.dn}" (line=${b2.zeile}): (${f[0]}) ${f[2]}\nClosing DB...`); opAttrs(w, sv, e, sv.rootdn); sv.eintraege.push(e); }
    }
    for (const p of ['/var/lib/ldap/data.mdb', '/var/lib/ldap/lock.mdb']) { const m = meta(w, p); m.owner = 'root'; m.group = 'root'; }
    return { out: '', err: 'Closing DB...', code: 0 };
  });
  b.slapindex = slap('slapindex', (w) => { for (const p of ['/var/lib/ldap/data.mdb', '/var/lib/ldap/lock.mdb']) { const m = meta(w, p); m.owner = 'root'; m.group = 'root'; } return ok(); });
  b.slaptest = slap('slaptest', (w, a) => { void a; return ok('config file testing succeeded'); });

  // ---------- getent und id über sssd ----------
  b.getent = (w, a, i, r) => {
    const x = alt.getent(w, a, i, r);
    if (!clientsAktiv(w) || (a[0] !== 'passwd' && a[0] !== 'group')) return x;
    const extra = nssLdap(w, a[0]); if (!extra.length) return x;
    if (a[1]) { if (x.code === 0) return x; const z = extra.find((y) => y.split(':')[0] === a[1] || y.split(':')[2] === a[1]); return z ? ok(z) : x; }
    return x; // sssd zählt ohne enumerate = true nicht auf
  };
  b.id = (w, a, i, r) => {
    const n = a.find((x) => !x.startsWith('-'));
    if (!clientsAktiv(w) || !n || passwd(w).some((z) => z[0] === n)) return alt.id(w, a, i, r);
    const z = nssLdap(w, 'passwd').find((y) => y.split(':')[0] === n); if (!z) return alt.id(w, a, i, r);
    const t = z.split(':'); const gs = nssLdap(w, 'group').map((g) => g.split(':')).filter((g) => g[2] === t[3] || g[3].split(',').includes(n));
    const prim = gs.find((g) => g[2] === t[3]);
    return ok(`uid=${t[2]}(${n}) gid=${t[3]}(${prim?.[0] ?? t[3]}) Gruppen=${gs.map((g) => `${g[2]}(${g[0]})`).join(',')}`);
  };
  b.sss_cache = mit('sss_cache', (w, _a, _i, r) => (hat(w, '/usr/sbin/sss_cache') ? ((r || w.root) ? ok() : fehler('sss_cache must be run as root')) : nf('sss_cache')));
  b.sssctl = mit('sssctl', (w, a, _i, r) => {
    if (!hat(w, '/usr/sbin/sssctl')) return nf('sssctl'); if (!(r || w.root)) return fehler('sssctl must be run as root');
    const s = st(w);
    if (a[0] === 'config-check') { const x = sssdPruefen(w); return x ? fehler(`Issues identified by validators: 1\n${x}`, 1) : ok('Issues identified by validators: 0\n\nMessages generated during configuration merging: 0\n\nUsed configuration snippet files: 0'); }
    if (a[0] === 'domain-list') return ok(s.sssd.domaene?.name ?? '');
    if (a[0] === 'domain-status') return s.sssd.domaene && s.sssd.d.laeuft ? ok(`Online status: ${serverFuer(w, s.sssd.domaene.uri)?.laeuft ? 'Online' : 'Offline'}\n\nActive servers:\nLDAP: ${s.sssd.domaene.uri.replace(/^ldaps?:\/\//, '')}`) : fehler('Unable to get online status');
    return fehler('Usage: sssctl COMMAND\n\nSSSD Status:\n  domain-list            List available domains\n  domain-status          Print information about domain\n  config-check           Perform static analysis of SSSD configuration');
  });

  // ---------- base64 (coreutils) ----------
  if (!alt.base64) b.base64 = (w, a, i) => {
    const d = a.includes('-d') || a.includes('--decode'); const datei2 = a.find((x) => !x.startsWith('-'));
    const t = datei2 ? text(w, K.pfad(w, datei2)) : i; if (t === null) return fehler(`base64: ${datei2}: Datei oder Verzeichnis nicht gefunden`);
    if (d) { try { const bin2 = atob(t.replace(/\s+/g, '')); return ok(new TextDecoder().decode(Uint8Array.from(bin2, (c) => c.charCodeAt(0))).replace(/\n$/, '')); } catch { return fehler('base64: Ungültige Eingabe'); } }
    return ok((b64(t).match(/.{1,76}/g) ?? ['']).join('\n'));
  };
  // ---------- journalctl ----------
  b.journalctl = (w, a, i, r) => {
    if (!clientsAktiv(w)) return alt.journalctl(w, a, i, r);
    const ui = a.findIndex((x) => x === '-u' || x === '--unit' || /^-[a-z]*u$/.test(x)); const u = (ui >= 0 ? a[ui + 1] : a.find((x) => x.startsWith('--unit='))?.slice(7))?.replace(/\.service$/, '');
    const s = st(w); const d = u === 'isc-dhcp-server' || u === 'dhcpd' ? s.dhcp.d : u === 'radvd' ? s.radvd.d : u === 'slapd' ? s.slapd.d : u === 'sssd' ? s.sssd.d : null;
    if (!d) return alt.journalctl(w, a, i, r);
    let z = d.journal.map((e) => `${dk(e.ms)} ${w.host} ${e.text}`);
    const ni = a.findIndex((x) => x === '-n' || x === '--lines'); const nw = ni >= 0 ? a[ni + 1] : a.find((x) => /^-n\d+$|^--lines=/.test(x))?.replace(/^-n|^--lines=/, '');
    const n = nw !== undefined ? Number(nw) : a.some((x) => /^-[a-z]*e/.test(x)) ? 1000 : NaN; if (n >= 0) z = z.slice(Math.max(0, z.length - n));
    return ok(z.length ? z.join('\n') : '-- No entries --');
  };

  // ---------- Pakete ----------
  for (const n of ['apt', 'apt-get', 'dnf', 'yum']) {
    const vorher = alt[n]; if (!vorher) continue;
    b[n] = (w, a, i, r) => {
      if (!clientsAktiv(w)) return vorher(w, a, i, r);
      if (rh(w) && a.includes('install') && a.includes('openldap-servers')) return fehler('Letzte Prüfung auf abgelaufene Metadaten: vor 0:42:17 am ' + new Date(w.uhr).toLocaleDateString('de-DE') + '.\nKeine Übereinstimmung für Argument: openldap-servers\nFehler: Keine Treffer gefunden.\n(OpenLDAP-Server gibt es für Red Hat Enterprise Linux 9 nur aus EPEL. Red Hat empfiehlt den 389 Directory Server.)');
      const vor = { ...(w.pakete?.installiert ?? {}) };
      const istSlapd = a.includes('install') && a.includes('slapd') && !vor.slapd;
      const nach = () => {
        const p = w.pakete?.installiert ?? {}; const neu = (q: string) => p[q] === 'ii' && vor[q] !== 'ii';
        if (neu('isc-dhcp-server') || neu('dhcp-server')) dhcpInstallieren(w);
        if (neu('isc-dhcp-relay') || (neu('dhcp-relay'))) bin(w, '/usr/sbin/dhcrelay');
        if (neu('radvd')) radvdInstallieren(w);
        if (neu('ldap-utils') || neu('openldap-clients')) ldapUtils(w);
        if (neu('pamtester')) bin(w, '/usr/bin/pamtester');
        if (neu('libpam-pwquality') || neu('libpwquality')) { bin(w, '/lib/x86_64-linux-gnu/security/pam_pwquality.so'); if (!hat(w, '/etc/security/pwquality.conf')) datei(w, '/etc/security/pwquality.conf', PWQUALITY_CONF); w.fs['/etc/pam.d/common-password'] = (text(w, '/etc/pam.d/common-password') ?? '').replace('password\t[success=1 default=ignore]\tpam_unix.so obscure yescrypt', 'password\trequisite\t\t\tpam_pwquality.so retry=3\npassword\t[success=1 default=ignore]\tpam_unix.so obscure use_authtok try_first_pass yescrypt'); }
        if (neu('sssd') || neu('sssd-ldap')) { s2(w); }
        if (neu('libpam-sss') || neu('libnss-sss')) { bin(w, '/lib/x86_64-linux-gnu/security/pam_sss.so'); pamAuthUpdate(w); }
      };
      if (istSlapd) {
        const x = vorher(w, a, i, r);
        const weiter = () => { K.dialog(w, 'Administrator-Passwort für Ihren LDAP-Verzeichnisdienst: ', (p1) => { K.dialog(w, 'Passwort bestätigen: ', (p2) => { if (p1 !== p2) return 'Die beiden Passwörter stimmen nicht überein. (Im Simulator: Installation mit Passwort „geheim“ abgeschlossen.)' + (slapdInstallieren(w, 'geheim'), slapdStarten(w), ''); slapdInstallieren(w, p1); slapdStarten(w); return 'Creating initial configuration... done.\nCreating LDAP directory... done.'; }); return ''; }); };
        if (w.wartet) { const wt = w.wartet; const ak = wt.aktion; wt.aktion = () => { const y = ak(); nach(); weiter(); return y; }; return x; }
        nach(); weiter(); return x;
      }
      const x = vorher(w, a, i, r);
      if (w.wartet) { const wt = w.wartet; const ak = wt.aktion; wt.aktion = () => { const y = ak(); nach(); return y; }; return x; }
      nach(); return x;
    };
  }
  return b;
}
const PWQUALITY_CONF = `# Configuration for systemwide password quality limits
# Defaults:
#
# Number of characters in the new password that must not be present in the
# old password.
# difok = 1
#
# Minimum acceptable size for the new password (plus one if
# credits are not disabled which is the default). (See pam_cracklib manual.)
# Cannot be set to lower value than 6.
# minlen = 8
#
# The maximum credit for having digits in the new password. If less than 0
# it is the minimum number of digits in the new password.
# dcredit = 0
#
# The maximum credit for having uppercase characters in the new password.
# If less than 0 it is the minimum number of uppercase characters in the new
# password.
# ucredit = 0
#
# The maximum credit for having lowercase characters in the new password.
# If less than 0 it is the minimum number of lowercase characters in the new
# password.
# lcredit = 0
#
# The maximum credit for having other characters in the new password.
# If less than 0 it is the minimum number of other characters in the new
# password.
# ocredit = 0
#
# Whether to check for the words from the passwd entry GECOS string of the user.
# The check is enabled if the value is not 0.
# gecoscheck = 0
#
# Prompt user at most N times before returning with error. The default is 1.
# retry = 3
#
# Enforces pwquality checks on the root user password.
# Enabled if the option is present.
# enforce_for_root
`;
function s2(w: Welt) {
  const s = st(w); if (s.sssd.installiert) return; s.sssd.installiert = true;
  for (const p of ['/usr/sbin/sssd', '/usr/sbin/sss_cache', '/usr/sbin/sssctl']) bin(w, p); ordner(w, '/etc/sssd', 0o711); ordner(w, '/etc/sssd/conf.d', 0o711);
  bin(w, '/lib/x86_64-linux-gnu/security/pam_sss.so'); pamAuthUpdate(w);
  journal(w, s.sssd.d, 'sssd', 'SSSD couldn\'t load the configuration database [2]: No such file or directory.');
}
/** pam-auth-update und libnss-sss: pam_sss in die common-Dateien, sss in nsswitch.conf. */
function pamAuthUpdate(w: Welt) {
  if (!hat(w, '/lib/x86_64-linux-gnu/security/pam_sss.so')) return;
  const ca = text(w, '/etc/pam.d/common-auth') ?? '';
  if (!ca.includes('pam_sss.so')) w.fs['/etc/pam.d/common-auth'] = ca.replace('auth\t[success=1 default=ignore]\tpam_unix.so nullok', 'auth\t[success=2 default=ignore]\tpam_unix.so nullok\nauth\t[success=1 default=ignore]\tpam_sss.so use_first_pass');
  const cac = text(w, '/etc/pam.d/common-account') ?? '';
  if (!cac.includes('pam_sss.so')) w.fs['/etc/pam.d/common-account'] = cac.replace('# and here are more per-package modules (the "Additional" block)\n', '# and here are more per-package modules (the "Additional" block)\naccount\tsufficient\t\t\tpam_localuser.so \naccount\t[default=bad success=ok user_unknown=ignore]\tpam_sss.so \n');
  const cs = text(w, '/etc/pam.d/common-session') ?? '';
  if (!cs.includes('pam_sss.so')) w.fs['/etc/pam.d/common-session'] = cs.replace('session\toptional\tpam_systemd.so \n', 'session\toptional\t\t\tpam_sss.so \nsession\toptional\tpam_systemd.so \n');
  const n = text(w, '/etc/nsswitch.conf') ?? '';
  w.fs['/etc/nsswitch.conf'] = n.replace(/^(passwd|group|shadow):(\s+)(.*)$/gm, (m0, k: string, sp: string, v: string) => (/\bsss\b/.test(v) ? m0 : `${k}:${sp}${v} sss`));
}
function sssdPruefen(w: Welt): string | null {
  const p = '/etc/sssd/sssd.conf'; const t = text(w, p); if (t === null) return 'File /etc/sssd/sssd.conf does not exist.';
  const m = meta(w, p); if (m.owner !== 'root' || (m.mode & 0o077)) return 'File ownership and permissions check failed. Expected root:root and 0600.';
  const bekannt = new Set(['services', 'domains', 'config_file_version', 'id_provider', 'auth_provider', 'chpass_provider', 'access_provider', 'ldap_uri', 'ldap_search_base', 'ldap_id_use_start_tls', 'ldap_tls_cacert', 'ldap_tls_reqcert', 'cache_credentials', 'enumerate', 'ldap_schema', 'ldap_default_bind_dn', 'ldap_default_authtok', 'ldap_user_search_base', 'ldap_group_search_base', 'ldap_auth_disable_tls_never_use_in_production', 'debug_level', 'filter_users', 'filter_groups', 'min_id', 'max_id', 'override_homedir', 'default_shell', 'fallback_homedir', 'use_fully_qualified_names', 'ldap_access_filter', 'entry_cache_timeout']);
  for (const roh of t.split('\n')) { const z = roh.replace(/[#;].*$/, '').trim(); const k = z.indexOf('='); if (k > 0) { const n = z.slice(0, k).trim().toLowerCase(); if (!bekannt.has(n)) return `Attribute '${n}' is not allowed in section '${'domain'}'. Check for typos.`; } }
  return null;
}

netzExtraSockets((w): Sock[] => {
  if (!clientsAktiv(w)) return [];
  const s = st(w); const out: Sock[] = [];
  if (s.dhcp.d.laeuft) out.push({ p: 'udp', s: 'UNCONN', l: '0.0.0.0:67', f: '0.0.0.0:*', prog: 'dhcpd', pid: s.dhcp.d.pid });
  if (s.slapd.d.laeuft) out.push({ p: 'tcp', s: 'LISTEN', l: '0.0.0.0:389', f: '0.0.0.0:*', prog: 'slapd', pid: s.slapd.d.pid }, { p: 'tcp', s: 'LISTEN', l: '[::]:389', f: '[::]:*', prog: 'slapd', pid: s.slapd.d.pid });
  return out;
});

export function clientsSystemctl(w: Welt, a: string[], root: boolean): Ergebnis | null {
  if (!clientsAktiv(w)) return null;
  const rest = a.filter((x) => !x.startsWith('-')); const [cmd, ...units] = rest;
  const MEINE = ['isc-dhcp-server', 'dhcpd', 'radvd', 'slapd', 'sssd'];
  const us = units.map((x) => x.replace(/\.service$/, ''));
  if (!cmd || !us.length || !us.every((x) => MEINE.includes(x))) return null;
  if (us.length > 1) { const t = us.map((x) => clientsSystemctl(w, [...a.filter((y) => y.startsWith('-')), cmd, x], root)!); return { out: t.map((x) => x.out).filter(Boolean).join('\n'), err: t.map((x) => x.err).filter(Boolean).join('\n') || undefined, code: Math.max(...t.map((x) => x.code)) }; }
  const u = us[0]; const s = st(w);
  const nichtDa = () => fehler(`Unit ${u}.service could not be found.`, cmd === 'status' ? 4 : 5);
  if ((u === 'isc-dhcp-server' && (rh(w) || !s.dhcp.installiert)) || (u === 'dhcpd' && (!rh(w) || !s.dhcp.installiert)) || (u === 'radvd' && !s.radvd.installiert) || (u === 'slapd' && !s.slapd.installiert) || (u === 'sssd' && !s.sssd.installiert)) return nichtDa();
  const d = u === 'radvd' ? s.radvd.d : u === 'slapd' ? s.slapd.d : u === 'sssd' ? s.sssd.d : s.dhcp.d;
  const starten = (): string | null => (u === 'radvd' ? radvdStarten(w) : u === 'slapd' ? slapdStarten(w) : u === 'sssd' ? sssdStarten(w) : dhcpStarten(w));
  const anhalten = () => { if (u === 'slapd') slapdAnhalten(w); else if (u === 'isc-dhcp-server' || u === 'dhcpd') dhcpAnhalten(w); else { d.laeuft = false; w.prozesse = w.prozesse.filter((p) => !p.cmd.startsWith(`/usr/sbin/${u}`)); } };
  const scheitern = () => fehler(u === 'isc-dhcp-server' || u === 'slapd' ? `Job for ${u}.service failed because the control process exited with error code.\nSee "systemctl status ${u}.service" and "journalctl -xeu ${u}.service" for details.` : `Job for ${u}.service failed because the control process exited with error code.\nSee "systemctl status ${u}.service" and "journalctl -xeu ${u}.service" for details.`);
  const darfNicht = () => fehler(`Failed to ${cmd} ${u}.service: Access denied\nSee system logs and 'systemctl status ${u}.service' for details.`);
  switch (cmd) {
    case 'start': if (!root) return darfNicht(); return starten() ? scheitern() : ok();
    case 'stop': if (!root) return darfNicht(); anhalten(); return ok();
    case 'restart': case 'reload': case 'force-reload': if (!root) return darfNicht(); anhalten(); return starten() ? scheitern() : ok();
    case 'enable': case 'disable': {
      if (!root) return fehler(`Failed to ${cmd} unit: Access denied`);
      d.enabled = cmd === 'enable'; if (a.includes('--now')) { if (cmd === 'enable') { if (starten()) return scheitern(); } else anhalten(); }
      const pf = rh(w) ? `/usr/lib/systemd/system/${u}.service` : `/lib/systemd/system/${u}.service`;
      if (u === 'isc-dhcp-server' || u === 'slapd') return ok(`Synchronizing state of ${u}.service with SysV service script with /lib/systemd/systemd-sysv-install.\nExecuting: /lib/systemd/systemd-sysv-install ${cmd} ${u}`);
      return ok(cmd === 'enable' ? `Created symlink /etc/systemd/system/multi-user.target.wants/${u}.service → ${pf}.` : `Removed "/etc/systemd/system/multi-user.target.wants/${u}.service".`);
    }
    case 'is-active': return d.laeuft ? ok('active') : { out: d.journal.some((e) => /FAILURE|exit-code|failed|fatal|check failed/i.test(e.text)) ? 'failed' : 'inactive', code: 3 };
    case 'is-enabled': return d.enabled ? ok('enabled') : { out: 'disabled', code: 1 };
    case 'status': {
      const titel: Record<string, string> = { 'isc-dhcp-server': 'LSB: DHCP server', dhcpd: 'DHCPv4 Server Daemon', radvd: 'Router advertisement daemon for IPv6', slapd: 'LSB: OpenLDAP standalone server (Lightweight Directory Access Protocol)', sssd: 'System Security Services Daemon' };
      const fehlg = !d.laeuft && d.journal.some((e) => /FAILURE|exit-code|failed|fatal|check failed/i.test(e.text));
      const pf = u === 'isc-dhcp-server' || u === 'slapd' ? `/etc/init.d/${u}; generated` : `${rh(w) ? '/usr/lib' : '/lib'}/systemd/system/${u}.service; ${d.enabled ? 'enabled' : 'disabled'}; preset: ${rh(w) ? 'disabled' : 'enabled'}`;
      const kopf = [`${d.laeuft ? '●' : fehlg ? '×' : '○'} ${u}.service - ${titel[u]}`, `     Loaded: loaded (${pf})`, `     Active: ${d.laeuft ? 'active (running)' : fehlg ? 'failed (Result: exit-code)' : 'inactive (dead)'}`];
      if (d.laeuft) kopf.push(`   Main PID: ${d.pid} (${u === 'isc-dhcp-server' ? 'dhcpd' : u})`);
      return { out: [...kopf, '', ...d.journal.slice(-10).map((e) => `${dk(e.ms)} ${w.host} ${e.text}`)].join('\n'), code: d.laeuft ? 0 : 3 };
    }
  }
  return null;
}

// =====================================================================================================
// Zustände
// =====================================================================================================
function opt(t: string): Record<string, string> { const r: Record<string, string> = {}; for (const x of t.split(',').filter(Boolean)) { const k = x.indexOf('='); r[k < 0 ? x : x.slice(0, k)] = k < 0 ? '1' : x.slice(k + 1); } return r; }
export function zustandClients(w: Welt, s: string): boolean | undefined {
  if (!/^(dhcpd|dhcplease|dhcpopt|radvd|slaac|pam|pamlimit|pwqual|ldap|ldapacl|ldapbind|slapd|sssd|nss)[:(~=]/.test(s)) return undefined;
  if (!clientsAktiv(w)) return false;
  const x = st(w); let m;
  if (s === 'dhcpd:laeuft') return x.dhcp.d.laeuft;
  if (s === 'dhcpd:konf-ok') return dhcpPruefen(w, '/etc/dhcp/dhcpd.conf').ok;
  if ((m = s.match(/^dhcplease:([\w-]+)=(.*)$/))) { const c = DHCP_CLIENTS.find((y) => y.name === m![1]); const l = x.dhcp.leases.find((y) => y.mac === c?.mac); return x.dhcp.d.laeuft && (m[2] === 'keine' ? !l : l?.ip === m[2]); }
  if ((m = s.match(/^dhcpopt:([\w-]+)~(.*)$/))) {
    const c = DHCP_CLIENTS.find((y) => y.name === m![1]); const l = x.dhcp.leases.find((y) => y.mac === c?.mac); if (!l || !x.dhcp.d.laeuft) return false;
    const r = dhcpPruefen(w, '/etc/dhcp/dhcpd.conf'); if (!r.modell) return false; const md = r.modell;
    const sub = md.subnets.find((y) => imNetz(l.ip, y.netz, y.maske)); const h = md.hosts.find((y) => y.mac === c!.mac);
    const o = { ...md.global.o, ...(sub?.opts.o ?? {}), ...(h?.opts.o ?? {}) }; const lease = h?.opts.lease ?? sub?.opts.lease ?? md.global.lease ?? 43200;
    const t = `ip=${l.ip} lease=${lease} ` + Object.entries(o).map(([k, v]) => `${k}=${v.replace(/\s+/g, '')}`).join(' ');
    return new RegExp(m[2]).test(t);
  }
  if (s === 'radvd:laeuft') return x.radvd.d.laeuft;
  if ((m = s.match(/^slaac:([\w-]+)~(.*)$/))) { const c = DHCP_CLIENTS.find((y) => y.name === m![1]); if (!c || !x.radvd.d.laeuft) return false; const t = x.radvd.praefixe.map((p) => slaac(p, c.mac)).join(' ') + (x.radvd.rdnss.length ? ` dns=${x.radvd.rdnss.join(',')}` : ''); return new RegExp(m[2]).test(t); }
  if ((m = s.match(/^pam\(([^)]*)\):(\S+?)=(ok|nein|unbekannt)$/))) {
    const o = opt(m[1]); const [user, pw] = (o.u ?? '').split('/'); const melden: string[] = [];
    const q = { user, pw: pw ?? null, wer: o.wer ?? 'lena' };
    let e = pamStapel(w, m[2], 'auth', q, melden); if (e === 'success') e = pamStapel(w, m[2], 'account', q, melden);
    return m[3] === 'ok' ? e === 'success' : m[3] === 'unbekannt' ? e === 'user_unknown' : e !== 'success';
  }
  if ((m = s.match(/^pamlimit:([\w-]+):(\w+):(\w+)=(\S+?)(?:\/(\S+))?$/))) { const l = pamLimit(w, m[1], m[2], m[3]); return !!l && l.soft === m[4] && (!m[5] || l.hard === m[5]); }
  if ((m = s.match(/^pwqual:(\w+):(.*)=(ok|nein)$/))) return (pwQualitaet(w, 'passwd', m[1], null, m[2], false) === null) === (m[3] === 'ok');
  if ((m = s.match(/^ldap:(srv1|werkstatt):(.+?)(?:~(.+))?$/))) {
    const sv = m[1] === 'srv1' ? x.srv1 : x.slapd.s; if (!sv) return false;
    const e = sv.eintraege.find((y) => normDn(y.dn) === normDn(m![2])); if (!e) return false;
    return !m[3] || new RegExp(m[3], 'm').test(ldifAus(e, null));
  }
  if ((m = s.match(/^ldapbind:(srv1|werkstatt):(.+)\/([^/]+)$/))) {
    const sv = m[1] === 'srv1' ? x.srv1 : x.slapd.s; if (!sv) return false;
    const e = sv.eintraege.find((y) => normDn(y.dn) === normDn(m![2])); const pw = m[3]; if (normDn(m[2]) === normDn(sv.rootdn)) return sv.rootpw === pw;
    return !!e && (e.a.userpassword ?? []).some((v) => v === pw || v === `{SSHA}${slappw(pw)}`);
  }
  if ((m = s.match(/^ldapacl:(srv1|werkstatt):(.+?):(\w+):(anonym|.+)=(\w+)$/))) {
    const sv = m[1] === 'srv1' ? x.srv1 : x.slapd.s; if (!sv) return false;
    const e = sv.eintraege.find((y) => normDn(y.dn) === normDn(m![2])); if (!e) return false;
    return aclRecht(sv, e, m[3].toLowerCase(), m[4] === 'anonym' ? null : m[4]) === m[5];
  }
  if (s === 'slapd:laeuft') return x.slapd.d.laeuft;
  if (s === 'slapd:installiert') return x.slapd.installiert;
  if ((m = s.match(/^slapd:loglevel~(.+)$/))) return !!x.slapd.s && new RegExp(m[1], 'i').test(x.slapd.s.loglevel);
  if ((m = s.match(/^slapd:index~(.+)$/))) return !!x.slapd.s && x.slapd.s.index.some((y) => new RegExp(m![1], 'i').test(y));
  if ((m = s.match(/^slapd:anzahl>=(\d+)$/))) return !!x.slapd.s && x.slapd.s.eintraege.length >= Number(m[1]);
  if (s === 'sssd:laeuft') return x.sssd.d.laeuft;
  if (s === 'sssd:tls') return !!x.sssd.domaene?.tls;
  if ((m = s.match(/^nss:(passwd|group):(\S+)$/))) return nssLdap(w, m[1] as 'passwd').some((y) => y.split(':')[0] === m![2]) || (m[1] === 'passwd' ? passwd(w) : gruppen(w)).some((y) => y[0] === m![2]);
  return false;
}
