// Systemsicherheit (LPIC-2 Topic 212): iptables und ip6tables mit den Tabellen filter und nat, Regeln, Ketten,
// Policies, Zählern, -L/-S, iptables-save/-restore und netfilter-persistent; ein Paketmodell für Weiterleitung,
// NAT und Portumleitung. Dazu vsftpd und Pure-FTPd mit ftp-Client, Anmeldeprüfung für sshd (AllowUsers,
// PermitRootLogin, Passwort/Schlüssel, Match), fail2ban mit Jails und Sperren, OpenVPN mit Konfigurationsprüfung
// und tun0. Ohne Welt-Option `schutz` bleibt alles wie bisher.
import type { Welt } from './shell';
import { meta } from './shell-dateien';
import { netzExtraSockets, type Sock, ns, adrHinzu } from './shell-netz';
import { ss, sshdText } from './shell-sicherheit';

type Ergebnis = { out: string; err?: string; code: number };
type B = (w: Welt, a: string[], stdin: string, root: boolean) => Ergebnis;
const ok = (out = ''): Ergebnis => ({ out, code: 0 });
const fehler = (err: string, code = 1): Ergebnis => ({ out: '', err, code });

export interface SchutzOptionen {
  router?: boolean;           // enp3s0 am Lagernetz 10.20.0.0/16 eingerichtet, iptables nicht installiert, Weiterleitung aus
  pakete?: string[];          // schon installiert (vsftpd, ftp, fail2ban, openvpn …), Dienste laufen
  regeln?: boolean;           // eine einfache Firewall ist schon aktiv (für spätere Missionen)
  ftp?: boolean;              // vsftpd nicht installiert, Paket verfügbar; Dateien in /srv/ftp
  ssh?: boolean;              // sshd mit Standardkonfiguration, Schlüssel für max auf max-pc
  fail2ban?: boolean;         // Angriffe auf sshd von 203.0.113.66 im auth.log, fail2ban nicht installiert
  vpn?: boolean;              // OpenVPN nicht installiert, CA aus easy-rsa in /etc/openvpn/server vorbereitet
  boss?: boolean;             // Freitagabend auf werkstatt: Fehler in Firewall, sshd, vsftpd und OpenVPN
}

// ---------------------------------------------------------------------------------------------------
// Stand
// ---------------------------------------------------------------------------------------------------
interface Regel {
  p?: string; pN?: boolean; s?: string; sN?: boolean; d?: string; dN?: boolean; i?: string; iN?: boolean; o?: string; oN?: boolean;
  m: string[]; sport?: string; sportN?: boolean; dport?: string; dportN?: boolean; dports?: string; sports?: string; syn?: boolean;
  state?: string[]; ctstate?: string[]; icmp?: string; comment?: string; limit?: string;
  j?: string; to?: string; toPorts?: string; rejectWith?: string; logPrefix?: string; logLevel?: string;
  pk: number; by: number;
}
interface Kette { policy?: string; regeln: Regel[]; pk: number; by: number }
type Tabelle = Record<string, Kette>;
interface Fw { t: Record<string, Tabelle>; benutzt: string[] }
interface Dienst { laeuft: boolean; enabled: boolean; pid: number; journal: { ms: number; text: string }[] }
interface Bann { ip: string; ms: number }
interface SStand {
  opt: SchutzOptionen;
  v4: Fw; v6: Fw;
  kernlog: string[];
  ftp: { d: Dienst; art: '' | 'vsftpd' | 'pure-ftpd'; geladen: Record<string, string> | null; pureOpt: string[] };
  f2b: { d: Dienst; bann: Record<string, Bann[]>; geladen: Record<string, Record<string, string>> | null };
  vpn: { d: Dienst; konf: string; tun: boolean; clients: string[] };
  sshVersuche: { ip: string; user: string; ok: boolean; ms: number }[];
}
type SW = Welt & { schutz?: SStand };
const st = (w: Welt) => (w as SW).schutz!;
export const schutzAktiv = (w: Welt) => !!(w as SW).schutz;

let K: { pfad: (w: Welt, p: string) => string; installieren: (w: Welt, namen: string[]) => void; dialog: (w: Welt, prompt: string, weiter: (z: string) => string) => void; schreiben: (w: Welt, p: string, t: string, anh: boolean, root: boolean) => string | null };
export function schutzKern(k: typeof K) { K = k; }

const rh = (w: Welt) => w.distro !== 'debian';
export const IPT_VERSION = '1.8.9'; const IPT_VERSION_RH = '1.8.10';
const iptV = (w: Welt) => (rh(w) ? IPT_VERSION_RH : IPT_VERSION);
const WERKSTATT = '192.168.1.23'; const LAGER_IP = '10.20.0.23';

function ordner(w: Welt, p: string, mode = 0o755, owner = 'root', group = owner) {
  const teile = p.split('/').filter(Boolean);
  for (let i = 1; i <= teile.length; i++) { const d = '/' + teile.slice(0, i).join('/'); if (!(d in w.fs)) { w.fs[d] = null; const m = meta(w, d); m.mode = 0o755; m.owner = 'root'; m.group = 'root'; } }
  const m = meta(w, p); m.mode = mode; m.owner = owner; m.group = group;
}
function datei(w: Welt, p: string, c: string, mode = 0o644, owner = 'root', group = owner) {
  const i = p.lastIndexOf('/'); if (i > 0 && !(p.slice(0, i) in w.fs)) ordner(w, p.slice(0, i));
  w.fs[p] = c; const m = meta(w, p); m.mode = mode; m.owner = owner; m.group = group; m.mtime = w.uhr;
}
const bin = (w: Welt, p: string) => { if (typeof w.fs[p] !== 'string') datei(w, p, '\u0007BIN:' + (30000 + p.length * 977), 0o755); };
const text = (w: Welt, p: string): string | null => { const t = w.fs[p]; return typeof t === 'string' ? t : null; };
const hat = (w: Welt, p: string) => typeof w.fs[p] === 'string';
const passwd = (w: Welt) => (text(w, '/etc/passwd') ?? '').split('\n').filter(Boolean).map((z) => z.split(':'));
const benutzer = (w: Welt, n: string) => passwd(w).find((z) => z[0] === n) ?? null;
const gruppenVon = (w: Welt, n: string) => (text(w, '/etc/group') ?? '').split('\n').filter(Boolean).map((z) => z.split(':')).filter((g) => g[3]?.split(',').includes(n) || benutzer(w, n)?.[3] === g[2]).map((g) => g[0]);
function dk(ms: number) { const d = new Date(ms + 3600000); const z = (x: number) => String(x).padStart(2, '0'); const M = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']; return `${M[d.getUTCMonth()]} ${z(d.getUTCDate())} ${z(d.getUTCHours())}:${z(d.getUTCMinutes())}:${z(d.getUTCSeconds())}`; }
function ctime(ms: number) { const d = new Date(ms + 3600000); const T = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat']; const M = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']; const z = (x: number) => String(x).padStart(2, '0'); return `${T[d.getUTCDay()]} ${M[d.getUTCMonth()]} ${String(d.getUTCDate()).padStart(2, ' ')} ${z(d.getUTCHours())}:${z(d.getUTCMinutes())}:${z(d.getUTCSeconds())} ${d.getUTCFullYear()}`; }
const dienst = (): Dienst => ({ laeuft: false, enabled: true, pid: 0, journal: [] });
let pidZ = 5200; const neuPid = () => ++pidZ;
function journal(w: Welt, d: Dienst, wer: string, txt: string) { w.uhr += 1000; d.journal.push({ ms: w.uhr, text: `${wer}: ${txt}` }); }

// ---------------------------------------------------------------------------------------------------
// Adressen
// ---------------------------------------------------------------------------------------------------
const ip4 = (s: string) => /^(\d{1,3})(\.\d{1,3}){3}$/.test(s) && s.split('.').every((x) => Number(x) <= 255);
const zahl4 = (ip: string) => ip.split('.').reduce((s, x) => s * 256 + Number(x), 0);
const ip4Von = (n: number) => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join('.');
function v6Ausschreiben(a: string): number[] | null {
  if (!/^[0-9a-fA-F:]+$/.test(a)) return null;
  const [l, r] = a.includes('::') ? a.split('::') : [a, null];
  const L = l ? l.split(':') : []; const R = r === null ? [] : r ? r.split(':') : [];
  if (r === null && L.length !== 8) return null;
  const mitte = 8 - L.length - R.length; if (mitte < 0) return null;
  const teile = [...L, ...Array(r === null ? 0 : mitte).fill('0'), ...R];
  if (teile.length !== 8 || teile.some((x) => !/^[0-9a-fA-F]{1,4}$/.test(x))) return null;
  return teile.map((x) => parseInt(x, 16));
}
function v6Kurz(t: number[]): string {
  let best = -1, len = 0; for (let i = 0; i < 8;) { if (t[i] !== 0) { i++; continue; } let j = i; while (j < 8 && t[j] === 0) j++; if (j - i > len && j - i > 1) { best = i; len = j - i; } i = j; }
  const h = t.map((x) => x.toString(16)); if (best < 0) return h.join(':');
  return h.slice(0, best).join(':') + '::' + h.slice(best + len).join(':');
}
/** Normiert ADRESSE[/MASKE]. Gibt null bei falscher Maske (Fehlertext in err). */
function netzNorm(s: string, v6: boolean): { netz: string; err?: string } {
  const [a, m] = s.split('/');
  if (!v6) {
    if (!ip4(a)) return { netz: '', err: `host/network \`${a}' not found` };
    let bits = 32;
    if (m !== undefined) { if (ip4(m)) bits = zahl4(m).toString(2).split('').filter((c) => c === '1').length; else if (/^\d+$/.test(m) && Number(m) <= 32) bits = Number(m); else return { netz: '', err: `invalid mask \`${m}' specified` }; }
    const n = bits === 0 ? 0 : Math.floor(zahl4(a) / 2 ** (32 - bits)) * 2 ** (32 - bits);
    return { netz: `${ip4Von(n)}/${bits}` };
  }
  const t = v6Ausschreiben(a); if (!t) return { netz: '', err: `host/network \`${a}' not found` };
  let bits = 128; if (m !== undefined) { if (/^\d+$/.test(m) && Number(m) <= 128) bits = Number(m); else return { netz: '', err: `invalid mask \`${m}' specified` }; }
  const n = t.map((x, i) => { const rest = Math.max(0, Math.min(16, bits - i * 16)); return rest === 16 ? x : rest === 0 ? 0 : x & (0xffff << (16 - rest)) & 0xffff; });
  return { netz: `${v6Kurz(n)}/${bits}` };
}
function imNetz(ip: string, netz: string, v6: boolean): boolean {
  const [a, b] = netz.split('/'); const bits = Number(b);
  if (!v6) { if (!ip4(ip)) return false; return bits === 0 || Math.floor(zahl4(ip) / 2 ** (32 - bits)) === Math.floor(zahl4(a) / 2 ** (32 - bits)); }
  const x = v6Ausschreiben(ip); const y = v6Ausschreiben(a); if (!x || !y) return false;
  for (let i = 0; i < 8; i++) { const rest = Math.max(0, Math.min(16, bits - i * 16)); if (rest === 0) break; const mk = (0xffff << (16 - rest)) & 0xffff; if ((x[i] & mk) !== (y[i] & mk)) return false; }
  return true;
}

// ---------------------------------------------------------------------------------------------------
// Dienste und Ports aus /etc/services
// ---------------------------------------------------------------------------------------------------
function dienste(w: Welt): { name: string; port: number; proto: string; alias: string[] }[] {
  return (text(w, '/etc/services') ?? '').split('\n').map((z) => z.replace(/#.*/, '').trim()).filter(Boolean).map((z) => { const [n, pp, ...al] = z.split(/\s+/); const [p, pr] = (pp ?? '').split('/'); return { name: n, port: Number(p), proto: pr, alias: al }; }).filter((d) => d.port > 0);
}
function portZahl(w: Welt, s: string, proto: string): number | null {
  if (/^\d+$/.test(s)) { const n = Number(s); return n <= 65535 ? n : null; }
  const d = dienste(w).find((x) => (x.name === s || x.alias.includes(s)) && (x.proto === proto || !proto)); return d ? d.port : null;
}
const portName = (w: Welt, n: number, proto: string) => dienste(w).find((x) => x.port === n && x.proto === proto)?.name ?? String(n);
/** Prüft einen Port oder Bereich (a:b, a:, :b) und gibt ihn normiert zurück. */
function portSpez(w: Welt, s: string, proto: string): string | null {
  if (s.includes(':')) { const [a, b] = s.split(':'); const x = a === '' ? 0 : portZahl(w, a, proto); const y = b === '' ? 65535 : portZahl(w, b, proto); if (x === null || y === null) return null; return `${x}:${y}`; }
  const n = portZahl(w, s, proto); return n === null ? null : String(n);
}
const portTrifft = (spez: string, p: number) => { if (spez.includes(':')) { const [a, b] = spez.split(':').map(Number); return p >= a && p <= b; } return Number(spez) === p; };

const PROTO: Record<string, number> = { all: 0, icmp: 1, tcp: 6, udp: 17, 'ipv6-icmp': 58, icmpv6: 58, esp: 50, ah: 51, sctp: 132, gre: 47 };
const ICMP: Record<string, string> = { 'echo-reply': '0', pong: '0', 'destination-unreachable': '3', 'echo-request': '8', ping: '8', 'time-exceeded': '11', any: '255' };
const ICMP_NAME: Record<string, string> = { '0': 'echo-reply', '3': 'destination-unreachable', '8': 'echo-request', '11': 'time-exceeded', '255': 'any' };
const TABELLEN: Record<string, string[]> = { filter: ['INPUT', 'FORWARD', 'OUTPUT'], nat: ['PREROUTING', 'INPUT', 'OUTPUT', 'POSTROUTING'], mangle: ['PREROUTING', 'INPUT', 'FORWARD', 'OUTPUT', 'POSTROUTING'], raw: ['PREROUTING', 'OUTPUT'] };
const ZIELE = ['ACCEPT', 'DROP', 'REJECT', 'LOG', 'RETURN', 'MASQUERADE', 'SNAT', 'DNAT', 'REDIRECT', 'QUEUE', 'MARK'];

function leeresFw(): Fw {
  const t: Record<string, Tabelle> = {};
  for (const [n, ks] of Object.entries(TABELLEN)) { t[n] = {}; for (const k of ks) t[n][k] = { policy: 'ACCEPT', regeln: [], pk: 0, by: 0 }; }
  return { t, benutzt: [] };
}

// ---------------------------------------------------------------------------------------------------
// iptables: Befehlszeile lesen
// ---------------------------------------------------------------------------------------------------
interface Auftrag { cmd: string; kette?: string; kette2?: string; nr?: number; tab: string; regel: Regel; n: boolean; v: boolean; x: boolean; zeilen: boolean; target?: string }
class IptFehler { constructor(public text: string, public code: number, public hilfe = true) {} }

function regelLesen(w: Welt, a: string[], v6: boolean, start: { tab: string }): Auftrag {
  const r: Regel = { m: [], pk: 0, by: 0 }; const auf: Auftrag = { cmd: '', tab: start.tab, regel: r, n: false, v: false, x: false, zeilen: false };
  let neg = false; const mods = new Set<string>();
  const wert = (i: number, opt: string) => { if (i >= a.length || (a[i].startsWith('-') && a[i] !== '-' && !/^-\d/.test(a[i]))) throw new IptFehler(`option "${opt}" requires an argument`, 2); return a[i]; };
  const cmdSetzen = (c: string) => { if (auf.cmd) throw new IptFehler('Cannot use -' + c + ' with -' + auf.cmd, 2); auf.cmd = c; };
  const kurz: Record<string, string> = { '--append': '-A', '--insert': '-I', '--delete': '-D', '--replace': '-R', '--flush': '-F', '--list': '-L', '--list-rules': '-S', '--new-chain': '-N', '--delete-chain': '-X', '--policy': '-P', '--zero': '-Z', '--check': '-C', '--rename-chain': '-E', '--table': '-t', '--protocol': '-p', '--source': '-s', '--src': '-s', '--destination': '-d', '--dst': '-d', '--in-interface': '-i', '--out-interface': '-o', '--jump': '-j', '--match': '-m', '--numeric': '-n', '--verbose': '-v', '--exact': '-x', '--goto': '-g', '--to': '--to-destination' };
  for (let i = 0; i < a.length; i++) {
    let x = kurz[a[i]] ?? a[i];
    if (x === '!') { neg = true; continue; }
    // gebündelte Kurzoptionen wie -nvL
    if (/^-[nvxL]{2,}$/.test(x)) { const rest = x.slice(1).split('').map((c) => '-' + c); a.splice(i, 1, ...rest); x = a[i]; }
    const nimm = () => { const v = wert(i + 1, x); i++; return v; };
    const negWeg = () => { const n = neg; neg = false; return n; };
    switch (x) {
      case '-A': case '-I': case '-D': case '-R': case '-C': case '-N': case '-P': case '-E': cmdSetzen(x.slice(1)); auf.kette = nimm();
        if (x === '-P') auf.target = wert(i + 1, x), i++;
        else if (x === '-E') auf.kette2 = wert(i + 1, x), i++;
        else if ((x === '-I' || x === '-D' || x === '-R') && a[i + 1] !== undefined && /^\d+$/.test(a[i + 1])) { auf.nr = Number(a[i + 1]); i++; }
        else if (x === '-R') throw new IptFehler('option "-R" requires an argument', 2);
        break;
      case '-F': case '-L': case '-S': case '-X': case '-Z': cmdSetzen(x.slice(1)); if (a[i + 1] !== undefined && !a[i + 1].startsWith('-')) { auf.kette = a[i + 1]; i++; } break;
      case '-t': auf.tab = nimm(); if (!TABELLEN[auf.tab]) throw new IptFehler(`table '${auf.tab}' does not exist\nPerhaps ${v6 ? 'ip6tables' : 'iptables'} or your kernel needs to be upgraded.`, 3, false); break;
      case '-p': { const v = nimm().toLowerCase(); if (!(v in PROTO) && !/^\d+$/.test(v)) throw new IptFehler(`unknown protocol "${v}" specified`, 2); r.p = v === 'icmpv6' ? 'ipv6-icmp' : v; r.pN = negWeg(); break; }
      case '-s': case '-d': { const v = nimm(); const nn = netzNorm(v, v6); if (nn.err) throw new IptFehler(nn.err, 2); const full = v6 ? nn.netz : nn.netz; if (x === '-s') { r.s = full; r.sN = negWeg(); } else { r.d = full; r.dN = negWeg(); } break; }
      case '-i': r.i = nimm(); r.iN = negWeg(); break;
      case '-o': r.o = nimm(); r.oN = negWeg(); break;
      case '-j': case '-g': r.j = nimm(); break;
      case '-m': { const v = nimm(); if (!['state', 'conntrack', 'multiport', 'comment', 'limit', 'tcp', 'udp', 'icmp', 'icmp6', 'mac', 'iprange', 'recent'].includes(v)) throw new IptFehler(`Couldn't load match \`${v}':No such file or directory`, 2); mods.add(v); if (!['tcp', 'udp', 'icmp', 'icmp6'].includes(v)) r.m.push(v); break; }
      case '-n': auf.n = true; break;
      case '-v': auf.v = true; break;
      case '-x': auf.x = true; break;
      case '-w': case '--wait': if (a[i + 1] && /^\d+$/.test(a[i + 1])) i++; break;
      case '--line-numbers': auf.zeilen = true; break;
      case '--dport': case '--destination-port': case '--sport': case '--source-port': {
        if (!r.p || !['tcp', 'udp', 'sctp'].includes(r.p)) throw new IptFehler(`unknown option "${a[i]}"`, 2);
        const v = nimm(); const sp = portSpez(w, v, r.p); if (sp === null) throw new IptFehler(`invalid port/service \`${v}' specified`, 2);
        if (x === '--dport' || x === '--destination-port') { r.dport = sp; r.dportN = negWeg(); } else { r.sport = sp; r.sportN = negWeg(); }
        break;
      }
      case '--syn': if (r.p !== 'tcp') throw new IptFehler(`unknown option "--syn"`, 2); r.syn = true; break;
      case '--dports': case '--sports': {
        if (!mods.has('multiport')) throw new IptFehler(`unknown option "${x}"`, 2);
        if (!r.p || !['tcp', 'udp'].includes(r.p)) throw new IptFehler('multiport needs `-p tcp\', `-p udp\', `-p udplite\', `-p sctp\' or `-p dccp\'', 2);
        const v = nimm(); const teile = v.split(','); const out: string[] = [];
        for (const t of teile) { const sp = portSpez(w, t, r.p); if (sp === null) throw new IptFehler(`invalid port/service \`${t}' specified`, 2); out.push(sp); }
        if (x === '--dports') r.dports = out.join(','); else r.sports = out.join(',');
        break;
      }
      case '--state': case '--ctstate': {
        if (!mods.has(x === '--state' ? 'state' : 'conntrack')) throw new IptFehler(`unknown option "${x}"`, 2);
        const v = nimm().toUpperCase().split(','); const gut = ['NEW', 'ESTABLISHED', 'RELATED', 'INVALID', 'UNTRACKED', 'SNAT', 'DNAT'];
        const f = v.find((s) => !gut.includes(s)); if (f) throw new IptFehler(`Bad ${x === '--state' ? 'state' : 'ctstate'} "${f}"`, 2);
        if (x === '--state') r.state = v; else r.ctstate = v;
        break;
      }
      case '--icmp-type': case '--icmpv6-type': {
        if (r.p !== 'icmp' && r.p !== 'ipv6-icmp') throw new IptFehler(`unknown option "${x}"`, 2);
        const v = nimm(); const n = /^\d+$/.test(v) ? v : ICMP[v]; if (n === undefined) throw new IptFehler(`Invalid ICMP type \`${v}'`, 2); r.icmp = n; break;
      }
      case '--comment': if (!mods.has('comment')) throw new IptFehler(`unknown option "--comment"`, 2); r.comment = nimm(); break;
      case '--limit': if (!mods.has('limit')) throw new IptFehler(`unknown option "--limit"`, 2); r.limit = nimm(); break;
      case '--limit-burst': if (!mods.has('limit')) throw new IptFehler(`unknown option "--limit-burst"`, 2); nimm(); break;
      case '--to-destination': case '--to-source': case '--to-ports': case '--reject-with': case '--log-prefix': case '--log-level': {
        const passt: Record<string, string[]> = { '--to-destination': ['DNAT'], '--to-source': ['SNAT'], '--to-ports': ['REDIRECT', 'MASQUERADE'], '--reject-with': ['REJECT'], '--log-prefix': ['LOG'], '--log-level': ['LOG'] };
        if (!r.j || !passt[x].includes(r.j)) throw new IptFehler(`unknown option "${a[i]}"`, 2);
        const v = nimm();
        if (x === '--to-destination' || x === '--to-source') { const [h] = v.split(':'); if (!ip4(h) && !v6) throw new IptFehler(`Bad IP address "${h}"`, 2); r.to = v; }
        else if (x === '--to-ports') r.toPorts = v;
        else if (x === '--reject-with') { if (!['icmp-port-unreachable', 'icmp-net-unreachable', 'icmp-host-unreachable', 'icmp-proto-unreachable', 'icmp-net-prohibited', 'icmp-host-prohibited', 'icmp-admin-prohibited', 'tcp-reset', 'icmp6-port-unreachable', 'icmp6-adm-prohibited', 'adm-prohibited'].includes(v)) throw new IptFehler(`unknown reject type "${v}"`, 2); r.rejectWith = v; }
        else if (x === '--log-prefix') r.logPrefix = v;
        else r.logLevel = v;
        break;
      }
      case '-h': case '--help': auf.cmd = 'h'; return auf;
      case '-V': case '--version': auf.cmd = 'V'; return auf;
      default: throw new IptFehler(x.startsWith('-') ? `unknown option "${a[i]}"` : `Bad argument \`${a[i]}'`, 2);
    }
    if (neg && !['!'].includes(x)) { /* ! gilt nur für die nächste Option */ }
  }
  if (r.dport && r.p && !r.m.includes(r.p)) r.m.unshift(r.p);
  if (r.sport && r.p && !r.m.includes(r.p)) r.m.unshift(r.p);
  if (r.syn && !r.m.includes('tcp')) r.m.unshift('tcp');
  if (r.icmp && r.p) r.m.unshift(r.p === 'icmp' ? 'icmp' : 'icmp6');
  return auf;
}

// ---------------------------------------------------------------------------------------------------
// iptables: Ausgabe
// ---------------------------------------------------------------------------------------------------
function regelS(r: Regel, v6: boolean): string {
  const t: string[] = [];
  const mit = (n: boolean | undefined, s: string) => (n ? `! ${s}` : s);
  const adr = (x: string) => (!v6 && x.endsWith('/32')) || (v6 && x.endsWith('/128')) ? x : x;
  if (r.s) t.push(mit(r.sN, `-s ${adr(r.s)}`));
  if (r.d) t.push(mit(r.dN, `-d ${adr(r.d)}`));
  if (r.i) t.push(mit(r.iN, `-i ${r.i}`));
  if (r.o) t.push(mit(r.oN, `-o ${r.o}`));
  if (r.p) t.push(mit(r.pN, `-p ${r.p}`));
  const ms = [...r.m];
  for (const m of ms) {
    if (m === 'tcp' || m === 'udp') { const z = [`-m ${m}`]; if (r.sport) z.push(mit(r.sportN, `--sport ${r.sport}`)); if (r.dport) z.push(mit(r.dportN, `--dport ${r.dport}`)); if (r.syn) z.push('--tcp-flags FIN,SYN,RST,ACK SYN'); t.push(z.join(' ')); }
    else if (m === 'icmp') t.push(`-m icmp --icmp-type ${r.icmp}`);
    else if (m === 'icmp6') t.push(`-m icmp6 --icmpv6-type ${r.icmp}`);
    else if (m === 'state') t.push(`-m state --state ${ordneStatus(r.state!)}`);
    else if (m === 'conntrack') t.push(`-m conntrack --ctstate ${ordneStatus(r.ctstate!)}`);
    else if (m === 'multiport') t.push(`-m multiport${r.sports ? ` --sports ${r.sports}` : ''}${r.dports ? ` --dports ${r.dports}` : ''}`);
    else if (m === 'comment') t.push(`-m comment --comment ${/\s/.test(r.comment ?? '') ? `"${r.comment}"` : r.comment}`);
    else if (m === 'limit') t.push(`-m limit --limit ${r.limit ?? '3/hour'}`);
  }
  if (r.j) {
    let j = `-j ${r.j}`;
    if (r.j === 'DNAT') j += ` --to-destination ${r.to}`;
    if (r.j === 'SNAT') j += ` --to-source ${r.to}`;
    if ((r.j === 'REDIRECT' || r.j === 'MASQUERADE') && r.toPorts) j += ` --to-ports ${r.toPorts}`;
    if (r.j === 'REJECT') j += ` --reject-with ${r.rejectWith ?? (v6 ? 'icmp6-port-unreachable' : 'icmp-port-unreachable')}`;
    if (r.j === 'LOG') { if (r.logPrefix !== undefined) j += ` --log-prefix "${r.logPrefix}"`; if (r.logLevel && r.logLevel !== '4' && r.logLevel !== 'warning' && r.logLevel !== 'warn') j += ` --log-level ${r.logLevel}`; }
    t.push(j);
  }
  return t.join(' ');
}
const ordneStatus = (s: string[]) => ['INVALID', 'NEW', 'RELATED', 'ESTABLISHED', 'UNTRACKED', 'SNAT', 'DNAT'].filter((x) => s.includes(x)).join(',');
const LEVEL: Record<string, string> = { '0': 'emerg', '1': 'alert', '2': 'crit', '3': 'err', '4': 'warn', '5': 'notice', '6': 'info', '7': 'debug', warning: 'warn', error: 'err' };

function extras(w: Welt, r: Regel, n: boolean, v6: boolean): string {
  const z: string[] = [];
  const pn = (p: string, proto: string) => (n ? p : p.includes(':') ? p.split(':').map((x) => portName(w, Number(x), proto)).join(':') : portName(w, Number(p), proto));
  for (const m of r.m) {
    if (m === 'tcp' || m === 'udp') {
      const t = [m];
      if (r.sport) t.push(`${r.sport.includes(':') ? 'spts' : 'spt'}:${r.sportN ? '!' : ''}${pn(r.sport, m)}`);
      if (r.dport) t.push(`${r.dport.includes(':') ? 'dpts' : 'dpt'}:${r.dportN ? '!' : ''}${pn(r.dport, m)}`);
      if (r.syn) t.push(n ? 'flags:0x17/0x02' : 'flags:FIN,SYN,RST,ACK/SYN');
      z.push(t.join(' '));
    } else if (m === 'icmp') z.push(n ? `icmptype ${r.icmp}` : `icmp ${ICMP_NAME[r.icmp!] ?? r.icmp}`);
    else if (m === 'icmp6') z.push(n ? `ipv6-icmptype ${r.icmp}` : `ipv6-icmp ${r.icmp}`);
    else if (m === 'state') z.push(`state ${ordneStatus(r.state!)}`);
    else if (m === 'conntrack') z.push(`ctstate ${ordneStatus(r.ctstate!)}`);
    else if (m === 'multiport') z.push(`multiport ${r.dports ? 'dports ' + r.dports.split(',').map((p) => pn(p, r.p!)).join(',') : 'sports ' + r.sports!.split(',').map((p) => pn(p, r.p!)).join(',')}`);
    else if (m === 'comment') z.push(`/* ${r.comment} */`);
    else if (m === 'limit') z.push(`limit: avg ${r.limit ?? '3/hour'} burst 5`);
  }
  if (r.j === 'REJECT') z.push(`reject-with ${r.rejectWith ?? (v6 ? 'icmp6-port-unreachable' : 'icmp-port-unreachable')}`);
  if (r.j === 'LOG') { const lv = r.logLevel ?? '4'; z.push(n ? `LOG flags 0 level ${/^\d$/.test(lv) ? lv : Object.keys(LEVEL).find((k) => LEVEL[k] === (LEVEL[lv] ?? lv) && /^\d$/.test(k)) ?? lv}${r.logPrefix !== undefined ? ` prefix "${r.logPrefix}"` : ''}` : `LOG level ${LEVEL[lv] ?? lv}${r.logPrefix !== undefined ? ` prefix "${r.logPrefix}"` : ''}`); }
  if (r.j === 'DNAT' || r.j === 'SNAT') z.push(`to:${r.to}`);
  if (r.j === 'REDIRECT' && r.toPorts) z.push(`redir ports ${r.toPorts}`);
  if (r.j === 'MASQUERADE' && r.toPorts) z.push(`masq ports: ${r.toPorts}`);
  return z.join(' ');
}
function zahlK(n: number, exakt: boolean) {
  if (exakt) return String(n);
  for (const [g, s] of [[1e12, 'T'], [1e9, 'G'], [1e6, 'M'], [1e5, 'K']] as const) if (n >= g * (s === 'K' ? 1 : 1)) return s === 'K' ? `${Math.floor(n / 1000)}K` : `${Math.floor(n / g)}${s}`;
  return String(n);
}
function liste(w: Welt, fw: Fw, tab: string, kette: string | undefined, o: { n: boolean; v: boolean; x: boolean; zeilen: boolean }, v6: boolean): string {
  const T = fw.t[tab]; const namen = kette ? [kette] : [...TABELLEN[tab], ...Object.keys(T).filter((k) => !TABELLEN[tab].includes(k))];
  const numProto = o.n && rh(w);
  const any = v6 ? '::/0' : '0.0.0.0/0';
  const blocks: string[] = [];
  for (const k of namen) {
    const c = T[k];
    const refs = Object.values(T).reduce((s, x) => s + x.regeln.filter((r) => r.j === k).length, 0);
    const kopf = c.policy !== undefined && TABELLEN[tab].includes(k) ? `Chain ${k} (policy ${c.policy}${o.v ? ` ${zahlK(c.pk, o.x)} packets, ${zahlK(c.by, o.x)} bytes` : ''})` : `Chain ${k} (${refs} references)`;
    const zeilen = [kopf];
    const hdr = `${o.zeilen ? 'num  ' : ''}${o.v ? (o.x ? '    pkts      bytes ' : ' pkts bytes ') : ''}target     prot opt ${o.v ? 'in     out     ' : ''}source               destination         `;
    zeilen.push(o.zeilen && o.v ? hdr.replace('num   pkts', 'num   pkts') : hdr);
    c.regeln.forEach((r, i) => {
      const prot = r.p ? (numProto ? String(PROTO[r.p] ?? r.p) : r.p) : numProto ? '0' : 'all';
      const adr = (x: string | undefined) => { if (!x) return o.n ? any : 'anywhere'; const [a, b] = x.split('/'); return (!v6 && b === '32') || (v6 && b === '128') ? a : x; };
      const src = (r.sN ? '!' : ' ') + adr(r.s); const dst = (r.dN ? '!' : ' ') + adr(r.d);
      const ifn = (x: string | undefined, neg?: boolean) => ((neg ? '!' : '') + (x ?? (o.n ? '*' : 'any'))).padEnd(6) + ' ';
      let z = '';
      if (o.zeilen) z += String(i + 1).padEnd(o.v ? 4 : 4) + ' ';
      if (o.v) z += o.x ? `${String(r.pk).padStart(8)} ${String(r.by).padStart(8)} ` : `${zahlK(r.pk, false).padStart(5)} ${zahlK(r.by, false).padStart(5)} `;
      const tg = r.j ?? ''; z += `${tg.length >= 10 ? tg + ' ' : tg.padEnd(10)} ${prot.padEnd(4)} -- ${o.v ? ' ' + ifn(r.i, r.iN) + ifn(r.o, r.oN) : ''}${src.padEnd(20)} ${dst.padEnd(20)} `;
      const e = extras(w, r, o.n, v6); z = e ? z + ' ' + e : z;
      zeilen.push(z);
    });
    blocks.push(zeilen.join('\n'));
  }
  return blocks.join('\n\n');
}
function speichern(w: Welt, fw: Fw, v6: boolean, nurTab?: string, zaehler = false): string {
  const kopf = `${v6 ? 'ip6tables' : 'iptables'}-save v${iptV(w)} (nf_tables)`;
  const out: string[] = [];
  for (const tab of Object.keys(TABELLEN)) {
    if (nurTab ? tab !== nurTab : !fw.benutzt.includes(tab)) continue;
    const T = fw.t[tab]; const z = `on ${ctime(w.uhr)}`;
    out.push(`# Generated by ${kopf} ${z}`, `*${tab}`);
    for (const k of TABELLEN[tab]) out.push(`:${k} ${T[k].policy} [${zaehler ? `${T[k].pk}:${T[k].by}` : '0:0'}]`);
    for (const k of Object.keys(T).filter((x) => !TABELLEN[tab].includes(x))) out.push(`:${k} - [0:0]`);
    for (const k of Object.keys(T)) for (const r of T[k].regeln) out.push(`${zaehler ? `[${r.pk}:${r.by}] ` : ''}-A ${k} ${regelS(r, v6)}`.replace(/ $/, ''));
    out.push('COMMIT', `# Completed ${z}`);
  }
  return out.join('\n');
}
const gleich = (a: Regel, b: Regel, v6: boolean) => regelS(a, v6) === regelS(b, v6);

/** Führt einen iptables-Auftrag aus. */
function iptAusfuehren(w: Welt, a: string[], v6: boolean, root: boolean, fwIn?: Fw): Ergebnis {
  const prog = v6 ? 'ip6tables' : 'iptables'; const V = `${prog} v${iptV(w)} (nf_tables)`;
  const hilfe = `Try \`${prog} -h' or '${prog} --help' for more information.`;
  let auf: Auftrag;
  try { auf = regelLesen(w, [...a], v6, { tab: 'filter' }); } catch (e) { if (e instanceof IptFehler) return fehler(`${e.text.startsWith('Bad argument') ? '' : V + ': '}${e.text}${e.hilfe ? '\n' + hilfe : ''}`, e.code); throw e; }
  if (auf.cmd === 'V') return ok(V);
  if (auf.cmd === 'h') return ok(`${V}\n\nUsage: ${prog} -[ACD] chain rule-specification [options]\n       ${prog} -I chain [rulenum] rule-specification [options]\n       ${prog} -R chain rulenum rule-specification [options]\n       ${prog} -D chain rulenum [options]\n       ${prog} -[LS] [chain [rulenum]] [options]\n       ${prog} -[FZ] [chain] [options]\n       ${prog} -[NX] chain\n       ${prog} -E old-chain-name new-chain-name\n       ${prog} -P chain target [options]\n       ${prog} -h (print this help information)`);
  if (!root) return fehler(`${V}: Could not fetch rule set generation id: Permission denied (you must be root)`, 4);
  if (!auf.cmd) return fehler(`${V}: no command specified\n${hilfe}`, 2);
  const s = st(w); const fw = fwIn ?? (v6 ? s.v6 : s.v4); const T = fw.t[auf.tab]; const r = auf.regel;
  const builtin = TABELLEN[auf.tab];
  const nutzen = () => { if (!fw.benutzt.includes(auf.tab)) fw.benutzt.push(auf.tab); };
  const keineKette = () => fehler(`${prog}: No chain/target/match by that name.`);
  const regelPruefen = (): Ergebnis | null => {
    if (!r.j) return null;
    const k = auf.kette!;
    if (auf.tab === 'nat' && ['DROP', 'REJECT'].includes(r.j)) return fehler(`${V}: \nThe "nat" table is not intended for filtering, the use of DROP is therefore inhibited.\n\n\n${hilfe}`, 2);
    if (!ZIELE.includes(r.j) && !T[r.j]) return fehler(`${V}: Chain '${r.j}' does not exist\n${hilfe}`, 2);
    if (r.j === 'DNAT' && !r.to) return fehler(`${V}: DNAT: option "--to-destination" must be specified\n\n${hilfe}`, 2);
    if (r.j === 'SNAT' && !r.to) return fehler(`${V}: SNAT: option "--to-source" must be specified\n\n${hilfe}`, 2);
    const io: Record<string, string> = { INPUT: 'o', PREROUTING: 'o', OUTPUT: 'i', POSTROUTING: 'i' };
    if (builtin.includes(k) && io[k] && (io[k] === 'o' ? r.o : r.i)) return fehler(`${V}: Can't use -${io[k]} with ${k}\n\n${hilfe}`, 2);
    const natOk: Record<string, string[]> = { MASQUERADE: ['POSTROUTING'], SNAT: ['POSTROUTING', 'INPUT'], DNAT: ['PREROUTING', 'OUTPUT'], REDIRECT: ['PREROUTING', 'OUTPUT'] };
    if (natOk[r.j] && (auf.tab !== 'nat' || (builtin.includes(k) && !natOk[r.j].includes(k)))) return fehler(`${V}:  RULE_${auf.cmd === 'I' ? 'INSERT' : auf.cmd === 'R' ? 'REPLACE' : 'APPEND'} failed (Invalid argument): rule in chain ${k}`, 4);
    return null;
  };
  switch (auf.cmd) {
    case 'A': case 'I': case 'R': case 'C': {
      const k = auf.kette!; if (!T[k]) return keineKette();
      const f = regelPruefen(); if (f) return f;
      if (auf.cmd === 'C') return T[k].regeln.some((x) => gleich(x, r, v6)) ? ok() : fehler(`${prog}: Bad rule (does a matching rule exist in that chain?).`);
      nutzen();
      if (auf.cmd === 'A') T[k].regeln.push(r);
      else if (auf.cmd === 'I') { const n = auf.nr ?? 1; if (n < 1 || n > T[k].regeln.length + 1) return fehler(`${prog}: Index of insertion too big.`); T[k].regeln.splice(n - 1, 0, r); }
      else { const n = auf.nr!; if (n < 1 || n > T[k].regeln.length) return fehler(`${prog}: Index of replacement too big.`); T[k].regeln[n - 1] = r; }
      return ok();
    }
    case 'D': {
      const k = auf.kette!; if (!T[k]) return keineKette();
      if (auf.nr !== undefined) { if (auf.nr < 1 || auf.nr > T[k].regeln.length) return fehler(`${prog}: Index of deletion too big.`); T[k].regeln.splice(auf.nr - 1, 1); nutzen(); return ok(); }
      const i = T[k].regeln.findIndex((x) => gleich(x, r, v6)); if (i < 0) return fehler(`${prog}: Bad rule (does a matching rule exist in that chain?).`);
      T[k].regeln.splice(i, 1); nutzen(); return ok();
    }
    case 'P': {
      const k = auf.kette!; const t = auf.target!;
      if (!builtin.includes(k)) return fehler(`${prog}: Bad built-in chain name.`);
      if (auf.tab === 'nat' && t === 'DROP') return fehler(`${V}: \nThe "nat" table is not intended for filtering, the use of DROP is therefore inhibited.\n\n\n${hilfe}`, 2);
      if (!['ACCEPT', 'DROP'].includes(t)) return fehler(`${prog}: Bad policy name. Run \`dmesg' for more information.`);
      T[k].policy = t; nutzen(); return ok();
    }
    case 'N': { const k = auf.kette!; if (T[k]) return fehler(`${prog}: Chain already exists.`); T[k] = { regeln: [], pk: 0, by: 0 }; nutzen(); return ok(); }
    case 'E': { const k = auf.kette!; if (!T[k] || builtin.includes(k)) return keineKette(); if (T[auf.kette2!]) return fehler(`${prog}: File exists.`); T[auf.kette2!] = T[k]; delete T[k]; for (const c of Object.values(T)) for (const x of c.regeln) if (x.j === k) x.j = auf.kette2; nutzen(); return ok(); }
    case 'X': {
      const ziele = auf.kette ? [auf.kette] : Object.keys(T).filter((x) => !builtin.includes(x));
      for (const k of ziele) {
        if (!T[k]) return keineKette();
        if (builtin.includes(k)) return fehler(`${prog}: Can't delete built-in chain.`, 1);
        const refs = Object.values(T).some((c) => c.regeln.some((x) => x.j === k));
        if (refs) return fehler(`${V}:  CHAIN_DEL failed (Device or resource busy): chain ${k}`, 4);
        if (T[k].regeln.length) return fehler(`${V}:  CHAIN_DEL failed (Device or resource busy): chain ${k}`, 4);
      }
      for (const k of ziele) delete T[k]; if (ziele.length) nutzen(); return ok();
    }
    case 'F': { const ks = auf.kette ? [auf.kette] : Object.keys(T); for (const k of ks) { if (!T[k]) return keineKette(); T[k].regeln = []; } return ok(); }
    case 'Z': { const ks = auf.kette ? [auf.kette] : Object.keys(T); for (const k of ks) { if (!T[k]) return keineKette(); T[k].pk = 0; T[k].by = 0; for (const x of T[k].regeln) { x.pk = 0; x.by = 0; } } return ok(); }
    case 'L': { if (auf.kette && !T[auf.kette]) return keineKette(); return ok(liste(w, fw, auf.tab, auf.kette, auf, v6)); }
    case 'S': {
      if (auf.kette && !T[auf.kette]) return keineKette();
      const ks = auf.kette ? [auf.kette] : Object.keys(T); const out: string[] = [];
      for (const k of ks) out.push(builtin.includes(k) ? `-P ${k} ${T[k].policy}` : `-N ${k}`);
      for (const k of ks) for (const x of T[k].regeln) out.push(`-A ${k} ${regelS(x, v6)}`.replace(/ $/, '') + (auf.v ? ` -c ${x.pk} ${x.by}` : ''));
      return ok(out.join('\n'));
    }
  }
  return fehler(`${V}: unknown command\n${hilfe}`, 2);
}

/** iptables-restore: liest das Format von iptables-save. */
function wiederherstellen(w: Welt, t: string, v6: boolean, root: boolean, test: boolean, noflush: boolean): Ergebnis {
  const prog = `${v6 ? 'ip6tables' : 'iptables'}-restore`;
  if (!root) return fehler(`${prog} v${iptV(w)} (nf_tables): Could not fetch rule set generation id: Permission denied (you must be root)`, 4);
  const s = st(w); const alt = v6 ? s.v6 : s.v4; const neu: Fw = structuredClone(alt);
  const zeilen = t.split('\n'); let tab: string | null = null; const gesehen: string[] = [];
  for (let i = 0; i < zeilen.length; i++) {
    const z = zeilen[i].trim(); if (!z || z.startsWith('#')) continue;
    if (z.startsWith('*')) {
      if (tab) return fehler(`${prog}: COMMIT expected at line ${i + 1}`);
      tab = z.slice(1); if (!TABELLEN[tab]) return fehler(`${prog} v${iptV(w)} (nf_tables): table '${tab}' does not exist\nError occurred at line: ${i + 1}\nTry \`${prog} -h' or '${prog} --help' for more information.`, 2);
      if (!noflush) { const leer = leeresFw().t[tab]; neu.t[tab] = leer; }
      if (!neu.benutzt.includes(tab)) neu.benutzt.push(tab); gesehen.push(tab); continue;
    }
    if (z === 'COMMIT') { if (!tab) return fehler(`${prog}: COMMIT expected at line ${i + 1}`); tab = null; continue; }
    if (!tab) return fehler(`${prog}: no command specified\nError occurred at line: ${i + 1}`, 2);
    if (z.startsWith(':')) {
      const [k, pol] = z.slice(1).split(/\s+/);
      if (TABELLEN[tab].includes(k)) { if (!['ACCEPT', 'DROP'].includes(pol)) return fehler(`${prog}: Bad policy name. Run \`dmesg' for more information.\nError occurred at line: ${i + 1}`); neu.t[tab][k].policy = pol; }
      else if (!neu.t[tab][k]) neu.t[tab][k] = { regeln: [], pk: 0, by: 0 };
      continue;
    }
    const woerter = (z.replace(/^\[\d+:\d+\]\s*/, '').match(/"[^"]*"|\S+/g) ?? []).map((x) => x.replace(/^"(.*)"$/, '$1'));
    const r = iptAusfuehren(w, ['-t', tab, ...woerter], v6, true, neu);
    if (r.code !== 0) return fehler(`${(r.err ?? '').replace(/^ip6?tables v/, `${prog} v`).replace(/\nTry .*$/, '')}\nError occurred at line: ${i + 1}\nTry \`${prog} -h' or '${prog} --help' for more information.`, r.code);
  }
  if (tab) return fehler(`${prog}: COMMIT expected at line ${zeilen.filter((x, j) => j < zeilen.length).length + (t.endsWith('\n') ? 0 : 1)}`);
  if (!test) { if (v6) s.v6 = neu; else s.v4 = neu; }
  return ok();
}

// ---------------------------------------------------------------------------------------------------
// Paketmodell
// ---------------------------------------------------------------------------------------------------
export interface Paket { ein?: string; aus?: string; von: string; an: string; proto: string; sport?: number; dport?: number; status?: string; icmp?: string; v6?: boolean }
interface Urteil { urteil: 'ACCEPT' | 'DROP' | 'REJECT'; an: string; dport?: number; von: string; weg: 'lokal' | 'weiter' | 'aus'; kette: string; logs: string[] }
const ifTrifft = (muster: string, ist?: string) => !!ist && (muster.endsWith('+') ? ist.startsWith(muster.slice(0, -1)) : muster === ist);
function trifft(r: Regel, p: Paket): boolean {
  const v6 = !!p.v6;
  const n = (neg: boolean | undefined, x: boolean) => (neg ? !x : x);
  if (r.p && r.p !== 'all' && !n(r.pN, r.p === p.proto)) return false;
  if (r.s && !n(r.sN, imNetz(p.von, r.s, v6))) return false;
  if (r.d && !n(r.dN, imNetz(p.an, r.d, v6))) return false;
  if (r.i && !n(r.iN, ifTrifft(r.i, p.ein))) return false;
  if (r.o && !n(r.oN, ifTrifft(r.o, p.aus))) return false;
  if (r.dport && !n(r.dportN, p.dport !== undefined && portTrifft(r.dport, p.dport))) return false;
  if (r.sport && !n(r.sportN, p.sport !== undefined && portTrifft(r.sport, p.sport))) return false;
  if (r.dports && !(p.dport !== undefined && r.dports.split(',').some((x) => portTrifft(x, p.dport!)))) return false;
  if (r.sports && !(p.sport !== undefined && r.sports.split(',').some((x) => portTrifft(x, p.sport!)))) return false;
  if (r.syn && (p.status ?? 'NEW') !== 'NEW') return false;
  const stt = p.status ?? 'NEW';
  if (r.state && !r.state.includes(stt)) return false;
  if (r.ctstate && !r.ctstate.includes(stt)) return false;
  if (r.icmp && r.icmp !== '255' && r.icmp !== (p.icmp === undefined ? '8' : /^\d+$/.test(p.icmp) ? p.icmp : ICMP[p.icmp] ?? p.icmp)) return false;
  return true;
}
/** Läuft eine Kette ab. Gibt das Ziel (ACCEPT, DROP, REJECT, DNAT … oder null für die Policy) zurück. */
function kettenLauf(T: Tabelle, k: string, p: Paket, logs: string[], tiefe = 0): Regel | 'RETURN' | null {
  const c = T[k]; if (!c || tiefe > 10) return null;
  for (const r of c.regeln) {
    if (!trifft(r, p)) continue;
    r.pk++; r.by += 60;
    if (!r.j) continue;
    if (r.j === 'LOG') { logs.push(`${r.logPrefix ?? ''}IN=${p.ein ?? ''} OUT=${p.aus ?? ''} SRC=${p.von} DST=${p.an} PROTO=${p.proto.toUpperCase()}${p.sport !== undefined ? ` SPT=${p.sport}` : ''}${p.dport !== undefined ? ` DPT=${p.dport}` : ''}`); continue; }
    if (r.j === 'RETURN') return 'RETURN';
    if (T[r.j]) { const e = kettenLauf(T, r.j, p, logs, tiefe + 1); if (e && e !== 'RETURN') return e; continue; }
    return r;
  }
  return null;
}
function eigeneAdressen(w: Welt, v6: boolean): string[] {
  const n = ns(w); const out: string[] = [];
  for (const i of Object.values(n.ifs)) { if (!i.up) continue; for (const a of v6 ? i.addr6 ?? [] : i.addr) out.push(a.split('/')[0]); }
  return [...out, v6 ? '::1' : '127.0.0.1'];
}
function ifFuer(w: Welt, ip: string, v6: boolean): string | undefined {
  const n = ns(w);
  if (ip === '127.0.0.1' || ip === '::1') return 'lo';
  for (const [name, i] of Object.entries(n.ifs)) { if (!i.up) continue; for (const a of v6 ? i.addr6 ?? [] : i.addr) if (imNetz(ip, netzNorm(a, v6).netz, v6)) return name; }
  return v6 ? 'enp0s31f6' : 'enp0s31f6'; // Standardroute über das Labornetz
}
const forwardAn = (w: Welt, v6: boolean) => { const p = v6 ? '/proc/sys/net/ipv6/conf/all/forwarding' : '/proc/sys/net/ipv4/ip_forward'; return (text(w, p) ?? '0').trim() === '1'; };
/** Bewertet ein Paket, das auf werkstatt ankommt (ein gesetzt) oder dort entsteht (ein leer). */
export function paketPruefen(w: Welt, p0: Paket): Urteil {
  const v6 = !!p0.v6; const s = st(w); const fw = v6 ? s.v6 : s.v4; const p: Paket = { ...p0 }; const logs: string[] = [];
  const eigen = eigeneAdressen(w, v6);
  const fertig = (u: Urteil['urteil'], weg: Urteil['weg'], kette: string): Urteil => ({ urteil: u, an: p.an, dport: p.dport, von: p.von, weg, kette, logs });
  const lauf = (tab: string, k: string): string => { const e = kettenLauf(fw.t[tab], k, p, logs); if (e && e !== 'RETURN') { const r = e as Regel; if (r.j === 'DNAT' && r.to) { const [h, po] = r.to.split(':'); p.an = h; if (po) p.dport = Number(po.split('-')[0]); } if (r.j === 'REDIRECT') { p.an = eigen[0] ?? WERKSTATT; if (r.toPorts) p.dport = Number(r.toPorts.split('-')[0]); } if (r.j === 'SNAT' && r.to) p.von = r.to.split(':')[0]; if (r.j === 'MASQUERADE') { const a = ns(w).ifs[p.aus ?? '']?.addr[0]; if (a) p.von = a.split('/')[0]; } return r.j!; } const c = fw.t[tab][k]; c.pk++; c.by += 60; return c.policy ?? 'ACCEPT'; };
  if (p.ein) {
    if (!v6) lauf('nat', 'PREROUTING');
    if (eigen.includes(p.an)) { const e = lauf('filter', 'INPUT'); return fertig(e === 'ACCEPT' ? 'ACCEPT' : e === 'REJECT' ? 'REJECT' : 'DROP', 'lokal', 'INPUT'); }
    p.aus = ifFuer(w, p.an, v6);
    if (!forwardAn(w, v6)) return fertig('DROP', 'weiter', 'ip_forward');
    const e = lauf('filter', 'FORWARD'); if (e !== 'ACCEPT') return fertig(e === 'REJECT' ? 'REJECT' : 'DROP', 'weiter', 'FORWARD');
    if (!v6) lauf('nat', 'POSTROUTING');
    return fertig('ACCEPT', 'weiter', 'FORWARD');
  }
  p.aus = p.aus ?? ifFuer(w, p.an, v6);
  if (!v6) lauf('nat', 'OUTPUT');
  const e = lauf('filter', 'OUTPUT'); if (e !== 'ACCEPT') return fertig(e === 'REJECT' ? 'REJECT' : 'DROP', 'aus', 'OUTPUT');
  if (!v6) lauf('nat', 'POSTROUTING');
  return fertig('ACCEPT', 'aus', 'OUTPUT');
}

// ---------------------------------------------------------------------------------------------------
// Start
// ---------------------------------------------------------------------------------------------------
const VSFTPD_CONF = `# Example config file /etc/vsftpd.conf
#
# The default compiled in settings are fairly paranoid. This sample file
# loosens things up a bit, to make the ftp daemon more usable.
# Please see vsftpd.conf.5 for all compiled in defaults.
#
# Run standalone?  vsftpd can run either from an inetd or as a standalone
# daemon started from an initscript.
listen=NO
#
# This directive enables listening on IPv6 sockets. By default, listening
# on the IPv6 "any" address (::) will accept connections from both IPv6
# and IPv4 clients. It is not necessary to listen on *both* IPv4 and IPv6
# sockets. If you want that (perhaps because you want to listen on specific
# addresses) then you must run two copies of vsftpd with two configuration
# files.
listen_ipv6=YES
#
# Allow anonymous FTP? (Disabled by default).
anonymous_enable=NO
#
# Uncomment this to allow local users to log in.
local_enable=YES
#
# Uncomment this to enable any form of FTP write command.
#write_enable=YES
#
# Default umask for local users is 077. You may wish to change this to 022,
# if your users expect that (022 is used by most other ftpd's)
#local_umask=022
#
# Uncomment this to allow the anonymous FTP user to upload files. This only
# has an effect if the above global write enable is activated. Also, you will
# obviously need to create a directory writable by the FTP user.
#anon_upload_enable=YES
#
# Uncomment this if you want the anonymous FTP user to be able to create
# new directories.
#anon_mkdir_write_enable=YES
#
# Activate directory messages - messages given to remote users when they
# go into a certain directory.
dirmessage_enable=YES
#
# If enabled, vsftpd will display directory listings with the time
# in  your  local  time  zone.  The default is to display GMT. The
# times returned by the MDTM FTP command are also affected by this
# option.
use_localtime=YES
#
# Activate logging of uploads/downloads.
xferlog_enable=YES
#
# Make sure PORT transfer connections originate from port 20 (ftp-data).
connect_from_port_20=YES
#
# You may override where the log file goes if you like. The default is shown
# below.
#xferlog_file=/var/log/vsftpd.log
#
# You may restrict local users to their home directories.  See the FAQ for
# the possible risks in this before using chroot_local_user or
# chroot_list_enable below.
#chroot_local_user=YES
#
# This option should be the name of a directory which is empty.  Also, the
# directory should not be writable by the ftp user. This directory is used
# as a secure chroot() jail at times vsftpd does not require filesystem
# access.
secure_chroot_dir=/var/run/vsftpd/empty
#
# This string is the name of the PAM service vsftpd will use.
pam_service_name=vsftpd
#
# This option specifies the location of the RSA certificate to use for SSL
# encrypted connections.
rsa_cert_file=/etc/ssl/certs/ssl-cert-snakeoil.pem
rsa_private_key_file=/etc/ssl/private/ssl-cert-snakeoil.key
ssl_enable=NO
#
# Uncomment this to indicate that filenames converted to UTF8.
#utf8_filesystem=YES
`;
const VSFTPD_STD: Record<string, string> = { listen: 'NO', listen_ipv6: 'NO', anonymous_enable: 'YES', local_enable: 'NO', write_enable: 'NO', anon_upload_enable: 'NO', anon_mkdir_write_enable: 'NO', anon_other_write_enable: 'NO', chroot_local_user: 'NO', allow_writeable_chroot: 'NO', pasv_enable: 'YES', port_enable: 'YES', pasv_min_port: '0', pasv_max_port: '0', anon_root: '', local_root: '', userlist_enable: 'NO', userlist_deny: 'YES', userlist_file: '/etc/vsftpd.user_list', ftpd_banner: '', listen_port: '21', max_clients: '0', max_per_ip: '0', no_anon_password: 'NO', anon_world_readable_only: 'YES', local_umask: '077', anon_umask: '077', xferlog_enable: 'NO', xferlog_file: '/var/log/xferlog', vsftpd_log_file: '/var/log/vsftpd.log', dirmessage_enable: 'NO', use_localtime: 'NO', connect_from_port_20: 'NO', secure_chroot_dir: '/usr/share/empty', pam_service_name: 'ftp', rsa_cert_file: '/usr/share/ssl/certs/vsftpd.pem', rsa_private_key_file: '', ssl_enable: 'NO', force_local_logins_ssl: 'YES', force_local_data_ssl: 'YES', utf8_filesystem: 'NO', hide_ids: 'NO', ls_recurse_enable: 'NO', chroot_list_enable: 'NO', chroot_list_file: '/etc/vsftpd.chroot_list', ftp_username: 'ftp', guest_enable: 'NO', tcp_wrappers: 'NO', seccomp_sandbox: 'YES', local_max_rate: '0', anon_max_rate: '0', idle_session_timeout: '300', data_connection_timeout: '300', background: 'NO', download_enable: 'YES', dirlist_enable: 'YES', chown_uploads: 'NO', deny_email_enable: 'NO' };
const BOOL_VS = new Set(Object.entries(VSFTPD_STD).filter(([, v]) => v === 'YES' || v === 'NO').map(([k]) => k));

const JAIL_CONF_KOPF = `#
# WARNING: heavily refactored in 0.9.0 release.  Please review and
#          customize settings for your setup.
#
# Changes:  in most of the cases you should not modify this
#           file, but provide customizations in jail.local file,
#           or separate .conf files under jail.d/ directory, e.g.:
#
# HOW TO ACTIVATE JAILS:
#
# YOU SHOULD NOT MODIFY THIS FILE.
#
# It will probably be overwritten or improved in a distribution update.
#
# Provide customizations in a jail.local file or a jail.d/customisation.local.
# For example to change the default bantime for all jails and to enable the
# ssh-iptables jail the following (uncommented) would appear in the .local file.
# See man 5 jail.conf for details.
#
# [DEFAULT]
# bantime = 1h
#
# [sshd]
# enabled = true
#
# See jail.conf(5) man page for more information

[INCLUDES]

before = paths-debian.conf

[DEFAULT]

# "ignoreip" can be a list of IP addresses, CIDR masks or DNS hosts. Fail2ban
# will not ban a host which matches an address in this list. Several addresses
# can be defined using space (and/or comma) separator.
#ignoreip = 127.0.0.1/8 ::1

# "bantime" is the number of seconds that a host is banned.
bantime  = 10m

# A host is banned if it has generated "maxretry" during the last "findtime"
# seconds.
findtime  = 10m

# "maxretry" is the number of failures before a host get banned.
maxretry = 5

# "backend" specifies the backend used to get files modification.
backend = auto

# Default banning action (e.g. iptables, iptables-new,
# iptables-multiport, shorewall, etc) It is used to define
# action_* variables. Can be overridden globally or per
# section within jail.local file
banaction = iptables-multiport
banaction_allports = iptables-allports

[sshd]

# To use more aggressive sshd modes set filter parameter "mode" in jail.local:
# normal (default), ddos, extra or aggressive (combines all).
# See "tests/files/logs/sshd" or "filter.d/sshd.conf" for usage example and details.
#mode   = normal
port    = ssh
logpath = %(sshd_log)s
backend = %(sshd_backend)s
`;
const OVPN_VERSION = '2.6.3';
const ANGREIFER = '203.0.113.66';

export function schutzStarten(w: Welt, o: SchutzOptionen) {
  const s: SStand = { opt: o, v4: leeresFw(), v6: leeresFw(), kernlog: [], ftp: { d: dienst(), art: '', geladen: null, pureOpt: [] }, f2b: { d: dienst(), bann: {}, geladen: null }, vpn: { d: dienst(), konf: '', tun: false, clients: [] }, sshVersuche: [] };
  (w as SW).schutz = s;
  // Dienste für iptables -L ohne -n
  const sv = text(w, '/etc/services') ?? '';
  const mehr = ['openvpn\t\t1194/tcp', 'openvpn\t\t1194/udp', 'cisco-sccp\t2000/tcp', 'squid\t\t3128/tcp', 'mysql\t\t3306/tcp'].filter((z) => !sv.includes(z.split(/\t+/)[1]));
  if (mehr.length) w.fs['/etc/services'] = sv + mehr.join('\n') + '\n';
  const ipt = !o.router;
  if (ipt) iptInstallieren(w);
  if (o.router) {
    const n = ns(w); const i = n.ifs.enp3s0;
    if (i) { i.up = true; if (!i.addr.length) adrHinzu(n, 'enp3s0', `${LAGER_IP}/16`); }
    w.fs['/etc/network/interfaces'] = (text(w, '/etc/network/interfaces') ?? '') + '\n# Lagernetz\nauto enp3s0\niface enp3s0 inet static\n    address 10.20.0.23/16\n';
  }
  if (o.ssh || o.fail2ban || o.boss) {
    datei(w, '/home/lena/max_id_ed25519.pub', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMaxPc2026LagerSchichtplanWerkstattKeyQ max@max-pc\n', 0o644, 'lena', 'lena');
    if (!benutzer(w, 'max')) { w.fs['/etc/passwd'] += 'max:x:1001:1001:Max Brandt,,,:/home/max:/bin/bash\n'; w.fs['/etc/group'] += 'max:x:1001:\n'; ordner(w, '/home/max', 0o750, 'max', 'max'); }
    if (!(text(w, '/etc/group') ?? '').includes('\nwartung:')) w.fs['/etc/group'] += 'wartung:x:1010:lena\n';
  }
  if (o.fail2ban || o.boss) {
    const z: string[] = []; let t = w.uhr - 50 * 60000;
    const zeile = (ip: string, u: string, inv: boolean) => { t += 37000; z.push(`${dk(t)} werkstatt sshd[${3000 + z.length}]: Failed password for ${inv ? 'invalid user ' : ''}${u} from ${ip} port ${40000 + z.length * 17} ssh2`); };
    for (let i = 0; i < 4; i++) zeile('198.51.100.7', 'root', false);
    t = w.uhr - 8 * 60000;
    for (const u of ['root', 'admin', 'root', 'test', 'oracle', 'root', 'ubuntu', 'root', 'pi', 'root', 'admin', 'root']) zeile(ANGREIFER, u, u !== 'root');
    for (let i = 0; i < 3; i++) zeile('192.168.1.41', 'max', false);
    z.push(`${dk(t + 30000)} werkstatt sshd[3120]: Accepted password for max from 192.168.1.41 port 52114 ssh2`);
    datei(w, '/var/log/auth.log', z.join('\n') + '\n', 0o640, 'root', 'adm');
  }
  if (o.ftp || o.boss) {
    if (!benutzer(w, 'ftp')) { w.fs['/etc/passwd'] += 'ftp:x:118:126:ftp daemon,,,:/srv/ftp:/usr/sbin/nologin\n'; w.fs['/etc/group'] += 'ftp:x:126:\n'; }
    ordner(w, '/srv/ftp', 0o755, 'root', 'ftp');
    datei(w, '/srv/ftp/handbuch-lagerist.pdf', '\u0007BIN:482113', 0o644);
    datei(w, '/srv/ftp/LIESMICH.txt', 'Öffentliche Dateien der Werkstatt. Uploads nach /eingang.\n', 0o644);
  }
  if (o.vpn || o.boss) vpnPki(w);
  if (o.regeln || o.boss) {
    const r = (a: string) => iptAusfuehren(w, a.split(' '), false, true);
    for (const z of ['-A INPUT -i lo -j ACCEPT', '-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT', '-A INPUT -p tcp --dport 22 -j ACCEPT', '-A INPUT -p icmp --icmp-type echo-request -j ACCEPT', '-P INPUT DROP']) r(z);
  }
  if (o.pakete?.length && w.pakete) {
    K.installieren(w, o.pakete); const p = w.pakete.installiert;
    for (const x of paketHaken) x(w, (q) => o.pakete!.includes(q), p);
    if (o.pakete.includes('iptables-persistent')) { bin(w, '/usr/sbin/netfilter-persistent'); p['netfilter-persistent'] = 'ii'; }
  }
  if (o.boss) bossWelt(w);
}
function iptInstallieren(w: Welt) {
  for (const p of ['iptables', 'ip6tables', 'iptables-save', 'iptables-restore', 'ip6tables-save', 'ip6tables-restore', 'iptables-legacy', 'iptables-nft', 'xtables-nft-multi']) bin(w, `/usr/sbin/${p}`);
  if (w.pakete) w.pakete.installiert.iptables = 'ii';
}
function vpnPki(w: Welt) {
  const pem = (n: string, art = 'CERTIFICATE') => `-----BEGIN ${art}-----\nMIIB${n.replace(/[^A-Za-z0-9]/g, '').padEnd(40, 'Q').slice(0, 40)}LabExampleOrgWerkstattVPN2026\n-----END ${art}-----\n`;
  const p = '/etc/openvpn/easy-rsa/pki';
  ordner(w, '/etc/openvpn/easy-rsa', 0o755, 'root', 'root'); ordner(w, '/etc/openvpn/easy-rsa/pki', 0o700, 'root', 'root');
  bin(w, '/etc/openvpn/easy-rsa/easyrsa');
  datei(w, `${p}/ca.crt`, pem('caWerkstattCA'), 0o644);
  datei(w, `${p}/private/ca.key`, pem('caKey', 'PRIVATE KEY'), 0o600);
  datei(w, `${p}/issued/werkstatt.crt`, pem('srvWerkstatt'), 0o644);
  datei(w, `${p}/private/werkstatt.key`, pem('srvKey', 'PRIVATE KEY'), 0o600);
  datei(w, `${p}/issued/max.crt`, pem('cliMax'), 0o644);
  datei(w, `${p}/private/max.key`, pem('cliMaxKey', 'PRIVATE KEY'), 0o600);
  datei(w, `${p}/dh.pem`, '-----BEGIN DH PARAMETERS-----\nMIIBCAKCAQEAwerkstattDH2048\n-----END DH PARAMETERS-----\n', 0o644);
  ordner(w, '/etc/openvpn/server'); ordner(w, '/etc/openvpn/client');
  datei(w, '/usr/share/doc/openvpn/examples/sample-config-files/server.conf', 'port 1194\nproto udp\ndev tun\nca ca.crt\ncert server.crt\nkey server.key  # This file should be kept secret\ndh dh2048.pem\ntopology subnet\nserver 10.8.0.0 255.255.255.0\nifconfig-pool-persist /var/log/openvpn/ipp.txt\n;push "route 192.168.10.0 255.255.255.0"\nkeepalive 10 120\ntls-auth ta.key 0 # This file is secret\ncipher AES-256-CBC\npersist-key\npersist-tun\nstatus /var/log/openvpn/openvpn-status.log\nverb 3\nexplicit-exit-notify 1\n');
}
function bossWelt(w: Welt) {
  const s = st(w);
  // Pakete wie nach Max' Audit: vsftpd, fail2ban, OpenVPN, iptables-persistent
  const pk = ['vsftpd', 'ftp', 'fail2ban', 'openvpn', 'iptables-persistent'];
  if (w.pakete) { K.installieren(w, pk); for (const x of paketHaken) x(w, (q) => pk.includes(q), w.pakete.installiert); bin(w, '/usr/sbin/netfilter-persistent'); w.pakete.installiert['netfilter-persistent'] = 'ii'; }
  // Firewall: DROP für das ganze Labornetz steht vor der SSH-Regel, FTP und VPN fehlen
  s.v4.t.filter.INPUT.regeln.splice(2, 0, { s: '192.168.1.0/24', m: [], j: 'DROP', pk: 0, by: 0 });
  datei(w, '/etc/iptables/rules.v4', speichernDatei(w, s.v4, false), 0o640);
  datei(w, '/etc/iptables/rules.v6', speichernDatei(w, s.v6, true), 0o640);
  // sshd: AllowUsers mit Tippfehler, root mit Passwort
  w.fs['/etc/ssh/sshd_config.d/50-haertung.conf'] = '# Härtung nach dem Audit (Max, Freitag)\nPermitRootLogin yes\nPasswordAuthentication no\nAllowUsers lena maks\n';
  ordner(w, '/home/max/.ssh', 0o700, 'max', 'max');
  datei(w, '/home/max/.ssh/authorized_keys', text(w, '/home/lena/max_id_ed25519.pub') ?? '', 0o600, 'max', 'max');
  ss(w).sshdConf = sshdText(w);
  // vsftpd: listen und listen_ipv6 zugleich, passive Ports festgelegt
  let vc = text(w, '/etc/vsftpd.conf') ?? '';
  vc = vc.replace(/^listen=NO$/m, 'listen=YES').replace(/^anonymous_enable=NO$/m, 'anonymous_enable=YES') + '\n# Passive Ports (Max)\npasv_min_port=40000\npasv_max_port=40100\n';
  w.fs['/etc/vsftpd.conf'] = vc;
  ftpAnhalten(w); s.ftp.d.journal = []; ftpStarten(w);
  // fail2ban: maxretry 3 ohne ignoreip sperrt auch max-pc
  w.fs['/etc/fail2ban/jail.local'] = '[DEFAULT]\nbantime  = 1h\nmaxretry = 3\n\n[sshd]\nenabled = true\n';
  f2bAnhalten(w); s.f2b.d.journal = []; f2bStarten(w);
  // OpenVPN: dh-Datei unter falschem Namen
  datei(w, '/etc/openvpn/server/werkstatt.conf', 'port 1194\nproto udp\ndev tun\nca /etc/openvpn/easy-rsa/pki/ca.crt\ncert /etc/openvpn/easy-rsa/pki/issued/werkstatt.crt\nkey /etc/openvpn/easy-rsa/pki/private/werkstatt.key\ndh /etc/openvpn/server/dh2048.pem\nserver 10.8.0.0 255.255.255.0\npush "route 192.168.1.0 255.255.255.0"\nkeepalive 10 120\npersist-key\npersist-tun\nverb 3\n', 0o644);
  vpnStarten(w, 'werkstatt', 'server');
  ordner(w, '/home/lena/vpn', 0o700, 'lena', 'lena');
  for (const [q, z] of [['ca.crt', 'ca.crt'], ['issued/max.crt', 'max.crt'], ['private/max.key', 'max.key']]) datei(w, `/home/lena/vpn/${z}`, text(w, `/etc/openvpn/easy-rsa/pki/${q}`) ?? '', z.endsWith('.key') ? 0o600 : 0o644, 'lena', 'lena');
  datei(w, '/home/lena/vpn/max.ovpn', 'client\ndev tun\nproto udp\nremote werkstatt.lab.example.org 1194\nresolv-retry infinite\nnobind\nca ca.crt\ncert max.crt\nkey max.key\nverb 3\n', 0o644, 'lena', 'lena');
  datei(w, '/home/lena/freitag.txt', 'Max, Freitag 17:40:\n- Firewall aktiv, Regeln gespeichert\n- sshd gehärtet, root und Passwörter aus (glaube ich)\n- vsftpd für die Handbücher, passive Ports 40000-40100\n- fail2ban scharf geschaltet\n- OpenVPN für mein Notebook vorbereitet, Profil in ~/vpn\nMontag früh kommt keiner mehr rein. Sorry!\n', 0o644, 'lena', 'lena');
}

// ---------------------------------------------------------------------------------------------------
// Befehle
// ---------------------------------------------------------------------------------------------------
export function schutzBefehle(alt: Record<string, B>): Record<string, B> {
  const b: Record<string, B> = {};
  const mit = (name: string, f: B): B => (w, a, i, r) => (schutzAktiv(w) ? f(w, a, i, r) : alt[name] ? alt[name](w, a, i, r) : fehler(`bash: ${name}: Befehl nicht gefunden`, 127));
  const nf = (n: string) => fehler(`bash: ${n}: Befehl nicht gefunden`, 127);
  const istRoot = (w: Welt, r: boolean) => r || w.root;

  for (const v6 of [false, true]) {
    const n = v6 ? 'ip6tables' : 'iptables';
    b[n] = mit(n, (w, a, _i, r) => (hat(w, `/usr/sbin/${n}`) ? iptAusfuehren(w, a, v6, istRoot(w, r)) : nf(n)));
    b[`${n}-save`] = mit(`${n}-save`, (w, a, _i, r) => {
      if (!hat(w, `/usr/sbin/${n}-save`)) return nf(`${n}-save`);
      if (!istRoot(w, r)) return fehler(`${n}-save v${iptV(w)} (nf_tables): Could not fetch rule set generation id: Permission denied (you must be root)`, 4);
      const ti = a.findIndex((x) => x === '-t' || x === '--table'); const tab = ti >= 0 ? a[ti + 1] : undefined;
      if (tab && !TABELLEN[tab]) return fehler(`${n}-save v${iptV(w)} (nf_tables): table '${tab}' does not exist\n`, 1);
      const out = speichern(w, v6 ? st(w).v6 : st(w).v4, v6, tab, a.includes('-c') || a.includes('--counters'));
      const fi = a.findIndex((x) => x === '-f' || x === '--file');
      if (fi >= 0) { const f = K.schreiben(w, K.pfad(w, a[fi + 1] ?? ''), out + '\n', false, true); return f ? fehler(`Failed to open file, error: ${f}`) : ok(); }
      return ok(out);
    });
    b[`${n}-restore`] = mit(`${n}-restore`, (w, a, stdin, r) => {
      if (!hat(w, `/usr/sbin/${n}-restore`)) return nf(`${n}-restore`);
      const frei = a.filter((x) => !x.startsWith('-'));
      let t = stdin;
      if (frei.length) { const p = K.pfad(w, frei[0]); const x = text(w, p); if (x === null) return fehler(`Can't open ${frei[0]}: No such file or directory`); t = x; }
      return wiederherstellen(w, t, v6, istRoot(w, r), a.includes('-t') || a.includes('--test'), a.includes('-n') || a.includes('--noflush'));
    });
  }
  b['netfilter-persistent'] = mit('netfilter-persistent', (w, a, _i, r) => {
    if (!hat(w, '/usr/sbin/netfilter-persistent')) return nf('netfilter-persistent');
    const c = a.find((x) => !x.startsWith('-'));
    if (!c || !['save', 'start', 'reload', 'restart', 'flush', 'stop'].includes(c)) return fehler('Usage: /usr/sbin/netfilter-persistent (start|stop|restart|reload|flush|save)', 1);
    if (!istRoot(w, r)) return fehler(`run-parts: /usr/share/netfilter-persistent/plugins.d/15-ip4tables exited with return code 4\nrun-parts: /usr/share/netfilter-persistent/plugins.d/25-ip6tables exited with return code 4`, 1);
    const s = st(w);
    if (c === 'save') { datei(w, '/etc/iptables/rules.v4', speichernDatei(w, s.v4, false), 0o640); datei(w, '/etc/iptables/rules.v6', speichernDatei(w, s.v6, true), 0o640); return ok(`run-parts: executing /usr/share/netfilter-persistent/plugins.d/15-ip4tables save\nrun-parts: executing /usr/share/netfilter-persistent/plugins.d/25-ip6tables save`); }
    if (c === 'flush' || c === 'stop') { s.v4 = leeresFw(); s.v6 = leeresFw(); return ok(); }
    return laden(w) ?? ok(`run-parts: executing /usr/share/netfilter-persistent/plugins.d/15-ip4tables ${c}\nrun-parts: executing /usr/share/netfilter-persistent/plugins.d/25-ip6tables ${c}`);
  });

  // ---------- nc und telnet: Banner von sshd und FTP ----------
  for (const n of ['nc', 'netcat', 'telnet']) {
    const vorher = alt[n]; if (!vorher) continue;
    b[n] = (w, a, i, r) => {
      if (!schutzAktiv(w) || a.some((x) => /^-\w*[zlu]/.test(x))) return vorher(w, a, i, r);
      const pos = a.filter((x) => !x.startsWith('-')); const [host, port] = pos;
      if (!host || !['localhost', '127.0.0.1', WERKSTATT, 'werkstatt', 'werkstatt.lab.example.org'].includes(host) || !['21', '22'].includes(port)) return vorher(w, a, i, r);
      const sx = st(w); const ip = host === 'localhost' ? '127.0.0.1' : WERKSTATT;
      const kopf = n === 'telnet' ? `Trying ${ip}...\nConnected to ${host}.\nEscape character is '^]'.\n` : '';
      const zu = n === 'telnet' ? '\nConnection closed by foreign host.' : '';
      if (port === '22') { if (!ss(w).sshdLaeuft) return vorher(w, a, i, r); return ok(`${kopf}SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3${zu}`); }
      if (!sx.ftp.d.laeuft) return vorher(w, a, i, r);
      return ok(`${kopf}${sx.ftp.art === 'vsftpd' ? `220 (vsFTPd ${VSFTPD_VERSION})` : '220---------- Welcome to Pure-FTPd [privsep] [TLS] ----------'}${zu}`);
    };
  }

  // ---------- journalctl ----------
  b.journalctl = (w, a, i, r) => {
    if (!schutzAktiv(w) || !alt.journalctl) return alt.journalctl(w, a, i, r);
    const ui = a.findIndex((x) => x === '-u' || x === '--unit' || /^-[a-z]*u$/.test(x)); const u = (ui >= 0 ? a[ui + 1] : a.find((x) => x.startsWith('--unit='))?.slice(7))?.replace(/\.service$/, '');
    const s = st(w); const d = u === 'vsftpd' || u === 'pure-ftpd' ? s.ftp.d : u === 'fail2ban' ? s.f2b.d : u && /^openvpn/.test(u) ? s.vpn.d : null;
    if (!d) return alt.journalctl(w, a, i, r);
    if (!r && !w.root && !(text(w, '/etc/group') ?? '').match(/^adm:.*\blena\b/m)) return ok('Hint: You are currently not seeing messages from other users and the system.\n      Users in groups \'adm\', \'systemd-journal\' can see all messages.\n      Pass -q to turn off this notice.\n-- No entries --');
    let z = d.journal.map((e) => `${dk(e.ms)} ${w.host} ${e.text}`);
    const ni = a.findIndex((x) => x === '-n' || x === '--lines'); const nw = ni >= 0 ? a[ni + 1] : a.find((x) => /^-n\d+$|^--lines=/.test(x))?.replace(/^-n|^--lines=/, '');
    const n = nw !== undefined ? Number(nw) : a.some((x) => /^-[a-z]*e/.test(x)) ? 1000 : NaN; if (n >= 0) z = z.slice(Math.max(0, z.length - n));
    return ok(z.length ? z.join('\n') : '-- No entries --');
  };

  // ---------- Pakete ----------
  for (const n of ['apt', 'apt-get', 'dnf', 'yum']) {
    const vorher = alt[n]; if (!vorher) continue;
    b[n] = (w, a, i, r) => {
      if (!schutzAktiv(w)) return vorher(w, a, i, r);
      const vor = { ...(w.pakete?.installiert ?? {}) };
      const e = vorher(w, a, i, r);
      const p = w.pakete?.installiert ?? {}; const neu = (q: string) => p[q] === 'ii' && vor[q] !== 'ii';
      if (neu('iptables')) iptInstallieren(w);
      if (neu('iptables-persistent') || neu('netfilter-persistent')) { iptInstallieren(w); bin(w, '/usr/sbin/netfilter-persistent'); p['netfilter-persistent'] = 'ii'; p['iptables-persistent'] = 'ii'; datei(w, '/etc/iptables/rules.v4', speichernDatei(w, st(w).v4, false), 0o640); datei(w, '/etc/iptables/rules.v6', speichernDatei(w, st(w).v6, true), 0o640); }
      for (const x of paketHaken) x(w, neu, p);
      return e;
    };
  }
  for (const x of befehlsHaken) Object.assign(b, x(alt, mit, nf));
  return b;
}
function speichernDatei(w: Welt, fw: Fw, v6: boolean) { const kopie: Fw = structuredClone(fw); kopie.benutzt = Object.keys(TABELLEN).filter((t) => t === 'filter' || fw.benutzt.includes(t)); return speichern(w, kopie, v6) + '\n'; }
/** Lädt /etc/iptables/rules.v4 und rules.v6 (netfilter-persistent start). */
function laden(w: Welt): Ergebnis | null {
  for (const [p, v6] of [['/etc/iptables/rules.v4', false], ['/etc/iptables/rules.v6', true]] as const) {
    const t = text(w, p); if (t === null) continue;
    const r = wiederherstellen(w, t, v6, true, false, false);
    if (r.code !== 0) return fehler(`${r.err}\nrun-parts: /usr/share/netfilter-persistent/plugins.d/${v6 ? '25-ip6tables' : '15-ip4tables'} exited with return code 1`, 1);
  }
  return null;
}
type PaketHaken = (w: Welt, neu: (q: string) => boolean, p: Record<string, string>) => void;
type BefehlsHaken = (alt: Record<string, B>, mit: (name: string, f: B) => B, nf: (n: string) => Ergebnis) => Record<string, B>;
const paketHaken: PaketHaken[] = []; const befehlsHaken: BefehlsHaken[] = [];

// ---------------------------------------------------------------------------------------------------
// FTP: vsftpd und Pure-FTPd
// ---------------------------------------------------------------------------------------------------
const VSFTPD_VERSION = '3.0.3';
function vsLesen(w: Welt, p = '/etc/vsftpd.conf'): { w: Record<string, string>; fehler?: string } {
  const t = text(w, p); if (t === null) return { w: {}, fehler: `500 OOPS: cannot open config file:${p}` };
  const out: Record<string, string> = {};
  for (const z0 of t.split('\n')) {
    const z = z0.replace(/\r$/, ''); if (!z.trim() || z.trimStart().startsWith('#')) continue;
    const i = z.indexOf('='); const k = i < 0 ? z : z.slice(0, i); const v = i < 0 ? '' : z.slice(i + 1);
    if (!(k in VSFTPD_STD) || i < 0) return { w: out, fehler: `500 OOPS: unrecognised variable in config file: ${k}` };
    if (BOOL_VS.has(k) && !/^(YES|NO|TRUE|FALSE|1|0)$/i.test(v)) return { w: out, fehler: `500 OOPS: bad bool value in config file for: ${k}` };
    out[k] = BOOL_VS.has(k) ? (/^(YES|TRUE|1)$/i.test(v) ? 'YES' : 'NO') : v;
  }
  return { w: out };
}
const vsW = (k: Record<string, string>, n: string) => k[n] ?? VSFTPD_STD[n];
function vsStartFehler(w: Welt, k: Record<string, string>): string | null {
  if (vsW(k, 'listen') === 'YES' && vsW(k, 'listen_ipv6') === 'YES') return '500 OOPS: run two copies of vsftpd for IPv4 and IPv6';
  if (vsW(k, 'listen') !== 'YES' && vsW(k, 'listen_ipv6') !== 'YES') return '500 OOPS: vsftpd: not configured for standalone, must be started from inetd';
  if (vsW(k, 'ssl_enable') === 'YES' && !hat(w, vsW(k, 'rsa_cert_file'))) return `500 OOPS: SSL: cannot load RSA certificate`;
  const pmin = Number(vsW(k, 'pasv_min_port')); const pmax = Number(vsW(k, 'pasv_max_port'));
  if (pmin && pmax && pmin > pmax) return null;
  return null;
}
const PURE_CONF: Record<string, string> = { AltLog: 'clf:/var/log/pure-ftpd/transfer.log', FSCharset: 'UTF-8', MinUID: '1000', NoAnonymous: 'yes', PAMAuthentication: 'yes', PureDB: '/etc/pure-ftpd/pureftpd.pdb', UnixAuthentication: 'no' };
const PURE_MAP: Record<string, (v: string) => string[]> = {
  ChrootEveryone: (v) => (v === 'yes' ? ['-A'] : []), NoAnonymous: (v) => (v === 'yes' ? ['-E'] : []), AnonymousOnly: (v) => (v === 'yes' ? ['-e'] : []),
  AnonymousCantUpload: (v) => (v === 'yes' ? ['-i'] : []), AnonymousCanCreateDirs: (v) => (v === 'yes' ? ['-M'] : []), DontResolve: (v) => (v === 'yes' ? ['-H'] : []),
  PassivePortRange: (v) => ['-p', v.trim().split(/\s+/).join(':')], MaxClientsNumber: (v) => ['-c', v], MaxClientsPerIP: (v) => ['-C', v], MinUID: (v) => ['-u', v],
  CreateHomeDir: (v) => (v === 'yes' ? ['-j'] : []), Umask: (v) => ['-U', v.replace(/\s+/, ':')], ProhibitDotFilesRead: (v) => (v === 'yes' ? ['-X'] : []), VerboseLog: (v) => (v === 'yes' ? ['-d'] : []),
  PAMAuthentication: (v) => (v === 'yes' ? ['-l', 'pam'] : []), UnixAuthentication: (v) => (v === 'yes' ? ['-l', 'unix'] : []), PureDB: (v) => ['-l', `puredb:${v}`], AltLog: (v) => ['-O', v], FSCharset: (v) => ['-8', v],
  Bind: (v) => ['-S', v], NoChmod: (v) => (v === 'yes' ? ['-R'] : []), DisplayDotFiles: (v) => (v === 'yes' ? ['-D'] : []), MaxIdleTime: (v) => ['-I', v],
};
function pureWrapper(w: Welt): { opt: string[]; fehler?: string } {
  const opt: string[] = [];
  const dateien = Object.keys(w.fs).filter((p) => p.startsWith('/etc/pure-ftpd/conf/') && typeof w.fs[p] === 'string').sort();
  for (const p of dateien) {
    const n = p.split('/').pop()!; const v = (text(w, p) ?? '').trim();
    const f = PURE_MAP[n]; if (!f) return { opt, fehler: `Invalid configuration file ${n}: unknown option` };
    if (n === 'PureDB' && !hat(w, v)) continue;
    opt.push(...f(v));
  }
  return { opt: [...opt, '-B'] };
}
const pureHat = (o: string[], f: string) => o.includes(f);
const pureWert = (o: string[], f: string) => { const i = o.indexOf(f); return i >= 0 ? o[i + 1] : undefined; };
function pureLesen(a: string[]): { opt: string[]; fehler?: string } {
  const mitWert = new Set(['-c', '-C', '-p', '-u', '-U', '-O', '-8', '-S', '-I', '-l', '-k', '-m', '-T', '-t', '-y', '-q', '-Q', '-P', '-g', '-f', '-L', '-n', '-a', '-W']);
  const out: string[] = [];
  for (let i = 0; i < a.length; i++) {
    const x = a[i];
    if (/^-[A-Za-z0-9]$/.test(x)) { out.push(x); if (mitWert.has(x)) { if (a[i + 1] === undefined) return { opt: out, fehler: `pure-ftpd: option requires an argument -- '${x.slice(1)}'` }; out.push(a[++i]); } continue; }
    const m = x.match(/^(-[A-Za-z0-9])(.+)$/); if (m && mitWert.has(m[1])) { out.push(m[1], m[2]); continue; }
    if (m) { for (const c of x.slice(1)) out.push('-' + c); continue; }
    return { opt: out, fehler: `pure-ftpd: invalid option -- '${x.replace(/^-+/, '')}'` };
  }
  return { opt: out };
}
function eigentuemerVon(w: Welt, p: string) { const m = meta(w, p); return { owner: m.owner, group: m.group, mode: m.mode }; }
function schreibbarFuer(w: Welt, p: string, u: string): boolean {
  const m = eigentuemerVon(w, p); if (u === 'root') return true;
  if (m.owner === u) return !!(m.mode & 0o200);
  if (gruppenVon(w, u).includes(m.group) || benutzer(w, u)?.[3] === (text(w, '/etc/group') ?? '').split('\n').find((g) => g.startsWith(m.group + ':'))?.split(':')[2]) return !!(m.mode & 0o020);
  return !!(m.mode & 0o002);
}
interface FtpSitzung { user: string; root: string; cwd: string; anon: boolean; aus: string[] }
function pwOk(w: Welt, u: string, pw: string) { const pws: Record<string, string> = { lena: 'geheim', max: 'passwort', anna: 'Buero2026', tom: 'Lager2026', root: 'Wurzel2026' }; return pws[u] === pw; }
/** Ein FTP-Versuch. von: Client-IP. Gibt die Antworten des Servers zurück und ob die Anmeldung klappte. */
export function ftpVersuch(w: Welt, von: string, user: string, pw: string, befehle: string[], passiv = true): { ok: boolean; zeilen: string[]; geholt?: string[] } {
  const s = st(w); const z: string[] = [];
  const lokal = von === '127.0.0.1' || von === WERKSTATT;
  const pk = (port: number, status = 'NEW') => paketPruefen(w, { ein: lokal ? 'lo' : 'enp0s31f6', von, an: lokal && von === '127.0.0.1' ? '127.0.0.1' : WERKSTATT, proto: 'tcp', dport: port, status });
  if (!s.ftp.d.laeuft) return { ok: false, zeilen: ['ftp: Can\'t connect to `192.168.1.23:21\': Connection refused'] };
  const u0 = pk(21);
  if (u0.urteil === 'DROP') return { ok: false, zeilen: ['ftp: Can\'t connect to `192.168.1.23:21\': Connection timed out'] };
  if (u0.urteil === 'REJECT') return { ok: false, zeilen: ['ftp: Can\'t connect to `192.168.1.23:21\': Connection refused'] };
  const vs = s.ftp.art === 'vsftpd'; const k = s.ftp.geladen ?? {}; const po = s.ftp.pureOpt;
  z.push(vs ? `220 ${vsW(k, 'ftpd_banner') || `(vsFTPd ${VSFTPD_VERSION})`}` : '220---------- Welcome to Pure-FTPd [privsep] [TLS] ----------\n220-You are user number 1 of 50 allowed.\n220-Local time is now 08:41. Server port: 21.\n220-This is a private system - No anonymous login\n220 You will be disconnected after 15 minutes of inactivity.');
  const anon = user === 'anonymous' || user === 'ftp';
  let sitzung: FtpSitzung | null = null;
  if (vs) {
    const ul = (text(w, vsW(k, 'userlist_file')) ?? '').split('\n').map((x) => x.trim()).includes(user);
    if (vsW(k, 'userlist_enable') === 'YES' && (vsW(k, 'userlist_deny') === 'YES' ? ul : !ul)) { z.push('530 Permission denied.'); return { ok: false, zeilen: z }; }
    if (!anon && vsW(k, 'local_enable') !== 'YES') { z.push('530 This FTP server is anonymous only.'); return { ok: false, zeilen: z }; }
    z.push(anon && vsW(k, 'anonymous_enable') === 'YES' && vsW(k, 'no_anon_password') === 'YES' ? '' : '331 Please specify the password.');
    if (anon) {
      if (vsW(k, 'anonymous_enable') !== 'YES') { z.push('530 Login incorrect.'); return { ok: false, zeilen: z.filter(Boolean) }; }
      const root = vsW(k, 'anon_root') || (benutzer(w, vsW(k, 'ftp_username'))?.[5] ?? '/srv/ftp');
      if (!(root in w.fs)) { z.push('500 OOPS: vsftpd: cannot change directory:' + root); return { ok: false, zeilen: z.filter(Boolean) }; }
      if (schreibbarFuer(w, root, 'ftp')) { z.push('500 OOPS: vsftpd: refusing to run with writable root inside chroot()'); return { ok: false, zeilen: z.filter(Boolean) }; }
      sitzung = { user: 'ftp', root, cwd: '/', anon: true, aus: [] };
    } else {
      const ftpusers = (text(w, '/etc/ftpusers') ?? '').split('\n').map((x) => x.trim()).includes(user);
      if (!benutzer(w, user) || !pwOk(w, user, pw) || ftpusers) { z.push('530 Login incorrect.'); return { ok: false, zeilen: z.filter(Boolean) }; }
      const home = benutzer(w, user)![5];
      const chroot = vsW(k, 'chroot_local_user') === 'YES' !== ((text(w, vsW(k, 'chroot_list_file')) ?? '').split('\n').includes(user) && vsW(k, 'chroot_list_enable') === 'YES');
      const root = chroot ? (vsW(k, 'local_root') || home) : '/';
      if (chroot && schreibbarFuer(w, root, user) && vsW(k, 'allow_writeable_chroot') !== 'YES') { z.push('500 OOPS: vsftpd: refusing to run with writable root inside chroot()', 'Login failed.'); return { ok: false, zeilen: z }; }
      sitzung = { user, root, cwd: chroot ? '/' : home, anon: false, aus: [] };
    }
    z.push('230 Login successful.');
  } else {
    if (anon) {
      if (pureHat(po, '-E')) { z.push('421 This is a private system - No anonymous login'); return { ok: false, zeilen: z }; }
      const home = benutzer(w, 'ftp')?.[5]; if (!home || !(home in w.fs)) { z.push('421 Unable to set up secure anonymous FTP'); return { ok: false, zeilen: z }; }
      z.push('230 Anonymous user logged in'); sitzung = { user: 'ftp', root: home, cwd: '/', anon: true, aus: [] };
    } else {
      if (pureHat(po, '-e')) { z.push('530 Sorry, but I can\'t trust you'); return { ok: false, zeilen: z }; }
      z.push(`331 User ${user} OK. Password required`);
      const u = benutzer(w, user); const minUid = Number(pureWert(po, '-u') ?? 0);
      if (!u || !pwOk(w, user, pw) || Number(u[2]) < minUid) { z.push('530 Login authentication failed'); return { ok: false, zeilen: z }; }
      const chroot = pureHat(po, '-A');
      z.push(`230 OK. Current ${chroot ? 'restricted ' : ''}directory is ${chroot ? '/' : u[5]}`);
      sitzung = { user, root: chroot ? u[5] : '/', cwd: chroot ? '/' : u[5], anon: false, aus: [] };
    }
  }
  // Befehle
  const echtPfad = (p: string) => { const abs = p.startsWith('/') ? p : (sitzung!.cwd.replace(/\/$/, '') + '/' + p); const norm = abs.split('/').reduce<string[]>((acc, t) => (t === '..' ? acc.slice(0, -1) : t && t !== '.' ? [...acc, t] : acc), []).join('/'); return { virt: '/' + norm, echt: ((sitzung!.root === '/' ? '' : sitzung!.root) + '/' + norm).replace(/(.)\/$/, '$1') }; };
  const daten = (): string | null => {
    if (!passiv) { const r = paketPruefen(w, { von: WERKSTATT, an: von, proto: 'tcp', sport: 20, dport: 50000, status: w.geladen?.nf_conntrack_ftp ? 'RELATED' : 'NEW' }); return r.urteil === 'ACCEPT' ? null : 'ftp: connect: Connection timed out'; }
    let port = 40000 + (s.sshVersuche.length % 50);
    if (vs) { const a = Number(vsW(k, 'pasv_min_port')); const b2 = Number(vsW(k, 'pasv_max_port')); if (a) port = a; else if (b2) port = b2; if (vsW(k, 'pasv_enable') !== 'YES') return '500 Illegal PORT command.'; }
    else { const r = pureWert(po, '-p'); if (r) port = Number(r.split(':')[0]); }
    const u = pk(port, w.geladen?.nf_conntrack_ftp ? 'RELATED' : 'NEW');
    z.push(vs ? `227 Entering Passive Mode (192,168,1,23,${Math.floor(port / 256)},${port % 256}).` : `227 Entering Passive Mode (192,168,1,23,${Math.floor(port / 256)},${port % 256})`);
    if (u.urteil !== 'ACCEPT') return `ftp: Can't connect to \`192.168.1.23:${port}': Connection timed out`;
    return null;
  };
  const schreibenErlaubt = () => (vs ? vsW(k, 'write_enable') === 'YES' && (!sitzung!.anon || vsW(k, 'anon_upload_enable') === 'YES') : !(sitzung!.anon && pureHat(po, '-i')));
  for (const b0 of befehle) {
    const [c, ...r] = b0.trim().split(/\s+/); if (!c) continue;
    if (c === 'ls' || c === 'dir') {
      const p = echtPfad(r[0] ?? '.'); const f = daten(); if (f) { z.push(f); continue; }
      if (!(p.echt in w.fs) || w.fs[p.echt] !== null) { z.push('150 Here comes the directory listing.', '226 Directory send OK.'); continue; }
      const kinder = Object.keys(w.fs).filter((x) => x.startsWith(p.echt.replace(/\/$/, '') + '/') && !x.slice(p.echt.replace(/\/$/, '').length + 1).includes('/')).sort();
      z.push(vs ? '150 Here comes the directory listing.' : '150 Accepted data connection');
      for (const x of kinder) { const m = meta(w, x); const d = w.fs[x] === null; z.push(`${d ? 'd' : '-'}${['r', 'w', 'x', 'r', 'w', 'x', 'r', 'w', 'x'].map((ch, i) => (m.mode & (0o400 >> i) ? ch : '-')).join('')}    ${d ? 2 : 1} ${vsW(k, 'hide_ids') === 'YES' ? 'ftp      ftp     ' : `${m.owner.padEnd(8)} ${m.group.padEnd(8)}`} ${String(d ? 4096 : (w.fs[x] as string).startsWith('\u0007BIN:') ? Number((w.fs[x] as string).slice(5)) : (w.fs[x] as string).length).padStart(8)} Dec 03 08:30 ${x.split('/').pop()}`); }
      z.push(vs ? '226 Directory send OK.' : '226-Options: -l\n226 ' + kinder.length + ' matches total');
    } else if (c === 'cd') { const p = echtPfad(r[0] ?? '/'); if (w.fs[p.echt] === null) { sitzung.cwd = p.virt; z.push(vs ? '250 Directory successfully changed.' : `250 OK. Current directory is ${p.virt}`); } else z.push(vs ? '550 Failed to change directory.' : `550 Can't change directory to ${r[0]}: No such file or directory`); }
    else if (c === 'pwd') z.push(`257 "${sitzung.cwd}" is the current directory`);
    else if (c === 'get' || c === 'recv') {
      const p = echtPfad(r[0] ?? ''); const f = daten(); if (f) { z.push(f); continue; }
      const t = text(w, p.echt); if (t === null) { z.push(vs ? '550 Failed to open file.' : `550 Can't open ${r[0]}: No such file or directory`); continue; }
      const m = meta(w, p.echt); if (sitzung.anon && vs && vsW(k, 'anon_world_readable_only') === 'YES' && !(m.mode & 0o004)) { z.push('550 Failed to open file.'); continue; }
      const n = t.startsWith('\u0007BIN:') ? Number(t.slice(5)) : t.length; z.push(vs ? `150 Opening BINARY mode data connection for ${r[0]} (${n} bytes).` : '150 Accepted data connection', vs ? '226 Transfer complete.' : '226-File successfully transferred\n226 0.001 seconds (measured here), 412.30 Mbytes per second');
      sitzung.aus.push(`get:${p.virt}`);
    } else if (c === 'put' || c === 'send') {
      const ziel = r[1] ?? r[0] ?? ''; const p = echtPfad(ziel.split('/').pop() === ziel ? ziel : ziel);
      if (!schreibenErlaubt()) { z.push(vs ? '550 Permission denied.' : '553 Anonymous users are not allowed to upload'); continue; }
      const dir = p.echt.slice(0, p.echt.lastIndexOf('/')) || '/';
      if (w.fs[dir] !== null || !schreibbarFuer(w, dir, sitzung.user)) { const f = daten(); if (f) { z.push(f); continue; } z.push(vs ? '553 Could not create file.' : `553 Can't open that file: Permission denied`); continue; }
      const f = daten(); if (f) { z.push(f); continue; }
      const umask = parseInt(sitzung.anon ? vsW(k, 'anon_umask') : vsW(k, 'local_umask'), 8) || 0o077;
      datei(w, p.echt, 'Inhalt von ' + (r[0] ?? '') + '\n', 0o666 & ~umask, sitzung.user, sitzung.user === 'ftp' ? 'ftp' : sitzung.user);
      z.push(vs ? '150 Ok to send data.' : '150 Accepted data connection', vs ? '226 Transfer complete.' : '226 File successfully transferred'); sitzung.aus.push(`put:${p.virt}`);
    } else if (c === 'mkdir') {
      const p = echtPfad(r[0] ?? ''); const dir = p.echt.slice(0, p.echt.lastIndexOf('/')) || '/';
      const darf = vs ? vsW(k, 'write_enable') === 'YES' && (!sitzung.anon || vsW(k, 'anon_mkdir_write_enable') === 'YES') : !(sitzung.anon && !pureHat(po, '-M'));
      if (!darf || !schreibbarFuer(w, dir, sitzung.user) || p.echt in w.fs) { z.push(vs ? (darf ? '550 Create directory operation failed.' : '550 Permission denied.') : `550 Can't create directory: Permission denied`); continue; }
      ordner(w, p.echt, 0o777 & ~(parseInt(sitzung.anon ? vsW(k, 'anon_umask') : vsW(k, 'local_umask'), 8) || 0o077), sitzung.user, sitzung.user); z.push(`257 "${p.virt}" created`);
    } else if (c === 'bye' || c === 'quit') z.push(vs ? '221 Goodbye.' : '221-Goodbye. You uploaded 0 and downloaded 0 kbytes.\n221 Logout.');
    else if (['binary', 'bin', 'passive', 'ascii', 'prompt', 'verbose'].includes(c)) { if (c === 'binary' || c === 'bin') z.push('200 Switching to Binary mode.'); }
    else z.push('?Invalid command.');
  }
  return { ok: true, zeilen: z, geholt: sitzung.aus.filter((x) => x.startsWith('get:')).map((x) => echtPfad(x.slice(4)).echt) };
}
function ftpStarten(w: Welt): string | null {
  const s = st(w); const d = s.ftp.d;
  if (s.ftp.art === 'vsftpd') {
    const k = vsLesen(w); if (k.fehler) { journal(w, d, `vsftpd[${neuPid()}]`, k.fehler); journal(w, d, 'systemd[1]', 'vsftpd.service: Main process exited, code=exited, status=2/INVALIDARGUMENT'); return k.fehler; }
    const f = vsStartFehler(w, k.w); if (f) { journal(w, d, `vsftpd[${neuPid()}]`, f); journal(w, d, 'systemd[1]', 'vsftpd.service: Main process exited, code=exited, status=2/INVALIDARGUMENT'); return f; }
    s.ftp.geladen = k.w;
  } else {
    const r = pureWrapper(w); if (r.fehler) { journal(w, d, 'pure-ftpd-wrapper', r.fehler); return r.fehler; }
    s.ftp.pureOpt = r.opt; journal(w, d, 'pure-ftpd-wrapper[' + neuPid() + ']', `Running: /usr/sbin/pure-ftpd ${r.opt.join(' ')}`);
  }
  d.laeuft = true; d.pid = neuPid(); journal(w, d, 'systemd[1]', `Started ${s.ftp.art === 'vsftpd' ? 'vsftpd.service - vsftpd FTP server' : 'pure-ftpd.service - Pure-FTPd FTP server'}.`);
  w.prozesse = w.prozesse.filter((p) => !/vsftpd|pure-ftpd/.test(p.cmd));
  w.prozesse.push({ pid: d.pid, user: 'root', cmd: s.ftp.art === 'vsftpd' ? '/usr/sbin/vsftpd /etc/vsftpd.conf' : `pure-ftpd (SERVER)`, ppid: 1, ni: 0, tty: '?', stat: 'Ss', start: '08:41', cpu: 0, mem: 0.1 });
  return null;
}
function ftpAnhalten(w: Welt) { const s = st(w); if (!s.ftp.d.laeuft) return; s.ftp.d.laeuft = false; w.prozesse = w.prozesse.filter((p) => !/vsftpd|pure-ftpd/.test(p.cmd)); journal(w, s.ftp.d, 'systemd[1]', `Stopped ${s.ftp.art}.service.`); }

paketHaken.push((w, neu, p) => {
  const s = st(w);
  if (neu('vsftpd')) {
    if (s.ftp.art === 'pure-ftpd') { ftpAnhalten(w); delete p['pure-ftpd']; }
    bin(w, '/usr/sbin/vsftpd'); if (!hat(w, '/etc/vsftpd.conf')) datei(w, '/etc/vsftpd.conf', VSFTPD_CONF);
    if (!hat(w, '/etc/ftpusers')) datei(w, '/etc/ftpusers', '# /etc/ftpusers: list of users disallowed FTP access. See ftpusers(5).\n\nroot\ndaemon\nbin\nsys\nsync\ngames\nman\nlp\nmail\nnews\nuucp\nnobody\n');
    if (!benutzer(w, 'ftp')) { w.fs['/etc/passwd'] += 'ftp:x:118:126:ftp daemon,,,:/srv/ftp:/usr/sbin/nologin\n'; w.fs['/etc/group'] += 'ftp:x:126:\n'; ordner(w, '/srv/ftp', 0o755, 'root', 'ftp'); }
    ordner(w, '/var/run/vsftpd/empty');
    s.ftp.art = 'vsftpd'; s.ftp.d = dienst(); if (!rh(w)) ftpStarten(w);
  }
  if (neu('pure-ftpd')) {
    if (s.ftp.art === 'vsftpd') { ftpAnhalten(w); delete p.vsftpd; }
    bin(w, '/usr/sbin/pure-ftpd'); bin(w, '/usr/sbin/pure-ftpd-wrapper'); bin(w, '/usr/bin/pure-pw');
    for (const [k, v] of Object.entries(PURE_CONF)) if (!hat(w, `/etc/pure-ftpd/conf/${k}`)) datei(w, `/etc/pure-ftpd/conf/${k}`, v + '\n');
    ordner(w, '/etc/pure-ftpd/auth');
    s.ftp.art = 'pure-ftpd'; s.ftp.d = dienst(); ftpStarten(w);
  }
  if (neu('ftp') || neu('tnftp')) { bin(w, '/usr/bin/ftp'); bin(w, '/usr/bin/tnftp'); p.ftp = 'ii'; p.tnftp = 'ii'; }
  if (neu('fail2ban')) f2bInstallieren(w);
  if (neu('openvpn')) { bin(w, '/usr/sbin/openvpn'); ordner(w, '/etc/openvpn/server'); ordner(w, '/etc/openvpn/client'); ordner(w, '/var/log/openvpn'); }
  if (neu('easy-rsa')) { bin(w, '/usr/share/easy-rsa/easyrsa'); }
});

befehlsHaken.push((alt, mit, nf) => {
  const b: Record<string, B> = {};
  b.ftp = mit('ftp', (w, a, stdin) => {
    if (!hat(w, '/usr/bin/ftp')) return nf('ftp');
    const host = a.find((x) => !x.startsWith('-')); const n = a.includes('-n'); const aktiv = a.includes('-A');
    const zeilen = stdin.split('\n').map((x) => x.trim()).filter(Boolean);
    if (!host) return ok('ftp> ' + '\n(Im Simulator gibst du die Befehle über die Standardeingabe ein, etwa: printf \'user anonymous x\\nls\\nbye\\n\' | ftp -n 192.168.1.23)');
    const ip = host === 'localhost' ? '127.0.0.1' : host === 'werkstatt' || host === 'werkstatt.lab.example.org' ? WERKSTATT : host;
    if (ip !== '127.0.0.1' && ip !== WERKSTATT) return fehler(`ftp: Can't connect to \`${host}:21': Connection refused\nftp: Can't connect to \`${host}:ftp'`, 1);
    let user = '', pw = ''; let rest = zeilen;
    if (n) { const u = zeilen.find((x) => x.startsWith('user ')); if (u) { const t = u.split(/\s+/); user = t[1] ?? ''; pw = t[2] ?? ''; } rest = zeilen.filter((x) => x !== u); }
    else { user = zeilen[0] ?? 'lena'; pw = zeilen[1] ?? ''; rest = zeilen.slice(2); }
    const v = ftpVersuch(w, ip, user, pw, rest, !aktiv && !rest.includes('passive'));
    const kopf = v.zeilen[0]?.startsWith('ftp:') ? [] : [`Connected to ${host}.`];
    const out = [...kopf, ...v.zeilen];
    if (!n && !v.zeilen[0]?.startsWith('ftp:')) out.splice(2, 0, `Name (${host}:lena): `);
    if (v.ok) out.splice(out.findIndex((x) => /^230/.test(x)) + 1, 0, 'Remote system type is UNIX.', 'Using binary mode to transfer files.');
    for (const g of v.geholt ?? []) { const f = K.schreiben(w, `${w.cwd}/${g.split('/').pop()}`, text(w, g) ?? '', false, false); if (f) out.push(`local: ${g.split('/').pop()}: Permission denied`); }
    return ok(out.filter((x) => x !== '').join('\n'));
  });
  b.vsftpd = mit('vsftpd', (w, a, _i, r) => {
    if (!hat(w, '/usr/sbin/vsftpd')) return nf('vsftpd');
    if (a.includes('-v')) return { out: '', err: `vsftpd: version ${VSFTPD_VERSION}`, code: 0 };
    const p = a.find((x) => !x.startsWith('-')) ?? '/etc/vsftpd.conf';
    const k = vsLesen(w, K.pfad(w, p)); if (k.fehler) return fehler(k.fehler, 2);
    const f = vsStartFehler(w, k.w); if (f) return fehler(f, 2);
    if (!(r || w.root)) return fehler('500 OOPS: could not bind listening IPv4 socket', 2);
    if (st(w).ftp.d.laeuft) return fehler('500 OOPS: could not bind listening IPv6 socket', 2);
    return fehler('(vsftpd startest du mit systemctl start vsftpd)', 0);
  });
  b['pure-ftpd'] = mit('pure-ftpd', (w, a, _i, r) => {
    if (!hat(w, '/usr/sbin/pure-ftpd')) return nf('pure-ftpd');
    if (a.includes('-h') || a.includes('--help')) return ok('pure-ftpd v1.0.50 [privsep] [TLS]\n\n-0  --notruncate\n-1  --logpid\n-4  --ipv4only\n-6  --ipv6only\n-a  --trustedgid <opt>\n-A  --chrooteveryone\n-b  --brokenclientscompatibility\n-B  --daemonize\n-c  --maxclientsnumber <opt>\n-C  --maxclientsperip <opt>\n-d  --verboselog\n-D  --displaydotfiles\n-e  --anonymousonly\n-E  --noanonymous\n-H  --dontresolve\n-i  --anonymouscantupload\n-j  --createhomedir\n-l  --login <opt>\n-M  --anonymouscancreatedirs\n-p  --passiveportrange <opt>\n-R  --nochmod\n-S  --bind <opt>\n-u  --minuid <opt>\n-U  --umask <opt>\n-X  --prohibitdotfilesread');
    const l = pureLesen(a); if (l.fehler) return fehler(l.fehler, 1);
    if (!(r || w.root)) return fehler('421 Unable to switch capabilities : Operation not permitted', 1);
    const s = st(w); if (s.ftp.d.laeuft) return fehler('421 Unable to start a standalone server: Address already in use', 1);
    if (pureHat(l.opt, '-e') && pureHat(l.opt, '-E')) return fehler('421 Configuration error: -e and -E can\'t be used at the same time', 1);
    s.ftp.art = 'pure-ftpd'; s.ftp.pureOpt = l.opt; s.ftp.d.laeuft = true; s.ftp.d.pid = neuPid();
    w.prozesse.push({ pid: s.ftp.d.pid, user: 'root', cmd: 'pure-ftpd (SERVER)', ppid: 1, ni: 0, tty: '?', stat: 'Ss', start: '08:41', cpu: 0, mem: 0.1 });
    return pureHat(l.opt, '-B') ? ok() : ok('(Ohne -B bliebe pure-ftpd im Vordergrund. Im Simulator läuft er jetzt im Hintergrund.)');
  });
  b['pure-ftpd-wrapper'] = mit('pure-ftpd-wrapper', (w) => { if (!hat(w, '/usr/sbin/pure-ftpd-wrapper')) return nf('pure-ftpd-wrapper'); const r = pureWrapper(w); return r.fehler ? fehler(r.fehler) : ok(`Running: /usr/sbin/pure-ftpd ${r.opt.join(' ')}`); });
  return b;
});

// ---------------------------------------------------------------------------------------------------
// fail2ban
// ---------------------------------------------------------------------------------------------------
const F2B_VERSION = '1.0.2';
function f2bInstallieren(w: Welt) {
  for (const p of ['/usr/bin/fail2ban-client', '/usr/bin/fail2ban-server', '/usr/bin/fail2ban-regex']) bin(w, p);
  datei(w, '/etc/fail2ban/jail.conf', JAIL_CONF_KOPF + '\n[vsftpd]\n# or overwrite it in jails.local to be\n# logpath = %(syslog_authpriv)s\n# if you want to rely on PAM failed login attempts\n# vsftpd\'s failregex should match both of those formats\nport     = ftp,ftp-data,ftps,ftps-data\nlogpath  = %(vsftpd_log)s\n');
  datei(w, '/etc/fail2ban/jail.d/defaults-debian.conf', '[sshd]\nenabled = true\n');
  datei(w, '/etc/fail2ban/paths-debian.conf', '# Debian\n\n[INCLUDES]\n\nbefore = paths-common.conf\n\nafter  = paths-overrides.local\n\n[DEFAULT]\n\nsyslog_authpriv = /var/log/auth.log\n\nsshd_log = %(syslog_authpriv)s\nsshd_backend = %(default_backend)s\n\nvsftpd_log = /var/log/vsftpd.log\n');
  datei(w, '/etc/fail2ban/fail2ban.conf', '[Definition]\n\nloglevel = INFO\n\nlogtarget = /var/log/fail2ban.log\n\nsocket = /var/run/fail2ban/fail2ban.sock\n\npidfile = /var/run/fail2ban/fail2ban.pid\n');
  for (const f of ['sshd', 'vsftpd', 'recidive', 'apache-auth', 'postfix', 'dovecot']) datei(w, `/etc/fail2ban/filter.d/${f}.conf`, `# Fail2Ban filter for ${f}\n\n[Definition]\n\nfailregex = ...\n`);
  datei(w, '/etc/fail2ban/action.d/iptables-multiport.conf', '# Fail2Ban configuration file\n\n[INCLUDES]\n\nbefore = iptables.conf\n\n[Definition]\n\nactionstart = <iptables> -N f2b-<name>\n              <iptables> -A f2b-<name> -j <returntype>\n              <iptables> -I <chain> -p <protocol> -m multiport --dports <port> -j f2b-<name>\n\nactionban = <iptables> -I f2b-<name> 1 -s <ip> -j <blocktype>\n\nactionunban = <iptables> -D f2b-<name> -s <ip> -j <blocktype>\n');
  if (w.pakete) w.pakete.installiert['fail2ban'] = 'ii';
  const s = st(w); s.f2b.d = dienst(); if (!rh(w)) f2bStarten(w);
}
function zeitS(v: string): number { const m = v.trim().match(/^(-?\d+)\s*([smhdw]?)/); if (!m) return 600; const n = Number(m[1]); return n < 0 ? -1 : n * ({ '': 1, s: 1, m: 60, h: 3600, d: 86400, w: 604800 } as Record<string, number>)[m[2]]; }
interface F2bKonf { jails: Record<string, Record<string, string>>; fehler: string[]; fatal?: string }
function iniLesen(t: string, ziel: Record<string, Record<string, string>>): string | null {
  let sek = ''; let letzter = '';
  for (const [n, z0] of t.split('\n').entries()) {
    const z = z0.replace(/\s+#.*$/, '').replace(/^\s*[#;].*$/, '');
    if (!z.trim()) continue;
    if (/^\s/.test(z) && letzter) { ziel[sek][letzter] += '\n' + z.trim(); continue; }
    const m = z.match(/^\[([^\]]+)\]\s*$/); if (m) { sek = m[1]; ziel[sek] = ziel[sek] ?? {}; letzter = ''; continue; }
    const kv = z.match(/^([\w.-]+)\s*[=:]\s*(.*)$/); if (!kv || !sek) return `Source contains parsing errors: line ${n + 1}`;
    ziel[sek][kv[1]] = kv[2].trim(); letzter = kv[1];
  }
  return null;
}
function f2bKonf(w: Welt): F2bKonf {
  const ini: Record<string, Record<string, string>> = {};
  const reihe = ['/etc/fail2ban/paths-debian.conf', '/etc/fail2ban/jail.conf', ...Object.keys(w.fs).filter((p) => /^\/etc\/fail2ban\/jail\.d\/[^/]+\.conf$/.test(p)).sort(), '/etc/fail2ban/jail.local', ...Object.keys(w.fs).filter((p) => /^\/etc\/fail2ban\/jail\.d\/[^/]+\.local$/.test(p)).sort()];
  for (const p of reihe) { const t = text(w, p); if (t === null) continue; const f = iniLesen(t, ini); if (f) return { jails: {}, fehler: [], fatal: `Failed during configuration: ${f.replace('line', `${p}, line`)}` }; }
  const def = ini.DEFAULT ?? {}; const jails: Record<string, Record<string, string>> = {}; const fehler: string[] = [];
  const ers = (v: string, kontext: Record<string, string>): string => v.replace(/%\((\w+)\)s/g, (_, k) => ers(kontext[k] ?? def[k] ?? '', kontext));
  for (const [n, sek] of Object.entries(ini)) {
    if (['DEFAULT', 'INCLUDES', 'Definition'].includes(n)) continue;
    const j = { ...def, ...sek };
    if (!/^(true|yes|1)$/i.test(j.enabled ?? 'false')) continue;
    const filter = (j.filter ?? n).split('[')[0].trim();
    if (!hat(w, `/etc/fail2ban/filter.d/${filter}.conf`)) { fehler.push(`Found no accessible config files for 'filter.d/${filter}' under /etc/fail2ban`, `Unable to read the filter '${filter}'`, `Errors in jail '${n}'. Skipping...`); continue; }
    const out: Record<string, string> = {};
    for (const k of ['maxretry', 'findtime', 'bantime', 'ignoreip', 'port', 'logpath', 'banaction', 'backend']) out[k] = ers(j[k] ?? '', j);
    out.maxretry = out.maxretry || '5'; out.findtime = out.findtime || '10m'; out.bantime = out.bantime || '10m';
    for (const l of out.logpath.split('\n').map((x) => x.trim()).filter(Boolean)) if (!hat(w, l)) return { jails: {}, fehler, fatal: `Failed during configuration: Have not found any log file for ${n} jail` };
    jails[n] = out;
  }
  return { jails, fehler };
}
function ignoriert(ip: string, ign: string): boolean {
  return ['127.0.0.1/8', '::1', ...ign.split(/[\s,]+/).filter(Boolean)].some((x) => (x.includes(':') ? x === ip : imNetz(ip, netzNorm(x.includes('/') ? x : x + '/32', false).netz, false)));
}
function f2bLog(w: Welt, txt: string) { const d = new Date(w.uhr + 3600000); const z = (n: number, l = 2) => String(n).padStart(l, '0'); const t = `${d.getUTCFullYear()}-${z(d.getUTCMonth() + 1)}-${z(d.getUTCDate())} ${z(d.getUTCHours())}:${z(d.getUTCMinutes())}:${z(d.getUTCSeconds())},${z(d.getUTCMilliseconds(), 3)}`; w.fs['/var/log/fail2ban.log'] = (text(w, '/var/log/fail2ban.log') ?? '') + `${t} ${txt}\n`; }
function fehlversuche(w: Welt, jail: string): { ip: string; ms: number }[] {
  const p = jail === 'vsftpd' ? '/var/log/vsftpd.log' : '/var/log/auth.log';
  const out: { ip: string; ms: number }[] = []; const M = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  for (const z of (text(w, p) ?? '').split('\n')) {
    const m = z.match(/^(\w{3}) +(\d+) (\d+):(\d+):(\d+) .*(?:Failed password for (?:invalid user )?\S+|Invalid user \S+|authentication failure;.*rhost=) from (\S+)/) ?? z.match(/^(\w{3}) +(\d+) (\d+):(\d+):(\d+) .*(?:FAIL LOGIN|authentication failure).*?(?:rhost=|Client ")(?:::ffff:)?([\d.]+)/);
    if (!m) continue;
    const jahr = new Date(w.uhr).getUTCFullYear();
    const ms = Date.UTC(jahr, M.indexOf(m[1]), Number(m[2]), Number(m[3]), Number(m[4]), Number(m[5])) - 3600000;
    out.push({ ip: m[6], ms });
  }
  return out;
}
function f2bStarten(w: Welt): string | null {
  const s = st(w); const d = s.f2b.d; const k = f2bKonf(w);
  if (k.fatal) { journal(w, d, `fail2ban-server[${neuPid()}]`, `ERROR   ${k.fatal}`); journal(w, d, `fail2ban-server[${pidZ}]`, 'Async configuration of server failed'); journal(w, d, 'systemd[1]', 'fail2ban.service: Main process exited, code=exited, status=255/EXCEPTION'); d.laeuft = false; return k.fatal; }
  for (const f of k.fehler) journal(w, d, `fail2ban-client[${pidZ}]`, `ERROR   ${f}`);
  if (!d.laeuft) { d.laeuft = true; d.pid = neuPid(); journal(w, d, 'systemd[1]', 'Started fail2ban.service - Fail2Ban Service.'); journal(w, d, `fail2ban-server[${d.pid}]`, `Server ready`); f2bLog(w, `fail2ban.server         [${d.pid}]: INFO    Starting Fail2ban v${F2B_VERSION}`); }
  // Sperren aus der alten Konfiguration aufheben, die nicht mehr gelten
  for (const j of Object.keys(s.f2b.bann)) if (!k.jails[j]) { for (const b2 of s.f2b.bann[j]) f2bUnban(w, j, b2.ip); delete s.f2b.bann[j]; f2bKetteWeg(w, j); }
  s.f2b.geladen = k.jails;
  for (const [n, j] of Object.entries(k.jails)) {
    s.f2b.bann[n] = s.f2b.bann[n] ?? [];
    f2bLog(w, `fail2ban.jail           [${d.pid}]: INFO    Jail '${n}' started`);
    const fenster = zeitS(j.findtime) * 1000; const max = Number(j.maxretry);
    const zaehl: Record<string, number> = {};
    for (const v of fehlversuche(w, n)) if (w.uhr - v.ms <= fenster) zaehl[v.ip] = (zaehl[v.ip] ?? 0) + 1;
    for (const [ip, c] of Object.entries(zaehl)) {
      if (c < max || ignoriert(ip, j.ignoreip) || s.f2b.bann[n].some((b2) => b2.ip === ip)) continue;
      f2bBan(w, n, ip);
    }
  }
  return null;
}
function f2bPorts(w: Welt, j: Record<string, string>) { return (j.port || 'ssh').split(',').map((p) => p.trim()).map((p) => String(portZahl(w, p, 'tcp') ?? p)).join(','); }
function f2bBan(w: Welt, jail: string, ip: string) {
  const s = st(w); const j = s.f2b.geladen?.[jail]; if (!j) return;
  const T = s.v4.t.filter; const kette = `f2b-${jail}`;
  if (!T[kette]) { T[kette] = { regeln: [{ m: [], j: 'RETURN', pk: 0, by: 0 }], pk: 0, by: 0 }; T.INPUT.regeln.unshift({ p: 'tcp', m: ['multiport'], dports: f2bPorts(w, j), j: kette, pk: 0, by: 0 }); if (!s.v4.benutzt.includes('filter')) s.v4.benutzt.push('filter'); }
  T[kette].regeln.unshift({ s: `${ip}/32`, m: [], j: 'REJECT', rejectWith: 'icmp-port-unreachable', pk: 0, by: 0 });
  s.f2b.bann[jail].push({ ip, ms: w.uhr });
  f2bLog(w, `fail2ban.actions        [${s.f2b.d.pid}]: NOTICE  [${jail}] Ban ${ip}`);
}
function f2bUnban(w: Welt, jail: string, ip: string): boolean {
  const s = st(w); const T = s.v4.t.filter; const kette = `f2b-${jail}`;
  const i = (s.f2b.bann[jail] ?? []).findIndex((b2) => b2.ip === ip); if (i < 0) return false;
  s.f2b.bann[jail].splice(i, 1);
  if (T[kette]) T[kette].regeln = T[kette].regeln.filter((r) => r.s !== `${ip}/32`);
  f2bLog(w, `fail2ban.actions        [${s.f2b.d.pid}]: NOTICE  [${jail}] Unban ${ip}`);
  return true;
}
function f2bKetteWeg(w: Welt, jail: string) { const T = st(w).v4.t.filter; const k = `f2b-${jail}`; for (const c of Object.values(T)) c.regeln = c.regeln.filter((r) => r.j !== k); delete T[k]; }
function f2bAbgelaufen(w: Welt) { const s = st(w); for (const [n, l] of Object.entries(s.f2b.bann)) { const bt = zeitS(s.f2b.geladen?.[n]?.bantime ?? '10m'); if (bt < 0) continue; for (const b2 of [...l]) if (w.uhr - b2.ms > bt * 1000) f2bUnban(w, n, b2.ip); } }
function f2bAnhalten(w: Welt) { const s = st(w); for (const n of Object.keys(s.f2b.bann)) { f2bKetteWeg(w, n); } s.f2b.bann = {}; s.f2b.d.laeuft = false; journal(w, s.f2b.d, 'systemd[1]', 'Stopped fail2ban.service - Fail2Ban Service.'); }

befehlsHaken.push((alt, mit, nf) => {
  const b: Record<string, B> = {};
  b['fail2ban-client'] = mit('fail2ban-client', (w, a, _i, r) => {
    if (!hat(w, '/usr/bin/fail2ban-client')) return nf('fail2ban-client');
    const s = st(w); const frei = a.filter((x) => !x.startsWith('-'));
    if (a.includes('-V') || a.includes('--version')) return ok(`Fail2Ban v${F2B_VERSION}`);
    if (a.includes('-t') || a.includes('--test')) { const k = f2bKonf(w); return k.fatal ? fehler(`ERROR   ${k.fatal}`, 255) : { out: 'OK: configuration test is successful', err: k.fehler.map((x) => `ERROR   ${x}`).join('\n') || undefined, code: 0 }; }
    if (!(r || w.root)) return fehler('ERROR  Permission denied to socket: /var/run/fail2ban/fail2ban.sock, (you must be root)', 255);
    if (!s.f2b.d.laeuft) return fehler('ERROR  Failed to access socket path: /var/run/fail2ban/fail2ban.sock. Is fail2ban running?', 255);
    f2bAbgelaufen(w);
    const [c, j, op, ...rest] = frei; const jails = s.f2b.geladen ?? {};
    const keinJail = (n: string) => fehler(`Sorry but the jail '${n}' does not exist`, 255);
    switch (c) {
      case 'ping': return ok('Server replied: pong');
      case 'status': {
        if (!j) return ok(`Status\n|- Number of jail:\t${Object.keys(jails).length}\n\`- Jail list:\t${Object.keys(jails).join(', ')}`);
        if (!jails[j]) return keinJail(j);
        const fv = fehlversuche(w, j); const fenster = zeitS(jails[j].findtime) * 1000; const aktuell = fv.filter((v) => w.uhr - v.ms <= fenster && !s.f2b.bann[j].some((b2) => b2.ip === v.ip)).length;
        const ban = s.f2b.bann[j]; const total = (text(w, '/var/log/fail2ban.log') ?? '').split('\n').filter((x) => x.includes(`[${j}] Ban `)).length;
        return ok(`Status for the jail: ${j}\n|- Filter\n|  |- Currently failed:\t${aktuell}\n|  |- Total failed:\t${fv.length}\n|  \`- File list:\t${jails[j].logpath}\n\`- Actions\n   |- Currently banned:\t${ban.length}\n   |- Total banned:\t${total}\n   \`- Banned IP list:\t${ban.map((b2) => b2.ip).join(' ')}`);
      }
      case 'set': {
        if (!j || !jails[j]) return keinJail(j ?? '');
        if (op === 'banip') { let n = 0; for (const ip of rest) if (!s.f2b.bann[j].some((b2) => b2.ip === ip)) { f2bBan(w, j, ip); n++; } return ok(String(n)); }
        if (op === 'unbanip') { let n = 0; for (const ip of rest) if (f2bUnban(w, j, ip)) n++; return n ? ok(String(n)) : fehler(`${rest[0]} is not banned`, 255); }
        if (['maxretry', 'bantime', 'findtime'].includes(op ?? '')) { jails[j][op!] = rest[0] ?? ''; return ok(String(zeitS(rest[0] ?? '0'))); }
        if (op === 'addignoreip') { jails[j].ignoreip = `${jails[j].ignoreip} ${rest.join(' ')}`.trim(); return ok(`These IP addresses/networks are ignored:\n${['127.0.0.1/8', '::1', ...jails[j].ignoreip.split(/\s+/).filter(Boolean)].map((x, i, l) => `${i === l.length - 1 ? '`-' : '|-'} ${x}`).join('\n')}`); }
        return fehler(`Invalid command (no set action or not yet implemented)`, 255);
      }
      case 'get': {
        if (!j || !jails[j]) return keinJail(j ?? '');
        if (['maxretry', 'bantime', 'findtime'].includes(op ?? '')) return ok(op === 'maxretry' ? jails[j].maxretry : String(zeitS(jails[j][op!])));
        if (op === 'ignoreip') return ok(`These IP addresses/networks are ignored:\n${['127.0.0.1/8', '::1', ...jails[j].ignoreip.split(/[\s,]+/).filter(Boolean)].map((x, i, l) => `${i === l.length - 1 ? '`-' : '|-'} ${x}`).join('\n')}`);
        if (op === 'banned' || op === 'banip') return ok(s.f2b.bann[j].map((b2) => b2.ip).join(' '));
        return fehler('Invalid command (no get action or not yet implemented)', 255);
      }
      case 'banned': return ok(`[${Object.entries(s.f2b.bann).map(([n, l]) => `{'${n}': [${l.map((b2) => `'${b2.ip}'`).join(', ')}]}`).join(', ')}]`);
      case 'unban': { if (a.includes('--all')) { let n = 0; for (const [jn, l] of Object.entries(s.f2b.bann)) for (const b2 of [...l]) if (f2bUnban(w, jn, b2.ip)) n++; return ok(String(n)); } let n = 0; for (const ip of frei.slice(1)) for (const jn of Object.keys(s.f2b.bann)) if (f2bUnban(w, jn, ip)) n++; return ok(String(n)); }
      case 'reload': { if (j && !jails[j]) return keinJail(j); const f = f2bStarten(w); return f ? fehler(`ERROR  ${f}`, 255) : ok('OK'); }
      case 'restart': { f2bAnhalten(w); const f = f2bStarten(w); return f ? fehler(`ERROR  ${f}`, 255) : ok('Shutdown successful\nServer ready'); }
      case 'stop': f2bAnhalten(w); return ok('Shutdown successful');
      case 'start': return fehler(`ERROR  Server already running`, 255);
      default: return fehler(`ERROR  NOK: ('Invalid command',)\nSorry but the command is invalid`, 255);
    }
  });
  b['fail2ban-regex'] = mit('fail2ban-regex', (w, a) => {
    if (!hat(w, '/usr/bin/fail2ban-regex')) return nf('fail2ban-regex');
    const [log, filt] = a.filter((x) => !x.startsWith('-'));
    if (!log || !filt) return fehler('Usage: /usr/bin/fail2ban-regex [OPTIONS] <LOG> <REGEX> [IGNOREREGEX]', 255);
    const p = K.pfad(w, log); if (text(w, p) === null) return fehler(`ERROR: No such file or directory: ${log}`, 255);
    const jail = filt.replace(/^.*\//, '').replace(/\.conf$/, '');
    const fv = fehlversuche(w, jail); const zeilen = (text(w, p) ?? '').split('\n').filter(Boolean).length;
    return ok(`\nRunning tests\n=============\n\nUse   failregex filter file : ${jail}, basedir: /etc/fail2ban\nUse         log file : ${p}\nUse         encoding : UTF-8\n\n\nResults\n=======\n\nFailregex: ${fv.length} total\n\nIgnoreregex: 0 total\n\nDate template hits:\n|- [# of hits] date format\n|  [${zeilen}] {^LN-BEG}(?:DAY )?MON Day %k:Minute:Second(?:\\.Microseconds)?(?: ExYear)?\n\`-\n\nLines: ${zeilen} lines, 0 ignored, ${fv.length} matched, ${zeilen - fv.length} missed\n[processed in 0.02 sec]`);
  });
  return b;
});

// ---------------------------------------------------------------------------------------------------
// OpenVPN
// ---------------------------------------------------------------------------------------------------
const OVPN_OPT: Record<string, [number, number]> = { port: [1, 1], proto: [1, 1], dev: [1, 1], 'dev-type': [1, 1], ca: [1, 1], cert: [1, 1], key: [1, 1], dh: [1, 1], 'tls-auth': [1, 2], 'tls-crypt': [1, 1], server: [2, 3], topology: [1, 1], 'ifconfig-pool-persist': [1, 2], push: [1, 1], keepalive: [2, 2], cipher: [1, 1], 'data-ciphers': [1, 1], 'persist-key': [0, 0], 'persist-tun': [0, 0], status: [1, 2], verb: [1, 1], 'explicit-exit-notify': [0, 1], user: [1, 1], group: [1, 1], client: [0, 0], remote: [1, 3], 'resolv-retry': [1, 1], nobind: [0, 0], 'remote-cert-tls': [1, 1], 'key-direction': [1, 1], 'comp-lzo': [0, 1], compress: [0, 1], log: [1, 1], 'log-append': [1, 1], 'client-to-client': [0, 0], 'duplicate-cn': [0, 0], 'max-clients': [1, 1], local: [1, 1], ifconfig: [2, 2], secret: [1, 2], mode: [1, 1], 'tls-server': [0, 0], 'tls-client': [0, 0], route: [1, 4], auth: [1, 1], mute: [1, 1], 'tls-version-min': [1, 2], 'client-config-dir': [1, 1], 'crl-verify': [1, 2], 'auth-nocache': [0, 0], 'redirect-gateway': [0, 3], float: [0, 0], 'script-security': [1, 1] };
interface Ovpn { o: Record<string, string[][]>; inline: Record<string, string>; fehler?: string }
function ovpnLesen(t: string, name: string): Ovpn {
  const o: Record<string, string[][]> = {}; const inline: Record<string, string> = {}; const zeilen = t.split('\n');
  for (let i = 0; i < zeilen.length; i++) {
    const z = zeilen[i].replace(/\s[#;].*$/, '').trim(); if (!z || /^[#;]/.test(z)) continue;
    const im = z.match(/^<([\w-]+)>$/); if (im) { const ende = zeilen.findIndex((x, j) => j > i && x.trim() === `</${im[1]}>`); if (ende < 0) return { o, inline, fehler: `Options error: in [${name}:${i + 1}]: No closing tag found for <${im[1]}>` }; inline[im[1]] = zeilen.slice(i + 1, ende).join('\n'); i = ende; continue; }
    const teile = (z.match(/"[^"]*"|\S+/g) ?? []).map((x) => x.replace(/^"(.*)"$/, '$1')); const [k, ...v] = teile;
    const g = OVPN_OPT[k]; if (!g || v.length < g[0] || v.length > g[1]) return { o, inline, fehler: `Options error: Unrecognized option or missing or extra parameter(s) in ${name}:${i + 1}: ${k} (${OVPN_VERSION})` };
    (o[k] = o[k] ?? []).push(v);
  }
  return { o, inline };
}
const ov = (k: Ovpn, n: string) => k.o[n]?.[0];
/** Prüft eine Konfiguration wie openvpn beim Start. dir: Arbeitsverzeichnis für relative Pfade. */
function ovpnPruefen(w: Welt, k: Ovpn, dir: string): { fehler: string[]; dateien: Record<string, string> } {
  const f: string[] = []; const dateien: Record<string, string> = {};
  for (const n of ['ca', 'cert', 'key', 'dh', 'tls-auth', 'tls-crypt']) {
    const v = ov(k, n); if (!v) { if (k.inline[n]) dateien[n] = k.inline[n]; continue; }
    if (n === 'dh' && v[0] === 'none') continue;
    const p = v[0].startsWith('/') ? v[0] : `${dir}/${v[0]}`; const t = text(w, p);
    if (t === null) f.push(`Options error: --${n} fails with '${v[0]}': No such file or directory (errno=2)`); else dateien[n] = t;
  }
  const server = !!ov(k, 'server') || k.o['tls-server'] !== undefined;
  if (server && !ov(k, 'dh') && !k.inline.dh) f.push('Options error: You must define DH file (--dh)');
  if ((server || k.o.client) && !ov(k, 'ca') && !k.inline.ca) f.push('Options error: You must define CA file (--ca) or CA path (--capath) and/or peer fingerprint verification (--peer-fingerprint)');
  if ((server || k.o.client) && !ov(k, 'cert') && !k.inline.cert) f.push('Options error: You must define certificate file (--cert) or PKCS#12 file (--pkcs12)');
  if (k.o.client && !ov(k, 'remote')) f.push('Options error: --remote must be specified in client mode');
  const dev = ov(k, 'dev')?.[0]; if (!dev) f.push('Options error: --dev must be specified');
  if (f.length) f.push('Options error: Please correct these errors.', 'Use --help for more information.');
  return { fehler: f, dateien };
}
function vpnStarten(w: Welt, name: string, art: 'server' | 'client' | 'alt'): string | null {
  const s = st(w); const d = s.vpn.d;
  const dir = art === 'alt' ? '/etc/openvpn' : `/etc/openvpn/${art}`; const p = `${dir}/${name}.conf`;
  const unit = art === 'alt' ? `openvpn@${name}` : `openvpn-${art}@${name}`;
  const t = text(w, p);
  const pid = neuPid();
  if (t === null) { journal(w, d, `openvpn[${pid}]`, `Options error: In [CMD-LINE]:1: Error opening configuration file: ${name}.conf`); journal(w, d, 'systemd[1]', `${unit}.service: Main process exited, code=exited, status=1/FAILURE`); return 'fehlt'; }
  const k = ovpnLesen(t, `${name}.conf`);
  if (k.fehler) { journal(w, d, `openvpn[${pid}]`, k.fehler); journal(w, d, `openvpn[${pid}]`, 'Use --help for more information.'); journal(w, d, 'systemd[1]', `${unit}.service: Main process exited, code=exited, status=1/FAILURE`); return k.fehler; }
  const pr = ovpnPruefen(w, k, dir);
  if (pr.fehler.length) { for (const x of pr.fehler) journal(w, d, `openvpn[${pid}]`, x); journal(w, d, 'systemd[1]', `${unit}.service: Main process exited, code=exited, status=1/FAILURE`); return pr.fehler[0]; }
  journal(w, d, `openvpn[${pid}]`, `OpenVPN ${OVPN_VERSION} x86_64-pc-linux-gnu [SSL (OpenSSL)] [LZO] [LZ4] [EPOLL] [PKCS11] [MH/PKTINFO] [AEAD] [DCO]`);
  journal(w, d, `openvpn[${pid}]`, 'library versions: OpenSSL 3.0.15 3 Sep 2024, LZO 2.10');
  const srv = ov(k, 'server'); const dev = (ov(k, 'dev')?.[0] ?? 'tun').replace(/^tun$/, 'tun0').replace(/^tap$/, 'tap0');
  if (srv) {
    const n = ns(w); const basis = zahl4(srv[0]); const bits = zahl4(srv[1]).toString(2).split('').filter((c) => c === '1').length;
    n.ifs[dev] = { mac: '', up: true, addr: [`${ip4Von(basis + 1)}/${bits}`], addr6: [], typ: 'ethernet', kabel: true, lan: '' };
    journal(w, d, `openvpn[${pid}]`, `TUN/TAP device ${dev} opened`); journal(w, d, `openvpn[${pid}]`, `net_addr_v4_add: ${ip4Von(basis + 1)}/${bits} dev ${dev}`);
    const proto = ov(k, 'proto')?.[0] ?? 'udp'; const port = ov(k, 'port')?.[0] ?? '1194';
    journal(w, d, `openvpn[${pid}]`, proto.startsWith('tcp') ? `Listening for incoming TCP connection on [AF_INET][undef]:${port}` : `UDPv4 link local (bound): [AF_INET][undef]:${port}`);
    s.vpn.tun = true;
  }
  journal(w, d, `openvpn[${pid}]`, 'Initialization Sequence Completed');
  d.laeuft = true; d.pid = pid; s.vpn.konf = p;
  w.prozesse = w.prozesse.filter((x) => !x.cmd.includes('/usr/sbin/openvpn'));
  w.prozesse.push({ pid, user: 'root', cmd: `/usr/sbin/openvpn --status /run/openvpn-${art}/status-${name}.log --status-version 2 --suppress-timestamps --config ${name}.conf`, ppid: 1, ni: 0, tty: '?', stat: 'Ss', start: '08:41', cpu: 0, mem: 0.2 });
  return null;
}
function vpnAnhalten(w: Welt) { const s = st(w); if (!s.vpn.d.laeuft) return; s.vpn.d.laeuft = false; const n = ns(w); delete n.ifs.tun0; s.vpn.tun = false; w.prozesse = w.prozesse.filter((x) => !x.cmd.includes('/usr/sbin/openvpn')); journal(w, s.vpn.d, 'systemd[1]', 'Stopped OpenVPN service.'); }
/** Ein Client verbindet sich mit dem laufenden Server. Gibt das Protokoll des Clients zurück. */
export function vpnClient(w: Welt, datei2: string, von: string): { ok: boolean; log: string[] } {
  const s = st(w); const log: string[] = [`OpenVPN ${OVPN_VERSION} x86_64-pc-linux-gnu [SSL (OpenSSL)] [LZO] [LZ4] [EPOLL] [PKCS11] [MH/PKTINFO] [AEAD] [DCO]`];
  const t = text(w, datei2); if (t === null) return { ok: false, log: [`Options error: In [CMD-LINE]:1: Error opening configuration file: ${datei2}`] };
  const k = ovpnLesen(t, datei2.split('/').pop()!); if (k.fehler) return { ok: false, log: [...log, k.fehler] };
  const pr = ovpnPruefen(w, k, datei2.slice(0, datei2.lastIndexOf('/')) || '/'); if (pr.fehler.length) return { ok: false, log: [...log, ...pr.fehler] };
  if (!k.o.client) return { ok: false, log: [...log, 'Options error: Neither stdin nor stderr are a tty device and you have neither a controlling tty nor systemd - can\'t ask for \'Enter Auth Username:\'.'] };
  const sk = s.vpn.d.laeuft ? ovpnLesen(text(w, s.vpn.konf) ?? '', 'server') : null;
  const remote = ov(k, 'remote')!; const rport = remote[1] ?? ov(k, 'port')?.[0] ?? '1194'; const rproto = (remote[2] ?? ov(k, 'proto')?.[0] ?? 'udp').replace(/-client$/, '');
  if (!['werkstatt.lab.example.org', 'werkstatt', WERKSTATT, 'vpn.lab.example.org', '198.51.100.23'].includes(remote[0])) return { ok: false, log: [...log, `RESOLVE: Cannot resolve host address: ${remote[0]}:${rport} (Name or service not known)`] };
  log.push(`TCP/UDP: Preserving recently used remote address: [AF_INET]198.51.100.23:${rport}`, `${rproto.startsWith('tcp') ? 'Attempting to establish TCP connection with' : 'UDPv4 link remote:'} [AF_INET]198.51.100.23:${rport}`);
  const sproto = (sk && ov(sk, 'proto')?.[0]) ?? 'udp'; const sport = (sk && ov(sk, 'port')?.[0]) ?? '1194';
  const pk = paketPruefen(w, { ein: 'enp0s31f6', von, an: WERKSTATT, proto: rproto.startsWith('tcp') ? 'tcp' : 'udp', dport: Number(rport), status: 'NEW' });
  const timeout = [...log, 'TLS Error: TLS key negotiation failed to occur within 60 seconds (check your network connectivity)', 'TLS Error: TLS handshake failed', 'SIGUSR1[soft,tls-error] received, process restarting'];
  if (!sk || !s.vpn.d.laeuft || pk.urteil !== 'ACCEPT' || rport !== sport || !rproto.startsWith(sproto.replace(/-server$/, '').slice(0, 3))) {
    if (rproto.startsWith('tcp')) return { ok: false, log: [...log, `TCP: connect to [AF_INET]198.51.100.23:${rport} failed: Connection ${pk.urteil === 'DROP' ? 'timed out' : 'refused'}`] };
    return { ok: false, log: timeout };
  }
  const sDev = (ov(sk, 'dev')?.[0] ?? 'tun').replace(/\d+$/, ''); const cDev = (ov(k, 'dev')?.[0] ?? 'tun').replace(/\d+$/, '');
  if (sDev !== cDev) return { ok: false, log: [...log, `WARNING: 'dev-type' is used inconsistently, local='dev-type ${cDev}', remote='dev-type ${sDev}'`, 'Initialization Sequence Completed', '(Die Verbindung steht, aber tun und tap passen nicht zusammen: Es fließen keine Pakete.)'] };
  const sTa = ov(sk, 'tls-auth') ?? (sk.inline['tls-auth'] ? [''] : null); const cTa = ov(k, 'tls-auth') ?? (k.inline['tls-auth'] ? [''] : null);
  const sDir = sk.o['tls-auth']?.[0]?.[1] ?? ov(sk, 'key-direction')?.[0]; const cDir = k.o['tls-auth']?.[0]?.[1] ?? ov(k, 'key-direction')?.[0];
  const sKey = sTa ? (text(w, sTa[0].startsWith('/') ? sTa[0] : `/etc/openvpn/server/${sTa[0]}`) ?? sk.inline['tls-auth'] ?? '') : '';
  if (sTa && (!cTa || pr.dateien['tls-auth'] !== sKey || (sDir === '0' && cDir !== '1'))) return { ok: false, log: timeout };
  if (!sTa && cTa) return { ok: false, log: timeout };
  const sCa = text(w, (ov(sk, 'ca')?.[0] ?? '').startsWith('/') ? ov(sk, 'ca')![0] : `/etc/openvpn/server/${ov(sk, 'ca')?.[0] ?? ''}`) ?? '';
  if (pr.dateien.ca !== sCa) return { ok: false, log: [...log, 'VERIFY ERROR: depth=0, error=unable to get local issuer certificate: CN=werkstatt', 'OpenSSL: error:0A000086:SSL routines::certificate verify failed', 'TLS_ERROR: BIO read tls_read_plaintext error', 'TLS Error: TLS object -> incoming plaintext read error', 'TLS Error: TLS handshake failed'] };
  const issued = Object.keys(w.fs).filter((p) => /\/pki\/issued\/[^/]+\.crt$/.test(p) && !p.endsWith('/werkstatt.crt'));
  const zert = issued.find((p) => text(w, p) === pr.dateien.cert); if (!zert) return { ok: false, log: [...log, 'VERIFY ERROR: depth=0, error=unable to get local issuer certificate (Server)', 'TLS Error: TLS handshake failed'] };
  const cn = zert.split('/').pop()!.replace(/\.crt$/, ''); const schl = text(w, zert.replace('/issued/', '/private/').replace(/\.crt$/, '.key'));
  if (schl !== pr.dateien.key) return { ok: false, log: [...log, 'OpenSSL: error:05800074:x509 certificate routines::key values mismatch', 'Cannot load private key file key', 'Exiting due to fatal error'] };
  const srvNet = ov(sk, 'server')!; const ip = ip4Von(zahl4(srvNet[0]) + 2 + s.vpn.clients.length);
  log.push('VERIFY OK: depth=1, CN=Werkstatt CA', 'VERIFY KU OK', 'Validating certificate extended key usage', 'VERIFY EKU OK', 'VERIFY OK: depth=0, CN=werkstatt', `[werkstatt] Peer Connection Initiated with [AF_INET]198.51.100.23:${rport}`, `TUN/TAP device tun0 opened`, `net_addr_v4_add: ${ip}/24 dev tun0`, ...(sk.o.push ?? []).map((x) => `PUSH: Received control message: 'PUSH_REPLY,${x[0]}'`), 'Initialization Sequence Completed');
  if (!s.vpn.clients.includes(cn)) s.vpn.clients.push(cn);
  return { ok: true, log };
}
befehlsHaken.push((alt, mit, nf) => {
  const b: Record<string, B> = {};
  b.openvpn = mit('openvpn', (w, a, _i, r) => {
    if (!hat(w, '/usr/sbin/openvpn')) return nf('openvpn');
    if (a.includes('--version')) return ok(`OpenVPN ${OVPN_VERSION} x86_64-pc-linux-gnu [SSL (OpenSSL)] [LZO] [LZ4] [EPOLL] [PKCS11] [MH/PKTINFO] [AEAD] [DCO]\nlibrary versions: OpenSSL 3.0.15 3 Sep 2024, LZO 2.10\nDCO version: N/A`);
    const gi = a.indexOf('--genkey');
    if (gi >= 0) {
      let ziel = ''; const warn: string[] = [];
      if (a[gi + 1] === 'secret' || a[gi + 1] === 'tls-auth' || a[gi + 1] === 'tls-crypt') ziel = a[gi + 2] ?? '';
      else { const si = a.indexOf('--secret'); if (si >= 0) { ziel = a[si + 1] ?? ''; warn.push('WARNING: Using --genkey --secret filename is DEPRECATED.  Use --genkey secret filename instead.'); } }
      const key = '#\n# 2048 bit OpenVPN static key\n#\n-----BEGIN OpenVPN Static key V1-----\n' + Array.from({ length: 16 }, (_, i) => ((w.uhr + i * 7919) % 0xffffffff).toString(16).padStart(8, '0').repeat(4)).join('\n') + '\n-----END OpenVPN Static key V1-----\n';
      if (!ziel) return ok(key.trimEnd());
      const f = K.schreiben(w, K.pfad(w, ziel), key, false, r || w.root); if (f) return fehler(`${warn.join('\n')}${warn.length ? '\n' : ''}Cannot open file key file '${ziel}': Permission denied (errno=13)`, 1);
      meta(w, K.pfad(w, ziel)).mode = 0o600;
      return warn.length ? { out: '', err: warn.join('\n'), code: 0 } : ok();
    }
    const ci = a.indexOf('--config'); const datei2 = ci >= 0 ? a[ci + 1] : a.find((x) => !x.startsWith('-'));
    if (!datei2) return ok(`OpenVPN ${OVPN_VERSION} x86_64-pc-linux-gnu [SSL (OpenSSL)] [LZO] [LZ4] [EPOLL] [PKCS11] [MH/PKTINFO] [AEAD] [DCO]\n\nGeneral Options:\n--config file   : Read configuration options from file.\n--help          : Show options.\n--version       : Show copyright and version information.\n...`);
    const p = K.pfad(w, datei2); const t = text(w, p);
    if (t === null) return fehler(`Options error: In [CMD-LINE]:1: Error opening configuration file: ${datei2}\nUse --help for more information.`, 1);
    const k = ovpnLesen(t, datei2); if (k.fehler) return fehler(`${k.fehler}\nUse --help for more information.`, 1);
    const pr = ovpnPruefen(w, k, w.cwd); if (pr.fehler.length) return fehler(pr.fehler.join('\n'), 1);
    if (k.o.client) { const v = vpnClient(w, p, WERKSTATT); return { out: v.log.map((x) => `${dk(w.uhr)} ${x}`).join('\n'), code: v.ok ? 0 : 1 }; }
    if (!(r || w.root)) return fehler(`${dk(w.uhr)} ERROR: Cannot ioctl TUNSETIFF tun: Operation not permitted (errno=1)\n${dk(w.uhr)} Exiting due to fatal error`, 1);
    return fehler('(Den Server startest du im Simulator mit systemctl start openvpn-server@NAME. Die Konfiguration ist in Ordnung.)', 0);
  });
  const easy = (w: Welt, a: string[], r: boolean, basis: string): Ergebnis => {
    const [c, n, opt] = a; const pki = `${basis}/pki`;
    if (!(r || w.root) && basis.startsWith('/etc')) return fehler(`Easy-RSA error:\n\nEASYRSA_PKI does not exist (perhaps you need to run init-pki)?\nExpected to find the EASYRSA_PKI at: ${pki}`, 1);
    switch (c) {
      case 'init-pki': if (`${pki}/ca.crt` in w.fs) return fehler(`\nWARNING!!!\n\nYou are about to remove the EASYRSA_PKI at:\n* ${pki}\n\nand initialize a fresh PKI here.\n\n(Im Simulator bleibt die vorhandene PKI erhalten.)`, 1); ordner(w, pki, 0o700); ordner(w, `${pki}/private`, 0o700); ordner(w, `${pki}/issued`); ordner(w, `${pki}/reqs`); return ok(`\nNotice\n------\n'init-pki' complete; you may now create a CA or requests.\n\nYour newly created PKI dir is:\n* ${pki}`);
      case 'build-client-full': case 'build-server-full': {
        if (!n) return fehler(`Easy-RSA error:\n\nError: didn't find a file base name as the first argument.\nRun easyrsa without commands for usage and commands.`, 1);
        if (!(`${pki}/ca.crt` in w.fs)) return fehler(`Easy-RSA error:\n\nEASYRSA_PKI does not exist (perhaps you need to run init-pki)?`, 1);
        if (`${pki}/issued/${n}.crt` in w.fs) return fehler(`Easy-RSA error:\n\nRequest file already exists. Aborting build to avoid overwriting this file.\nIf you wish to continue, please use a different name.\nConflicting file found at:\n* ${pki}/reqs/${n}.req`, 1);
        const machen = () => { datei(w, `${pki}/issued/${n}.crt`, `-----BEGIN CERTIFICATE-----\nMIIB${n}Issued${c === 'build-server-full' ? 'Server' : 'Client'}ByWerkstattCA2026\n-----END CERTIFICATE-----\n`, 0o600); datei(w, `${pki}/private/${n}.key`, `-----BEGIN PRIVATE KEY-----\nMIIE${n}PrivateKeyWerkstatt\n-----END PRIVATE KEY-----\n`, 0o600); datei(w, `${pki}/reqs/${n}.req`, `-----BEGIN CERTIFICATE REQUEST-----\nMIIC${n}\n-----END CERTIFICATE REQUEST-----\n`, 0o600); return `\nNotice\n------\nCertificate created at:\n* ${pki}/issued/${n}.crt`; };
        K.dialog(w, `${opt === 'nopass' ? '' : `Enter PEM pass phrase:`}\nYou are about to sign the following certificate:\nRequest subject, to be signed as a ${c === 'build-server-full' ? 'server' : 'client'} certificate \nfor '825' days:\n\nsubject=\n    commonName                = ${n}\n\nType the word 'yes' to continue, or any other input to abort.\n  Confirm request details: `, (z) => (z.trim() === 'yes' ? machen() : '\nEasy-RSA error:\n\nUser did not confirm the request. Aborting.'));
        return ok();
      }
      case 'gen-dh': datei(w, `${pki}/dh.pem`, '-----BEGIN DH PARAMETERS-----\nMIIBCAKCAQEAneu\n-----END DH PARAMETERS-----\n'); return ok(`Generating DH parameters, 2048 bit long safe prime\n.....+...+....\nDH parameters appear to be ok.\n\nNotice\n------\nDH parameters of size 2048 created at:\n* ${pki}/dh.pem`);
      case 'build-ca': if (`${pki}/ca.crt` in w.fs) return fehler(`Easy-RSA error:\n\nUnable to create a CA as you already seem to have one set up.\nIf you intended to start a new CA, run init-pki first.`, 1); return ok();
      case 'show-cert': { const t = text(w, `${pki}/issued/${n}.crt`); return t === null ? fehler(`Easy-RSA error:\n\nNo such cert file with a basename of '${n}' is present.`, 1) : ok(`Showing cert details for: '${n}'\n\nThis file is stored at:\n* ${pki}/issued/${n}.crt\n\nCertificate:\n    Data:\n        Issuer:\n            commonName                = Werkstatt CA\n        Subject:\n            commonName                = ${n}`); }
      case 'revoke': { if (!(`${pki}/issued/${n}.crt` in w.fs)) return fehler(`Easy-RSA error:\n\nUnable to revoke as no certificate was found.`, 1); delete w.fs[`${pki}/issued/${n}.crt`]; datei(w, `${pki}/revoked/certs_by_serial/${n}.crt`, 'x'); return ok(`\nNotice\n------\n* IMPORTANT *\n\nRevocation was successful. You must run 'gen-crl' and upload a new CRL to your\ninfrastructure in order to prevent the revoked certificate from being accepted.`); }
      case 'gen-crl': datei(w, `${pki}/crl.pem`, '-----BEGIN X509 CRL-----\nMIIB\n-----END X509 CRL-----\n'); return ok(`\nNotice\n------\nAn updated CRL has been created:\n* ${pki}/crl.pem`);
      default: return ok('\nEasy-RSA 3.1.0 usage and overview\n\nA list of commands is shown below:\n  init-pki\n  build-ca [ cmd-opts ]\n  gen-dh\n  build-client-full <file_name_base> [ cmd-opts ]\n  build-server-full <file_name_base> [ cmd-opts ]\n  revoke <file_name_base> [ cmd-opts ]\n  gen-crl\n  show-cert <file_name_base> [ cmd-opts ]');
    }
  };
  b.easyrsa = mit('easyrsa', (w, a, _i, r) => easy(w, a, r, hat(w, `${w.cwd}/easyrsa`) ? w.cwd : '/etc/openvpn/easy-rsa'));
  return b;
});

// ---------------------------------------------------------------------------------------------------
// sshd: Anmeldung von außen
// ---------------------------------------------------------------------------------------------------
const MAX_KEY = 'AAAAC3NzaC1lZDI1NTE5AAAAIMaxPc2026LagerSchichtplanWerkstattKeyQ';
function muster(m: string, x: string) { return new RegExp('^' + m.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$').test(x); }
function adrMuster(m: string, ip: string) { if (m.includes('/')) { const n = netzNorm(m, false); return !n.err && imNetz(ip, n.netz, false); } return muster(m, ip); }
/** Wirksame sshd-Optionen für einen Benutzer und eine Adresse (global zuerst gewinnt, passende Match-Blöcke überschreiben). */
export function sshdFuer(text0: string, user: string, ip: string, gruppen: string[]): Record<string, string> {
  const glob: Record<string, string> = {}; const match: Record<string, string> = {}; let aktiv: boolean | null = null;
  for (const z0 of text0.split('\n')) {
    const z = z0.replace(/#.*/, '').trim(); if (!z) continue;
    const [k0, ...v] = z.split(/\s+/); const k = k0.toLowerCase(); const wert = v.join(' ');
    if (k === 'match') {
      const t = v; let ok2 = true;
      for (let i = 0; i < t.length; i += 2) {
        const art = t[i].toLowerCase(); const liste = (t[i + 1] ?? '').split(',');
        const pos = liste.filter((x) => !x.startsWith('!')); const neg = liste.filter((x) => x.startsWith('!')).map((x) => x.slice(1));
        const test = (f: (m: string) => boolean) => !neg.some(f) && (pos.length ? pos.some(f) : true);
        if (art === 'all') { i--; continue; }
        if (art === 'user') ok2 &&= test((m) => muster(m, user));
        else if (art === 'group') ok2 &&= test((m) => gruppen.some((g) => muster(m, g)));
        else if (art === 'address') ok2 &&= test((m) => adrMuster(m, ip));
        else if (art === 'host') ok2 &&= test((m) => muster(m, ip === '192.168.1.41' ? 'max-pc.lab.example.org' : ip));
        else ok2 = false;
      }
      aktiv = ok2; continue;
    }
    const ziel = aktiv === null ? glob : aktiv ? match : null; if (!ziel) continue;
    if (['allowusers', 'denyusers', 'allowgroups', 'denygroups'].includes(k)) { ziel[k] = ziel[k] ? `${ziel[k]} ${wert}` : wert; continue; }
    if (!(k in ziel)) ziel[k] = wert;
  }
  return { ...glob, ...match };
}
export function sshLogin(w: Welt, user: string, von: string, art: 'passwort' | 'schluessel', pw = '', port = 22): { ok: boolean; grund: string } {
  const sx = ss(w);
  if (!sx.sshdLaeuft) return { ok: false, grund: 'Connection refused' };
  const o = sshdFuer(sx.sshdConf, user, von, gruppenVon(w, user));
  const ports = (sx.sshdConf.match(/^\s*Port\s+(\d+)/gim) ?? []).map((x) => Number(x.trim().split(/\s+/)[1]));
  if (!(ports.length ? ports : [22]).includes(port)) return { ok: false, grund: 'Connection refused' };
  const pk = paketPruefen(w, { ein: von.startsWith('127.') ? 'lo' : 'enp0s31f6', von, an: von.startsWith('127.') ? '127.0.0.1' : WERKSTATT, proto: 'tcp', dport: port, status: 'NEW' });
  if (pk.urteil === 'DROP') return { ok: false, grund: 'Connection timed out' };
  if (pk.urteil === 'REJECT') return { ok: false, grund: 'Connection refused' };
  const u = benutzer(w, user); if (!u) return { ok: false, grund: `Invalid user ${user}` };
  const gr = gruppenVon(w, user);
  const host = von === '192.168.1.41' ? 'max-pc.lab.example.org' : von;
  const um = (m: string) => { const [mu, mh] = m.includes('@') ? m.split('@') : [m, null]; return muster(mu, user) && (!mh || adrMuster(mh, von) || muster(mh, host)); };
  if (o.denyusers && o.denyusers.split(/\s+/).some(um)) return { ok: false, grund: `User ${user} from ${von} not allowed because listed in DenyUsers` };
  if (o.allowusers && !o.allowusers.split(/\s+/).some(um)) return { ok: false, grund: `User ${user} from ${von} not allowed because not listed in AllowUsers` };
  if (o.denygroups && o.denygroups.split(/\s+/).some((m) => gr.some((g) => muster(m, g)))) return { ok: false, grund: `User ${user} from ${von} not allowed because a group is listed in DenyGroups` };
  if (o.allowgroups && !o.allowgroups.split(/\s+/).some((m) => gr.some((g) => muster(m, g)))) return { ok: false, grund: `User ${user} from ${von} not allowed because none of user's groups are listed in AllowGroups` };
  const prl = (o.permitrootlogin ?? 'prohibit-password').toLowerCase();
  if (user === 'root' && (prl === 'no' || (art === 'passwort' && prl !== 'yes'))) return { ok: false, grund: `ROOT LOGIN REFUSED FROM ${von}` };
  if (art === 'passwort') {
    if ((o.passwordauthentication ?? 'yes').toLowerCase() === 'no') return { ok: false, grund: 'Permission denied (publickey)' };
    return pwOk(w, user, pw) ? { ok: true, grund: `Accepted password for ${user} from ${von}` } : { ok: false, grund: `Failed password for ${user} from ${von}` };
  }
  if ((o.pubkeyauthentication ?? 'yes').toLowerCase() === 'no') return { ok: false, grund: 'Permission denied (password)' };
  const home = u[5]; const akf = (o.authorizedkeysfile ?? '.ssh/authorized_keys .ssh/authorized_keys2').split(/\s+/).map((x) => x.replace('%h', home).replace('%u', user)).map((x) => (x.startsWith('/') ? x : `${home}/${x}`));
  const datei2 = akf.find((p) => (text(w, p) ?? '').includes(MAX_KEY));
  if (!datei2) return { ok: false, grund: 'Permission denied (publickey)' };
  if ((o.strictmodes ?? 'yes').toLowerCase() !== 'no') {
    for (const p of [home, datei2.slice(0, datei2.lastIndexOf('/')), datei2]) {
      const m = meta(w, p); if ((m.owner !== user && m.owner !== 'root') || m.mode & 0o022) return { ok: false, grund: `Authentication refused: bad ownership or modes for ${p === datei2 ? 'file' : 'directory'} ${p}` };
    }
  }
  return { ok: true, grund: `Accepted publickey for ${user} from ${von}` };
}

// ---------------------------------------------------------------------------------------------------
// systemctl, Sockets
// ---------------------------------------------------------------------------------------------------
export function schutzSystemctl(w: Welt, a: string[], root: boolean): Ergebnis | null {
  if (!schutzAktiv(w)) return null;
  const rest = a.filter((x) => !x.startsWith('-')); const [cmd, ...units] = rest;
  const us = units.map((x) => x.replace(/\.service$/, ''));
  const meins = (u: string) => ['vsftpd', 'pure-ftpd', 'fail2ban', 'netfilter-persistent'].includes(u) || /^openvpn(-server|-client)?@[\w.-]+$/.test(u);
  if (!cmd || !us.length || !us.every(meins)) return null;
  if (us.length > 1) { const t = us.map((x) => schutzSystemctl(w, [...a.filter((y) => y.startsWith('-')), cmd, x], root)!); return { out: t.map((x) => x.out).filter(Boolean).join('\n'), err: t.map((x) => x.err).filter(Boolean).join('\n') || undefined, code: Math.max(...t.map((x) => x.code)) }; }
  const u = us[0]; const s = st(w);
  const vpn = u.startsWith('openvpn'); const ftp = u === 'vsftpd' || u === 'pure-ftpd'; const nfp = u === 'netfilter-persistent';
  const inst = ftp ? s.ftp.art === u : u === 'fail2ban' ? hat(w, '/usr/bin/fail2ban-client') : vpn ? hat(w, '/usr/sbin/openvpn') : hat(w, '/usr/sbin/netfilter-persistent');
  if (!inst) return fehler(`Unit ${u}.service could not be found.`, cmd === 'status' ? 4 : 5);
  const d = ftp ? s.ftp.d : u === 'fail2ban' ? s.f2b.d : vpn ? s.vpn.d : dienst();
  const darfNicht = () => fehler(`Failed to ${cmd} ${u}.service: Access denied\nSee system logs and 'systemctl status ${u}.service' for details.`);
  const scheitern = () => fehler(`Job for ${u}.service failed because the control process exited with error code.\nSee "systemctl status ${u}.service" and "journalctl -xeu ${u}.service" for details.`);
  const vpnTeile = (): [string, 'server' | 'client' | 'alt'] => { const m = u.match(/^openvpn(?:-(server|client))?@(.+)$/)!; return [m[2], (m[1] as 'server' | 'client') ?? 'alt']; };
  const starten = (): string | null => {
    if (ftp) return ftpStarten(w);
    if (u === 'fail2ban') return f2bStarten(w);
    if (vpn) { const [n, art] = vpnTeile(); return vpnStarten(w, n, art); }
    return laden(w)?.err ?? null;
  };
  const anhalten = () => { if (ftp) ftpAnhalten(w); else if (u === 'fail2ban') f2bAnhalten(w); else if (vpn) vpnAnhalten(w); };
  switch (cmd) {
    case 'start': if (!root) return darfNicht(); if (nfp) return starten() ? scheitern() : ok(); return d.laeuft ? ok() : starten() ? scheitern() : ok();
    case 'stop': if (!root) return darfNicht(); anhalten(); return ok();
    case 'restart': if (!root) return darfNicht(); anhalten(); return starten() ? scheitern() : ok();
    case 'reload': case 'force-reload': case 'reload-or-restart': {
      if (!root) return darfNicht();
      if (ftp && cmd === 'reload' && u === 'vsftpd') return fehler(`Failed to reload vsftpd.service: Job type reload is not applicable for unit vsftpd.service.`);
      if (!d.laeuft && cmd !== 'reload-or-restart') return fehler(`${u}.service is not active, cannot reload.`);
      if (u === 'fail2ban') return f2bStarten(w) ? scheitern() : ok();
      anhalten(); return starten() ? scheitern() : ok();
    }
    case 'enable': case 'disable': if (!root) return fehler(`Failed to ${cmd} unit: Access denied`); d.enabled = cmd === 'enable'; if (a.includes('--now')) { if (cmd === 'enable') { if (!d.laeuft && starten()) return scheitern(); } else anhalten(); } return cmd === 'enable' && vpn ? ok(`Created symlink /etc/systemd/system/multi-user.target.wants/${u}.service → /lib/systemd/system/${u.split('@')[0]}@.service.`) : ok();
    case 'is-active': return d.laeuft ? ok('active') : { out: d.journal.some((e) => /FAILURE|ERROR|OOPS|Options error|EXCEPTION/.test(e.text)) ? 'failed' : 'inactive', code: 3 };
    case 'is-enabled': return d.enabled ? ok('enabled') : { out: 'disabled', code: 1 };
    case 'status': {
      const fehlg = !d.laeuft && d.journal.some((e) => /FAILURE|ERROR|OOPS|Options error|EXCEPTION/.test(e.text));
      const titel: Record<string, string> = { vsftpd: 'vsftpd FTP server', 'pure-ftpd': 'Pure-FTPd FTP server', fail2ban: 'Fail2Ban Service', 'netfilter-persistent': 'netfilter persistent configuration' };
      const t = titel[u] ?? (u.startsWith('openvpn-server') ? `OpenVPN service for ${vpnTeile()[0]}` : u.startsWith('openvpn-client') ? `OpenVPN tunnel for ${vpnTeile()[0]}` : `OpenVPN connection to ${vpnTeile()[0]}`);
      const kopf = [`${d.laeuft || nfp ? '●' : fehlg ? '×' : '○'} ${u}.service - ${t}`, `     Loaded: loaded (/lib/systemd/system/${u.includes('@') ? u.split('@')[0] + '@' : u}.service; ${d.enabled ? 'enabled' : 'disabled'}; preset: enabled)`, `     Active: ${nfp ? 'active (exited)' : d.laeuft ? 'active (running)' : fehlg ? 'failed (Result: exit-code)' : 'inactive (dead)'}`];
      if (d.laeuft) kopf.push(`   Main PID: ${d.pid} (${ftp ? u : u === 'fail2ban' ? 'fail2ban-server' : 'openvpn'})`);
      return { out: [...kopf, '', ...d.journal.slice(-10).map((e) => `${dk(e.ms)} ${w.host} ${e.text}`)].join('\n'), code: d.laeuft || nfp ? 0 : 3 };
    }
  }
  return null;
}
netzExtraSockets((w): Sock[] => {
  if (!schutzAktiv(w)) return [];
  const s = st(w); const out: Sock[] = [];
  if (s.ftp.d.laeuft) { const v6 = s.ftp.art === 'vsftpd' && vsW(s.ftp.geladen ?? {}, 'listen_ipv6') === 'YES'; out.push({ p: 'tcp', s: 'LISTEN', l: v6 ? '*:21' : '0.0.0.0:21', f: v6 ? '*:*' : '0.0.0.0:*', prog: s.ftp.art === 'vsftpd' ? 'vsftpd' : 'pure-ftpd', pid: s.ftp.d.pid }); }
  if (s.vpn.d.laeuft) { const k = ovpnLesen(text(w, s.vpn.konf) ?? '', 'x'); const port = ov(k, 'port')?.[0] ?? '1194'; const tcp = (ov(k, 'proto')?.[0] ?? 'udp').startsWith('tcp'); out.push({ p: tcp ? 'tcp' : 'udp', s: tcp ? 'LISTEN' : 'UNCONN', l: `0.0.0.0:${port}`, f: '0.0.0.0:*', prog: 'openvpn', pid: s.vpn.d.pid }); }
  return out;
});

// ---------------------------------------------------------------------------------------------------
// Zustände
// ---------------------------------------------------------------------------------------------------
function opt(t: string): Record<string, string> { const r: Record<string, string> = {}; for (const x of t.split(',').filter(Boolean)) { const k = x.indexOf('='); r[k < 0 ? x : x.slice(0, k)] = k < 0 ? '1' : x.slice(k + 1); } return r; }
export function zustandSchutz(w: Welt, s: string): boolean | undefined {
  if (!/^(fw|ipt|ip6t|iptpolicy|ip6tpolicy|iptdatei|ftp|ftpd|vsftpd|pureopt|sshlogin|f2b|vpn|vpnclient)[:(~=]/.test(s)) return undefined;
  if (!schutzAktiv(w)) return false;
  const x = st(w); let m;
  if ((m = s.match(/^fw\(([^)]*)\)(=|~)(.*)$/))) {
    const o = opt(m[1]); const kopie = klon(w);
    const v6 = o.v6 === 'ja';
    const r = paketPruefen(kopie, { ein: o.ein === '-' ? undefined : o.ein ?? 'enp0s31f6', aus: o.aus, von: o.von ?? '192.168.1.41', an: o.an ?? WERKSTATT, proto: o.proto === 'icmpv6' ? 'ipv6-icmp' : o.proto ?? 'tcp', dport: o.dport ? Number(o.dport) : undefined, sport: o.sport ? Number(o.sport) : undefined, status: o.status, icmp: o.icmp, v6 });
    if (m[2] === '=') return r.urteil === m[3];
    return new RegExp(m[3]).test(`${r.urteil} ${r.weg} von=${r.von} an=${r.an}${r.dport !== undefined ? ':' + r.dport : ''} kette=${r.kette}`);
  }
  if ((m = s.match(/^(ip6?t)(?:ables)?:(\w+):([\w-]+)~(.*)$/))) { const fw = m[1] === 'ip6t' ? x.v6 : x.v4; const T = fw.t[m[2]]; if (!T?.[m[3]]) return false; const re = new RegExp(m[4]); return T[m[3]].regeln.some((r) => re.test(regelS(r, m![1] === 'ip6t'))); }
  if ((m = s.match(/^(ip6?t)policy:(\w+):([\w-]+)=(\w+)$/))) { const fw = m[1] === 'ip6t' ? x.v6 : x.v4; return fw.t[m[2]]?.[m[3]]?.policy === m[4]; }
  if ((m = s.match(/^iptdatei:(\S+?)(?::(v6))?=aktuell$/))) { const t = text(w, m[1]); if (t === null) return false; const v6 = m[2] === 'v6'; const kopie = klon(w); const r = wiederherstellen(kopie, t, v6, true, false, false); if (r.code) return false; const a = (v6 ? kopie.schutz!.v6 : kopie.schutz!.v4).t; const b2 = (v6 ? x.v6 : x.v4).t; return Object.keys(TABELLEN).every((tab) => JSON.stringify(Object.entries(a[tab]).map(([k, c]) => [k, c.policy, c.regeln.map((r2) => regelS(r2, v6))])) === JSON.stringify(Object.entries(b2[tab]).map(([k, c]) => [k, c.policy, c.regeln.map((r2) => regelS(r2, v6))]))); }
  if (s === 'ftpd:laeuft') return x.ftp.d.laeuft;
  if ((m = s.match(/^ftpd:art=(\S+)$/))) return x.ftp.art === m[1] && x.ftp.d.laeuft;
  if ((m = s.match(/^vsftpd:(\w+)=(\S*)$/))) return x.ftp.d.laeuft && x.ftp.art === 'vsftpd' && vsW(x.ftp.geladen ?? {}, m[1]) === m[2];
  if ((m = s.match(/^pureopt:(-\w)(?:=(\S+))?$/))) return x.ftp.d.laeuft && x.ftp.art === 'pure-ftpd' && (m[2] ? pureWert(x.ftp.pureOpt, m[1]) === m[2] : pureHat(x.ftp.pureOpt, m[1]));
  if ((m = s.match(/^ftp\(([^)]*)\)(=|~)(.*)$/))) {
    const o = opt(m[1]); const kopie = klon(w); const [u, pw] = (o.u ?? 'anonymous/x').split('/');
    const befehle = (o.aktion ?? '').split(';').filter(Boolean).map((b2) => b2.replace(':', ' '));
    const r = ftpVersuch(kopie, o.von ?? '192.168.1.41', u, pw ?? '', befehle, o.passiv !== 'nein');
    if (m[2] === '=') { if (m[3] === 'ok') return r.ok && !r.zeilen.some((z) => /^(5\d\d|ftp:)/.test(z)); return !r.ok || r.zeilen.some((z) => /^(5\d\d|ftp:)/.test(z)); }
    return new RegExp(m[3], 'm').test(r.zeilen.join('\n'));
  }
  if ((m = s.match(/^sshlogin\(([^)]*)\)=(ok|nein)$/))) { const o = opt(m[1]); const [u, pw] = (o.u ?? 'lena/geheim').split('/'); const r = sshLogin(w, u, o.von ?? '192.168.1.41', o.art === 'schluessel' ? 'schluessel' : 'passwort', pw ?? '', Number(o.port ?? 22)); return r.ok === (m[2] === 'ok'); }
  if (s === 'f2b:laeuft') return x.f2b.d.laeuft;
  if ((m = s.match(/^f2b:bann:([\w-]+)=(\S+)$/))) { if (!x.f2b.d.laeuft) return false; const kopie = klon(w); f2bAbgelaufen(kopie); return !!kopie.schutz!.f2b.bann[m[1]]?.some((b2) => b2.ip === m![2]); }
  if ((m = s.match(/^f2b:frei:([\w-]+)=(\S+)$/))) { if (!x.f2b.d.laeuft || !x.f2b.geladen?.[m[1]]) return false; return !x.f2b.bann[m[1]]?.some((b2) => b2.ip === m![2]); }
  if ((m = s.match(/^f2b:([\w-]+):(\w+)(=|~)(.*)$/))) { const j = x.f2b.d.laeuft ? x.f2b.geladen?.[m[1]] : undefined; if (!j) return false; const v = ['bantime', 'findtime'].includes(m[2]) ? String(zeitS(j[m[2]])) : j[m[2]] ?? ''; return m[3] === '=' ? v === m[4] : new RegExp(m[4]).test(v); }
  if (s === 'vpn:laeuft') return x.vpn.d.laeuft;
  if ((m = s.match(/^vpn:laeuft:(\S+)$/))) return x.vpn.d.laeuft && x.vpn.konf.endsWith(`/${m[1]}.conf`);
  if ((m = s.match(/^vpnclient\(([^)]*)\)(=|~)(.*)$/))) { const o = opt(m[1]); const kopie = klon(w); const r = vpnClient(kopie, o.datei ?? '', o.von ?? '203.0.113.80'); if (m[2] === '=') return r.ok === (m[3] === 'ok'); return new RegExp(m[3], 'm').test(r.log.join('\n')); }
  return false;
}

/** Neustart: Regeln sind weg, netfilter-persistent lädt rules.v4/v6, aktivierte Dienste starten. */
export function schutzNeustart(w: Welt) {
  if (!schutzAktiv(w)) return;
  const s = st(w);
  if (s.ftp.d.laeuft) ftpAnhalten(w); if (s.f2b.d.laeuft) f2bAnhalten(w); if (s.vpn.d.laeuft) vpnAnhalten(w);
  s.v4 = leeresFw(); s.v6 = leeresFw();
  if (hat(w, '/usr/sbin/netfilter-persistent')) laden(w);
  if (s.ftp.art && s.ftp.d.enabled) ftpStarten(w);
  if (s.f2b.d.enabled && hat(w, '/usr/bin/fail2ban-client')) f2bStarten(w);
}
/** Kopie der Welt für Prüfungen, ohne offene Dialoge (Funktionen lassen sich nicht kopieren). */
function klon(w: Welt): SW { return structuredClone({ ...w, dialog: null, wartet: null }) as SW; }
