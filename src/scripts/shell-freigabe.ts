// Dateifreigaben (LPIC-2 Topic 209): Samba 4 als eigenständiger Server und als Mitglied einer Active-Directory-Domäne,
// smb.conf mit testparm, smbpasswd und pdbedit, smbclient, smbstatus, smbcontrol, nmblookup, net ads, wbinfo, samba-tool;
// NFS-Server mit /etc/exports, exportfs, showmount, rpcinfo, nfsstat und TCP-Wrappern; CIFS- und NFS-Einhängungen auf
// dem Client samt /etc/fstab. werkstatt (192.168.1.23) ist der Server, srv1 (192.168.1.10) bietet eigene Freigaben an,
// dc1 (192.168.1.5) ist der Domänencontroller. Ohne Welt-Option `freigabe` bleibt alles wie bisher.
import type { Welt } from './shell';
import { meta } from './shell-dateien';
import { aufloesen, eigeneIps, ns, netzExtraSockets, HOSTS, type Sock } from './shell-netz';
import { wrapperErlaubt } from './shell-sicherheit';

type Ergebnis = { out: string; err?: string; code: number };
type B = (w: Welt, a: string[], stdin: string, root: boolean) => Ergebnis;
const ok = (out = ''): Ergebnis => ({ out, code: 0 });
const fehler = (err: string, code = 1): Ergebnis => ({ out: '', err, code });

export interface FreigabeOptionen {
  samba?: boolean;     // Samba installiert, smbd und nmbd laufen, smb.conf wie nach der Installation
  daten?: boolean;     // /srv/daten und /srv/oeffentlich, Gruppe werkstatt (lena, max), Benutzer anna
  freigaben?: boolean; // [daten] und [oeffentlich] eingerichtet, lena und max mit Samba-Passwort
  ad?: boolean;        // winbind und krb5 installiert, dc1 im Netz, werkstatt noch kein Mitglied
  nfs?: boolean;       // nfs-kernel-server installiert und gestartet, /etc/exports leer
  exporte?: boolean;   // /srv/projekte nach 192.168.1.0/24 exportiert
  client?: boolean;    // smbclient, cifs-utils und nfs-common installiert
  boss?: boolean;      // Inventur: mehrere Fehler in Samba, NFS und fstab
}
interface Dienst { laeuft: boolean; enabled: boolean; pid: number; start: number; journal: { ms: number; text: string }[] }
interface Export { pfad: string; client: string; opt: string[]; zeile: number }
interface Verbindung { pid: number; user: string; gruppe: string; ip: string; freigabe: string; seit: number }
interface FStand {
  opt: FreigabeOptionen;
  samba: { installiert: boolean; smbd: Dienst; nmbd: Dienst; winbind: Dienst; passdb: Record<string, { pw: string; aktiv: boolean; sid: number }>; verbindungen: Verbindung[]; beigetreten: boolean; geladen: string | null };
  nfs: { installiert: boolean; server: Dienst; rpcbind: Dienst; tabelle: Export[]; rmtab: string[]; aufrufe: number };
  client: { aufrufe: number };
  dc: { benutzer: Record<string, { pw: string; rid: number; name: string; gruppen: string[] }>; gruppen: Record<string, number> };
  srv1: Record<string, string | null>;
}
type FW = Welt & { freigabe?: FStand };
const st = (w: Welt) => (w as FW).freigabe!;
export const freigabeAktiv = (w: Welt) => !!(w as FW).freigabe;

let K: { pfad: (w: Welt, p: string) => string; installieren: (w: Welt, namen: string[]) => void; dialog: (w: Welt, prompt: string, weiter: (z: string) => string) => void; schreiben: (w: Welt, p: string, t: string, anh: boolean, root: boolean) => string | null };
export function freigabeKern(k: typeof K) { K = k; }

const rh = (w: Welt) => w.distro !== 'debian';
export const SAMBA_VERSION = { debian: '4.17.12-Debian', rh: '4.24.5' };
const SMBV = (w: Welt) => (rh(w) ? SAMBA_VERSION.rh : SAMBA_VERSION.debian);
const WERKSTATT = '192.168.1.23'; const SRV1 = '192.168.1.10'; const DC1 = '192.168.1.5';
const smbd = (w: Welt) => (rh(w) ? 'smb' : 'smbd'); const nmbd = (w: Welt) => (rh(w) ? 'nmb' : 'nmbd');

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
const bin = (w: Welt, p: string) => datei(w, p, '\u0007BIN:' + (40000 + p.length * 977), 0o755);
const text = (w: Welt, p: string): string | null => { const t = w.fs[p]; return typeof t === 'string' ? t : null; };
function anhaengen(w: Welt, p: string, zeile: string) { if (!(p in w.fs)) datei(w, p, '', 0o644); w.fs[p] = (w.fs[p] ?? '') + zeile + '\n'; }

// Benutzer und Gruppen von werkstatt
const passwd = (w: Welt) => (text(w, '/etc/passwd') ?? '').split('\n').filter(Boolean).map((z) => z.split(':'));
const gruppenListe = (w: Welt) => (text(w, '/etc/group') ?? '').split('\n').filter(Boolean).map((z) => z.split(':'));
const unixUser = (w: Welt, n: string) => passwd(w).find((z) => z[0] === n);
function gruppenVon(w: Welt, n: string): string[] {
  const u = unixUser(w, n); if (!u) return [];
  const prim = gruppenListe(w).find((g) => g[2] === u[3])?.[0];
  return [...new Set([prim, ...gruppenListe(w).filter((g) => (g[3] ?? '').split(',').includes(n)).map((g) => g[0])].filter(Boolean) as string[])];
}
const uidVon = (w: Welt, n: string) => Number(unixUser(w, n)?.[2] ?? 65534);
const nameVonUid = (w: Welt, uid: number) => passwd(w).find((z) => Number(z[2]) === uid)?.[0] ?? String(uid);

// =====================================================================================================
// smb.conf lesen
// =====================================================================================================
type Typ = 'bool' | 'text' | 'oktal' | 'enum';
const PARAM: Record<string, { t: Typ; werte?: string[]; global?: boolean; std?: string }> = {};
const reg = (t: Typ, namen: string, extra: { werte?: string[]; global?: boolean; std?: string } = {}) => { for (const n of namen.split(',')) PARAM[n.trim()] = { t, ...extra }; };
reg('text', 'workgroup,netbios name,netbios aliases,server string,realm,log file,max log size,logging,log level,interfaces,username map,guest account,printcap name,printing,panic action,passwd program,passwd chat,include,template shell,template homedir,winbind separator,kerberos method,dedicated keytab file,server min protocol,server max protocol,client min protocol,client max protocol,name resolve order,wins server,os level,dns forwarder,idmap uid,idmap gid,usershare max shares,usershare path,socket options,smb ports,netbios scope,admin users,lock directory,pid directory,state directory,cache directory,private dir,smb passwd file,unix charset,dos charset,deadtime,max smbd processes,add user script,delete user script,add machine script,disable netbios', { global: true });
reg('bool', 'obey pam restrictions,unix password sync,pam password change,load printers,bind interfaces only,winbind use default domain,winbind enum users,winbind enum groups,winbind refresh tickets,winbind offline logon,usershare allow guests,wins support,dns proxy,local master,preferred master,domain master,encrypt passwords,null passwords,unix extensions,disable spoolss,client signing,allow trusted domains,winbind nss info', { global: true });
reg('enum', 'security', { global: true, werte: ['auto', 'user', 'domain', 'ads'] });
reg('enum', 'server role', { global: true, werte: ['auto', 'standalone server', 'standalone', 'member server', 'member', 'classic primary domain controller', 'classic backup domain controller', 'active directory domain controller', 'active directory domain controller'] });
reg('enum', 'map to guest', { global: true, werte: ['never', 'bad user', 'bad password', 'bad uid'] });
reg('enum', 'passdb backend', { global: true, werte: ['tdbsam', 'smbpasswd', 'ldapsam'] });
reg('text', 'path,comment,valid users,invalid users,write list,read list,force user,force group,hosts allow,hosts deny,veto files,hide files,vfs objects,max connections,root preexec,preexec,postexec,printer name,printer admin,volume,copy,magic script,dont descend,fruit:metadata,fruit:resource,acl group control,force security mode,security mask,directory security mask,csc policy,smb encrypt,server signing,msdfs proxy');
reg('oktal', 'create mask,directory mask,force create mode,force directory mode');
reg('bool', 'read only,guest ok,guest only,browseable,printable,available,hide dot files,hide unreadable,inherit permissions,inherit acls,inherit owner,follow symlinks,wide links,store dos attributes,map archive,map hidden,map system,ea support,nt acl support,oplocks,level2oplocks,strict locking,msdfs root,access based share enum,administrative share,delete readonly,map acl inherit');
const SYNONYM: Record<string, string> = { writable: 'read only', writeable: 'read only', 'write ok': 'read only', browsable: 'browseable', public: 'guest ok', 'allow hosts': 'hosts allow', 'deny hosts': 'hosts deny', 'create mode': 'create mask', 'directory mode': 'directory mask', 'only guest': 'guest only', directory: 'path', 'print ok': 'printable', 'user': 'username' };
const INVERS = new Set(['writable', 'writeable', 'write ok']);
const STD_SHARE: Record<string, string> = { 'read only': 'Yes', 'guest ok': 'No', browseable: 'Yes', printable: 'No', 'create mask': '0744', 'directory mask': '0755', available: 'Yes' };
const STD_GLOBAL: Record<string, string> = { 'passdb backend': 'tdbsam', 'security': 'AUTO', 'map to guest': 'Never' };
const boolWert = (v: string): boolean | null => { const x = v.trim().toLowerCase(); if (['yes', 'true', '1', 'on'].includes(x)) return true; if (['no', 'false', '0', 'off'].includes(x)) return false; return null; };
export interface SmbSektion { name: string; p: Record<string, string>; zeile: number }
export interface SmbModell { global: Record<string, string>; sek: SmbSektion[]; meldungen: string[] }

/** Liest eine smb.conf wie testparm: Rückgabe Modell oder Fehlerzeilen. */
export function smbLesen(t: string | null): { modell: SmbModell } | { fehler: string[] } {
  if (t === null) return { fehler: [] };
  const meldungen: string[] = []; const global: Record<string, string> = {}; const sek: SmbSektion[] = [];
  let akt: Record<string, string> = global; let aktName = 'global';
  const zeilen = t.replace(/\\\n/g, ' ').split('\n');
  for (let i = 0; i < zeilen.length; i++) {
    const z = zeilen[i].trim(); if (!z || z.startsWith('#') || z.startsWith(';')) continue;
    if (z.startsWith('[')) {
      const m = z.match(/^\[([^\]]+)\]/); if (!m) return { fehler: meldungen };
      aktName = m[1].trim();
      if (aktName.toLowerCase() === 'global') { akt = global; continue; }
      const alt = sek.find((s) => s.name.toLowerCase() === aktName.toLowerCase());
      if (alt) akt = alt.p; else { const s = { name: aktName, p: {}, zeile: i + 1 }; sek.push(s); akt = s.p; }
      continue;
    }
    const k = z.indexOf('='); if (k < 0) continue;
    let name = z.slice(0, k).trim().toLowerCase().replace(/\s+/g, ' '); let wert = z.slice(k + 1).trim();
    if (/^idmap config \S+ ?: ?(backend|range|schema_mode|unix_nss_info|unix_primary_group|ldap_url|ldap_base_dn)$/.test(name)) { akt[name.replace(/ ?: ?/, ' : ')] = wert; continue; }
    const inv = INVERS.has(name); if (SYNONYM[name]) name = SYNONYM[name];
    const d = PARAM[name];
    if (!d) { meldungen.push(`Unknown parameter encountered: "${z.slice(0, k).trim()}"`, `Ignoring unknown parameter "${z.slice(0, k).trim()}"`); continue; }
    if (d.t === 'bool') { const b = boolWert(wert); if (b === null) return { fehler: [...meldungen, `set_variable_helper(${wert}): value is not boolean!`] }; wert = (inv ? !b : b) ? 'Yes' : 'No'; }
    if (d.t === 'enum') {
      const x = wert.toLowerCase();
      if (!d.werte!.includes(x)) { if (name === 'security' || name === 'server role' || name === 'map to guest') return { fehler: [...meldungen, `WARNING: Ignoring invalid value '${wert}' for parameter '${name}'`] }; }
      wert = name === 'security' ? x.toUpperCase() : name === 'map to guest' ? x.replace(/\b\w/g, (c) => c.toUpperCase()) : x;
    }
    if (d.t === 'oktal') { if (!/^0?[0-7]{3,4}$/.test(wert)) return { fehler: [...meldungen, `set_variable_helper(${wert}): value is not an octal number!`] }; wert = '0' + parseInt(wert, 8).toString(8).padStart(3, '0'); }
    if (name === 'realm') wert = wert.toUpperCase();
    if (aktName.toLowerCase() === 'global' && !d.global && d.t !== 'text') { akt[name] = wert; continue; }
    akt[name] = wert;
  }
  return { modell: { global, sek, meldungen } };
}
const rolle = (m: SmbModell) => {
  const r = (m.global['server role'] ?? '').toLowerCase(); const s = (m.global.security ?? 'AUTO');
  if (r.startsWith('active directory')) return 'ROLE_ACTIVE_DIRECTORY_DC';
  if (r.startsWith('member') || s === 'ADS' || s === 'DOMAIN') return 'ROLE_DOMAIN_MEMBER';
  return 'ROLE_STANDALONE';
};
/** Prüfungen nach dem Laden (wie testparm): Fehler machen den Rückgabecode 1. */
function smbPruefen(m: SmbModell): { warn: string[]; fehler: boolean } {
  const warn: string[] = []; let f = false;
  if (m.global.security === 'ADS' && !m.global.realm) { warn.push("ERROR: The 'security=ADS' mode requires 'realm' parameter to be set!", ''); f = true; }
  if (rolle(m) === 'ROLE_DOMAIN_MEMBER' && !m.global['idmap config * : range']) warn.push("idmap range not specified for domain '*'", 'ERROR: Invalid idmap range for domain *!', '');
  for (const s of m.sek) if (s.p['guest only'] === 'Yes' && s.p['guest ok'] !== 'Yes') warn.push(`WARNING: [${s.name}] service MUST be printable!`.replace('MUST be printable!', 'has guest only set but guest ok is not set').replace('WARNING: ', 'WARNING: '));
  const nb = m.global['netbios name']; if (nb && nb.length > 15) warn.push(`WARNING: The 'netbios name' is too long (max. 15 chars).`, '');
  return { warn, fehler: f };
}
function smbDump(m: SmbModell, nurSektion?: string): string {
  const zeilen: string[] = [];
  const glob = Object.entries(m.global).filter(([k, v]) => !k.startsWith('idmap config') && STD_GLOBAL[k] !== v).sort(([a], [b]) => a.localeCompare(b));
  const idm = Object.entries(m.global).filter(([k]) => k.startsWith('idmap config'));
  if (!idm.some(([k]) => k === 'idmap config * : backend')) idm.push(['idmap config * : backend', 'tdb']);
  if (!nurSektion || nurSektion === 'global') zeilen.push('# Global parameters', '[global]', ...glob.map(([k, v]) => `\t${k} = ${v}`), ...idm.sort(([a], [b]) => (a.includes('*') ? -1 : b.includes('*') ? 1 : a.localeCompare(b))).map(([k, v]) => `\t${k} = ${v}`));
  for (const s of m.sek) {
    if (nurSektion && nurSektion.toLowerCase() !== s.name.toLowerCase()) continue;
    zeilen.push('', '', `[${s.name}]`, ...Object.entries(s.p).filter(([k, v]) => STD_SHARE[k] !== v).sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => `\t${k} = ${v}`));
  }
  return zeilen.join('\n');
}
/** Wirksamer Wert eines Parameters in einer Freigabe (Freigabe vor global vor Standard). */
function wert(m: SmbModell, s: SmbSektion | null, n: string): string | undefined { return s?.p[n] ?? m.global[n] ?? (s ? STD_SHARE[n] : undefined); }
const ja = (v: string | undefined) => v === 'Yes';

// =====================================================================================================
// Server: werkstatt und srv1
// =====================================================================================================
interface Ort {
  name: string; ip: string; netbios: string;
  konf: SmbModell | null; laeuft: boolean; nmb: boolean;
  passdb: (u: string) => { pw: string; aktiv: boolean } | null;
  user: (u: string) => { uid: number; gruppen: string[] } | null;
  liste: (d: string) => { n: string; dir: boolean; groesse: number; zeit: number }[] | null;
  lesen: (p: string) => string | null; istOrdner: (p: string) => boolean;
  schreiben: (p: string, c: string, user: string, gruppe: string, mode: number) => void;
  mkdir: (p: string, user: string, gruppe: string, mode: number) => void;
  darf: (p: string, user: string, gruppen: string[], bit: number) => boolean;
  exporte: () => Export[] | null; nfsLaeuft: boolean; wrapper: (daemon: string, client: string) => boolean;
  home: (u: string) => string | null;
}
const SRV1_SMB = `[global]
   workgroup = LAB
   server string = srv1
   map to guest = bad user
[scans]
   comment = Scanner im Büro
   path = /srv/scans
   valid users = lena max
   read only = no
[handbuecher]
   comment = Handbücher der Maschinen
   path = /srv/handbuecher
   guest ok = yes
`;
const SRV1_EXPORTS: Export[] = [
  { pfad: '/export/archiv', client: '192.168.1.0/24', opt: ['ro', 'sync', 'no_subtree_check', 'root_squash'], zeile: 1 },
  { pfad: '/export/home', client: '192.168.1.23', opt: ['rw', 'sync', 'no_subtree_check', 'root_squash'], zeile: 2 },
];
const SRV1_DATEIEN: Record<string, string | null> = {
  '/srv/scans': null, '/srv/scans/lieferschein-4711.pdf': '%PDF-1.7 Lieferschein 4711\n', '/srv/scans/rechnung-0815.pdf': '%PDF-1.7 Rechnung 0815\n',
  '/srv/handbuecher': null, '/srv/handbuecher/laser.txt': 'Laser LX-40: Linse nur mit Isopropanol reinigen.\n', '/srv/handbuecher/fraese.txt': 'Fräse F-200: Spindel alle 500 Stunden schmieren.\n',
  '/export/archiv': null, '/export/archiv/2025': null, '/export/archiv/2025/inventur.csv': 'artikel;bestand\nschraube-m6;1200\nmutter-m6;900\n', '/export/archiv/liesmich.txt': 'Archiv der Werkstatt, nur lesen.\n',
  '/export/home': null, '/export/home/lena': null, '/export/home/lena/notizen.txt': 'Notizen von Lena auf srv1\n', '/export/home/max': null,
};
const SRV1_USER: Record<string, { uid: number; pw: string }> = { lena: { uid: 1000, pw: 'geheim' }, max: { uid: 1001, pw: 'passwort' } };

function ortWerkstatt(w: Welt): Ort {
  const s = st(w);
  // Neue Verbindungen bekommen einen frischen smbd-Kindprozess, der eine geänderte smb.conf liest.
  // Ist sie kaputt, bleibt es bei der zuletzt geladenen.
  const jetzt = s.samba.smbd.laeuft ? text(w, '/etc/samba/smb.conf') : null; const rj = jetzt != null ? smbLesen(jetzt) : null;
  const geladen = rj && 'modell' in rj ? jetzt : s.samba.geladen; const r = geladen !== null ? smbLesen(geladen) : null;
  return {
    name: w.host, ip: WERKSTATT, netbios: (r && 'modell' in r ? r.modell.global['netbios name'] : undefined)?.toUpperCase() ?? w.host.toUpperCase(),
    konf: r && 'modell' in r ? r.modell : null, laeuft: s.samba.smbd.laeuft, nmb: s.samba.nmbd.laeuft,
    passdb: (u) => s.samba.passdb[u] ?? null,
    user: (u) => (unixUser(w, u) ? { uid: uidVon(w, u), gruppen: gruppenVon(w, u) } : null),
    liste: (d) => (w.fs[d] === null ? Object.keys(w.fs).filter((p) => p.startsWith(d + '/') && !p.slice(d.length + 1).includes('/')).sort().map((p) => ({ n: p.slice(d.length + 1), dir: w.fs[p] === null, groesse: (w.fs[p] ?? '').length, zeit: meta(w, p).mtime })) : null),
    lesen: (p) => text(w, p), istOrdner: (p) => w.fs[p] === null,
    schreiben: (p, c, user, gruppe, mode) => { const neu = !(p in w.fs); w.fs[p] = c; const m = meta(w, p); if (neu) { m.owner = user; m.group = gruppe; m.mode = mode; } m.mtime = w.uhr; },
    mkdir: (p, user, gruppe, mode) => { w.fs[p] = null; const m = meta(w, p); m.owner = user; m.group = gruppe; m.mode = mode; m.mtime = w.uhr; },
    darf: (p, user, gruppen, bit) => {
      if (user === 'root') return true;
      const teile = p.split('/').filter(Boolean);
      for (let i = 0; i <= teile.length; i++) {
        const q = '/' + teile.slice(0, i).join('/'); if (!(q in w.fs)) return false;
        const m = meta(w, q); const b = i === teile.length ? bit : 1;
        const r2 = m.owner === user ? (m.mode >> 6) & b : gruppen.includes(m.group) ? (m.mode >> 3) & b : m.mode & b;
        if (!r2) return false;
      }
      return true;
    },
    exporte: () => (s.nfs.server.laeuft ? s.nfs.tabelle : null), nfsLaeuft: s.nfs.server.laeuft && s.nfs.rpcbind.laeuft,
    wrapper: (d, c) => wrapperErlaubt(w, d, c).erlaubt,
    home: (u) => unixUser(w, u)?.[5] ?? null,
  };
}
function ortSrv1(w: Welt): Ort {
  const s = st(w); const r = smbLesen(SRV1_SMB) as { modell: SmbModell };
  return {
    name: 'srv1', ip: SRV1, netbios: 'SRV1', konf: r.modell, laeuft: true, nmb: true,
    passdb: (u) => (SRV1_USER[u] ? { pw: SRV1_USER[u].pw, aktiv: true } : null),
    user: (u) => (SRV1_USER[u] ? { uid: SRV1_USER[u].uid, gruppen: [u] } : null),
    liste: (d) => (s.srv1[d] === null ? Object.keys(s.srv1).filter((p) => p.startsWith(d + '/') && !p.slice(d.length + 1).includes('/')).sort().map((p) => ({ n: p.slice(d.length + 1), dir: s.srv1[p] === null, groesse: (s.srv1[p] ?? '').length, zeit: w.uhr - 3 * 86400000 })) : null),
    lesen: (p) => { const t = s.srv1[p]; return typeof t === 'string' ? t : null; }, istOrdner: (p) => s.srv1[p] === null,
    schreiben: (p, c) => { s.srv1[p] = c; }, mkdir: (p) => { s.srv1[p] = null; },
    darf: (p, user, _g, bit) => !(bit === 2 && p.startsWith('/export/archiv')) && (user !== 'nobody' || !p.startsWith('/srv/scans')),
    exporte: () => SRV1_EXPORTS, nfsLaeuft: true, wrapper: () => true,
    home: (u) => (SRV1_USER[u] ? `/export/home/${u}` : null),
  };
}
/** Wer antwortet unter diesem Namen? */
function server(w: Welt, name: string): Ort | 'unbekannt' | 'aus' {
  const n = name.replace(/^\\\\|^\/\//, '');
  const ip = aufloesen(w, n).ip ?? (n.toUpperCase() === 'SRV1' ? null : null);
  if (!ip) return 'unbekannt';
  if (ip.startsWith('127.') || ip === '::1' || eigeneIps(ns(w)).includes(ip) || n.toLowerCase() === w.host) return ortWerkstatt(w);
  if (ip === SRV1) return ortSrv1(w);
  return 'aus';
}

// ---------- Anmeldung und Zugriff ----------
interface Anmeldung { user: string | null; pw: string | null; von: string }
type Sitzung = { ok: true; unix: string; gruppen: string[]; gast: boolean; anzeige: string } | { ok: false; status: string; phase: 'session' | 'tree' | 'connect' };
function usernameMap(w: Welt, o: Ort, m: SmbModell, u: string): string {
  if (o.ip !== WERKSTATT || !m.global['username map']) return u;
  const t = text(w, m.global['username map']) ?? '';
  for (const z of t.split('\n')) {
    const mm = z.match(/^\s*!?\s*([\w.@$-]+)\s*=\s*(.+)$/); if (!mm) continue;
    const namen = mm[2].match(/"[^"]+"|\S+/g)?.map((x) => x.replace(/"/g, '').toLowerCase()) ?? [];
    if (namen.includes(u.toLowerCase()) || namen.includes('*')) return mm[1];
  }
  return u;
}
function adUser(w: Welt, u: string): { name: string; pw: string; rid: number; gruppen: string[] } | null {
  const s = st(w); if (!s.samba.beigetreten) return null;
  const mm = u.match(/^(?:LAB[\\/+])?(.+)$/i); const n = (mm?.[1] ?? u).toLowerCase();
  const e = s.dc.benutzer[n]; return e ? { name: n, pw: e.pw, rid: e.rid, gruppen: e.gruppen } : null;
}
export function anmelden(w: Welt, o: Ort, a: Anmeldung): Sitzung {
  const m = o.konf; if (!o.laeuft || !m) return { ok: false, status: 'NT_STATUS_CONNECTION_REFUSED', phase: 'connect' };
  const gast = { ok: true as const, unix: (m.global['guest account'] ?? 'nobody'), gruppen: ['nogroup'], gast: true, anzeige: 'nobody' };
  if (!a.user) { return gast; }
  const domUser = a.user.includes('\\') || a.user.includes('/');
  if (domUser || (!o.passdb(a.user) && adUser(w, a.user))) {
    const d = adUser(w, a.user);
    if (d && o.ip === WERKSTATT && st(w).samba.winbind.laeuft) {
      if (d.pw !== a.pw) return { ok: false, status: 'NT_STATUS_LOGON_FAILURE', phase: 'session' };
      return { ok: true, unix: `LAB\\${d.name}`, gruppen: d.gruppen.map((g) => `LAB\\${g}`), gast: false, anzeige: `LAB\\${d.name}` };
    }
    if (domUser) return { ok: false, status: 'NT_STATUS_LOGON_FAILURE', phase: 'session' };
  }
  const unix = usernameMap(w, o, m, a.user);
  const e = o.passdb(unix);
  const mtg = (m.global['map to guest'] ?? 'Never').toLowerCase();
  if (!e) return mtg === 'bad user' || mtg === 'bad password' ? gast : { ok: false, status: 'NT_STATUS_LOGON_FAILURE', phase: 'session' };
  if (e.pw !== a.pw) return mtg === 'bad password' ? gast : { ok: false, status: 'NT_STATUS_LOGON_FAILURE', phase: 'session' };
  if (!e.aktiv) return { ok: false, status: 'NT_STATUS_ACCOUNT_DISABLED', phase: 'session' };
  const u = o.user(unix); if (!u) return { ok: false, status: 'NT_STATUS_LOGON_FAILURE', phase: 'session' };
  return { ok: true, unix, gruppen: u.gruppen, gast: false, anzeige: unix };
}
function hostsPasst(liste: string | undefined, ip: string): boolean {
  if (!liste) return false;
  const teile = liste.split(/[\s,]+/).filter(Boolean); let ergebnis = false; let ausnahme = false;
  for (const t of teile) {
    if (t.toUpperCase() === 'EXCEPT') { ausnahme = true; continue; }
    const p = t.toUpperCase() === 'ALL' || (t.endsWith('.') ? ip.startsWith(t) : t.includes('/') ? imNetz(ip, t) : t === ip || (t === 'localhost' && ip.startsWith('127.')));
    if (p) ergebnis = !ausnahme ? true : (ergebnis && false);
  }
  return ergebnis;
}
function imNetz(ip: string, netz: string): boolean {
  const [n, mask] = netz.split('/'); if (!/^\d+\.\d+\.\d+\.\d+$/.test(ip)) return false;
  const bits = mask.includes('.') ? mask.split('.').map(Number).reduce((s, x) => s + x.toString(2).split('1').length - 1, 0) : Number(mask);
  const z = (x: string) => x.split('.').concat(['0', '0', '0']).slice(0, 4).reduce((s, y) => s * 256 + Number(y || 0), 0);
  const mk = bits ? 2 ** 32 - 2 ** (32 - bits) : 0; return ((z(ip) & mk) >>> 0) === ((z(n) & mk) >>> 0);
}
function hostErlaubt(m: SmbModell, s: SmbSektion | null, ip: string): boolean {
  if (ip.startsWith('127.') && !hostsPasst(wert(m, s, 'hosts deny'), ip)) return true;
  const allow = wert(m, s, 'hosts allow'); const deny = wert(m, s, 'hosts deny');
  if (allow && hostsPasst(allow, ip)) return true;
  if (deny && hostsPasst(deny, ip)) return false;
  return !allow;
}
const listePasst = (w: Welt, liste: string | undefined, unix: string, gruppen: string[]) => !!liste && (liste.match(/"[^"]+"|[^\s,]+/g) ?? []).map((x) => x.replace(/"/g, '')).some((x) => {
  if (/^[@+&]/.test(x)) { const g = x.replace(/^[@+&]+/, ''); return gruppen.some((y) => y.toLowerCase() === g.toLowerCase()); }
  return x.toLowerCase() === unix.toLowerCase() || x.toLowerCase() === unix.replace(/^LAB\\/i, '').toLowerCase() && false;
});
function freigabeFinden(o: Ort, name: string, unix: string | null): SmbSektion | null {
  const m = o.konf!; const s = m.sek.find((x) => x.name.toLowerCase() === name.toLowerCase());
  if (s) return s;
  const h = m.sek.find((x) => x.name.toLowerCase() === 'homes');
  if (h && unix && name.toLowerCase() === unix.toLowerCase()) { const home = o.home(unix); return home ? { name: unix, p: { ...h.p, path: h.p.path?.replace(/%S|%U|%u/g, unix) ?? home, 'valid users': h.p['valid users']?.replace(/%S/g, unix) ?? unix }, zeile: h.zeile } : null; }
  return null;
}
type Baum = { ok: true; s: SmbSektion; unix: string; gruppe: string; gruppen: string[]; schreiben: boolean; sitzung: Sitzung & { ok: true } } | { ok: false; status: string; phase: 'session' | 'tree' | 'connect' };
/** Verbindung zu einer Freigabe (tree connect), wie smbd sie prüft. */
export function verbinden(w: Welt, o: Ort, a: Anmeldung, freigabe: string): Baum {
  const se = anmelden(w, o, a); if (!se.ok) return se;
  const m = o.konf!;
  if (freigabe.toUpperCase() === 'IPC$') return hostErlaubt(m, null, a.von) ? { ok: true, s: { name: 'IPC$', p: {}, zeile: 0 }, unix: se.unix, gruppe: se.gruppen[0] ?? se.unix, gruppen: se.gruppen, schreiben: false, sitzung: se } : { ok: false, status: 'NT_STATUS_ACCESS_DENIED', phase: 'tree' };
  const s = freigabeFinden(o, freigabe, se.gast ? null : se.unix);
  if (!s || wert(m, s, 'available') === 'No') return { ok: false, status: 'NT_STATUS_BAD_NETWORK_NAME', phase: 'tree' };
  if (!hostErlaubt(m, s, a.von)) return { ok: false, status: 'NT_STATUS_ACCESS_DENIED', phase: 'tree' };
  if (se.gast && !ja(wert(m, s, 'guest ok'))) return { ok: false, status: 'NT_STATUS_ACCESS_DENIED', phase: 'tree' };
  if (!se.gast && ja(wert(m, s, 'guest only'))) { /* angemeldete Benutzer werden zum Gast */ }
  if (!se.gast && listePasst(w, wert(m, s, 'invalid users'), se.unix, se.gruppen)) return { ok: false, status: 'NT_STATUS_ACCESS_DENIED', phase: 'tree' };
  const vu = wert(m, s, 'valid users');
  if (vu && !se.gast && !listePasst(w, vu, se.unix, se.gruppen)) return { ok: false, status: 'NT_STATUS_ACCESS_DENIED', phase: 'tree' };
  if (vu && se.gast) return { ok: false, status: 'NT_STATUS_ACCESS_DENIED', phase: 'tree' };
  let unix = se.unix; let gruppen = se.gruppen;
  const fu = wert(m, s, 'force user'); if (fu && o.user(fu)) { unix = fu; gruppen = o.user(fu)!.gruppen; }
  const fg = wert(m, s, 'force group'); const gruppe = fg ? fg.replace(/^\+/, '') : gruppen[0] ?? unix;
  if (fg) gruppen = [...new Set([fg.replace(/^\+/, ''), ...gruppen])];
  let schreiben = !ja(wert(m, s, 'read only'));
  if (listePasst(w, wert(m, s, 'read list'), se.unix, se.gruppen)) schreiben = false;
  if (!se.gast && listePasst(w, wert(m, s, 'write list'), se.unix, se.gruppen)) schreiben = true;
  if (!se.gast && listePasst(w, wert(m, s, 'admin users'), se.unix, se.gruppen)) { unix = 'root'; schreiben = schreiben || true; }
  if (ja(wert(m, s, 'printable'))) schreiben = false;
  const pfad = s.p.path ?? ''; if (!o.istOrdner(pfad)) return { ok: false, status: 'NT_STATUS_BAD_NETWORK_NAME', phase: 'tree' };
  if (!o.darf(pfad, unix, gruppen, 1)) return { ok: false, status: 'NT_STATUS_ACCESS_DENIED', phase: 'tree' };
  return { ok: true, s, unix, gruppe, gruppen, schreiben, sitzung: se };
}
const smbModus = (m: SmbModell, s: SmbSektion, dir: boolean) => {
  const mask = parseInt(wert(m, s, dir ? 'directory mask' : 'create mask') ?? (dir ? '0755' : '0744'), 8);
  const force = parseInt(wert(m, s, dir ? 'force directory mode' : 'force create mode') ?? '0', 8);
  return ((dir ? 0o777 : 0o766) & mask) | force;
};
const smbPfad = (b: { s: SmbSektion }, rel: string) => (`${b.s.p.path ?? ''}/${rel.replace(/\\/g, '/').replace(/^\/+/, '')}`).replace(/\/+$/, '').replace(/\/\/+/g, '/');

// =====================================================================================================
// NFS: /etc/exports
// =====================================================================================================
const NFS_OPT = new Set(['rw', 'ro', 'sync', 'async', 'wdelay', 'no_wdelay', 'hide', 'nohide', 'crossmnt', 'subtree_check', 'no_subtree_check', 'secure', 'insecure', 'root_squash', 'no_root_squash', 'all_squash', 'no_all_squash', 'insecure_locks', 'secure_locks', 'no_auth_nlm', 'auth_nlm', 'mp', 'nordirplus', 'no_acl', 'acl', 'pnfs', 'no_pnfs', 'security_label']);
function exportsLesen(t: string): { liste: Export[]; meldungen: string[]; fehler: boolean } {
  const liste: Export[] = []; const meldungen: string[] = []; let fehlerAn = false;
  const zeilen = t.replace(/\\\n/g, ' ').split('\n');
  zeilen.forEach((z0, i) => {
    const z = z0.replace(/#.*$/, '').trim(); if (!z) return;
    const m = z.match(/^("[^"]+"|\S+)\s*(.*)$/); if (!m) return;
    const pfad = m[1].replace(/"/g, ''); const rest = m[2];
    const teile = rest.match(/[^\s(]*(\([^)]*\))?/g)?.filter(Boolean) ?? [];
    if (!teile.length) { meldungen.push(`exportfs: No host name given with ${pfad} (ro), suggest *(ro) to avoid warning`); teile.push('*'); }
    for (const t2 of teile) {
      const mm = t2.match(/^([^(]*)(?:\(([^)]*)\))?$/)!; let host = mm[1]; const opts = mm[2] !== undefined ? mm[2].split(',').filter(Boolean) : null;
      if (!host) { host = '*'; meldungen.push(`exportfs: No host name given with ${pfad} (${opts?.join(',') ?? ''}), suggest *(${opts?.join(',') ?? ''}) to avoid warning`); }
      else if (!opts) meldungen.push(`exportfs: No options for ${pfad} ${host}: suggest ${host}(sync) to avoid warning`);
      const o = opts ?? [];
      const unbekannt = o.find((x) => !NFS_OPT.has(x) && !/^(anonuid|anongid)=\d+$/.test(x) && !/^fsid=(\d+|root|[0-9a-f-]{36})$/.test(x) && !/^sec=[\w:]+$/.test(x) && !/^refer=/.test(x));
      if (unbekannt) { meldungen.push(`exportfs: /etc/exports:${i + 1}: unknown keyword "${unbekannt}"`, ''); fehlerAn = true; continue; }
      if (!o.includes('subtree_check') && !o.includes('no_subtree_check')) meldungen.push(`exportfs: /etc/exports [${i + 1}]: Neither 'subtree_check' or 'no_subtree_check' specified for export "${host}:${pfad}".`, `  Assuming default behaviour ('no_subtree_check').`, `  NOTE: this default has changed since nfs-utils version 1.0.x`, '');
      liste.push({ pfad, client: host, opt: o, zeile: i + 1 });
    }
  });
  return { liste, meldungen, fehler: fehlerAn };
}
/** Optionen in der Form und Reihenfolge von exportfs -v */
function optVoll(o: string[]): string {
  const hat = (x: string) => o.includes(x); const wert2 = (k: string) => o.find((x) => x.startsWith(k + '='));
  const teile = [hat('async') ? 'async' : 'sync', hat('no_wdelay') ? 'no_wdelay' : 'wdelay', hat('nohide') ? 'nohide' : 'hide'];
  if (hat('crossmnt')) teile.push('crossmnt');
  teile.push(hat('subtree_check') ? 'subtree_check' : 'no_subtree_check');
  if (wert2('fsid')) teile.push(wert2('fsid')!);
  if (wert2('anonuid')) teile.push(wert2('anonuid')!); if (wert2('anongid')) teile.push(wert2('anongid')!);
  teile.push(wert2('sec') ?? 'sec=sys', hat('rw') ? 'rw' : 'ro');
  teile.push(hat('no_root_squash') ? 'no_root_squash' : 'root_squash', hat('all_squash') ? 'all_squash' : 'no_all_squash');
  return teile.join(',');
}
const hostTyp = (h: string) => (h === '*' ? 3 : h.includes('*') || h.includes('?') || h.startsWith('@') ? 2 : h.includes('/') ? 1 : 0);
const sortiert = (l: Export[]) => [...l].sort((a, b) => hostTyp(a.client) - hostTyp(b.client));
const clientText = (h: string) => (h === '*' ? '<world>' : h);
function clientPasst(w: Welt, h: string, ip: string): boolean {
  if (h === '*') return true;
  if (h.startsWith('@')) return false;
  if (h.includes('/')) return imNetz(ip, h);
  if (/^\d+\.\d+\.\d+\.\d+$/.test(h)) return h === ip;
  const namen = namenVon(w, ip);
  if (h.includes('*') || h.includes('?')) { const re = new RegExp('^' + h.replace(/\./g, '\\.').replace(/\*/g, '.*').replace(/\?/g, '.') + '$', 'i'); return namen.some((n) => re.test(n)); }
  return aufloesen(w, h).ip === ip || namen.some((n) => n.toLowerCase() === h.toLowerCase());
}
function namenVon(w: Welt, ip: string): string[] {
  const aus = (text(w, '/etc/hosts') ?? '').split('\n').map((z) => z.replace(/#.*/, '').trim().split(/\s+/)).filter((z) => z[0] === ip).flatMap((z) => z.slice(1));
  const h = HOSTS.find((x) => x.ip === ip); if (h) aus.push(h.name);
  return aus;
}
/** Was darf ein NFS-Client? */
export function nfsRecht(w: Welt, o: Ort, ip: string, pfad: string): { export: Export } | { fehler: 'aus' | 'verweigert' | 'wrapper' } {
  if (!o.nfsLaeuft) return { fehler: 'aus' };
  if (!o.wrapper('rpcbind', ip) || !o.wrapper('mountd', ip)) return { fehler: 'wrapper' };
  const tab = o.exporte() ?? [];
  for (const e of sortiert(tab)) {
    if (!(pfad === e.pfad || pfad.startsWith(e.pfad.replace(/\/$/, '') + '/'))) continue;
    if (o.ip === WERKSTATT && !(e.pfad in w.fs)) continue;
    if (clientPasst(w, e.client, ip)) return { export: e };
  }
  return { fehler: 'verweigert' };
}
function nfsUid(e: Export, uid: number): number {
  const anon = Number(e.opt.find((x) => x.startsWith('anonuid='))?.slice(8) ?? 65534);
  if (e.opt.includes('all_squash')) return anon;
  if (uid === 0 && !e.opt.includes('no_root_squash')) return anon;
  return uid;
}

// =====================================================================================================
// Start der Welt
// =====================================================================================================
const SMB_CONF_DEBIAN = `#
# Sample configuration file for the Samba suite for Debian GNU/Linux.
#
# This is the main Samba configuration file. You should read the
# smb.conf(5) manual page in order to understand the options listed
# here. Samba has a huge number of configurable options most of which
# are not shown in this example
#
# Any line which starts with a ; (semi-colon) or a # (hash)
# is a comment and is ignored. In this example we will use a #
# for commentary and a ; for parts of the config file that you
# may wish to enable
#
# NOTE: Whenever you modify this file you should run the command
# "testparm" to check that you have not made any basic syntactic
# errors.
#

#======================= Global Settings =======================

[global]

## Browsing/Identification ###

# Change this to the workgroup/NT-domain name your Samba server will part of
   workgroup = WORKGROUP

#### Debugging/Accounting ####

# This tells Samba to use a separate log file for each machine
# that connects
   log file = /var/log/samba/log.%m

# Cap the size of the individual log files (in KiB).
   max log size = 1000

# We want Samba to only log to /var/log/samba/log.{smbd,nmbd}.
# Append syslog@1 if you want important messages to be sent to syslog too.
   logging = file

# Do something sensible when Samba crashes: mail the admin a backtrace
   panic action = /usr/share/samba/panic-action %d


####### Authentication #######

# Server role. Defines in which mode Samba will operate. Possible
# values are "standalone server", "member server", "classic primary
# domain controller", "classic backup domain controller", "active
# directory domain controller".
#
# Most people will want "standalone server" or "member server".
# Running as "active directory domain controller" will require first
# running "samba-tool domain provision" to wipe databases and create a
# new domain.
   server role = standalone server

   obey pam restrictions = yes

# This boolean parameter controls whether Samba attempts to sync the Unix
# password with the SMB password when the encrypted SMB password in the
# passdb is changed.
   unix password sync = yes

# For Unix password sync to work on a Debian GNU/Linux system, the following
# parameters must be set (thanks to Ian Kahan <<kahan@informatik.tu-muenchen.de> for
# sending the correct chat script for the passwd program in Debian Sarge).
   passwd program = /usr/bin/passwd %u
   passwd chat = *Enter\\snew\\s*\\spassword:* %n\\n *Retype\\snew\\s*\\spassword:* %n\\n *password\\supdated\\ssuccessfully* .

# This boolean controls whether PAM will be used for password changes
# when requested by an SMB client instead of the program listed in
# 'passwd program'. The default is 'no'.
   pam password change = yes

# This option controls how unsuccessful authentication attempts are mapped
# to anonymous connections
   map to guest = bad user

########## Domains ###########

#
# The following settings only takes effect if 'server role = classic
# primary domain controller', 'server role = classic backup domain controller'
# or 'domain logons' is set
#

############ Misc ############

# Allow users who've been granted usershare privileges to create
# public shares, not just authenticated ones
   usershare allow guests = yes

#======================= Share Definitions =======================

# Un-comment the following (and tweak the other settings below to suit)
# to enable the default home directory shares. This will share each
# user's home directory as \\\\server\\username
;[homes]
;   comment = Home Directories
;   browseable = no

# By default, the home directories are exported read-only. Change the
# next parameter to 'no' if you want to be able to write to them.
;   read only = yes

# File creation mask is set to 0700 for security reasons. If you want to
# create files with group=rw permissions, set next parameter to 0775.
;   create mask = 0700

# Directory creation mask is set to 0700 for security reasons. If you want to
# create dirs. with group=rw permissions, set next parameter to 0775.
;   directory mask = 0700

[printers]
   comment = All Printers
   browseable = no
   path = /var/tmp
   printable = yes
   guest ok = no
   read only = yes
   create mask = 0700

# Windows clients look for this share name as a source of downloadable
# printer drivers
[print$]
   comment = Printer Drivers
   path = /var/lib/samba/printers
   browseable = yes
   read only = yes
   guest ok = no
`;
const SMB_CONF_RH = `# See smb.conf.example for a more detailed config file or
# read the smb.conf manpage.
# Run 'testparm' to verify the config is correct after
# you modified it.
#
# Note:
# SMB1 is disabled by default. This means clients without support for SMB2 or
# SMB3 are no longer able to connect to smbd (by default).

[global]
	workgroup = SAMBA
	security = user

	passdb backend = tdbsam

	printing = cups
	printcap name = cups
	load printers = yes
	cups options = raw

[homes]
	comment = Home Directories
	valid users = %S, %D%w%S
	browseable = No
	read only = No
	inherit acls = Yes

[printers]
	comment = All Printers
	path = /var/tmp
	printable = Yes
	create mask = 0600
	browseable = No

[print$]
	comment = Printer Drivers
	path = /var/lib/samba/drivers
	write list = @printadmin root
	force group = @printadmin
	create mask = 0664
	directory mask = 0775
`.replace('\tcups options = raw\n', '');
const EXPORTS_DEBIAN = `# /etc/exports: the access control list for filesystems which may be exported
#		to NFS clients.  See exports(5).
#
# Example for NFSv2 and NFSv3:
# /srv/homes       hostname1(rw,sync,no_subtree_check) hostname2(ro,sync,no_subtree_check)
#
# Example for NFSv4:
# /srv/nfs4        gss/krb5i(rw,sync,fsid=0,crossmnt,no_subtree_check)
# /srv/nfs4/homes  gss/krb5i(rw,sync,no_subtree_check)
#
`;
function dienst(w: Welt, laeuft = false, enabled = laeuft): Dienst { return { laeuft, enabled, pid: laeuft ? w.naechstePid++ : 0, start: w.uhr, journal: [] }; }

export function freigabeStarten(w: Welt, o: FreigabeOptionen) {
  const s: FStand = {
    opt: o,
    samba: { installiert: false, smbd: dienst(w), nmbd: dienst(w), winbind: dienst(w), passdb: {}, verbindungen: [], beigetreten: false, geladen: null },
    nfs: { installiert: false, server: dienst(w), rpcbind: dienst(w), tabelle: [], rmtab: [], aufrufe: 0 },
    client: { aufrufe: 0 },
    dc: {
      benutzer: {
        administrator: { pw: 'Pa55w.rd', rid: 500, name: 'Administrator', gruppen: ['domain admins', 'domain users'] },
        anna: { pw: 'Buero2026', rid: 1104, name: 'Anna Weber', gruppen: ['domain users', 'buero'] },
        tom: { pw: 'Lager2026', rid: 1105, name: 'Tom Krause', gruppen: ['domain users', 'lager'] },
      },
      gruppen: { 'domain users': 513, 'domain admins': 512, buero: 1110, lager: 1111 },
    },
    srv1: { ...SRV1_DATEIEN },
  };
  (w as FW).freigabe = s;
  const hosts = text(w, '/etc/hosts') ?? '';
  if (!hosts.includes('srv1.lab.example.org')) w.fs['/etc/hosts'] = hosts + '192.168.1.10\tsrv1.lab.example.org srv1\n192.168.1.5\tdc1.lab.example.org dc1\n192.168.1.40\tlaser.lab.example.org laser\n192.168.1.41\tmax-pc.lab.example.org max-pc\n';
  if (o.daten || o.freigaben || o.boss) {
    // Gruppe werkstatt mit lena und max, Bürokraft anna, Ordner für die Freigaben
    if (!gruppenListe(w).some((g) => g[0] === 'werkstatt')) w.fs['/etc/group'] = (text(w, '/etc/group') ?? '') + 'werkstatt:x:1100:lena,max\n';
    if (!unixUser(w, 'anna')) {
      w.fs['/etc/passwd'] = (text(w, '/etc/passwd') ?? '') + 'anna:x:1002:1002:Anna Weber,,,:/home/anna:/bin/bash\n';
      w.fs['/etc/group'] = (text(w, '/etc/group') ?? '') + 'anna:x:1002:\n';
      if (w.fs['/etc/shadow'] !== undefined) w.fs['/etc/shadow'] = (text(w, '/etc/shadow') ?? '') + 'anna:$y$j9T$anna$Xq1Zl9yYxV0aUu7.cK2oBz3:20420:0:99999:7:::\n';
      ordner(w, '/home/anna', 0o750, 'anna', 'anna');
    }
    ordner(w, '/srv/daten', 0o2770, 'root', 'werkstatt');
    datei(w, '/srv/daten/auftraege.csv', 'nr;kunde;teil\n4711;Becker;Halterung\n4712;Schulz;Blende\n', 0o660, 'lena', 'werkstatt');
    datei(w, '/srv/daten/zeichnungen/halterung-v3.dxf', '0\nSECTION\n2\nENTITIES\n', 0o660, 'max', 'werkstatt'); meta(w, '/srv/daten/zeichnungen').group = 'werkstatt'; meta(w, '/srv/daten/zeichnungen').mode = 0o2770;
    ordner(w, '/srv/oeffentlich', 0o755, 'root', 'root');
    datei(w, '/srv/oeffentlich/oeffnungszeiten.txt', 'Mo bis Fr, 7 bis 16 Uhr\n', 0o644);
    datei(w, '/srv/oeffentlich/preisliste.pdf', '%PDF-1.7 Preisliste\n', 0o644);
  }
  if (o.samba || o.freigaben || o.ad || o.boss) sambaInstallieren(w, true);
  if (o.freigaben || o.boss) {
    w.fs['/etc/samba/smb.conf'] = (text(w, '/etc/samba/smb.conf') ?? '').replace('workgroup = WORKGROUP', 'workgroup = LAB') + `
[daten]
   comment = Aufträge und Zeichnungen
   path = /srv/daten
   valid users = @werkstatt
   read only = no
   create mask = 0660
   directory mask = 2770

[oeffentlich]
   comment = Für alle im Labor
   path = /srv/oeffentlich
   guest ok = yes
   read only = yes
`;
    for (const [u, pw] of [['lena', 'geheim'], ['max', 'passwort']]) s.samba.passdb[u] = { pw, aktiv: true, sid: 1000 + Object.keys(s.samba.passdb).length };
    passdbSchreiben(w);
    s.samba.geladen = text(w, '/etc/samba/smb.conf');
  }
  if (o.ad) {
    adInstallieren(w);
  }
  if (o.nfs || o.exporte || o.boss) nfsInstallieren(w, true);
  if (o.exporte || o.boss) {
    ordner(w, '/srv/projekte', 0o2775, 'root', 'werkstatt');
    datei(w, '/srv/projekte/plotter/konfig.txt', 'tempo=40\n', 0o664, 'max', 'werkstatt');
    w.fs['/etc/exports'] = EXPORTS_DEBIAN + '/srv/projekte    192.168.1.0/24(rw,sync,no_subtree_check)\n';
    s.nfs.tabelle = exportsLesen(text(w, '/etc/exports')!).liste; etabSchreiben(w);
  }
  if (o.client || o.boss) clientInstallieren(w);
  if (o.boss) bossWelt(w);
  procMounts(w);
  if (s.samba.installiert && !s.samba.smbd.laeuft && !o.boss) sambaStarten(w);
  // Verbindung von laser, damit smbstatus etwas zeigt
  if (s.samba.smbd.laeuft && (o.freigaben)) s.samba.verbindungen.push({ pid: 2741, user: 'max', gruppe: 'max', ip: '192.168.1.41', freigabe: 'daten', seit: w.uhr - 47 * 60000 });
}
function sambaInstallieren(w: Welt, still = false) {
  const s = st(w); if (s.samba.installiert) return; s.samba.installiert = true;
  datei(w, '/etc/samba/smb.conf', rh(w) ? SMB_CONF_RH : SMB_CONF_DEBIAN);
  if (rh(w)) datei(w, '/etc/samba/smb.conf.example', '# This is the main Samba configuration file. (gekürzt)\n');
  datei(w, '/etc/samba/gdbcommands', 'bt full\n');
  ordner(w, '/var/log/samba', 0o750, 'root', 'adm');
  datei(w, '/var/log/samba/log.smbd', '', 0o644); datei(w, '/var/log/samba/log.nmbd', '', 0o644);
  ordner(w, '/var/lib/samba/private', 0o700); ordner(w, '/var/lib/samba/printers'); ordner(w, '/run/samba');
  for (const p of ['/usr/sbin/smbd', '/usr/sbin/nmbd', '/usr/bin/smbstatus', '/usr/bin/smbcontrol', '/usr/bin/pdbedit', '/usr/bin/testparm', '/usr/bin/smbpasswd', '/usr/bin/nmblookup', '/usr/bin/net', '/usr/bin/samba-tool']) bin(w, p);
  if (w.pakete) for (const p of rh(w) ? ['samba', 'samba-common', 'samba-common-tools', 'samba-client-libs'] : ['samba', 'samba-common', 'samba-common-bin', 'samba-libs', 'python3-samba', 'tdb-tools']) w.pakete.installiert[p] = 'ii';
  s.samba.smbd.enabled = !rh(w); s.samba.nmbd.enabled = !rh(w);
  if (!still && !rh(w)) sambaStarten(w);
}
function adInstallieren(w: Welt) {
  for (const p of ['/usr/sbin/winbindd', '/usr/bin/wbinfo']) bin(w, p);
  datei(w, '/etc/krb5.conf', '[libdefaults]\n\tdefault_realm = ATHENA.MIT.EDU\n\n# The following krb5.conf variables are only for MIT Kerberos.\n\tkdc_timesync = 1\n\tccache_type = 4\n\tforwardable = true\n\tproxiable = true\n\trdns = false\n');
  if (w.pakete) for (const p of ['winbind', 'libnss-winbind', 'libpam-winbind', 'krb5-user', 'krb5-config']) w.pakete.installiert[p] = 'ii';
}
function passdbSchreiben(w: Welt) { datei(w, '/var/lib/samba/private/passdb.tdb', '\u0007TDB:' + Object.keys(st(w).samba.passdb).join(','), 0o600); }
function etabSchreiben(w: Welt) { datei(w, '/var/lib/nfs/etab', st(w).nfs.tabelle.map((e) => `${e.pfad}\t${e.client}(${optVoll(e.opt)})`).join('\n') + (st(w).nfs.tabelle.length ? '\n' : '')); }
function nfsInstallieren(w: Welt, still = false) {
  const s = st(w); if (s.nfs.installiert) return; s.nfs.installiert = true;
  if (!(text(w, '/etc/exports'))) datei(w, '/etc/exports', rh(w) ? '' : EXPORTS_DEBIAN);
  datei(w, '/etc/nfs.conf', '#\n# This is a general configuration for the\n# NFS daemons and tools\n#\n[general]\n# pipefs-directory=/run/rpc_pipefs\n#\n[exportfs]\n# debug=0\n#\n[mountd]\n# debug=0\n# manage-gids=n\n# port=0\n#\n[nfsd]\n# debug=0\n# threads=8\n# vers3=y\n# vers4=y\n# vers4.0=y\n# vers4.1=y\n# vers4.2=y\n# udp=n\n# tcp=y\n#\n[statd]\n# port=0\n#\n');
  if (!rh(w)) datei(w, '/etc/default/nfs-kernel-server', '# Number of servers to start up\nRPCNFSDCOUNT=8\n\n# Runtime priority of server (see nice(1))\nRPCNFSDPRIORITY=0\n\n# Options for rpc.mountd.\nRPCMOUNTDOPTS="--manage-gids"\n\n# Do you want to start the svcgssd daemon? It is only required for Kerberos\n# exports. Valid alternatives are "yes" and "no"; the default is "no".\nNEED_SVCGSSD=""\n\n# Options for rpc.svcgssd.\nRPCSVCGSSDOPTS=""\n');
  datei(w, '/etc/idmapd.conf', '[General]\n\nVerbosity = 0\n# set your own domain here, if it differs from FQDN minus hostname\n# Domain = localdomain\n\n[Mapping]\n\nNobody-User = nobody\nNobody-Group = nogroup\n');
  ordner(w, '/var/lib/nfs'); datei(w, '/var/lib/nfs/etab', ''); datei(w, '/var/lib/nfs/rmtab', '');
  for (const p of ['/usr/sbin/exportfs', '/usr/sbin/rpc.mountd', '/usr/sbin/rpc.nfsd', '/usr/sbin/rpcbind', '/usr/sbin/rpcinfo', '/usr/sbin/showmount', '/usr/sbin/nfsstat', '/usr/sbin/mount.nfs', '/usr/sbin/rpc.statd']) bin(w, p);
  w.fs['/sbin/mount.nfs'] === undefined && !('/sbin' in w.fs && w.fs['/sbin']?.startsWith('-> ')) && bin(w, '/sbin/mount.nfs');
  if (w.pakete) for (const p of rh(w) ? ['nfs-utils', 'rpcbind'] : ['nfs-kernel-server', 'nfs-common', 'rpcbind', 'keyutils']) w.pakete.installiert[p] = 'ii';
  s.nfs.server.enabled = !rh(w); s.nfs.rpcbind.enabled = true;
  if (!still || true) { if (!rh(w)) nfsStarten(w); else { s.nfs.rpcbind.laeuft = true; s.nfs.rpcbind.pid = w.naechstePid++; } }
}
function clientInstallieren(w: Welt) {
  for (const p of ['/usr/bin/smbclient', '/usr/sbin/mount.cifs', '/usr/sbin/showmount', '/usr/sbin/mount.nfs', '/usr/sbin/nfsstat', '/usr/sbin/rpcinfo', '/usr/bin/nmblookup']) if (!(p in w.fs)) bin(w, p);
  if (w.pakete) for (const p of rh(w) ? ['samba-client', 'cifs-utils', 'nfs-utils'] : ['smbclient', 'cifs-utils', 'nfs-common', 'rpcbind', 'samba-common-bin']) w.pakete.installiert[p] = 'ii';
  if (!st(w).nfs.rpcbind.laeuft) { st(w).nfs.rpcbind.laeuft = true; st(w).nfs.rpcbind.pid = w.naechstePid++; }
}
const hat = (w: Welt, p: string) => w.fs[p] !== undefined;
function bossWelt(w: Welt) {
  // Inventur am Montag: Max hat am Freitag umgebaut
  const s = st(w);
  w.fs['/etc/samba/smb.conf'] = (text(w, '/etc/samba/smb.conf') ?? '').replace('[daten]\n   comment = Aufträge und Zeichnungen\n   path = /srv/daten\n   valid users = @werkstatt\n   read only = no\n', '[daten]\n   comment = Aufträge und Zeichnungen\n   path = /srv/date\n   valid users = @werkstatt\n   read only = vielleicht\n') + '\n[inventur]\n   comment = Zähllisten\n   path = /srv/inventur\n   valid users = lena max anna\n   read only = no\n';
  ordner(w, '/srv/inventur', 0o2770, 'root', 'werkstatt');
  datei(w, '/srv/inventur/zaehlliste-halle1.csv', 'regal;artikel;ist\nA1;schraube-m6;\nA2;mutter-m6;\n', 0o660, 'lena', 'werkstatt');
  w.fs['/etc/exports'] = EXPORTS_DEBIAN + '/srv/projekte    192.168.1.0/24 (rw,sync,no_subtree_check)\n/srv/inventur    192.168.1.41(rw,sync,no_subtree_check,no_root_squash)\n';
  s.nfs.tabelle = []; etabSchreiben(w);
  ordner(w, '/mnt/archiv');
  w.fs['/etc/fstab'] = (text(w, '/etc/fstab') ?? '') + 'srv1:/export/archive  /mnt/archiv  nfs  defaults,_netdev  0  0\n';
  s.samba.smbd.laeuft = false; s.samba.nmbd.laeuft = false;
  s.samba.smbd.journal.push({ ms: w.uhr - 3600000, text: 'smbd[812]: Error loading services.' });
}

// ---------- Dienste ----------
function journal(w: Welt, d: Dienst, prog: string, t: string) { d.journal.push({ ms: w.uhr, text: `${prog}[${prog === 'systemd' ? 1 : d.pid || 4711}]: ${t}` }); }
function sambaStarten(w: Welt): string | null {
  const s = st(w); const d = s.samba.smbd; if (d.laeuft) return null;
  const t = text(w, '/etc/samba/smb.conf'); const r = smbLesen(t);
  d.start = w.uhr;
  if ('fehler' in r) { for (const z of r.fehler) journal(w, d, 'smbd', z); journal(w, d, 'smbd', 'Error loading services.'); journal(w, d, 'systemd', `${smbd(w)}.service: Main process exited, code=exited, status=1/FAILURE`); return 'Error loading services.'; }
  d.laeuft = true; d.pid = w.naechstePid++; s.samba.geladen = t;
  journal(w, d, 'smbd', `smbd version ${SMBV(w)} started.`); journal(w, d, 'smbd', 'Copyright Andrew Tridgell and the Samba Team 1992-2022');
  w.prozesse.push({ pid: d.pid, user: 'root', cmd: '/usr/sbin/smbd --foreground --no-process-group', ppid: 1, ni: 0, tty: '?', stat: 'Ss', start: '08:12', cpu: 0, mem: 0.5, vsz: 95000, rss: 21000 });
  if (!s.samba.nmbd.laeuft) { s.samba.nmbd.laeuft = true; s.samba.nmbd.pid = w.naechstePid++; w.prozesse.push({ pid: s.samba.nmbd.pid, user: 'root', cmd: '/usr/sbin/nmbd --foreground --no-process-group', ppid: 1, ni: 0, tty: '?', stat: 'Ss', start: '08:12', cpu: 0, mem: 0.2, vsz: 40000, rss: 9000 }); }
  logSmb(w, 'smbd', `  smbd version ${SMBV(w)} started.`);
  return null;
}
function sambaAnhalten(w: Welt) { const s = st(w); s.samba.smbd.laeuft = false; s.samba.verbindungen = []; w.prozesse = w.prozesse.filter((p) => !p.cmd.startsWith('/usr/sbin/smbd')); }
function nmbAnhalten(w: Welt) { const s = st(w); s.samba.nmbd.laeuft = false; w.prozesse = w.prozesse.filter((p) => !p.cmd.startsWith('/usr/sbin/nmbd')); }
function logSmb(w: Welt, datei2: string, t: string) {
  const d = new Date(w.uhr + 3600000); const z = (x: number) => String(x).padStart(2, '0');
  anhaengen(w, `/var/log/samba/log.${datei2}`, `[${d.getUTCFullYear()}/${z(d.getUTCMonth() + 1)}/${z(d.getUTCDate())} ${z(d.getUTCHours())}:${z(d.getUTCMinutes())}:${z(d.getUTCSeconds())}.412391,  0] ../../source3/smbd/server.c:1741(main)\n${t}`);
}
function nfsStarten(w: Welt): string | null {
  const s = st(w); if (!s.nfs.rpcbind.laeuft) { s.nfs.rpcbind.laeuft = true; s.nfs.rpcbind.pid = w.naechstePid++; w.prozesse.push({ pid: s.nfs.rpcbind.pid, user: '_rpc', cmd: '/sbin/rpcbind -f -w', ppid: 1, ni: 0, tty: '?', stat: 'Ss', start: '08:12', cpu: 0, mem: 0.1, vsz: 8000, rss: 3800 }); }
  const d = s.nfs.server; if (d.laeuft) return null;
  const r = exportfsLesenUndSetzen(w);
  d.laeuft = true; d.pid = w.naechstePid++; d.start = w.uhr;
  for (const z of r.meldungen.filter(Boolean)) journal(w, d, 'exportfs', z.replace(/^exportfs: /, ''));
  w.prozesse.push({ pid: d.pid, user: 'root', cmd: '/usr/sbin/rpc.mountd', ppid: 1, ni: 0, tty: '?', stat: 'Ss', start: '08:12', cpu: 0, mem: 0.1, vsz: 9000, rss: 4000 });
  for (let i = 0; i < 8; i++) w.prozesse.push({ pid: w.naechstePid++, user: 'root', cmd: '[nfsd]', ppid: 2, ni: 0, tty: '?', stat: 'I', start: '08:12', cpu: 0, mem: 0, vsz: 0, rss: 0 });
  return null;
}
function nfsAnhalten(w: Welt) { const s = st(w); s.nfs.server.laeuft = false; s.nfs.tabelle = []; etabSchreiben(w); w.prozesse = w.prozesse.filter((p) => p.cmd !== '[nfsd]' && !p.cmd.startsWith('/usr/sbin/rpc.mountd')); }
function exportfsLesenUndSetzen(w: Welt): { meldungen: string[]; fehler: boolean } {
  const r = exportsLesen(text(w, '/etc/exports') ?? '');
  const fehlen: string[] = [];
  for (const e of r.liste) if (!(e.pfad in w.fs) && !fehlen.includes(e.pfad)) fehlen.push(e.pfad);
  st(w).nfs.tabelle = r.liste; etabSchreiben(w);
  return { meldungen: [...r.meldungen, ...fehlen.map((p) => `exportfs: Failed to stat ${p}: No such file or directory`)], fehler: r.fehler || fehlen.length > 0 };
}

// =====================================================================================================
// Befehle
// =====================================================================================================
const nichtGefunden = (n: string) => fehler(`bash: ${n}: Befehl nicht gefunden`, 127);
function testparm(w: Welt, a: string[]): Ergebnis {
  const s = a.includes('-s') || a.includes('--suppress-prompt');
  const pn = a.find((x) => x.startsWith('--parameter-name='))?.slice(17) ?? (a.includes('--parameter-name') ? a[a.indexOf('--parameter-name') + 1] : undefined);
  const sn = a.find((x) => x.startsWith('--section-name='))?.slice(15) ?? (a.includes('--section-name') ? a[a.indexOf('--section-name') + 1] : undefined);
  const datei2 = a.filter((x, i) => !x.startsWith('-') && !['--parameter-name', '--section-name'].includes(a[i - 1] ?? ''))[0] ?? '/etc/samba/smb.conf';
  const p = K.pfad(w, datei2);
  const kopf = `Load smb config files from ${datei2}`;
  const r = smbLesen(text(w, p));
  if ('fehler' in r) return { out: '', err: [kopf, ...r.fehler, 'Error loading services.'].join('\n'), code: 1 };
  const m = r.modell; const pr = smbPruefen(m);
  const err = [kopf, ...m.meldungen, 'Loaded services file OK.', 'Weak crypto is allowed by GnuTLS (e.g. NTLM as a compatibility fallback)', '', ...pr.warn].join('\n');
  if (pn) {
    const n = pn.toLowerCase(); const sek = sn && sn.toLowerCase() !== 'global' ? m.sek.find((x) => x.name.toLowerCase() === sn.toLowerCase()) ?? null : null;
    if (sn && sn.toLowerCase() !== 'global' && !sek) return { out: '', err: err + `\nUnknown section ${sn}`, code: 1 };
    const v = sek ? sek.p[n] ?? STD_SHARE[n] ?? m.global[n] : m.global[n] ?? STD_GLOBAL[n];
    return { out: v ?? '', err, code: pr.fehler ? 1 : 0 };
  }
  const out = `Server role: ${rolle(m)}\n\n${s ? '' : 'Press enter to see a dump of your service definitions\n'}${smbDump(m, sn)}`;
  return { out, err, code: pr.fehler ? 1 : 0 };
}

function smbpasswdBefehl(w: Welt, a: string[], stdin: string, root: boolean): Ergebnis {
  const s = st(w); const flags = new Set(a.filter((x) => /^-[a-zA-Z]$/.test(x)).map((x) => x[1]));
  const user = a.filter((x) => !x.startsWith('-')).pop();
  const USAGE = 'When run by root:\n    smbpasswd [options] [username]\notherwise:\n    smbpasswd [options]\n\noptions:\n  -L                   local mode (must be first option)\n  -h                   print this usage message\n  -s                   use stdin for password prompt\n  -c smb.conf file     Use the given path to the smb.conf file\n  -D LEVEL             debug level\n  -r MACHINE           remote machine\n  -U USER              remote username (e.g. SAM/user)\nextra options when run by root or in local mode:\n  -a                   add user\n  -d                   disable user\n  -e                   enable user\n  -i                   interdomain trust account\n  -m                   machine trust account\n  -n                   set no password\n  -W                   use stdin ldap admin password\n  -w PASSWORD          ldap admin password\n  -x                   delete user\n  -R ORDER             name resolve order';
  if (flags.has('h')) return fehler(USAGE);
  if (!root && (['a', 'x', 'd', 'e'].some((f) => flags.has(f)) || user)) return fehler(USAGE);
  const ziel = root ? user ?? 'root' : 'lena';
  if (flags.has('x')) { if (!s.samba.passdb[ziel]) return fehler(`Failed to find entry for user ${ziel}.`); delete s.samba.passdb[ziel]; passdbSchreiben(w); return ok(`Deleted user ${ziel}.`); }
  if (flags.has('d') || flags.has('e')) { const e = s.samba.passdb[ziel]; if (!e) return fehler(`Failed to find entry for user ${ziel}.`); e.aktiv = flags.has('e'); return ok(`${flags.has('e') ? 'Enabled' : 'Disabled'} user ${ziel}.`); }
  const setzen = (pw: string): Ergebnis => {
    if (flags.has('a')) {
      if (!unixUser(w, ziel)) return fehler(`Failed to add entry for user ${ziel}.`);
      const neu = !s.samba.passdb[ziel];
      s.samba.passdb[ziel] = { pw, aktiv: s.samba.passdb[ziel]?.aktiv ?? true, sid: s.samba.passdb[ziel]?.sid ?? 1000 + Object.keys(s.samba.passdb).length };
      passdbSchreiben(w); return ok(neu ? `Added user ${ziel}.` : '');
    }
    if (!s.samba.passdb[ziel]) return fehler(`Failed to find entry for user ${ziel}.\nFailed to modify password entry for user ${ziel}`);
    s.samba.passdb[ziel].pw = pw; return ok(root ? '' : 'Password changed for user lena');
  };
  if (flags.has('s')) {
    const z = stdin.split('\n'); const altPw = !root ? z.shift() : null; void altPw;
    if (z[0] === undefined || z[0] === '' && z.length < 2) return fehler('Unable to get new password.');
    if (z[0] !== z[1]) return fehler('Mismatch - password unchanged.\nUnable to get new password.');
    return setzen(z[0]);
  }
  const neu = () => K.dialog(w, 'New SMB password:', (p1) => { K.dialog(w, 'Retype new SMB password:', (p2) => { if (p1 !== p2) return 'Mismatch - password unchanged.\nUnable to get new password.'; const r = setzen(p1); return [r.out, r.err].filter(Boolean).join('\n'); }); return ''; });
  if (!root) { K.dialog(w, 'Old SMB password:', (alt) => { if (s.samba.passdb.lena?.pw !== alt) return 'Could not connect to machine 127.0.0.1: NT_STATUS_LOGON_FAILURE\nFailed to change password for lena'; neu(); return ''; }); return ok(); }
  neu(); return ok();
}
function pdbedit(w: Welt, a: string[], stdin: string, root: boolean): Ergebnis {
  const s = st(w); if (!root) return fehler('Failed to open /var/lib/samba/private/secrets.tdb\nUnable to open secrets database', 255);
  const ui = a.findIndex((x) => x === '-u' || x === '--user'); const user = ui >= 0 ? a[ui + 1] : a.filter((x) => !x.startsWith('-'))[0];
  const hatF = (k: string, l: string) => a.includes(k) || a.includes(l) || a.some((x) => /^-[a-zA-Z]+$/.test(x) && x.includes(k[1]) && !x.startsWith('--'));
  const gecos = (u: string) => (unixUser(w, u)?.[4] ?? '').split(',')[0];
  const verbose = (u: string) => { const e = s.samba.passdb[u]; return `Unix username:        ${u}\nNT username:          \nAccount Flags:        [U${e.aktiv ? ' ' : 'D'}         ]\nUser SID:             S-1-5-21-3171584530-1482137281-4071736193-${e.sid}\nPrimary Group SID:    S-1-5-21-3171584530-1482137281-4071736193-513\nFull Name:            ${gecos(u)}\nHome Directory:       \\\\${w.host.toUpperCase()}\\${u}\nHomeDir Drive:        \nLogon Script:         \nProfile Path:         \\\\${w.host.toUpperCase()}\\${u}\\profile\nDomain:               ${w.host.toUpperCase()}\nAccount desc:         \nWorkstations:         \nMunged dial:          \nLogon time:           0\nLogoff time:          Wed, 06 Feb 2036 16:06:39 CET\nKickoff time:         Wed, 06 Feb 2036 16:06:39 CET\nPassword last set:    Tue, 01 Dec 2026 09:14:02 CET\nPassword can change:  Tue, 01 Dec 2026 09:14:02 CET\nPassword must change: never\nLast bad password   : 0\nBad password count  : 0\nLogon hours         : FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF`; };
  if (hatF('-x', '--delete')) { if (!user || !s.samba.passdb[user]) return fehler('Username not found!', 255); delete s.samba.passdb[user]; passdbSchreiben(w); return ok(); }
  if (hatF('-a', '--create')) {
    if (!user) return fehler('Username not found!', 255); if (!unixUser(w, user)) return fehler(`Unable to add user: ${user}`.replace(/.*/, 'Failed to add user: (Im Simulator: Es gibt keinen Unix-Benutzer dieses Namens. Erst useradd.)'), 255);
    const setzen = (pw: string) => { s.samba.passdb[user] = { pw, aktiv: true, sid: 1000 + Object.keys(s.samba.passdb).length }; passdbSchreiben(w); return verbose(user); };
    if (a.includes('-t') || a.includes('--password-from-stdin')) { const z = stdin.split('\n'); if (z[0] !== z[1]) return fehler('Passwords do not match!', 255); return ok(setzen(z[0])); }
    K.dialog(w, 'new password:', (p1) => { K.dialog(w, 'retype new password:', (p2) => (p1 !== p2 ? 'Passwords do not match!' : setzen(p1))); return ''; }); return ok();
  }
  if (hatF('-L', '--list')) {
    const namen = user ? [user] : Object.keys(s.samba.passdb).sort((x, y) => uidVon(w, x) - uidVon(w, y));
    if (user && !s.samba.passdb[user]) return fehler('Username not found!', 255);
    return ok(a.some((x) => x === '-v' || x === '--verbose' || /^-[a-zA-Z]*v/.test(x) && !x.startsWith('--')) ? namen.map((u) => `---------------\n${verbose(u)}`).join('\n') : namen.map((u) => `${u}:${uidVon(w, u)}:${gecos(u)}`).join('\n'));
  }
  if (user && s.samba.passdb[user]) return ok(verbose(user));
  return fehler('Username not found!', 255);
}

/** //server/freigabe oder \\server\freigabe zerlegen */
function unc(x: string): { host: string; share: string } | null { const m = x.replace(/\\/g, '/').match(/^\/\/([^/]+)(?:\/([^/]+))?\/?$/); return m ? { host: m[1], share: m[2] ?? '' } : null; }
function benutzerArg(a: string[], w: Welt): { user: string | null; pw: string | null; gast: boolean } {
  const ui = a.findIndex((x) => x === '-U' || x === '--user'); let u = ui >= 0 ? a[ui + 1] : a.find((x) => x.startsWith('--user='))?.slice(7) ?? null;
  const gast = a.includes('-N') || a.includes('--no-pass');
  const ai = a.findIndex((x) => x === '-A' || x === '--authentication-file');
  if (ai >= 0) { const t = text(w, K.pfad(w, a[ai + 1])) ?? ''; const un = t.match(/^username\s*=\s*(.+)$/m)?.[1].trim(); const pw = t.match(/^password\s*=\s*(.+)$/m)?.[1].trim(); return { user: un ?? null, pw: pw ?? null, gast: false }; }
  if (u === null) return { user: gast ? null : (w.root ? 'root' : 'lena'), pw: null, gast };
  let pw: string | null = null; const k = u.indexOf('%'); if (k >= 0) { pw = u.slice(k + 1); u = u.slice(0, k); }
  u = u.replace(/^(WORKGROUP|LAB)[\\/]/i, (x) => (x.toUpperCase().startsWith('LAB') ? 'LAB\\' : ''));
  return { user: u, pw, gast };
}
const STATUS_TEXT: Record<string, string> = {};
function smbclient(w: Welt, a: string[], root: boolean): Ergebnis {
  const s = st(w); void root;
  const li = a.findIndex((x) => x === '-L' || x === '--list');
  const ziel = li >= 0 ? a[li + 1] : a.find((x) => /^(\/\/|\\\\)/.test(x));
  if (!ziel) return fehler('Usage: smbclient [-?EgqBNPkV] [-?|--help] [--usage] [-M|--message=HOST]\n        [-I|--ip-address=IP] [-E|--stderr] [-L|--list=HOST] [-T|--tar=<c|x>IXFvgbNan]\n        [-D|--directory=DIR] [-c|--command=STRING] [-b|--send-buffer=BYTES] [-t|--timeout=SECONDS]\n        [-p|--port=PORT] [-g|--grepable] [-q|--quiet] [-B|--browse]\n        [-d|--debuglevel=DEBUGLEVEL] [--debug-stdout] [-s|--configfile=CONFIGFILE]\n        [--option=name=value] [-l|--log-basename=LOGFILEBASE] [--leak-report]\n        [--leak-report-full] [-R|--name-resolve=NAME-RESOLVE-ORDER]\n        [-O|--socket-options=SOCKETOPTIONS] [-m|--max-protocol=MAXPROTOCOL]\n        [-n|--netbiosname=NETBIOSNAME] [--netbios-scope=SCOPE] [-W|--workgroup=WORKGROUP]\n        [--realm=REALM] [-U|--user=[DOMAIN/]USERNAME[%PASSWORD]] [-N|--no-pass]\n        [--password=STRING] [--pw-nt-hash] [-A|--authentication-file=FILE]\n        [-P|--machine-pass] [--simple-bind-dn=DN] [--use-kerberos=desired|required|off]\n        [--use-krb5-ccache=CCACHE] [--use-winbind-ccache]\n        [--client-protection=sign|encrypt|off] [-V|--version] [OPTIONS] service <password>');
  const u = unc(ziel.startsWith('//') || ziel.startsWith('\\\\') ? ziel : '//' + ziel);
  if (!u) return fehler(`${ziel}: Not enough '\\' characters in service`);
  const o = server(w, u.host);
  if (o === 'unbekannt') return fehler(`do_connect: Connection to ${u.host} failed (Error NT_STATUS_UNSUCCESSFUL)`);
  if (o === 'aus' || !o.laeuft || !o.konf) return fehler(`do_connect: Connection to ${u.host} failed (Error NT_STATUS_CONNECTION_REFUSED)`);
  const b = benutzerArg(a, w);
  function tun(pw: string | null): Ergebnis {
    const an: Anmeldung = { user: b.gast ? null : b.user, pw, von: o.ip === WERKSTATT ? '127.0.0.1' : WERKSTATT };
    s.client.aufrufe++;
    if (li >= 0) {
      const se = anmelden(w, o, an); if (!se.ok) return fehler(`session setup failed: ${se.status}`);
      const t = verbinden(w, o, an, 'IPC$'); if (!t.ok) return fehler(`tree connect failed: ${t.status}`);
      const m = o.konf!; const ss = m.global['server string'] ?? `Samba ${SMBV(w)}`;
      const zeilen = m.sek.filter((x) => x.name.toLowerCase() !== 'homes' && x.name.toLowerCase() !== 'global' && wert(m, x, 'browseable') !== 'No' && wert(m, x, 'available') !== 'No').map((x) => `\t${x.name.padEnd(15)} ${ja(wert(m, x, 'printable')) ? 'Printer' : 'Disk   '}   ${x.p.comment ?? ''}`.replace(/\s+$/, ''));
      if (!se.gast && m.sek.some((x) => x.name.toLowerCase() === 'homes') && o.user(se.unix)) zeilen.push(`\t${se.unix.padEnd(15)} Disk      Home Directories`);
      zeilen.push(`\t${'IPC$'.padEnd(15)} IPC       IPC Service (${ss.replace(/%h/g, o.name).replace(/%v/g, SMBV(w))})`);
      return ok(`\n\tSharename       Type      Comment\n\t---------       ----      -------\n${zeilen.join('\n')}\nSMB1 disabled -- no workgroup available`);
    }
    const t = verbinden(w, o, an, u.share);
    if (!t.ok) return fehler(t.phase === 'session' ? `session setup failed: ${t.status}` : `tree connect failed: ${t.status}`);
    if (o.ip === WERKSTATT) logSmb(w, '127.0.0.1', `  ${an.user ?? 'nobody'} connected to service ${t.s.name}`);
    const ausfuehren = ausfuehrenFuer(t, o, u);
    const ci = a.findIndex((x) => x === '-c' || x === '--command'); const befehle = ci >= 0 ? (a[ci + 1] ?? '').split(';').map((x) => x.trim()).filter(Boolean) : [];
    const zustand = { cwd: '' };
    const sitzung = (): void => K.dialog(w, `smb: \\${zustand.cwd.replace(/\//g, '\\')}${zustand.cwd ? '\\' : ''}> `, (zeile) => {
      if (zeile === '\u0004' || /^\s*(exit|quit|q)\s*$/.test(zeile)) return '';
      const r = ausfuehren(zeile.split(';').map((x) => x.trim()).filter(Boolean), zustand); sitzung(); return [r.out, r.err].filter(Boolean).join('\n');
    });
    if (!befehle.length) { sitzung(); return ok('Try "help" to get a list of possible commands.'); }
    return ausfuehren(befehle, zustand);
  };
  const ausfuehrenFuer = (t: Baum & { ok: true }, o: Ort, u: { host: string; share: string }) => (befehle: string[], zustand: { cwd: string }): Ergebnis => {
    const out: string[] = []; let cwd = zustand.cwd; let code = 0;
    const m = o.konf!;
    for (const c of befehle) {
      const [cmd, ...args] = c.match(/"[^"]*"|\S+/g)!.map((x) => x.replace(/"/g, ''));
      const ort = (rel: string) => smbPfad(t, (rel.startsWith('/') || rel.startsWith('\\') ? rel : `${cwd}/${rel}`));
      if (cmd === 'ls' || cmd === 'dir') {
        const d = ort(args[0] ?? ''); const l = o.liste(d);
        if (!l || !o.darf(d, t.unix, t.gruppen, 4)) { out.push(`NT_STATUS_${l ? 'ACCESS_DENIED' : 'NO_SUCH_FILE'} listing \\${(cwd + '\\' + (args[0] ?? '*')).replace(/^\\+/, '')}`); code = 1; continue; }
        const datum = (ms: number) => new Date(ms).toUTCString().replace(/^(\w+), (\d+) (\w+) (\d+) ([\d:]+) GMT$/, (_x, wt, tg, mo, j, z) => `${wt} ${mo} ${tg.padStart(2, ' ')} ${z} ${j}`);
        const zeile = (n: string, dir: boolean, g: number, ms: number) => `  ${n.padEnd(36)}${(dir ? 'D' : n.startsWith('.') && n.length > 2 ? 'AH' : 'A').padStart(dir ? 1 : 2)}${String(g).padStart(dir ? 9 : 8)}  ${datum(ms)}`;
        out.push(zeile('.', true, 0, w.uhr), zeile('..', true, 0, w.uhr), ...l.filter((x) => !(ja(wert(m, t.s, 'hide dot files') ?? 'Yes') && false)).map((x) => zeile(x.n, x.dir, x.dir ? 0 : x.groesse, x.zeit)), '', '\t\t61611820 blocks of size 1024. 48210452 blocks available');
      } else if (cmd === 'cd') {
        const neu = (args[0] ?? '').replace(/\\/g, '/'); const p = ort(neu);
        if (!o.istOrdner(p)) { out.push(`cd \\${(cwd + '/' + neu).replace(/^\/+/, '').replace(/\//g, '\\')}\\: NT_STATUS_OBJECT_NAME_NOT_FOUND`); code = 1; continue; }
        cwd = neu === '..' ? cwd.split('/').slice(0, -1).join('/') : neu.startsWith('/') ? neu : `${cwd}/${neu}`.replace(/^\/+/, '');
      } else if (cmd === 'get') {
        const p = ort(args[0] ?? ''); const inh = o.lesen(p); const lokal = args[1] ?? args[0]?.split(/[\\/]/).pop() ?? '';
        if (inh === null || !o.darf(p, t.unix, t.gruppen, 4)) { out.push(`NT_STATUS_${inh === null ? 'OBJECT_NAME_NOT_FOUND' : 'ACCESS_DENIED'} opening remote file \\${(args[0] ?? '').replace(/\//g, '\\')}`); code = 1; continue; }
        const e = K.schreiben(w, K.pfad(w, lokal), inh, false, w.root);
        if (e) { out.push(`${lokal}: ${e}`); code = 1; continue; }
        out.push(`getting file \\${(cwd ? cwd + '/' : '') + (args[0] ?? '')} of size ${inh.length} as ${lokal} (${(inh.length / 1024 * 100).toFixed(1)} KiloBytes/sec) (average ${(inh.length / 1024 * 100).toFixed(1)} KiloBytes/sec)`.replace(/\//g, (x) => x));
      } else if (cmd === 'put') {
        const lokal = K.pfad(w, args[0] ?? ''); const inh = text(w, lokal); const fern = args[1] ?? (args[0] ?? '').split('/').pop() ?? '';
        if (inh === null) { out.push(`${args[0]} does not exist`); code = 1; continue; }
        const p = ort(fern); const dir = p.slice(0, p.lastIndexOf('/'));
        if (!t.schreiben || !o.darf(dir, t.unix, t.gruppen, 2) || (o.lesen(p) !== null && !o.darf(p, t.unix, t.gruppen, 2))) { out.push(`NT_STATUS_ACCESS_DENIED opening remote file \\${fern.replace(/\//g, '\\')}`); code = 1; continue; }
        const grp = o.ip === WERKSTATT && w.fs[dir] === null && (meta(w, dir).mode & 0o2000) ? meta(w, dir).group : t.gruppe;
        o.schreiben(p, inh, t.unix.startsWith('LAB\\') ? t.unix : t.unix, grp, smbModus(m, t.s, false));
        out.push(`putting file ${args[0]} as \\${fern.replace(/\//g, '\\')} (${(inh.length / 1024).toFixed(1)} kb/s) (average ${(inh.length / 1024).toFixed(1)} kb/s)`);
      } else if (cmd === 'mkdir' || cmd === 'md') {
        const p = ort(args[0] ?? ''); const dir = p.slice(0, p.lastIndexOf('/'));
        if (!t.schreiben || !o.darf(dir, t.unix, t.gruppen, 2)) { out.push(`NT_STATUS_ACCESS_DENIED making remote directory \\${(args[0] ?? '').replace(/\//g, '\\')}`); code = 1; continue; }
        const grp = o.ip === WERKSTATT && (meta(w, dir).mode & 0o2000) ? meta(w, dir).group : t.gruppe;
        o.mkdir(p, t.unix, grp, smbModus(m, t.s, true) | (o.ip === WERKSTATT && (meta(w, dir).mode & 0o2000) ? 0o2000 : 0));
      } else if (cmd === 'rm' || cmd === 'del') {
        const p = ort(args[0] ?? ''); const dir = p.slice(0, p.lastIndexOf('/'));
        if (o.lesen(p) === null) { out.push(`NT_STATUS_NO_SUCH_FILE listing \\${(args[0] ?? '').replace(/\//g, '\\')}`); code = 1; continue; }
        if (!t.schreiben || !o.darf(dir, t.unix, t.gruppen, 2)) { out.push(`NT_STATUS_ACCESS_DENIED deleting remote file \\${(args[0] ?? '').replace(/\//g, '\\')}`); code = 1; continue; }
        if (o.ip === WERKSTATT) { delete w.fs[p]; } else delete s.srv1[p];
      } else if (cmd === 'pwd') out.push(`Current directory is \\\\${u.host}\\${t.s.name}\\${cwd.replace(/\//g, '\\')}${cwd ? '\\' : ''}`);
      else if (cmd === 'exit' || cmd === 'quit' || cmd === 'q') break;
      else if (cmd === 'help' || cmd === '?') out.push('?              allinfo        altname        archive        backup\nblocksize      cancel         case_sensitive cd             chmod\nchown          close          del            deltree        dir\ndu             echo           exit           get            getfacl\nhardlink       help           history        iosize         lcd\nlink           lock           lowercase      ls             l\nmask           md             mget           mkdir          mkfifo\nmore           mput           newer          notify         open\nposix          posix_encrypt  posix_open     posix_mkdir    posix_rmdir\nposix_unlink   posix_whoami   print          prompt         put\npwd            q              queue          quit           readlink\nrd             recurse        reget          rename         reput\nrm             rmdir          showacls       setea          setmode\nscopy          stat           symlink        tar            tarmode\ntimeout        translate      unlock         volume         vuid\nwdel           logon          listconnect    showconnect    tcon\ntdis           tid            utimes         logoff         ..\n!');
      else if (cmd === 'lcd') { /* lokales Verzeichnis, im Simulator ohne Wirkung */ }
      else { out.push(`${cmd}: command not found`); code = 1; }
    }
    zustand.cwd = cwd;
    return { out: out.join('\n'), code };
  };
  if (!b.gast && b.user && b.pw === null) { K.dialog(w, `Password for [${b.user.includes('\\') ? b.user : `${(o.konf?.global.workgroup ?? 'WORKGROUP').toUpperCase()}\\${b.user}`}]:`, (pw) => { const r = tun(pw); return [r.out, r.err].filter(Boolean).join('\n'); }); return ok(); }
  return tun(b.pw);
}
void STATUS_TEXT;

function smbstatus(w: Welt, a: string[], root: boolean): Ergebnis {
  const s = st(w); if (!root) return fehler('smbstatus only works as root!', 1);
  if (!s.samba.smbd.laeuft) return ok(`\nSamba version ${SMBV(w)}\nPID     Username     Group        Machine                                   Protocol Version  Encryption           Signing              \n----------------------------------------------------------------------------------------------------------------------------------------\n\nService      pid     Machine       Connected at                     Encryption   Signing     \n---------------------------------------------------------------------------------------------\n\nNo locked files\n`);
  const v = s.samba.verbindungen; const zeit = (ms: number) => new Date(ms).toUTCString().replace(/^(\w+), (\d+) (\w+) (\d+) ([\d:]+) GMT$/, (_x, wt, tg, mo, j, z) => `${wt} ${mo} ${tg.padStart(2, ' ')} ${z} ${j} CET`);
  const teilP = `\nSamba version ${SMBV(w)}\nPID     Username     Group        Machine                                   Protocol Version  Encryption           Signing              \n----------------------------------------------------------------------------------------------------------------------------------------\n${v.map((x) => `${String(x.pid).padEnd(8)}${x.user.padEnd(13)}${x.gruppe.padEnd(13)}${`${x.ip} (ipv4:${x.ip}:${50000 + x.pid % 9000})`.padEnd(42)}SMB3_11           -                    partial(AES-128-GMAC)`).join('\n')}\n`;
  const teilS = `\nService      pid     Machine       Connected at                     Encryption   Signing     \n---------------------------------------------------------------------------------------------\n${v.map((x) => `${x.freigabe.padEnd(13)}${String(x.pid).padEnd(8)}${x.ip.padEnd(14)}${zeit(x.seit).padEnd(33)}-            -           `).join('\n')}\n`;
  if (a.includes('-b') || a.includes('--brief') || a.includes('-p') || a.includes('--processes')) return ok(teilP);
  if (a.includes('-S') || a.includes('--shares')) return ok(teilS);
  if (a.includes('-L') || a.includes('--locks')) return ok('No locked files\n');
  return ok(`${teilP}${teilS}\nNo locked files\n`);
}
function smbcontrol(w: Welt, a: string[], root: boolean): Ergebnis {
  const s = st(w); const [ziel, msg] = a.filter((x) => !x.startsWith('-'));
  if (!ziel || !msg) return fehler('Usage: smbcontrol [OPTION...] <destination> <message-type> <parameters>\n\n<destination> is one of "nmbd", "smbd", "winbindd" or a process ID\n<message-type> is one of:\n\tdebug\t\tSet debuglevel\n\tping\t\tElicit a response\n\tclose-share\tForcibly disconnect a share\n\tkill-client-ip\tForcibly disconnect a client with a specific IP address\n\treload-config\tForce smbd or winbindd to reload config file\n\tshutdown\tShut down daemon\n\tpool-usage\tDisplay talloc memory usage');
  if (!root) return fehler('Can\'t create messaging context: (Im Simulator: smbcontrol braucht root.)'.replace(/.*/, 'smbcontrol: Can\'t open /run/samba/msg.lock: Permission denied'), 1);
  const d = ziel === 'smbd' ? s.samba.smbd : ziel === 'nmbd' ? s.samba.nmbd : ziel === 'winbindd' ? s.samba.winbind : ziel === 'all' ? s.samba.smbd : null;
  if (!d) return fehler(`Can't find pid for destination '${ziel}'`);
  if (!d.laeuft) return fehler(`Can't find pid for destination '${ziel}'`);
  if (msg === 'reload-config') {
    const r = smbLesen(text(w, '/etc/samba/smb.conf'));
    if ('modell' in r) s.samba.geladen = text(w, '/etc/samba/smb.conf');
    else journal(w, s.samba.smbd, 'smbd', 'Error loading services.');
    return ok();
  }
  if (msg === 'ping') return ok(`PONG from pid ${d.pid}`);
  if (msg === 'close-share') { const sh = a.filter((x) => !x.startsWith('-'))[2]; s.samba.verbindungen = s.samba.verbindungen.filter((x) => x.freigabe !== sh && sh !== '*'); return ok(); }
  if (msg === 'kill-client-ip') { const ip = a.filter((x) => !x.startsWith('-'))[2]; s.samba.verbindungen = s.samba.verbindungen.filter((x) => x.ip !== ip); return ok(); }
  if (msg === 'shutdown') { if (ziel === 'smbd' || ziel === 'all') sambaAnhalten(w); if (ziel === 'nmbd' || ziel === 'all') nmbAnhalten(w); return ok(); }
  if (msg === 'debug') return ok();
  return fehler(`smbcontrol: unknown command '${msg}'`);
}
function nmblookup(w: Welt, a: string[]): Ergebnis {
  const rest = a.filter((x) => !x.startsWith('-')); const n = rest[0];
  if (!n) return fehler('Usage: nmblookup [-?BUMRSTrAdV] [-?|--help] [--usage] [-B|--broadcast=BROADCAST-ADDRESS]\n        [-U|--unicast=UNICAST-ADDRESS] [-M|--master-browser] [--recursion]\n        [-S|--status] [-T|--translate] [-r|--root-port] [-A|--lookup-by-ip]\n        [-d|--debuglevel=DEBUGLEVEL] [-V|--version] NetBIOS-name');
  const s = st(w); const eigen = s.samba.nmbd.laeuft;
  const namen: [string, string, boolean][] = [['SRV1', SRV1, false], ['DC1', DC1, false], ['LAB', SRV1, true]];
  if (eigen) { const o = ortWerkstatt(w); namen.push([o.netbios, WERKSTATT, false]); if ((o.konf?.global.workgroup ?? '').toUpperCase() === 'LAB') namen.push(['LAB', WERKSTATT, true]); }
  if (a.includes('-A')) {
    const ip = n; const o = ip === WERKSTATT || ip.startsWith('127.') ? (eigen ? ortWerkstatt(w) : null) : ip === SRV1 ? ortSrv1(w) : null;
    if (!o) return ok(`Looking up status of ${ip}\nNo reply from ${ip}\n`);
    const nb = o.netbios; const wg = (o.konf?.global.workgroup ?? 'WORKGROUP').toUpperCase();
    return ok(`Looking up status of ${ip}\n\t${nb.padEnd(16)}<00> -         B <ACTIVE> \n\t${nb.padEnd(16)}<03> -         B <ACTIVE> \n\t${nb.padEnd(16)}<20> -         B <ACTIVE> \n\t${wg.padEnd(16)}<00> - <GROUP> B <ACTIVE> \n\t${wg.padEnd(16)}<1e> - <GROUP> B <ACTIVE> \n\n\tMAC Address = 00-00-00-00-00-00\n`);
  }
  const treffer = namen.filter(([x]) => x === n.toUpperCase());
  if (!treffer.length) return fehler(`name_query failed to find name ${n}`, 1);
  return ok(treffer.map(([x, ip]) => `${ip} ${x}<00>`).join('\n'));
}

// ---------- Active Directory ----------
function adFehler(w: Welt): string | null {
  const r = smbLesen(text(w, '/etc/samba/smb.conf')); if (!('modell' in r)) return 'Error loading services.';
  const m = r.modell;
  if (m.global.security !== 'ADS') return 'Failed to join domain: (Im Simulator: In [global] fehlt security = ads.)'.replace(/^.*$/, 'Failed to join domain: Invalid configuration ("security" set to \'' + (m.global.security?.toLowerCase() ?? 'user') + '\', should be \'ads\') and configuration modification was not requested');
  if (m.global.realm !== 'LAB.EXAMPLE.ORG') return m.global.realm ? `Failed to join domain: failed to lookup DC info for domain '${m.global.realm}' over rpc: The object name is not found.` : 'Failed to join domain: Invalid configuration ("realm" not set) and configuration modification was not requested';
  if ((m.global.workgroup ?? '').toUpperCase() !== 'LAB') return `Failed to join domain: The workgroup in ${'smb.conf'} does not match the short\ndomain name obtained from the server.\nUsing the name [LAB] from the server.\nYou should set "workgroup = LAB" in smb.conf.`;
  if (!aufloesen(w, 'dc1.lab.example.org').ip) return "Failed to join domain: failed to find DC for domain LAB - Undetermined error";
  return null;
}
function netBefehl(w: Welt, a: string[], root: boolean): Ergebnis {
  const s = st(w); const ui = a.indexOf('-U'); const uarg = ui >= 0 ? a[ui + 1] : null;
  const [art, cmd] = a.filter((x, j) => !x.startsWith('-') && !(ui >= 0 && j === ui + 1) && !['-S', '-W'].includes(a[j - 1] ?? ''));
  if (art === 'ads') {
    if (cmd === 'join') {
      if (!root) return fehler('Failed to join domain: Access is denied\n(Im Simulator: net ads join braucht root, weil es /etc/krb5.keytab und secrets.tdb schreibt.)'.split('\n')[0]);
      const e = adFehler(w); if (e) return fehler(e, 255);
      const [u, pw0] = (uarg ?? 'administrator').split('%');
      const tun = (pw: string): string => {
        const d = s.dc.benutzer[u.replace(/^LAB[\\/]/i, '').toLowerCase()];
        if (!d || d.pw !== pw || !d.gruppen.includes('domain admins')) return 'Failed to join domain: failed to connect to AD: Invalid credentials';
        s.samba.beigetreten = true; datei(w, '/var/lib/samba/private/secrets.tdb', '\u0007TDB:secrets', 0o600);
        return `Using short domain name -- LAB\nJoined '${w.host.toUpperCase()}' to dns domain 'lab.example.org'`;
      };
      if (pw0 !== undefined) { const r = tun(pw0); return r.startsWith('Failed') ? fehler(r, 255) : ok(r); }
      K.dialog(w, `Password for [LAB\\${u}]:`, tun); return ok();
    }
    if (cmd === 'testjoin') return s.samba.beigetreten ? ok('Join is OK') : fehler('Join to domain is not valid: The name provided is not a properly formed account name.'.replace(/: .*/, ': NT_STATUS_ACCESS_DENIED'), 255);
    if (cmd === 'leave') { if (!s.samba.beigetreten) return fehler('Failed to leave domain: (Im Simulator: werkstatt ist kein Mitglied.)', 255); s.samba.beigetreten = false; return ok(`Deleted account for '${w.host.toUpperCase()}' in realm 'LAB.EXAMPLE.ORG'`); }
    if (cmd === 'info') return s.samba.beigetreten || aufloesen(w, 'dc1.lab.example.org').ip ? ok('LDAP server: 192.168.1.5\nLDAP server name: dc1.lab.example.org\nRealm: LAB.EXAMPLE.ORG\nBind Path: dc=LAB,dc=EXAMPLE,dc=ORG\nLDAP port: 389\nServer time: Thu, 03 Dec 2026 10:14:51 CET\nKDC server: 192.168.1.5\nServer time offset: 0\nLast machine account password change: Thu, 01 Jan 1970 01:00:00 CET') : fehler("Didn't find the ldap server!", 255);
  }
  if (art === 'rpc' && cmd === 'share') {
    const si = a.indexOf('-S'); const host = si >= 0 ? a[si + 1] : 'localhost'; const o = server(w, host);
    if (typeof o === 'string' || !o.laeuft) return fehler(`Could not connect to server ${host}\nConnection failed: NT_STATUS_CONNECTION_REFUSED`, 255);
    const [u, pw] = (uarg ?? 'lena%').split('%'); const se = anmelden(w, o, { user: u, pw: pw ?? '', von: WERKSTATT });
    if (!se.ok) return fehler(`Could not connect to server ${host}\nThe username or password was not correct.\nConnection failed: ${se.status}`, 255);
    return ok(o.konf!.sek.filter((x) => x.p.printable !== 'Yes').map((x) => x.name).concat('IPC$').join('\n'));
  }
  if (art === 'getlocalsid') return ok(`SID for domain ${w.host.toUpperCase()} is: S-1-5-21-3171584530-1482137281-4071736193`);
  if (art === 'usershare' && cmd === 'info' || art === 'usershare') return fehler('net usershare: usershares are currently disabled\n(Im Simulator: net usershare ist nicht nachgebaut.)', 255);
  return fehler('Usage:\nnet rpc             Run functions using RPC transport\nnet rap             Run functions using RAP transport\nnet ads             Run functions using ADS transport\nnet file            Functions on remote opened files\nnet share           Functions on shares\nnet session         Manage sessions\nnet server          List servers in workgroup\nnet domain          List domains/workgroups on network\nnet printq          Modify printer queue\nnet user            Manage users\nnet group           Manage groups\nnet groupmap        Manage group mappings\nnet sam             Functions on the SAM database\nnet getlocalsid     Get the SID for the local domain\nnet status          Show server status\nnet usershare       Manage user-modifiable shares\nnet help            Print usage information', 255);
}
function wbinfo(w: Welt, a: string[]): Ergebnis {
  const s = st(w);
  if (!s.samba.winbind.laeuft) return fehler('failed to call wbcPingDc: WBC_ERR_WINBIND_NOT_AVAILABLE\ncould not obtain winbind interface details: WBC_ERR_WINBIND_NOT_AVAILABLE'.replace('wbcPingDc', a.includes('-u') ? 'wbcListUsers' : a.includes('-g') ? 'wbcListGroups' : 'wbcPingDc'), 1);
  const sep = '\\';
  if (a.includes('-u')) return ok(Object.keys(s.dc.benutzer).sort().map((u) => `LAB${sep}${u}`).join('\n'));
  if (a.includes('-g')) return ok(Object.keys(s.dc.gruppen).sort().map((g) => `LAB${sep}${g}`).join('\n'));
  if (a.includes('-t')) return ok('checking the trust secret for domain LAB via RPC calls succeeded');
  if (a.includes('-p')) return ok('Ping to winbindd succeeded');
  if (a.includes('-i')) { const n = a[a.indexOf('-i') + 1] ?? ''; const z = adPasswd(w, n); return z ? ok(z) : fehler(`failed to call wbcGetpwnam: WBC_ERR_DOMAIN_NOT_FOUND\nCould not get info for user ${n}`); }
  if (a.includes('--own-domain')) return ok('LAB');
  if (a.includes('-m')) return ok(`BUILTIN\n${w.host.toUpperCase()}\nLAB`);
  return fehler('Usage: wbinfo [OPTION...]\n  -u, --domain-users         Lists all domain users\n  -g, --domain-groups        Lists all domain groups\n  -t, --check-secret         Check shared secret\n  -p, --ping                 Ping winbindd to see if it is alive\n  -i, --user-info=USER       Get user info\n  -m, --trusted-domains      List trusted domains\n      --own-domain           Show own domain');
}
function idmapBasis(w: Welt): number | null {
  const r = smbLesen(text(w, '/etc/samba/smb.conf')); if (!('modell' in r)) return null;
  const g = r.modell.global; const back = g['idmap config LAB : backend'] ?? g['idmap config lab : backend']; const range = g['idmap config LAB : range'] ?? g['idmap config lab : range'];
  if (back !== 'rid' || !range) return null; const n = Number(range.split('-')[0]); return Number.isFinite(n) ? n : null;
}
function adPasswd(w: Welt, n: string): string | null {
  const s = st(w); if (!s.samba.winbind.laeuft) return null;
  const mm = n.match(/^LAB[\\+/](.+)$/i); if (!mm) return null; const u = mm[1].toLowerCase(); const d = s.dc.benutzer[u]; if (!d) return null;
  const basis = idmapBasis(w); if (basis === null) return null;
  const r = smbLesen(text(w, '/etc/samba/smb.conf')) as { modell: SmbModell }; const g = r.modell.global;
  const home = (g['template homedir'] ?? '/home/%D/%U').replace(/%D/g, 'LAB').replace(/%U/g, u); const shell = g['template shell'] ?? '/bin/false';
  return `LAB\\${u}:*:${basis + d.rid}:${basis + 513}:${d.name}:${home}:${shell}`;
}
function sambaTool(w: Welt, a: string[]): Ergebnis {
  const s = st(w); const rest = a.filter((x, i) => !x.startsWith('-') && !['-H', '-U', '--URL', '--username'].includes(a[i - 1] ?? ''));
  const hi = a.indexOf('-H'); const ui = a.indexOf('-U');
  if (!rest.length) return fehler('Usage: samba-tool <subcommand>\n\nMain samba administration tool.\n\nAvailable subcommands:\n  computer       - Computer management.\n  dbcheck        - Check local AD database for errors.\n  dns            - Domain Name Service (DNS) management.\n  domain         - Domain management.\n  group          - Group management.\n  user           - User management.\n  (gekürzt)\nFor more help on a specific subcommand, please type: samba-tool <subcommand> (-h|--help)');
  if (hi < 0 || !/dc1/.test(a[hi + 1] ?? '')) {
    if (rest[0] === 'domain' && rest[1] === 'provision') return fehler('(Im Simulator: werkstatt wird hier kein Domänencontroller. samba-tool domain provision richtet einen neuen DC ein und überschreibt die Samba-Datenbanken. Für die Verwaltung von dc1: samba-tool … -H ldap://dc1.lab.example.org -U administrator)', 255);
    return fehler('ERROR(ldb): uncaught exception - Unable to open tdb \'/var/lib/samba/private/sam.ldb\': No such file or directory\n(Im Simulator: werkstatt ist kein Domänencontroller. Sprich dc1 mit -H ldap://dc1.lab.example.org -U administrator an.)', 255);
  }
  const [u, pw] = (ui >= 0 ? a[ui + 1] : 'administrator').split('%');
  const tun = (p: string): Ergebnis => {
    const d = s.dc.benutzer[u.replace(/^LAB[\\/]/i, '').toLowerCase()];
    if (!d || d.pw !== p) return fehler('ERROR(ldb): uncaught exception - LDAP error 49 LDAP_INVALID_CREDENTIALS -  <8009030C: LdapErr: DSID-0C0904DC, comment: AcceptSecurityContext error, data 52e, v1db1> <>', 255);
    const [obj, cmd, ...x] = rest;
    if (obj === 'user' && cmd === 'list') return ok(Object.keys(s.dc.benutzer).map((b) => (b === 'administrator' ? 'Administrator' : b)).concat('Guest', 'krbtgt').sort().join('\n'));
    if (obj === 'user' && (cmd === 'create' || cmd === 'add')) { if (!x[0]) return fehler('Usage: samba-tool user create <username> [<password>] [options]', 255); if (s.dc.benutzer[x[0].toLowerCase()]) return fehler(`ERROR(ldb): Failed to add user '${x[0]}':  - LDAP error 68 LDAP_ENTRY_ALREADY_EXISTS`, 255); if (!x[1] || x[1].length < 7) return fehler(`ERROR(ldb): Failed to add user '${x[0]}':  - 0000052D: Constraint violation - check_password_restrictions: the password is too short. It should be equal or longer than 7 characters!`, 255); s.dc.benutzer[x[0].toLowerCase()] = { pw: x[1], rid: 1100 + Object.keys(s.dc.benutzer).length + 10, name: x[0], gruppen: ['domain users'] }; return ok(`User '${x[0]}' added successfully`); }
    if (obj === 'user' && cmd === 'setpassword') { const np = a.find((y) => y.startsWith('--newpassword='))?.slice(14); const e = s.dc.benutzer[(x[0] ?? '').toLowerCase()]; if (!e) return fehler(`ERROR: Failed to set password for user '${x[0]}': Unable to find user "${x[0]}"`, 255); if (!np) return fehler('(Im Simulator: Gib das neue Passwort mit --newpassword=… an.)', 255); e.pw = np; return ok(`Changed password OK`); }
    if (obj === 'user' && cmd === 'delete') { if (!s.dc.benutzer[(x[0] ?? '').toLowerCase()]) return fehler(`ERROR: Unable to find user ${x[0]}`, 255); delete s.dc.benutzer[x[0].toLowerCase()]; return ok(`Deleted user ${x[0]}`); }
    if (obj === 'group' && cmd === 'list') return ok(Object.keys(s.dc.gruppen).map((g) => g.replace(/\b\w/g, (c) => c.toUpperCase())).sort().join('\n'));
    if (obj === 'group' && cmd === 'addmembers') { const g = (x[0] ?? '').toLowerCase(); if (!(g in s.dc.gruppen)) return fehler(`ERROR: Failed to add members ['${x[1]}'] to group "${x[0]}" - Unable to find group "${x[0]}"`, 255); for (const m of (x[1] ?? '').split(',')) { const e = s.dc.benutzer[m.toLowerCase()]; if (!e) return fehler(`ERROR: Failed to add members ['${m}'] to group "${x[0]}" - Unable to find "${m}". Operation cancelled.`, 255); if (!e.gruppen.includes(g)) e.gruppen.push(g); } return ok(`Added members to group ${x[0]}`); }
    if (obj === 'group' && cmd === 'listmembers') { const g = (x[0] ?? '').toLowerCase(); return ok(Object.entries(s.dc.benutzer).filter(([, e]) => e.gruppen.includes(g)).map(([n]) => n).join('\n')); }
    if (obj === 'domain' && cmd === 'level' && x[0] === 'show') return ok('Domain and forest function level for domain \'DC=lab,DC=example,DC=org\'\n\nForest function level: (Windows) 2008 R2\nDomain function level: (Windows) 2008 R2\nLowest function level of a DC: (Windows) 2008 R2');
    return fehler('(Im Simulator: Bekannt sind user list/create/setpassword/delete, group list/addmembers/listmembers und domain level show.)', 255);
  };
  if (pw === undefined) { K.dialog(w, `Password for [LAB\\${u}]:`, (p) => { const r = tun(p); return [r.out, r.err].filter(Boolean).join('\n'); }); return ok(); }
  return tun(pw);
}

// ---------- NFS-Werkzeuge ----------
function exportfs(w: Welt, a: string[], root: boolean): Ergebnis {
  const s = st(w);
  if (!root) return fehler('exportfs: could not open /var/lib/nfs/.etab.lock for locking: errno 13 (Permission denied)', 1);
  const flags = new Set<string>(); const rest: string[] = []; let oi: string | null = null;
  for (let i = 0; i < a.length; i++) { const x = a[i]; if (x === '-o') { oi = a[++i] ?? ''; continue; } if (/^-[a-z]+$/i.test(x)) for (const c of x.slice(1)) flags.add(c); else rest.push(x); }
  if (flags.has('h')) return fehler('usage: exportfs [-adfhioruvs] [host:/path]');
  const liste = (verbose: boolean, sFormat: boolean) => sortiert(s.nfs.tabelle).map((e) => sFormat ? `${e.pfad}  ${clientText(e.client)}(${optVoll(e.opt)})` : `${e.pfad.length > 14 ? e.pfad + '\n\t\t' : e.pfad.padEnd(14) + '\t'}${clientText(e.client)}${verbose ? `(${optVoll(e.opt)})` : ''}`).join('\n');
  if (flags.has('s')) return ok(liste(true, true));
  if (flags.has('u')) {
    if (flags.has('a')) { s.nfs.tabelle = []; etabSchreiben(w); return ok(); }
    for (const r2 of rest) { const k = r2.indexOf(':'); const host = r2.slice(0, k); const p = r2.slice(k + 1); const vor = s.nfs.tabelle.length; s.nfs.tabelle = s.nfs.tabelle.filter((e) => !(e.pfad === p && e.client === host)); if (vor === s.nfs.tabelle.length) return fehler(`exportfs: Could not find '${r2}' to unexport.`); }
    etabSchreiben(w); return ok();
  }
  if (rest.length) {
    for (const r2 of rest) {
      const k = r2.indexOf(':'); if (k < 0) return fehler(`exportfs: Invalid export syntax: ${r2}`);
      const host = r2.slice(0, k) || '*'; const p = r2.slice(k + 1);
      if (!(p in w.fs)) return fehler(`exportfs: Failed to stat ${p}: No such file or directory`);
      const opt = (oi ?? '').split(',').filter(Boolean); const bad = opt.find((x) => !NFS_OPT.has(x) && !/^(anonuid|anongid|fsid|sec)=/.test(x)); if (bad) return fehler(`exportfs: <command-line>:1: unknown keyword "${bad}"`);
      s.nfs.tabelle = s.nfs.tabelle.filter((e) => !(e.pfad === p && e.client === host)); s.nfs.tabelle.push({ pfad: p, client: host, opt, zeile: 0 });
    }
    etabSchreiben(w); return ok(flags.has('v') ? rest.map((r2) => `exporting ${r2}`).join('\n') : '');
  }
  if (flags.has('r') || flags.has('a')) {
    const r = exportfsLesenUndSetzen(w);
    const out = flags.has('v') ? s.nfs.tabelle.map((e) => `exporting ${e.client}:${e.pfad}`).join('\n') : '';
    return { out, err: r.meldungen.join('\n').replace(/\n+$/, '') || undefined, code: r.fehler ? 1 : 0 };
  }
  if (flags.has('f')) return ok();
  return ok(liste(flags.has('v'), false));
}
function showmount(w: Welt, a: string[]): Ergebnis {
  const host = a.filter((x) => !x.startsWith('-'))[0] ?? 'localhost';
  if (a.includes('-h') || a.includes('--help')) return fehler('Usage: showmount [-adehv]\n       [--all] [--directories] [--exports]\n       [--no-headers] [--help] [--version] [host]');
  const o = server(w, host);
  if (o === 'unbekannt') return fehler(`clnt_create: RPC: Unknown host`);
  if (o === 'aus') return fehler('clnt_create: RPC: Port mapper failure - Unable to receive: errno 113 (No route to host)');
  if (o.ip === WERKSTATT && !st(w).nfs.rpcbind.laeuft) return fehler('clnt_create: RPC: Port mapper failure - Unable to receive: errno 111 (Connection refused)');
  if (!o.nfsLaeuft) return fehler('clnt_create: RPC: Program not registered');
  if (a.includes('-a') || a.includes('--all') || a.includes('-d') || a.includes('--directories')) {
    const rm = o.ip === WERKSTATT ? st(w).nfs.rmtab : [`${WERKSTATT}:/export/home`];
    const d = a.includes('-d') || a.includes('--directories');
    const kopf = a.includes('--no-headers') ? [] : [`${d ? 'Directories' : 'All mount points'} on ${host}:`];
    return ok([...kopf, ...(d ? [...new Set(rm.map((x) => x.split(':')[1]))] : rm)].join('\n'));
  }
  const tab = o.exporte() ?? [];
  const pfade = [...new Set(tab.map((e) => e.pfad))];
  const breite = Math.max(...pfade.map((p) => p.length), 0) + 1;
  const kopf = a.includes('--no-headers') ? [] : [`Export list for ${host}:`];
  return ok([...kopf, ...pfade.map((p) => `${p.padEnd(breite)}${tab.filter((e) => e.pfad === p).map((e) => (e.client === '*' ? '(everyone)' : e.client)).join(',')}`)].join('\n'));
}
function rpcinfo(w: Welt, a: string[]): Ergebnis {
  const host = a.filter((x) => !x.startsWith('-'))[0];
  const o = host ? server(w, host) : ortWerkstatt(w);
  if (o === 'unbekannt') return fehler(`rpcinfo: can't contact rpcbind: RPC: Unknown host`);
  if (o === 'aus') return fehler(`rpcinfo: can't contact rpcbind: : RPC: Remote system error - No route to host`);
  if (o.ip === WERKSTATT && !st(w).nfs.rpcbind.laeuft) return fehler(`rpcinfo: can't contact portmapper: RPC: Remote system error - No such file or directory`);
  const z: [number, number, string, number, string][] = [];
  for (const v of [4, 3, 2]) z.push([100000, v, 'tcp', 111, 'portmapper']); for (const v of [4, 3, 2]) z.push([100000, v, 'udp', 111, 'portmapper']);
  if (o.nfsLaeuft) {
    z.push([100024, 1, 'udp', 46079, 'status'], [100024, 1, 'tcp', 40327, 'status']);
    for (const v of [1, 2, 3]) z.push([100005, v, 'udp', 20048, 'mountd'], [100005, v, 'tcp', 20048, 'mountd']);
    z.push([100003, 3, 'tcp', 2049, 'nfs'], [100003, 4, 'tcp', 2049, 'nfs'], [100227, 3, 'tcp', 2049, 'nfs_acl']);
    for (const v of [1, 3, 4]) z.push([100021, v, 'udp', 45511, 'nlockmgr']); for (const v of [1, 3, 4]) z.push([100021, v, 'tcp', 36785, 'nlockmgr']);
  }
  if (a.includes('-s')) { const prog = [...new Set(z.map((x) => x[0]))]; return ok(['   program version(s) netid(s)                         service     owner', ...prog.map((p) => { const l = z.filter((x) => x[0] === p); return `    ${String(p).padEnd(7)} ${[...new Set(l.map((x) => x[1]))].join(',').padEnd(11)}${[...new Set(l.map((x) => x[2]))].join(',').padEnd(34)}${l[0][4].padEnd(12)}${p === 100000 ? 'superuser' : 'unknown'}`; })].join('\n')); }
  return ok(['   program vers proto   port  service', ...z.map(([p, v, pr, po, n]) => `${String(p).padStart(10)}${String(v).padStart(5)}${pr.padStart(6)}${String(po).padStart(7)}  ${n}`)].join('\n'));
}
function nfsstat(w: Welt, a: string[]): Ergebnis {
  const s = st(w);
  if (a.includes('-m') || a.includes('--mounts')) {
    const ms = (w.platten?.mounts ?? []).filter((m) => m.art.startsWith('nfs'));
    return ok(ms.map((m) => `${m.ziel} from ${m.quelle}\n Flags:\t${m.optionen}\n`).join('\n'));
  }
  const server2 = a.includes('-s') || a.includes('--server') || !a.includes('-c') && !a.includes('--client');
  const client2 = a.includes('-c') || a.includes('--client') || !server2;
  const out: string[] = [];
  if (server2 && !a.includes('-c')) {
    if (!s.nfs.server.laeuft && !s.nfs.aufrufe) { if (a.includes('-s')) return ok(''); }
    else { const n = 120 + s.nfs.aufrufe * 7; out.push('Server rpc stats:', 'calls      badcalls   badfmt     badauth    badclnt', `${String(n).padEnd(11)}0          0          0          0       `, '', 'Server nfs v4:', 'null             compound         ', `${'2'.padEnd(9)}1% ${String(n - 2).padEnd(9)}98% `, '', 'Server nfs v4 operations:', 'op0-unused       op1-unused       op2-future       access           close            ', `0         0% 0         0% 0         0% ${String(Math.round(n * 0.12)).padEnd(9)}9% ${String(Math.round(n * 0.03)).padEnd(9)}2% `, 'getattr          lookup           open             read             write            ', `${String(Math.round(n * 0.4)).padEnd(9)}33% ${String(Math.round(n * 0.1)).padEnd(9)}8% ${String(Math.round(n * 0.03)).padEnd(9)}2% ${String(Math.round(n * 0.2)).padEnd(9)}16% ${String(Math.round(n * 0.05)).padEnd(9)}4% `, ''); }
  }
  if (client2 && (a.includes('-c') || a.includes('--client') || !a.includes('-s'))) {
    const ms = (w.platten?.mounts ?? []).filter((m) => m.art.startsWith('nfs'));
    if (ms.length || s.client.aufrufe) { const n = 40 + s.client.aufrufe * 9; out.push('Client rpc stats:', 'calls      retrans    authrefrsh', `${String(n).padEnd(11)}0          ${n}       `, '', 'Client nfs v4:', 'null             read             write            commit           open             ', `1         2% ${String(Math.round(n * 0.3)).padEnd(9)}30% ${String(Math.round(n * 0.05)).padEnd(9)}5% 0         0% ${String(Math.round(n * 0.04)).padEnd(9)}4% `, ''); }
  }
  return ok(out.join('\n'));
}

// ---------- Einhängen auf dem Client ----------
interface Netzmount { quelle: string; ziel: string; art: string; opt: string }
function mountOptionen(o: string): Record<string, string | true> { const r: Record<string, string | true> = {}; for (const x of o.split(',').filter(Boolean)) { const k = x.indexOf('='); if (k < 0) r[x] = true; else r[x.slice(0, k)] = x.slice(k + 1); } return r; }
// /proc/mounts nachführen, wenn shell-fs.ts (Welt-Option dsys) das nicht schon tut
function procMounts(w: Welt) {
  if ((w as unknown as { dsys?: unknown }).dsys || !w.platten) return;
  const z = ['sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0', 'proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0', 'udev /dev devtmpfs rw,nosuid,relatime,size=8124092k,nr_inodes=2031023,mode=755,inode64 0 0', 'tmpfs /run tmpfs rw,nosuid,nodev,noexec,relatime,size=1630344k,mode=755,inode64 0 0'];
  for (const m of w.platten.mounts) z.push(`${m.quelle} ${m.ziel} ${m.art} ${m.optionen} 0 0`);
  if (!('/proc/self' in w.fs)) ordner(w, '/proc/self');
  if (!('/etc/mtab' in w.fs)) { datei(w, '/etc/mtab', '-> ../proc/self/mounts', 0o777); }
  w.fs['/proc/mounts'] = z.join('\n') + '\n'; w.fs['/proc/self/mounts'] = w.fs['/proc/mounts'];
  for (const p of ['/proc/mounts', '/proc/self/mounts']) meta(w, p).mode = 0o444;
}
function netzEinhaengen(w: Welt, m: Netzmount, root: boolean): { fehler: string } | { ok: true } | { dialog: string } {
  const e = netzEinhaengen2(w, m, root); procMounts(w); return e;
}
function netzEinhaengen2(w: Welt, m: Netzmount, root: boolean): { fehler: string } | { ok: true } | { dialog: string } {
  const s = st(w); const ziel = K.pfad(w, m.ziel);
  if (!root) return { fehler: `mount: ${ziel}: »mount« darf nur der Administrator verwenden.` };
  const pl = w.platten!; if (pl.mounts.some((x) => x.ziel === ziel)) return { fehler: `mount: ${ziel}: ${m.quelle} ist bereits eingehängt.`.replace(/: .* ist bereits/, `: ${m.quelle} ist bereits`) };
  const cifs = m.art === 'cifs' || m.art === 'smb3';
  if (cifs && !hat(w, '/usr/sbin/mount.cifs') && !hat(w, '/sbin/mount.cifs')) return { fehler: `mount: ${ziel}: Ungültige Option; für einige Dateisysteme (z.B. nfs, cifs) werden Sie\n       eventuell ein /sbin/mount.<Typ>-Hilfsprogramm benötigen.` };
  if (!cifs && !hat(w, '/usr/sbin/mount.nfs') && !hat(w, '/sbin/mount.nfs')) return { fehler: `mount: ${ziel}: Ungültige Option; für einige Dateisysteme (z.B. nfs, cifs) werden Sie\n       eventuell ein /sbin/mount.<Typ>-Hilfsprogramm benötigen.` };
  if (w.fs[ziel] !== null) return { fehler: cifs ? `mount error: could not resolve address for ${ziel}: Unknown error`.replace(/.*/, `Couldn't chdir to ${ziel}: No such file or directory`) : `mount.nfs: mount point ${ziel} does not exist` };
  const opt = mountOptionen(m.opt);
  if (cifs) {
    const u = unc(m.quelle); if (!u || !u.share) return { fehler: 'mount.cifs: bad UNC (' + m.quelle + ')' };
    const o = server(w, u.host);
    if (o === 'unbekannt') return { fehler: `mount error: could not resolve address for ${u.host}: Unknown error` };
    if (o === 'aus' || !o.laeuft) return { fehler: 'mount error(111): could not connect to ' + (o === 'aus' ? u.host : o.ip) + 'Unable to find suitable address.'.replace(/^/, '').replace('Unable', '\nUnable') };
    let user = typeof opt.username === 'string' ? opt.username : typeof opt.user === 'string' ? opt.user : null; let pw = typeof opt.password === 'string' ? opt.password : typeof opt.pass === 'string' ? opt.pass : null;
    if (typeof opt.credentials === 'string') {
      const cp = K.pfad(w, opt.credentials); const t = text(w, cp);
      if (t === null) return { fehler: `Error opening credential file ${opt.credentials}` };
      user = t.match(/^\s*user(?:name)?\s*=\s*(.+)$/m)?.[1].trim() ?? user; pw = t.match(/^\s*pass(?:word)?\s*=\s*(.+)$/m)?.[1].trim() ?? pw;
      const dom = t.match(/^\s*domain\s*=\s*(.+)$/m)?.[1].trim(); if (dom && user && dom.toUpperCase() === 'LAB' && adUser(w, user)) user = `LAB\\${user}`;
    }
    if (!opt.guest && !user) user = 'root';
    if (!opt.guest && pw === null) return { dialog: `Password for ${user}@${m.quelle}: ` };
    const t = verbinden(w, o, { user: opt.guest ? null : user, pw, von: o.ip === WERKSTATT ? '127.0.0.1' : WERKSTATT }, u.share);
    if (!t.ok) return { fehler: `mount error(${t.status === 'NT_STATUS_BAD_NETWORK_NAME' ? '2): No such file or directory' : '13): Permission denied'}\nRefer to the mount.cifs(8) manual page (e.g. man mount.cifs) and kernel log messages (dmesg)` };
    const uid = opt.uid !== undefined ? (/^\d+$/.test(String(opt.uid)) ? String(opt.uid) : String(uidVon(w, String(opt.uid)))) : '0'; const gid = opt.gid !== undefined ? (/^\d+$/.test(String(opt.gid)) ? String(opt.gid) : (gruppenListe(w).find((g) => g[0] === opt.gid)?.[2] ?? '0')) : '0';
    const owner = /^\d+$/.test(uid) ? nameVonUid(w, Number(uid)) : uid; const group = /^\d+$/.test(gid) ? (gruppenListe(w).find((g) => g[2] === gid)?.[0] ?? gid) : gid;
    const fm = parseInt(typeof opt.file_mode === 'string' ? opt.file_mode : '0755', 8); const dm = parseInt(typeof opt.dir_mode === 'string' ? opt.dir_mode : '0755', 8);
    const dateien = baumLesen(o, t.s.p.path ?? '');
    const ro = !!opt.ro;
    einhaengungAnlegen(w, m.quelle.replace(/\\/g, '/'), ziel, 'cifs', `${ro ? 'ro' : 'rw'},relatime,vers=${opt.vers ?? '3.1.1'},cache=strict,username=${(user ?? 'guest').replace(/^LAB\\/, '')}${user?.startsWith('LAB\\') ? ',domain=LAB' : ''},uid=${uid},${opt.uid !== undefined ? 'forceuid' : 'noforceuid'},gid=${gid},${opt.gid !== undefined ? 'forcegid' : 'noforcegid'},addr=${o.ip},file_mode=0${fm.toString(8)},dir_mode=0${dm.toString(8)},soft,nounix,serverino,mapposix,rsize=4194304,wsize=4194304,bsize=1048576,echo_interval=60,actimeo=1,closetimeo=1`, dateien, owner, group, fm, dm, { art: 'cifs', host: o.ip, share: t.s.name, pfad: t.s.p.path ?? '', schreiben: t.schreiben && !ro, unix: t.unix, gruppe: t.gruppe, mode: smbModus(o.konf!, t.s, false) });
    s.client.aufrufe++;
    if (o.ip === WERKSTATT) s.samba.verbindungen.push({ pid: w.naechstePid++, user: t.sitzung.anzeige, gruppe: t.gruppe, ip: '127.0.0.1', freigabe: t.s.name, seit: w.uhr });
    return { ok: true };
  }
  // NFS
  const k = m.quelle.indexOf(':'); const host = m.quelle.slice(0, k); const pfad = m.quelle.slice(k + 1);
  const o = server(w, host);
  if (o === 'unbekannt') return { fehler: `mount.nfs: Failed to resolve server ${host}: Name or service not known` };
  if (o === 'aus') return { fehler: 'mount.nfs: No route to host' };
  const von = o.ip === WERKSTATT ? '127.0.0.1' : WERKSTATT;
  if (o.ip === WERKSTATT && !st(w).nfs.server.laeuft) return { fehler: 'mount.nfs: Connection refused' };
  const r = nfsRecht(w, o, von, pfad);
  if ('fehler' in r) {
    if (r.fehler === 'aus') return { fehler: 'mount.nfs: Connection refused' };
    const v4 = m.art === 'nfs4' || String(opt.vers ?? opt.nfsvers ?? '4').startsWith('4');
    const da = o.ip === WERKSTATT ? pfad in w.fs : o.istOrdner(pfad);
    return { fehler: v4 && !da ? `mount.nfs: mounting ${m.quelle} failed, reason given by server: No such file or directory` : `mount.nfs: access denied by server while mounting ${m.quelle}` };
  }
  const vers = String(opt.vers ?? opt.nfsvers ?? (m.art === 'nfs4' ? '4.2' : '4.2'));
  const roExp = !r.export.opt.includes('rw'); const ro = !!opt.ro;
  const dateien = baumLesen(o, pfad);
  const flags = `${ro ? 'ro' : 'rw'},${opt.nosuid ? 'nosuid,' : ''}${opt.nodev ? 'nodev,' : ''}${opt.noexec ? 'noexec,' : ''}relatime,vers=${vers},rsize=1048576,wsize=1048576,namlen=255,${opt.soft ? 'soft' : 'hard'},proto=tcp,timeo=${opt.timeo ?? 600},retrans=${opt.retrans ?? 2},sec=sys,clientaddr=${von === '127.0.0.1' ? '127.0.0.1' : WERKSTATT},local_lock=none,addr=${o.ip}`;
  einhaengungAnlegen(w, m.quelle, ziel, vers.startsWith('3') ? 'nfs' : 'nfs4', flags, dateien, null, null, -1, -1, { art: 'nfs', host: o.ip, share: '', pfad, schreiben: !ro && !roExp, unix: 'root', gruppe: 'root', mode: 0o644 });
  if (o.ip === WERKSTATT) { st(w).nfs.rmtab.push(`127.0.0.1:${pfad}`); datei(w, '/var/lib/nfs/rmtab', st(w).nfs.rmtab.map((x) => `${x}:0x00000001`).join('\n') + '\n'); }
  st(w).client.aufrufe++; if (o.ip === WERKSTATT) st(w).nfs.aufrufe++;
  return { ok: true };
}
interface Herkunft { art: 'cifs' | 'nfs'; host: string; share: string; pfad: string; schreiben: boolean; unix: string; gruppe: string; mode: number }
function baumLesen(o: Ort, pfad: string): Record<string, { c: string | null; owner?: string; group?: string; mode?: number }> {
  const out: Record<string, { c: string | null; owner?: string; group?: string; mode?: number }> = {};
  const gehe = (d: string, rel: string) => { for (const e of o.liste(d) ?? []) { out[`${rel}/${e.n}`] = { c: e.dir ? null : o.lesen(`${d}/${e.n}`) }; if (e.dir) gehe(`${d}/${e.n}`, `${rel}/${e.n}`); } };
  gehe(pfad, ''); return out;
}
function einhaengungAnlegen(w: Welt, quelle: string, ziel: string, art: string, optionen: string, dateien: Record<string, { c: string | null }>, owner: string | null, group: string | null, fm: number, dm: number, h: Herkunft) {
  const verdeckt = { fs: {} as Record<string, string | null>, meta: {} as Record<string, ReturnType<typeof meta>> };
  for (const k of Object.keys(w.fs).filter((k) => k.startsWith(ziel + '/'))) { verdeckt.fs[k] = w.fs[k]; verdeckt.meta[k] = { ...meta(w, k) }; delete w.fs[k]; }
  verdeckt.meta[ziel] = { ...meta(w, ziel) };
  const o = h.host === SRV1 ? ortSrv1(w) : null;
  for (const [rel, x] of Object.entries(dateien)) {
    w.fs[ziel + rel] = x.c; const m = meta(w, ziel + rel);
    if (h.art === 'cifs') { m.owner = owner ?? 'root'; m.group = group ?? 'root'; m.mode = x.c === null ? dm : fm; }
    else if (h.host === WERKSTATT) { const q = h.pfad + rel; const mq = meta(w, q); m.owner = mq.owner; m.group = mq.group; m.mode = mq.mode; }
    else { const top = rel.split('/')[1]; m.owner = h.pfad === '/export/home' && (top === 'lena' || top === 'max') ? top : 'root'; m.group = m.owner; m.mode = x.c === null ? 0o755 : 0o644; if (h.pfad === '/export/home' && rel.split('/').length === 2 && x.c === null) m.mode = 0o700; }
    m.mtime = w.uhr - 86400000; void o;
  }
  if (h.art === 'cifs') { const mz = meta(w, ziel); mz.owner = owner ?? 'root'; mz.group = group ?? 'root'; mz.mode = dm; }
  w.platten!.mounts.push({ quelle, ziel, art, optionen, extra: 'netz:' + JSON.stringify(h), seit: w.uhr, verdeckt } as never);
}
function netzAushaengen(w: Welt, ziel: string): boolean {
  const e = netzAushaengen2(w, ziel); procMounts(w); return e;
}
function netzAushaengen2(w: Welt, ziel: string): boolean {
  const pl = w.platten!; const m = pl.mounts.find((x) => (x.ziel === ziel || x.quelle === ziel) && x.extra?.startsWith('netz:'));
  if (!m) return false;
  const h: Herkunft = JSON.parse(m.extra!.slice(5));
  // Änderungen zurück zum Server, wenn beschreibbar
  if (h.schreiben) {
    const o = h.host === WERKSTATT ? ortWerkstatt(w) : h.host === SRV1 ? ortSrv1(w) : null;
    if (o && o.ip !== WERKSTATT) for (const k of Object.keys(w.fs).filter((k) => k.startsWith(m.ziel + '/'))) { const p = h.pfad + k.slice(m.ziel.length); if (w.fs[k] === null) o.mkdir(p, h.unix, h.gruppe, 0o755); else o.schreiben(p, w.fs[k] as string, h.unix, h.gruppe, h.mode); }
    if (o && o.ip === WERKSTATT) for (const k of Object.keys(w.fs).filter((k) => k.startsWith(m.ziel + '/'))) { const p = h.pfad + k.slice(m.ziel.length); const neu = !(p in w.fs); w.fs[p] = w.fs[k]; if (neu) { const mq = meta(w, p); const mk = meta(w, k); mq.owner = mk.owner; mq.group = mk.group; mq.mode = mk.mode; } }
  }
  for (const k of Object.keys(w.fs).filter((k) => k.startsWith(m.ziel + '/'))) { delete w.fs[k]; delete w.meta![k]; }
  const v = (m as unknown as { verdeckt: { fs: Record<string, string | null>; meta: Record<string, ReturnType<typeof meta>> } }).verdeckt;
  for (const [k, c] of Object.entries(v?.fs ?? {})) { w.fs[k] = c; w.meta![k] = v.meta[k]; }
  if (v?.meta[m.ziel]) w.meta![m.ziel] = v.meta[m.ziel];
  pl.mounts = pl.mounts.filter((x) => x !== m);
  if (h.art === 'nfs' && h.host === WERKSTATT) { const s = st(w); s.nfs.rmtab = s.nfs.rmtab.filter((x) => x !== `127.0.0.1:${h.pfad}`); }
  if (h.art === 'cifs' && h.host === WERKSTATT) { const s = st(w); const i = s.samba.verbindungen.findIndex((x) => x.ip === '127.0.0.1' && x.freigabe === h.share); if (i >= 0) s.samba.verbindungen.splice(i, 1); }
  return true;
}
const netzQuelle = (q: string) => /^(\/\/|\\\\)[^/\\]+[/\\]/.test(q) || /^[\w.-]+:\//.test(q);
const fstabZeilen = (w: Welt) => (text(w, '/etc/fstab') ?? '').split('\n').filter((z) => z.trim() && !z.trim().startsWith('#')).map((z) => z.trim().split(/\s+/));

// =====================================================================================================
// Befehle registrieren
// =====================================================================================================
export function freigabeBefehle(alt: Record<string, B>): Record<string, B> {
  const b: Record<string, B> = {};
  const mit = (n: string, f: B): B => (w, a, i, r) => (freigabeAktiv(w) ? f(w, a, i, r) : alt[n] ? alt[n](w, a, i, r) : nichtGefunden(n));
  const nurMit = (n: string, datei2: string, f: B): B => mit(n, (w, a, i, r) => (hat(w, datei2) ? f(w, a, i, r) : nichtGefunden(n)));
  b.testparm = nurMit('testparm', '/usr/bin/testparm', (w, a) => testparm(w, a));
  b.smbpasswd = nurMit('smbpasswd', '/usr/bin/smbpasswd', (w, a, i, r) => smbpasswdBefehl(w, a, i, r || w.root));
  b.pdbedit = nurMit('pdbedit', '/usr/bin/pdbedit', (w, a, i, r) => pdbedit(w, a, i, r || w.root));
  b.smbclient = nurMit('smbclient', '/usr/bin/smbclient', (w, a, _i, r) => smbclient(w, a, r || w.root));
  b.smbstatus = nurMit('smbstatus', '/usr/bin/smbstatus', (w, a, _i, r) => smbstatus(w, a, r || w.root));
  b.smbcontrol = nurMit('smbcontrol', '/usr/bin/smbcontrol', (w, a, _i, r) => smbcontrol(w, a, r || w.root));
  b.nmblookup = nurMit('nmblookup', '/usr/bin/nmblookup', (w, a) => nmblookup(w, a));
  b.net = nurMit('net', '/usr/bin/net', (w, a, _i, r) => netBefehl(w, a, r || w.root));
  b.wbinfo = nurMit('wbinfo', '/usr/bin/wbinfo', (w, a) => wbinfo(w, a));
  b['samba-tool'] = nurMit('samba-tool', '/usr/bin/samba-tool', (w, a) => sambaTool(w, a));
  b.smbd = nurMit('smbd', '/usr/sbin/smbd', (w, a) => (a.includes('-V') || a.includes('--version') ? ok(`Version ${SMBV(w)}`) : a.includes('-b') ? ok(`Build environment:\n   Built by:    sbuild@debian\nPaths:\n   SBINDIR: /usr/sbin\n   BINDIR: /usr/bin\n   CONFIGFILE: /etc/samba/smb.conf\n   LOGFILEBASE: /var/log/samba\n   LMHOSTSFILE: /etc/samba/lmhosts\n   LOCKDIR: /run/samba\n   STATEDIR: /var/lib/samba\n   CACHEDIR: /var/cache/samba\n   PIDDIR: /run/samba\n   PRIVATE_DIR: /var/lib/samba/private`) : fehler('(Im Simulator: smbd startest du mit systemctl start ' + smbd(w) + '.)')));
  b.exportfs = nurMit('exportfs', '/usr/sbin/exportfs', (w, a, _i, r) => exportfs(w, a, r || w.root));
  b.showmount = nurMit('showmount', '/usr/sbin/showmount', (w, a) => showmount(w, a));
  b.rpcinfo = nurMit('rpcinfo', '/usr/sbin/rpcinfo', (w, a) => rpcinfo(w, a));
  b.nfsstat = nurMit('nfsstat', '/usr/sbin/nfsstat', (w, a) => nfsstat(w, a));
  const mountNetz = (w: Welt, m: Netzmount, root: boolean): Ergebnis => {
    const r = netzEinhaengen(w, m, root);
    if ('fehler' in r) return fehler(r.fehler, 32);
    if ('dialog' in r) { K.dialog(w, r.dialog, (pw) => { const r2 = netzEinhaengen(w, { ...m, opt: [m.opt, `password=${pw}`].filter(Boolean).join(',') }, root); return 'fehler' in r2 ? r2.fehler : ''; }); return ok(); }
    return ok();
  };
  b['mount.cifs'] = mit('mount.cifs', (w, a, _i, r) => { if (!hat(w, '/usr/sbin/mount.cifs')) return nichtGefunden('mount.cifs'); const rest = a.filter((x, j) => !x.startsWith('-') && a[j - 1] !== '-o'); const oi = a.indexOf('-o'); return mountNetz(w, { quelle: rest[0] ?? '', ziel: rest[1] ?? '', art: 'cifs', opt: oi >= 0 ? a[oi + 1] ?? '' : '' }, r || w.root); });
  b['mount.nfs'] = mit('mount.nfs', (w, a, _i, r) => { if (!hat(w, '/usr/sbin/mount.nfs')) return nichtGefunden('mount.nfs'); const rest = a.filter((x, j) => !x.startsWith('-') && a[j - 1] !== '-o'); const oi = a.indexOf('-o'); return mountNetz(w, { quelle: rest[0] ?? '', ziel: rest[1] ?? '', art: 'nfs', opt: oi >= 0 ? a[oi + 1] ?? '' : '' }, r || w.root); });
  b.mount = (w, a, i, r) => {
    if (!freigabeAktiv(w)) return alt.mount(w, a, i, r);
    const root = r || w.root;
    let art: string | undefined; let opt = ''; const rest: string[] = []; let alle = false;
    for (let j = 0; j < a.length; j++) { const x = a[j]; if (x === '-t') art = a[++j]; else if (x === '-o') opt = a[++j] ?? ''; else if (x === '-a') alle = true; else if (x.startsWith('-')) continue; else rest.push(x); }
    if (!rest.length && !alle && art && /^(nfs4?|cifs)$/.test(art)) { const l = (w.platten?.mounts ?? []).filter((m) => m.art === art || (art === 'nfs' && m.art.startsWith('nfs'))); return ok(l.map((m) => `${m.quelle} on ${m.ziel} type ${m.art} (${m.optionen})`).join('\n')); }
    if (alle) {
      if (!root) return alt.mount(w, a, i, r);
      const err: string[] = []; const netz = fstabZeilen(w).filter((z) => /^(nfs4?|cifs|smb3)$/.test(z[2] ?? '') || netzQuelle(z[0] ?? ''));
      for (const z of netz) { if ((z[3] ?? '').split(',').includes('noauto')) continue; if (w.platten!.mounts.some((m) => m.ziel === z[1])) continue; const e = netzEinhaengen(w, { quelle: z[0], ziel: z[1], art: z[2] === 'smb3' ? 'cifs' : z[2], opt: (z[3] ?? '').replace(/(^|,)(defaults|_netdev|auto|nofail|x-systemd\.[^,]+)(?=,|$)/g, '') }, true); if ('fehler' in e) err.push(e.fehler); else if ('dialog' in e) err.push(`(Im Simulator: Für ${z[0]} fehlt in /etc/fstab ein Passwort oder eine credentials-Datei.)`); }
      const alteFstab = w.fs['/etc/fstab'];
      w.fs['/etc/fstab'] = (alteFstab ?? '').split('\n').filter((z) => { const t = z.trim().split(/\s+/); return !(t.length > 2 && !z.trim().startsWith('#') && (/^(nfs4?|cifs|smb3)$/.test(t[2]) || netzQuelle(t[0]))); }).join('\n');
      let x: Ergebnis; try { x = alt.mount(w, a, i, r); } finally { w.fs['/etc/fstab'] = alteFstab ?? null; }
      if (err.length) return fehler([x.err, ...err].filter(Boolean).join('\n'), 32);
      return x;
    }
    if (rest.length === 1) {
      const z = fstabZeilen(w).find((f) => f[1] === K.pfad(w, rest[0]) || f[0] === rest[0]);
      if (z && (/^(nfs4?|cifs|smb3)$/.test(z[2] ?? '') || netzQuelle(z[0]))) return mountNetz(w, { quelle: z[0], ziel: z[1], art: z[2] === 'smb3' ? 'cifs' : z[2], opt: [opt, (z[3] ?? '').replace(/(^|,)(defaults|_netdev|auto|nofail|x-systemd\.[^,]+)(?=,|$)/g, '')].filter(Boolean).join(',').replace(/^,+|,+$/g, '') }, root);
    }
    if (rest.length === 2 && (netzQuelle(rest[0]) || (art && /^(nfs4?|cifs|smb3)$/.test(art)))) {
      const t = art ?? (rest[0].startsWith('//') || rest[0].startsWith('\\\\') ? 'cifs' : 'nfs');
      if (!/^(nfs4?|cifs|smb3)$/.test(t)) return alt.mount(w, a, i, r);
      return mountNetz(w, { quelle: rest[0], ziel: rest[1], art: t === 'smb3' ? 'cifs' : t, opt }, root);
    }
    return alt.mount(w, a, i, r);
  };
  b.umount = (w, a, i, r) => {
    if (!freigabeAktiv(w)) return alt.umount(w, a, i, r);
    const ziele = a.filter((x) => !x.startsWith('-')); const rest: string[] = [];
    for (const z of ziele) {
      const p = netzQuelle(z) ? z : K.pfad(w, z);
      const m = w.platten?.mounts.find((x) => (x.ziel === p || x.quelle === p) && x.extra?.startsWith('netz:'));
      if (!m) { rest.push(z); continue; }
      if (!(r || w.root)) return fehler(`umount: ${m.ziel}: nur der Administrator kann umount ausführen.`, 32);
      if (w.cwd === m.ziel || w.cwd.startsWith(m.ziel + '/')) return fehler(`umount.nfs4: ${m.ziel}: device is busy`.replace('umount.nfs4', m.art === 'cifs' ? 'umount' : `umount.${m.art}`).replace(/^umount: (.*): device is busy$/, `umount: $1: das Ziel wird gerade benutzt.`), 32);
      netzAushaengen(w, m.ziel);
    }
    if (ziele.length && !rest.length) return ok();
    return alt.umount(w, [...a.filter((y) => y.startsWith('-')), ...rest], i, r);
  };
  b.getent = (w, a, i, r) => {
    if (!freigabeAktiv(w) || a[0] !== 'passwd' && a[0] !== 'group') return alt.getent(w, a, i, r);
    const nss = (text(w, '/etc/nsswitch.conf') ?? '').match(new RegExp(`^${a[0]}:\\s*(.+)$`, 'm'))?.[1] ?? '';
    const x = alt.getent(w, a, i, r);
    if (!/\bwinbind\b/.test(nss) || !st(w).samba.winbind.laeuft) return x;
    if (a[0] === 'passwd') { if (a[1]) { if (x.code === 0) return x; const z = adPasswd(w, a[1]); return z ? ok(z) : x; } return x; }
    if (a[0] === 'group' && a[1]) { if (x.code === 0) return x; const mm = a[1].match(/^LAB[\\+/](.+)$/i); const g = mm?.[1].toLowerCase(); const basis = idmapBasis(w); if (g && basis !== null && g in st(w).dc.gruppen) return ok(`LAB\\${g}:x:${basis + st(w).dc.gruppen[g]}:`); }
    return x;
  };
  b.id = (w, a, i, r) => {
    if (!freigabeAktiv(w)) return alt.id(w, a, i, r);
    const n = a.find((x) => !x.startsWith('-')); if (!n || !/^LAB[\\+/]/i.test(n)) return alt.id(w, a, i, r);
    const nss = (text(w, '/etc/nsswitch.conf') ?? '').match(/^passwd:\s*(.+)$/m)?.[1] ?? '';
    const z = /\bwinbind\b/.test(nss) ? adPasswd(w, n) : null; if (!z) return fehler(`id: »${n}«: Diesen Benutzer gibt es nicht`);
    const f = z.split(':'); const basis = idmapBasis(w)!; const u = st(w).dc.benutzer[n.split(/[\\+/]/)[1].toLowerCase()];
    return ok(`uid=${f[2]}(${f[0]}) gid=${f[3]}(LAB\\domain users) Gruppen=${u.gruppen.map((g) => `${basis + st(w).dc.gruppen[g]}(LAB\\${g})`).join(',')}`);
  };
  // journalctl -u smbd|nmbd|winbind|nfs-server
  b.journalctl = (w, a, i, r) => {
    if (!freigabeAktiv(w)) return alt.journalctl(w, a, i, r);
    const ui = a.findIndex((x) => x === '-u' || x === '--unit'); const u = (ui >= 0 ? a[ui + 1] : a.find((x) => x.startsWith('--unit='))?.slice(7))?.replace(/\.service$/, '');
    const s = st(w); const d = u === smbd(w) ? s.samba.smbd : u === nmbd(w) ? s.samba.nmbd : u === 'winbind' ? s.samba.winbind : u === 'nfs-server' || u === 'nfs-kernel-server' ? s.nfs.server : null;
    if (!d) return alt.journalctl(w, a, i, r);
    const dk = (ms: number) => { const dd = new Date(ms + 3600000); const z = (x: number) => String(x).padStart(2, '0'); const M = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']; return `${M[dd.getUTCMonth()]} ${z(dd.getUTCDate())} ${z(dd.getUTCHours())}:${z(dd.getUTCMinutes())}:${z(dd.getUTCSeconds())}`; };
    const z = d.journal.map((e) => `${dk(e.ms)} ${w.host} ${e.text}`);
    return ok(z.length ? z.join('\n') : '-- No entries --');
  };
  // Pakete: Installation richtet die Dienste ein
  for (const n of ['apt', 'apt-get', 'dnf', 'yum']) {
    const vorher = alt[n]; if (!vorher) continue;
    b[n] = (w, a, i, r) => {
      if (!freigabeAktiv(w)) return vorher(w, a, i, r);
      const vor = { ...(w.pakete?.installiert ?? {}) }; const x = vorher(w, a, i, r);
      const nach = () => {
        const p = w.pakete?.installiert ?? {}; const neu = (q: string) => p[q] === 'ii' && vor[q] !== 'ii'; const s = st(w);
        if (neu('samba') && !s.samba.installiert) sambaInstallieren(w);
        if (neu('smbclient') || neu('samba-client')) bin(w, '/usr/bin/smbclient');
        if (neu('samba-common-bin') || neu('samba-common-tools')) for (const q of ['/usr/bin/testparm', '/usr/bin/smbpasswd', '/usr/bin/nmblookup', '/usr/bin/net', '/usr/bin/samba-tool']) bin(w, q);
        if (neu('cifs-utils')) bin(w, '/usr/sbin/mount.cifs');
        if (neu('winbind') || neu('samba-winbind')) adInstallieren(w);
        if (neu('nfs-kernel-server') || (neu('nfs-utils') && rh(w))) nfsInstallieren(w);
        if (neu('nfs-common')) { for (const q of ['/usr/sbin/showmount', '/usr/sbin/mount.nfs', '/usr/sbin/nfsstat']) bin(w, q); }
        if (neu('rpcbind')) { bin(w, '/usr/sbin/rpcbind'); bin(w, '/usr/sbin/rpcinfo'); if (!rh(w)) { s.nfs.rpcbind.laeuft = true; s.nfs.rpcbind.pid = w.naechstePid++; } }
      };
      if (w.wartet) { const wt = w.wartet; const ak = wt.aktion; wt.aktion = () => { const y = ak(); nach(); return y; }; return x; }
      nach(); return x;
    };
  }
  return b;
}

netzExtraSockets((w): Sock[] => {
  if (!freigabeAktiv(w)) return [];
  const s = st(w); const out: Sock[] = [];
  if (s.samba.smbd.laeuft) for (const p of [445, 139]) out.push({ p: 'tcp', s: 'LISTEN', l: `0.0.0.0:${p}`, f: '0.0.0.0:*', prog: 'smbd', pid: s.samba.smbd.pid });
  if (s.samba.nmbd.laeuft) for (const p of [137, 138]) out.push({ p: 'udp', s: 'UNCONN', l: `192.168.1.255:${p}`, f: '0.0.0.0:*', prog: 'nmbd', pid: s.samba.nmbd.pid });
  if (s.nfs.rpcbind.laeuft) out.push({ p: 'tcp', s: 'LISTEN', l: '0.0.0.0:111', f: '0.0.0.0:*', prog: 'rpcbind', pid: s.nfs.rpcbind.pid }, { p: 'udp', s: 'UNCONN', l: '0.0.0.0:111', f: '0.0.0.0:*', prog: 'rpcbind', pid: s.nfs.rpcbind.pid });
  if (s.nfs.server.laeuft) out.push({ p: 'tcp', s: 'LISTEN', l: '0.0.0.0:2049', f: '0.0.0.0:*', prog: '-', pid: 0 }, { p: 'tcp', s: 'LISTEN', l: '0.0.0.0:20048', f: '0.0.0.0:*', prog: 'rpc.mountd', pid: s.nfs.server.pid });
  return out;
});

export function freigabeSystemctl(w: Welt, a: string[], root: boolean): Ergebnis | null {
  if (!freigabeAktiv(w)) return null;
  const rest = a.filter((x) => !x.startsWith('-')); const [cmd, ...units] = rest;
  const MEINE = ['smbd', 'nmbd', 'smb', 'nmb', 'winbind', 'nfs-server', 'nfs-kernel-server', 'rpcbind', 'samba-ad-dc'];
  if (units.length > 1 && units.every((x) => MEINE.includes(x.replace(/\.service$/, '')))) {
    const teile = units.map((x) => freigabeSystemctl(w, [...a.filter((y) => y.startsWith('-')), cmd, x], root)!);
    return { out: teile.map((x) => x.out).filter(Boolean).join('\n'), err: teile.map((x) => x.err).filter(Boolean).join('\n') || undefined, code: Math.max(...teile.map((x) => x.code)) };
  }
  const u = units.map((x) => x.replace(/\.service$/, '')).find((x) => ['smbd', 'nmbd', 'smb', 'nmb', 'winbind', 'nfs-server', 'nfs-kernel-server', 'rpcbind', 'samba-ad-dc'].includes(x));
  if (!cmd || !u) return null;
  const s = st(w);
  const rhName = { smbd: 'smb', nmbd: 'nmb' } as Record<string, string>;
  if (rh(w) && (u === 'smbd' || u === 'nmbd' || u === 'nfs-kernel-server')) return fehler(`Unit ${u}.service could not be found.`, cmd === 'status' ? 4 : 5);
  if (!rh(w) && (u === 'smb' || u === 'nmb')) return fehler(`Unit ${u}.service could not be found.`, cmd === 'status' ? 4 : 5);
  const istSamba = ['smbd', 'nmbd', 'smb', 'nmb'].includes(u); const istNfs = u === 'nfs-server' || u === 'nfs-kernel-server';
  if ((istSamba && !s.samba.installiert) || (u === 'winbind' && !hat(w, '/usr/sbin/winbindd')) || (istNfs && !s.nfs.installiert) || (u === 'rpcbind' && !hat(w, '/usr/sbin/rpcbind')) || u === 'samba-ad-dc') {
    if (u === 'samba-ad-dc' && s.samba.installiert) return cmd === 'status' || cmd === 'is-active' ? { out: cmd === 'is-active' ? 'inactive' : '○ samba-ad-dc.service - Samba AD Daemon\n     Loaded: masked (Reason: Unit samba-ad-dc.service is masked.)\n     Active: inactive (dead)', code: 3 } : fehler('Failed to start samba-ad-dc.service: Unit samba-ad-dc.service is masked.');
    return fehler(`Unit ${u}.service could not be found.`, cmd === 'status' ? 4 : 5);
  }
  void rhName;
  const d = u === 'smbd' || u === 'smb' ? s.samba.smbd : u === 'nmbd' || u === 'nmb' ? s.samba.nmbd : u === 'winbind' ? s.samba.winbind : istNfs ? s.nfs.server : s.nfs.rpcbind;
  const name = u === 'nfs-kernel-server' ? 'nfs-server' : u;
  const starten = (): string | null => {
    if (u === 'smbd' || u === 'smb') return sambaStarten(w);
    if (u === 'nmbd' || u === 'nmb') { if (!d.laeuft) { d.laeuft = true; d.pid = w.naechstePid++; w.prozesse.push({ pid: d.pid, user: 'root', cmd: '/usr/sbin/nmbd --foreground --no-process-group', ppid: 1, ni: 0, tty: '?', stat: 'Ss', start: '08:41', cpu: 0, mem: 0.2, vsz: 40000, rss: 9000 }); } return null; }
    if (u === 'winbind') {
      if (d.laeuft) return null;
      const r = smbLesen(text(w, '/etc/samba/smb.conf'));
      if (!('modell' in r)) { journal(w, d, 'winbindd', 'Error loading services.'); return 'x'; }
      if (!s.samba.beigetreten) { journal(w, d, 'winbindd', 'initialize_winbindd_cache: clearing cache and re-creating with version number 2'); journal(w, d, 'winbindd', 'Could not fetch our SID - did we join?'); journal(w, d, 'winbindd', 'unable to initialize domain list'); return 'x'; }
      d.laeuft = true; d.pid = w.naechstePid++; d.start = w.uhr; journal(w, d, 'winbindd', `winbindd version ${SMBV(w)} started.`);
      w.prozesse.push({ pid: d.pid, user: 'root', cmd: '/usr/sbin/winbindd --foreground --no-process-group', ppid: 1, ni: 0, tty: '?', stat: 'Ss', start: '08:41', cpu: 0, mem: 0.4, vsz: 60000, rss: 14000 });
      return null;
    }
    if (istNfs) return nfsStarten(w);
    if (!d.laeuft) { d.laeuft = true; d.pid = w.naechstePid++; } return null;
  };
  const anhalten = () => {
    if (u === 'smbd' || u === 'smb') sambaAnhalten(w); else if (u === 'nmbd' || u === 'nmb') nmbAnhalten(w);
    else if (u === 'winbind') { d.laeuft = false; w.prozesse = w.prozesse.filter((p) => !p.cmd.startsWith('/usr/sbin/winbindd')); }
    else if (istNfs) nfsAnhalten(w); else d.laeuft = false;
  };
  const scheitern = () => fehler(`Job for ${name}.service failed because the control process exited with error code.\nSee "systemctl status ${name}.service" and "journalctl -xeu ${name}.service" for details.`);
  const darfNicht = () => fehler(`Failed to ${cmd} ${name}.service: Access denied\nSee system logs and 'systemctl status ${name}.service' for details.`);
  switch (cmd) {
    case 'start': if (!root) return darfNicht(); return starten() ? scheitern() : ok();
    case 'stop': if (!root) return darfNicht(); anhalten(); return ok();
    case 'restart': if (!root) return darfNicht(); anhalten(); return starten() ? scheitern() : ok();
    case 'reload': {
      if (!root) return darfNicht();
      if (!d.laeuft) return fehler(`${name}.service is not active, cannot reload.`);
      if (istSamba) { const r = smbLesen(text(w, '/etc/samba/smb.conf')); if ('modell' in r) s.samba.geladen = text(w, '/etc/samba/smb.conf'); return ok(); }
      if (istNfs) { const r = exportfsLesenUndSetzen(w); for (const z of r.meldungen.filter(Boolean)) journal(w, d, 'exportfs', z.replace(/^exportfs: /, '')); return r.fehler ? fehler(`Job for nfs-server.service failed.\nSee "systemctl status nfs-server.service" and "journalctl -xeu nfs-server.service" for details.`) : ok(); }
      return ok();
    }
    case 'enable': case 'disable': {
      if (!root) return fehler(`Failed to ${cmd} unit: Access denied`);
      d.enabled = cmd === 'enable';
      const pf = rh(w) ? `/usr/lib/systemd/system/${name}.service` : `/lib/systemd/system/${name}.service`;
      if (a.includes('--now')) { if (cmd === 'enable') { if (starten()) return scheitern(); } else anhalten(); }
      return ok(cmd === 'enable' ? `Created symlink /etc/systemd/system/multi-user.target.wants/${name}.service → ${pf}.` : `Removed "/etc/systemd/system/multi-user.target.wants/${name}.service".`);
    }
    case 'is-active': return d.laeuft ? ok('active') : { out: d.journal.some((e) => /FAILURE|Error loading|did we join/.test(e.text)) ? 'failed' : 'inactive', code: 3 };
    case 'is-enabled': return d.enabled ? ok('enabled') : { out: 'disabled', code: 1 };
    case 'status': {
      const titel: Record<string, string> = { smbd: 'Samba SMB Daemon', smb: 'Samba SMB Daemon', nmbd: 'Samba NMB Daemon', nmb: 'Samba NMB Daemon', winbind: 'Samba Winbind Daemon', 'nfs-server': 'NFS server and services', rpcbind: 'RPC bind portmap service' };
      const pf = rh(w) ? `/usr/lib/systemd/system/${name}.service` : `/lib/systemd/system/${name}.service`;
      const fehlg = !d.laeuft && d.journal.some((e) => /FAILURE|Error loading|did we join/.test(e.text));
      const kopf = [`${d.laeuft ? '●' : fehlg ? '×' : '○'} ${name}.service - ${titel[name] ?? name}`, `     Loaded: loaded (${pf}; ${d.enabled ? 'enabled' : 'disabled'}; preset: ${rh(w) ? 'disabled' : 'enabled'})`, `     Active: ${d.laeuft ? (istNfs ? 'active (exited)' : 'active (running)') : fehlg ? 'failed (Result: exit-code)' : 'inactive (dead)'}`];
      if (d.laeuft && !istNfs) kopf.push(`   Main PID: ${d.pid} (${name === 'smb' ? 'smbd' : name === 'nmb' ? 'nmbd' : name === 'winbind' ? 'winbindd' : name})`, `     Status: "${name === 'nmbd' || name === 'nmb' ? 'nmbd: ready to serve connections...' : name.startsWith('smb') ? 'smbd: ready to serve connections...' : 'winbindd: ready to serve connections...'}"`);
      return { out: [...kopf, '', ...d.journal.slice(-8).map((e) => e.text)].join('\n'), code: d.laeuft ? 0 : 3 };
    }
  }
  return null;
}

// =====================================================================================================
// Zustände für Terminal-Aufgaben
// =====================================================================================================
function optAus(t: string): Record<string, string> { const r: Record<string, string> = {}; for (const x of t.split(',').filter(Boolean)) { const k = x.indexOf('='); r[k < 0 ? x : x.slice(0, k)] = k < 0 ? '1' : x.slice(k + 1); } return r; }
export function zustandFreigabe(w: Welt, s: string): boolean | undefined {
  if (!/^(samba|smb|smbuser|nfsserver|nfsexport|nfsuid|nfsmount|srv1datei|cifs|netzfstab|winbind|ad)[:(~=]|^nfs\(/.test(s)) return undefined;
  if (!freigabeAktiv(w)) return false;
  const x = st(w); let m;
  if (s === 'samba:laeuft') return x.samba.smbd.laeuft;
  if (s === 'samba:installiert') return x.samba.installiert;
  if (s === 'samba:konf-ok') { const r = smbLesen(text(w, '/etc/samba/smb.conf')); return 'modell' in r && !smbPruefen(r.modell).fehler; }
  if ((m = s.match(/^samba:param:([^:]+):(.+?)(=|~)(.*)$/))) {
    const r = smbLesen(text(w, '/etc/samba/smb.conf')); if (!('modell' in r)) return false;
    const n = SYNONYM[m[2].toLowerCase()] ?? m[2].toLowerCase().replace(/\s+/g, ' ').replace(/ ?: ?/, ' : '); const sek = m[1].toLowerCase() === 'global' ? null : r.modell.sek.find((y) => y.name.toLowerCase() === m![1].toLowerCase());
    if (m[1].toLowerCase() !== 'global' && !sek) return false;
    const v = sek ? sek.p[n] ?? STD_SHARE[n] : r.modell.global[n] ?? STD_GLOBAL[n];
    return v !== undefined && (m[3] === '=' ? v.toLowerCase() === m[4].toLowerCase() : new RegExp(m[4], 'i').test(v));
  }
  if ((m = s.match(/^samba:freigabe:(.+)$/))) { const r = smbLesen(text(w, '/etc/samba/smb.conf')); return 'modell' in r && r.modell.sek.some((y) => y.name.toLowerCase() === m![1].toLowerCase()); }
  if (s === 'samba:nmbd') return x.samba.nmbd.laeuft;
  if ((m = s.match(/^samba:verbunden:(\S+)$/))) return x.samba.verbindungen.some((v) => v.user.toLowerCase() === m![1].toLowerCase() || v.freigabe.toLowerCase() === m![1].toLowerCase());
  if (s === 'ad:mitglied') return x.samba.beigetreten;
  if (s === 'winbind:laeuft') return x.samba.winbind.laeuft;
  if ((m = s.match(/^ad:benutzer:(\w+)$/))) return !!x.dc.benutzer[m[1].toLowerCase()];
  if ((m = s.match(/^ad:gruppe:([\w ]+)=(\w+)$/))) return !!x.dc.benutzer[m[2].toLowerCase()]?.gruppen.includes(m[1].toLowerCase());
  if ((m = s.match(/^smbuser:([\w.-]+)(?:=(aktiv|gesperrt))?$/))) { const e = x.samba.passdb[m[1]]; return !!e && (!m[2] || (m[2] === 'aktiv') === e.aktiv); }
  if ((m = s.match(/^smb(?:\(([^)]*)\))?:([^=]+)=(lesen|schreiben|nein|anmeldung)$/))) {
    // Zugriff auf eine Freigabe von werkstatt, als käme er von einem anderen Rechner
    const o = optAus(m[1] ?? ''); const [ul, pw] = (o.u ?? '').split('/');
    const an: Anmeldung = { user: o.u ? ul.replace(/^LAB\./i, 'LAB\\') : null, pw: pw ?? null, von: o.von ?? '192.168.1.41' };
    const [share, ...relT] = m[2].split('/'); const rel = relT.join('/');
    const t = verbinden(w, ortWerkstatt(w), an, share);
    if (!t.ok) return m[3] === (t.status === 'NT_STATUS_LOGON_FAILURE' || t.status === 'NT_STATUS_ACCOUNT_DISABLED' ? 'anmeldung' : 'nein');
    const ow = ortWerkstatt(w); const p = smbPfad(t, rel); const dir = rel ? p : t.s.p.path!;
    const lesen = ow.darf(dir, t.unix, t.gruppen, rel && w.fs[p] !== null ? 4 : 5);
    const schreiben = t.schreiben && ow.darf(rel && w.fs[p] !== null ? p.slice(0, p.lastIndexOf('/')) : dir, t.unix, t.gruppen, 2) && (!rel || w.fs[p] === null || !(p in w.fs) || ow.darf(p, t.unix, t.gruppen, 2));
    return m[3] === (schreiben ? 'schreiben' : lesen ? 'lesen' : 'nein');
  }
  if (s === 'nfsserver:laeuft') return x.nfs.server.laeuft;
  if ((m = s.match(/^nfsexport:([^@]+)@([^~]+)(?:~(.+))?$/))) { const e = x.nfs.tabelle.find((y) => y.pfad === m![1] && y.client === m![2]); return !!e && (!m[3] || new RegExp(m[3]).test(optVoll(e.opt))); }
  if ((m = s.match(/^nfsexport:([^~]+)~(.+)$/))) return x.nfs.tabelle.some((y) => y.pfad === m![1] && new RegExp(m![2]).test(`${y.client}(${optVoll(y.opt)})`));
  if ((m = s.match(/^nfs\(([^)]*)\):([^=]+)=(rw|ro|nein)$/))) {
    const o = optAus(m[1]); const r = nfsRecht(w, ortWerkstatt(w), o.von ?? '192.168.1.41', m[2]);
    if ('fehler' in r) return m[3] === 'nein';
    return m[3] === (r.export.opt.includes('rw') ? 'rw' : 'ro');
  }
  if ((m = s.match(/^nfsuid\(([^)]*)\):([^=]+)=(\d+)$/))) {
    const o = optAus(m[1]); const r = nfsRecht(w, ortWerkstatt(w), o.von ?? '192.168.1.41', m[2]);
    return !('fehler' in r) && nfsUid(r.export, Number(o.uid ?? 1000)) === Number(m[3]);
  }
  if ((m = s.match(/^srv1datei:([^~]+)(?:~(.+))?$/))) { const c = x.srv1[m[1]]; return typeof c === 'string' && (!m[2] || new RegExp(m[2], 'm').test(c)); }
  if ((m = s.match(/^nfsmount:(.+?)(?:~(.+))?$/))) { const e = w.platten?.mounts.find((y) => y.ziel === m![1] && y.art.startsWith('nfs')); return !!e && (!m[2] || new RegExp(m[2]).test(`${e.quelle} ${e.optionen}`)); }
  if ((m = s.match(/^cifs:(.+?)(?:~(.+))?$/))) { const e = w.platten?.mounts.find((y) => y.ziel === m![1] && y.art === 'cifs'); return !!e && (!m[2] || new RegExp(m[2]).test(`${e.quelle} ${e.optionen}`)); }
  if ((m = s.match(/^netzfstab:(.+)$/))) {
    // Würde mount -a den Eintrag einhängen? Geprüft auf einer Kopie.
    const z = fstabZeilen(w).find((f) => f[1] === m![1]); if (!z) return false;
    const kopie = structuredClone(w) as FW; const vorhanden = kopie.platten!.mounts.find((y) => y.ziel === m![1]); if (vorhanden && vorhanden.extra?.startsWith('netz:')) netzAushaengen(kopie, m[1]);
    const r = netzEinhaengen(kopie, { quelle: z[0], ziel: z[1], art: z[2] === 'smb3' ? 'cifs' : z[2], opt: (z[3] ?? '').replace(/(^|,)(defaults|_netdev|auto|nofail|x-systemd\.[^,]+)(?=,|$)/g, '') }, true);
    return 'ok' in r && (z[3] ?? '').includes('_netdev');
  }
  return false;
}
