// E-Mail-Dienste (LPIC-2 Topic 211): Postfix mit main.cf, master.cf, postconf, postfix check/reload, postmap,
// Aliasen, virtuellen Domains, Relay-Regeln, Größenlimits, TLS und Relayhost; ein SMTP-Dialog für swaks, nc und
// telnet; Zustellung nach /var/mail, in Maildir oder über LMTP an Dovecot. Dovecot mit doveconf, doveadm, IMAP
// und POP3 über nc, disable_plaintext_auth und ssl. Sieve mit sievec und sieve-test, ausgeführt bei der
// Zustellung über LMTP. Ohne Welt-Option `mail` bleibt alles wie bisher.
import type { Welt } from './shell';
import { meta } from './shell-dateien';
import { netzExtraSockets, type Sock } from './shell-netz';

type Ergebnis = { out: string; err?: string; code: number };
type B = (w: Welt, a: string[], stdin: string, root: boolean) => Ergebnis;
const ok = (out = ''): Ergebnis => ({ out, code: 0 });
const fehler = (err: string, code = 1): Ergebnis => ({ out: '', err, code });

export interface MailOptionen {
  postfix?: boolean | 'lan'; // Postfix als Internet Site ('lan': mynetworks mit dem Labornetz, mydestination mit $mydomain)
  maildir?: boolean;         // home_mailbox = Maildir/ (und bei Dovecot mail_location = maildir:~/Maildir)
  dovecot?: boolean;         // dovecot-core und dovecot-imapd installiert, Dienst läuft
  sieve?: boolean;           // dovecot-sieve installiert, Beispielmails in ~/mails
  lmtp?: boolean;            // dovecot-lmtpd installiert und Postfix liefert über LMTP (wie nach l2-12-6)
  boss?: boolean;            // Ein Dienstag im Postfach: Fehler in Postfix, Dovecot und Sieve
}
interface Dienst { laeuft: boolean; enabled: boolean; pid: number; journal: { ms: number; text: string }[] }
interface QMail { id: string; von: string; an: string; groesse: number; ms: number; grund: string }
interface Karte { quelle: string; db: Record<string, string> }
interface Versuch { ip: string; name: string; helo: string; von: string; an: string; betreff: string; ok?: boolean }
interface MStand {
  opt: MailOptionen;
  pf: { installiert: boolean; d: Dienst; konf: string | null; master: string | null; karten: Record<string, Karte>; queue: QMail[]; nr: number; drop: string[] };
  dc: { installiert: boolean; d: Dienst; geladen: DKonf | null };
  pw: Record<string, string>;
  versuche: Versuch[];
}
type MW = Welt & { mail?: MStand };
const st = (w: Welt) => (w as MW).mail!;
export const mailAktiv = (w: Welt) => !!(w as MW).mail;

let K: { pfad: (w: Welt, p: string) => string; installieren: (w: Welt, namen: string[]) => void; dialog: (w: Welt, prompt: string, weiter: (z: string) => string) => void; schreiben: (w: Welt, p: string, t: string, anh: boolean, root: boolean) => string | null };
export function mailKern(k: typeof K) { K = k; }

const rh = (w: Welt) => w.distro !== 'debian';
export const POSTFIX_VERSION = '3.7.11'; export const DOVECOT_VERSION = '2.3.19.1 (9b53102964)'; export const PIGEONHOLE_VERSION = '0.5.19 (4eae2f79)';
const pfVersion = (w: Welt) => (rh(w) ? '3.5.25' : POSTFIX_VERSION);
const dcVersion = (w: Welt) => (rh(w) ? '2.3.16 (7e2e900c1a)' : DOVECOT_VERSION);
const FQDN = 'werkstatt.lab.example.org'; const WERKSTATT = '192.168.1.23';
const PIPELINE = '/usr/lib/postfix/sbin';

// ---------- Dateien ----------
function ordner(w: Welt, p: string, mode = 0o755, owner = 'root', group = owner) {
  const teile = p.split('/').filter(Boolean);
  for (let i = 1; i <= teile.length; i++) { const d = '/' + teile.slice(0, i).join('/'); if (!(d in w.fs)) { w.fs[d] = null; const m = meta(w, d); m.mode = 0o755; m.owner = 'root'; m.group = 'root'; } }
  const m = meta(w, p); m.mode = mode; m.owner = owner; m.group = group;
}
function datei(w: Welt, p: string, c: string, mode = 0o644, owner = 'root', group = owner) {
  const i = p.lastIndexOf('/'); if (i > 0 && !(p.slice(0, i) in w.fs)) ordner(w, p.slice(0, i));
  w.fs[p] = c; const m = meta(w, p); m.mode = mode; m.owner = owner; m.group = group; m.mtime = w.uhr;
}
const bin = (w: Welt, p: string) => { if (typeof w.fs[p] !== 'string') datei(w, p, '\u0007BIN:' + (30000 + p.length * 911), 0o755); };
const text = (w: Welt, p: string): string | null => { const t = w.fs[p]; return typeof t === 'string' ? t : null; };
const hat = (w: Welt, p: string) => typeof w.fs[p] === 'string';
/** Folgt symbolischen Links (Inhalt "-> ZIEL"). */
function echt(w: Welt, p: string): string { for (let i = 0; i < 8; i++) { const t = w.fs[p]; if (typeof t !== 'string' || !t.startsWith('-> ')) return p; const z = t.slice(3).trim(); p = z.startsWith('/') ? z : p.slice(0, p.lastIndexOf('/') + 1) + z; } return p; }
const lesen = (w: Welt, p: string) => text(w, echt(w, p));
const passwd = (w: Welt) => (text(w, '/etc/passwd') ?? '').split('\n').filter(Boolean).map((z) => z.split(':'));
const benutzer = (w: Welt, n: string) => passwd(w).find((z) => z[0] === n) ?? null;
function dk(ms: number) { const d = new Date(ms + 3600000); const z = (x: number) => String(x).padStart(2, '0'); const M = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']; return `${M[d.getUTCMonth()]} ${z(d.getUTCDate())} ${z(d.getUTCHours())}:${z(d.getUTCMinutes())}:${z(d.getUTCSeconds())}`; }
function rfcDatum(ms: number) { const d = new Date(ms + 3600000); const T = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat']; const M = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']; const z = (x: number) => String(x).padStart(2, '0'); return `${T[d.getUTCDay()]}, ${String(d.getUTCDate()).padStart(2, ' ')} ${M[d.getUTCMonth()]} ${d.getUTCFullYear()} ${z(d.getUTCHours())}:${z(d.getUTCMinutes())}:${z(d.getUTCSeconds())} +0100 (CET)`; }
function ctime(ms: number) { const d = new Date(ms + 3600000); const T = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat']; const M = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']; const z = (x: number) => String(x).padStart(2, '0'); return `${T[d.getUTCDay()]} ${M[d.getUTCMonth()]} ${String(d.getUTCDate()).padStart(2, ' ')} ${z(d.getUTCHours())}:${z(d.getUTCMinutes())}:${z(d.getUTCSeconds())}`; }
const dienst = (): Dienst => ({ laeuft: false, enabled: true, pid: 0, journal: [] });
const logPfad = (w: Welt) => (rh(w) ? '/var/log/maillog' : '/var/log/mail.log');
function log(w: Welt, prog: string, pid: number, t: string, d?: Dienst) {
  const p = logPfad(w); const vorher = text(w, p);
  if (prog === 'systemd') { for (const z of t.split('\n')) (d ?? st(w).pf.d).journal.push({ ms: w.uhr, text: `${prog}[${pid}]: ${z}` }); return; }
  for (const z of t.split('\n')) {
    const zeile = `${dk(w.uhr)} ${w.host} ${prog}[${pid}]: ${z}`;
    w.fs[p] = (w.fs[p] && typeof w.fs[p] === 'string' ? w.fs[p] : '') + zeile + '\n';
    (d ?? st(w).pf.d).journal.push({ ms: w.uhr, text: `${prog}[${pid}]: ${z}` });
  }
  if (vorher === null) { const m = meta(w, p); m.mode = 0o640; m.owner = 'root'; m.group = 'adm'; }
}
const pid = (w: Welt) => w.naechstePid++;

// IPv4/6 für mynetworks
const ipZahl = (ip: string) => ip.split('.').reduce((a, b) => a * 256 + Number(b), 0);
function imNetz(ip: string, eintrag: string): boolean | 'fehler' {
  const e = eintrag.replace(/^\[|\]/g, '').replace(/\]$/, '');
  if (e.includes(':')) return ip.includes(':') && (e === ip || (e.endsWith('/128') && e.slice(0, -4) === ip));
  const m = e.match(/^(\d+\.\d+\.\d+\.\d+)(?:\/(\d+))?$/); if (!m) return 'fehler';
  if (m[1].split('.').some((x) => Number(x) > 255)) return 'fehler';
  const bits = m[2] === undefined ? 32 : Number(m[2]); if (bits > 32) return 'fehler';
  if (ip.includes(':')) return false;
  const maske = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  if (((ipZahl(m[1]) & maske) >>> 0) !== ipZahl(m[1]) >>> 0 && bits < 32) return 'fehler';
  return ((ipZahl(ip) & maske) >>> 0) === ((ipZahl(m[1]) & maske) >>> 0);
}

// =====================================================================================================
// Postfix: Parameter
// =====================================================================================================
const DEF: Record<string, string> = {
  alias_database: 'hash:/etc/aliases', alias_maps: 'hash:/etc/aliases, nis:mail.aliases', allow_mail_to_commands: 'alias, forward',
  append_dot_mydomain: '${{$compatibility_level} <level {1} ? {yes} : {no}}', biff: 'yes', body_checks: '', bounce_queue_lifetime: '5d', canonical_maps: '',
  command_directory: '/usr/sbin', compatibility_level: '0', config_directory: '/etc/postfix', daemon_directory: PIPELINE, data_directory: '/var/lib/postfix',
  default_destination_concurrency_limit: '20', default_transport: 'smtp', delay_warning_time: '0h', disable_vrfy_command: 'no',
  forward_path: '$home/.forward${recipient_delimiter}${extension}, $home/.forward', header_checks: '', home_mailbox: '', inet_interfaces: 'all', inet_protocols: 'all',
  local_recipient_maps: 'proxy:unix:passwd.byname $alias_maps', local_transport: 'local:$myhostname', mail_name: 'Postfix', mail_owner: 'postfix', mail_spool_directory: '/var/mail',
  mail_version: POSTFIX_VERSION, mailbox_command: '', mailbox_size_limit: '51200000', mailbox_transport: '', maillog_file: '', mailq_path: '/usr/bin/mailq', manpage_directory: '/usr/share/man',
  maximal_queue_lifetime: '5d', message_size_limit: '10240000', milter_default_action: 'tempfail', mydestination: '$myhostname, localhost.$mydomain, localhost', mydomain: 'lab.example.org',
  myhostname: FQDN, mynetworks: '127.0.0.0/8 192.168.1.0/24 [::1]/128', mynetworks_style: '${{$compatibility_level} <level {2} ? {subnet} : {host}}', myorigin: '$myhostname',
  newaliases_path: '/usr/bin/newaliases', non_smtpd_milters: '', queue_directory: '/var/spool/postfix', readme_directory: '/usr/share/doc/postfix', recipient_delimiter: '',
  relay_domains: '${{$compatibility_level} <level {2} ? {$mydestination} : {}}', relay_recipient_maps: '', relayhost: '', sender_canonical_maps: '', sendmail_path: '/usr/sbin/sendmail',
  setgid_group: 'postdrop', smtp_sasl_auth_enable: 'no', smtp_sasl_password_maps: '', smtp_sasl_security_options: 'noplaintext, noanonymous', smtp_tls_CApath: '', smtp_tls_security_level: '',
  smtp_tls_session_cache_database: '', smtp_tls_wrappermode: 'no', smtpd_banner: '$myhostname ESMTP $mail_name', smtpd_client_connection_rate_limit: '0', smtpd_client_restrictions: '',
  smtpd_data_restrictions: '', smtpd_helo_required: 'no', smtpd_helo_restrictions: '', smtpd_milters: '', smtpd_recipient_limit: '1000', smtpd_recipient_restrictions: '',
  smtpd_relay_restrictions: '${{$compatibility_level} <level {1} ? {} : {permit_mynetworks, permit_sasl_authenticated, defer_unauth_destination}}', smtpd_sasl_auth_enable: 'no',
  smtpd_sasl_path: 'smtpd', smtpd_sasl_security_options: 'noanonymous', smtpd_sasl_type: 'cyrus', smtpd_sender_restrictions: '', smtpd_tls_auth_only: 'no', smtpd_tls_cert_file: '',
  smtpd_tls_key_file: '$smtpd_tls_cert_file', smtpd_tls_loglevel: '0', smtpd_tls_mandatory_protocols: '>=TLSv1', smtpd_tls_protocols: '>=TLSv1', smtpd_tls_received_header: 'no',
  smtpd_tls_security_level: '', smtpd_tls_session_cache_database: '', soft_bounce: 'no', transport_maps: '', unknown_local_recipient_reject_code: '550', virtual_alias_domains: '$virtual_alias_maps',
  virtual_alias_maps: '$virtual_maps', virtual_maps: '', virtual_mailbox_base: '', virtual_mailbox_domains: '$virtual_mailbox_maps', virtual_mailbox_limit: '51200000', virtual_mailbox_maps: '',
  virtual_transport: 'virtual', smtpd_tls_CAfile: '', smtpd_tls_chain_files: '', smtp_tls_CAfile: '', disable_dns_lookups: 'no', smtpd_reject_unlisted_recipient: 'yes',
  lmtp_tls_security_level: '', mailbox_delivery_lock: 'fcntl, dotlock', strict_rfc821_envelopes: 'no', notify_classes: 'resource, software', postscreen_access_list: 'permit_mynetworks',
};
/** Werte der Ausdrücke mit compatibility_level ≥ 2 (Debian setzt 3.6). */
const DEF_WERT: Record<string, string> = {
  append_dot_mydomain: 'no', mynetworks_style: 'host', relay_domains: '', mynetworks: '127.0.0.0/8 192.168.1.23/32 [::1]/128',
  smtpd_relay_restrictions: 'permit_mynetworks, permit_sasl_authenticated, defer_unauth_destination',
};
const MAIN_CF = (w: Welt) => rh(w) ? `# Global Postfix configuration file. This file lists only a subset
# of all parameters. For the syntax, and for a complete parameter
# list, see the postconf(5) manual page (command: "man 5 postconf").
#
compatibility_level = 2

queue_directory = /var/spool/postfix
command_directory = /usr/sbin
daemon_directory = /usr/libexec/postfix
data_directory = /var/lib/postfix
mail_owner = postfix

#myhostname = host.domain.tld
#mydomain = domain.tld
#myorigin = $mydomain

inet_interfaces = localhost
inet_protocols = all

mydestination = $myhostname, localhost.$mydomain, localhost
unknown_local_recipient_reject_code = 550

#mynetworks = 168.100.189.0/28, 127.0.0.0/8
#relayhost = [an.ip.add.ress]

alias_maps = hash:/etc/aliases
alias_database = hash:/etc/aliases

#home_mailbox = Maildir/
#mailbox_command = /some/where/procmail

debugger_command =
	 PATH=/bin:/usr/bin:/usr/local/bin:/usr/X11R6/bin
	 ddd $daemon_directory/$process_name $process_id & sleep 5

sendmail_path = /usr/sbin/sendmail.postfix
newaliases_path = /usr/bin/newaliases.postfix
mailq_path = /usr/bin/mailq.postfix
setgid_group = postdrop
html_directory = no
manpage_directory = /usr/share/man
sample_directory = /usr/share/doc/postfix/samples
readme_directory = /usr/share/doc/postfix/README_FILES

smtpd_tls_cert_file = /etc/pki/tls/certs/postfix.pem
smtpd_tls_key_file = /etc/pki/tls/private/postfix.key
smtpd_tls_security_level = may
smtp_tls_CApath = /etc/pki/tls/certs
smtp_tls_CAfile = /etc/pki/tls/certs/ca-bundle.crt
smtp_tls_security_level = may
meta_directory = /etc/postfix
shlib_directory = /usr/lib64/postfix
` : `# See /usr/share/postfix/main.cf.dist for a commented, more complete version


# Debian specific:  Specifying a file name will cause the first
# line of that file to be used as the name.  The Debian default
# is /etc/mailname.
#myorigin = /etc/mailname

smtpd_banner = $myhostname ESMTP $mail_name (Debian/GNU)
biff = no

# appending .domain is the MUA's job.
append_dot_mydomain = no

# Uncomment the next line to generate "delayed mail" warnings
#delay_warning_time = 4h

readme_directory = no

# See http://www.postfix.org/COMPATIBILITY_README.html -- default to 3.6 on
# fresh installs.
compatibility_level = 3.6



# TLS parameters
smtpd_tls_cert_file=/etc/ssl/certs/ssl-cert-snakeoil.pem
smtpd_tls_key_file=/etc/ssl/private/ssl-cert-snakeoil.key
smtpd_tls_security_level=may

smtp_tls_CApath=/etc/ssl/certs
smtp_tls_security_level=may
smtp_tls_session_cache_database = btree:\${data_directory}/smtp_scache


smtpd_relay_restrictions = permit_mynetworks permit_sasl_authenticated defer_unauth_destination
myhostname = ${FQDN}
alias_maps = hash:/etc/aliases
alias_database = hash:/etc/aliases
myorigin = /etc/mailname
mydestination = $myhostname, ${FQDN}, werkstatt, localhost.localdomain, localhost
relayhost =
mynetworks = 127.0.0.0/8 [::ffff:127.0.0.0]/104 [::1]/128
mailbox_size_limit = 0
recipient_delimiter = +
inet_interfaces = all
inet_protocols = all
`;
const MASTER_CF = `#
# Postfix master process configuration file.  For details on the format
# of the file, see the master(5) manual page (command: "man 5 master" or
# on-line: http://www.postfix.org/master.5.html).
#
# Do not forget to execute "postfix reload" after editing this file.
#
# ==========================================================================
# service type  private unpriv  chroot  wakeup  maxproc command + args
#               (yes)   (yes)   (no)    (never) (100)
# ==========================================================================
smtp      inet  n       -       y       -       -       smtpd
#smtp      inet  n       -       y       -       1       postscreen
#smtpd     pass  -       -       y       -       -       smtpd
#dnsblog   unix  -       -       y       -       0       dnsblog
#tlsproxy  unix  -       -       y       -       0       tlsproxy
# Choose one: enable submission for loopback clients only, or for any client.
#127.0.0.1:submission inet n -   y       -       -       smtpd
#submission inet n       -       y       -       -       smtpd
#  -o syslog_name=postfix/submission
#  -o smtpd_tls_security_level=encrypt
#  -o smtpd_sasl_auth_enable=yes
#  -o smtpd_tls_auth_only=yes
#  -o smtpd_reject_unlisted_recipient=no
#  -o smtpd_recipient_restrictions=
#  -o smtpd_relay_restrictions=permit_sasl_authenticated,reject
#  -o milter_macro_daemon_name=ORIGINATING
# Choose one: enable submissions for loopback clients only, or for any client.
#127.0.0.1:submissions inet n  -       y       -       -       smtpd
#submissions     inet  n       -       y       -       -       smtpd
#  -o syslog_name=postfix/submissions
#  -o smtpd_tls_wrappermode=yes
#  -o smtpd_sasl_auth_enable=yes
#628       inet  n       -       y       -       -       qmqpd
pickup    unix  n       -       y       60      1       pickup
cleanup   unix  n       -       y       -       0       cleanup
qmgr      unix  n       -       n       300     1       qmgr
#qmgr     unix  n       -       n       300     1       oqmgr
tlsmgr    unix  -       -       y       1000?   1       tlsmgr
rewrite   unix  -       -       y       -       -       trivial-rewrite
bounce    unix  -       -       y       -       0       bounce
defer     unix  -       -       y       -       0       bounce
trace     unix  -       -       y       -       0       bounce
verify    unix  -       -       y       -       1       verify
flush     unix  n       -       y       1000?   0       flush
proxymap  unix  -       -       n       -       -       proxymap
proxywrite unix -       -       n       -       1       proxymap
smtp      unix  -       -       y       -       -       smtp
relay     unix  -       -       y       -       -       smtp
        -o syslog_name=postfix/$service_name
#       -o smtp_helo_timeout=5 -o smtp_connect_timeout=5
showq     unix  n       -       y       -       -       showq
error     unix  -       -       y       -       -       error
retry     unix  -       -       y       -       -       error
discard   unix  -       -       y       -       -       discard
local     unix  -       n       n       -       -       local
virtual   unix  -       n       n       -       -       virtual
lmtp      unix  -       -       y       -       -       lmtp
anvil     unix  -       -       y       -       1       anvil
scache    unix  -       -       y       -       1       scache
postlog   unix-dgram n  -       n       -       1       postlogd
#
# ====================================================================
# Interfaces to non-Postfix software. Be sure to examine the manual
# pages of the non-Postfix software to find out what options it wants.
#
# maildrop. See the Postfix MAILDROP_README file for details.
# Also specify in main.cf: maildrop_destination_recipient_limit=1
#
#maildrop  unix  -       n       n       -       -       pipe
#  flags=DRXhu user=vmail argv=/usr/bin/maildrop -d \${recipient}
`;

interface PConf { w: Record<string, string>; zeile: Record<string, number>; warn: string[]; fatal: string | null; unbekannt: string[] }
export function pfLesen(t: string, datei2 = '/etc/postfix/main.cf'): PConf {
  const w: Record<string, string> = {}; const zeile: Record<string, number> = {}; const warn: string[] = []; let fatal: string | null = null;
  const logisch: { n: number; t: string }[] = [];
  t.split('\n').forEach((z, i) => {
    if (/^\s*#/.test(z) || !z.trim()) return;
    if (/^\s/.test(z) && logisch.length) logisch[logisch.length - 1].t += ' ' + z.trim();
    else logisch.push({ n: i + 1, t: z.trim() });
  });
  for (const l of logisch) {
    const m = l.t.match(/^([A-Za-z0-9_.-]+)\s*=\s*(.*)$/);
    if (!m) { fatal ??= `${datei2}, line ${l.n}: missing '=' after attribute name: "${l.t.split(/\s/)[0]}"`; continue; }
    const v = m[2].replace(/\s+/g, ' ').trim();
    if (m[1] in w) warn.push(`${datei2}, line ${l.n}: overriding earlier entry: ${m[1]}=${w[m[1]]}`);
    w[m[1]] = v; zeile[m[1]] = l.n;
  }
  const alleWerte = Object.values(w).join(' ') + ' ' + MASTER_CF;
  const unbekannt = Object.keys(w).filter((k) => !(k in DEF) && !['debugger_command', 'html_directory', 'sample_directory', 'meta_directory', 'shlib_directory', 'smtp_tls_CAfile'].includes(k) && !new RegExp(`\\$\\{?${k}\\b`).test(alleWerte));
  for (const k of unbekannt) warn.push(`${datei2}: unused parameter: ${k}=${w[k]}`);
  return { w, zeile, warn, fatal, unbekannt };
}
function roh(c: PConf, k: string): string { return k in c.w ? c.w[k] : DEF_WERT[k] ?? DEF[k] ?? ''; }
function wert(w: Welt, c: PConf, k: string, tiefe = 0): string {
  let v = roh(c, k);
  if (k === 'myorigin' && v.startsWith('/')) v = (text(w, v) ?? '').split('\n')[0].trim() || FQDN;
  return ausdehnen(w, c, v, tiefe);
}
function ausdehnen(w: Welt, c: PConf, v: string, tiefe = 0): string {
  if (tiefe > 12) return v;
  return v.replace(/\$\{(\w+)\}|\$(\w+)/g, (_m, a: string, b: string) => wert(w, c, a ?? b, tiefe + 1));
}
const liste = (v: string) => v.split(/[\s,]+/).filter(Boolean);
const konfJetzt = (w: Welt) => pfLesen(text(w, '/etc/postfix/main.cf') ?? '');
const konfGeladen = (w: Welt) => pfLesen(st(w).pf.konf ?? text(w, '/etc/postfix/main.cf') ?? '');

/** master.cf: aktive Dienste mit -o-Überschreibungen. */
interface MDienst { name: string; typ: string; cmd: string; o: Record<string, string>; zeile: string }
function masterLesen(t: string): MDienst[] {
  const out: MDienst[] = [];
  for (const z of t.split('\n')) {
    if (/^\s*#/.test(z) || !z.trim()) continue;
    if (/^\s/.test(z)) { const d = out[out.length - 1]; if (!d) continue; for (const m of z.matchAll(/-o\s+([\w.]+)=(\S*)/g)) d.o[m[1]] = m[2]; continue; }
    const f = z.trim().split(/\s+/); if (f.length < 8) continue;
    const breite = [10, 5, 7, 7, 7, 7, 7];
    out.push({ name: f[0], typ: f[1], cmd: f.slice(7).join(' '), o: {}, zeile: f.slice(0, 7).map((x, i) => x.padEnd(breite[i])).join(' ') + ' ' + f.slice(7).join(' ') });
  }
  return out;
}

/** Prüft, was smtpd beim Start eines Prozesses prüft. Gibt die fatale Meldung zurück. */
function smtpdFatal(w: Welt, c: PConf): string | null {
  const lvl = wert(w, c, 'smtpd_tls_security_level');
  if (lvl && !['none', 'may', 'encrypt', 'dane', 'dane-only', 'fingerprint', 'verify', 'secure'].includes(lvl)) return `Invalid TLS level "${lvl}"`;
  for (const n of ['message_size_limit', 'mailbox_size_limit', 'smtpd_recipient_limit']) { const v = wert(w, c, n); if (!/^\d+$/.test(v)) return `bad numerical configuration: ${n} = ${v}`; }
  for (const e of liste(wert(w, c, 'mynetworks'))) { if (e.startsWith('hash:') || e.startsWith('/')) continue; const r = imNetz('127.0.0.1', e); if (r === 'fehler') return `bad net/mask pattern: "${e}"`; }
  return null;
}
function tlsBereit(w: Welt, c: PConf): { ok: boolean; warn?: string } {
  const lvl = wert(w, c, 'smtpd_tls_security_level'); if (!lvl || lvl === 'none') return { ok: false };
  const cf = wert(w, c, 'smtpd_tls_cert_file'); const kf = wert(w, c, 'smtpd_tls_key_file') || cf;
  const ct = cf ? lesen(w, cf) : null; const kt = kf ? lesen(w, kf) : null;
  if (!ct || !/BEGIN CERTIFICATE/.test(ct)) return { ok: false, warn: `cannot get RSA certificate from file "${cf}": disabling TLS support` };
  if (!kt || !/BEGIN (RSA |EC )?PRIVATE KEY/.test(kt)) return { ok: false, warn: kt && /ENCRYPTED/.test(kt) ? `cannot get RSA private key from file "${kf}": disabling TLS support` : `cannot get RSA private key from file "${kf}": disabling TLS support` };
  return { ok: true };
}

// =====================================================================================================
// Postfix: Karten (postmap, postalias)
// =====================================================================================================
function karteLesen(t: string, datei2: string, alias: boolean): { db: Record<string, string>; warn: string[] } {
  const db: Record<string, string> = {}; const warn: string[] = []; const zeilen: { n: number; t: string }[] = [];
  t.split('\n').forEach((z, i) => { if (/^\s*#/.test(z) || !z.trim()) return; if (/^\s/.test(z) && zeilen.length) zeilen[zeilen.length - 1].t += ' ' + z.trim(); else zeilen.push({ n: i + 1, t: z.trim() }); });
  for (const z of zeilen) {
    const m = alias ? z.t.match(/^("[^"]+"|[^:\s]+)\s*:\s*(.*)$/) : z.t.match(/^(\S+)\s+(.*)$/);
    if (!m || !m[2].trim()) { warn.push(alias ? `${datei2}, line ${z.n}: need name:value pair` : `${datei2}, line ${z.n}: expected format: key whitespace value`); continue; }
    const k = m[1].replace(/^"|"$/g, '').toLowerCase();
    if (k in db) warn.push(`${datei2}, line ${z.n}: duplicate entry: "${k}"`);
    else db[k] = m[2].trim();
  }
  return { db, warn };
}
const DB_ENDUNG = (typ: string) => (typ === 'lmdb' ? '.lmdb' : typ === 'cdb' ? '.cdb' : '.db');
function karteSpez(s: string): { typ: string; datei: string } { const m = s.match(/^(\w+):(.+)$/); return m ? { typ: m[1], datei: m[2] } : { typ: 'hash', datei: s }; }
/** Sucht in einer Lookup-Tabelle. undefined: nicht gefunden, null: Tabelle nicht lesbar. */
function nachschlagen(w: Welt, spez: string, key: string): string | undefined | null {
  const { typ, datei: d } = karteSpez(spez);
  if (typ === 'nis' || typ === 'proxy') return undefined;
  if (typ === 'regexp' || typ === 'pcre') { const t = text(w, d); if (t === null) return null; for (const z of t.split('\n')) { const m = z.match(/^\/(.+)\/(\w*)\s+(.+)$/); if (m && new RegExp(m[1], m[2].includes('i') ? 'i' : '').test(key)) return m[3].trim(); } return undefined; }
  if (!hat(w, d + DB_ENDUNG(typ))) return null;
  const k = st(w).pf.karten[d]; if (!k) return null;
  return k.db[key.toLowerCase()];
}

// =====================================================================================================
// Postfix: Annahme und Zustellung
// =====================================================================================================
interface Client { ip: string; name: string }
const clientName = (ip: string) => (ip.startsWith('127.') ? 'localhost' : ip === WERKSTATT ? FQDN : ip === '192.168.1.41' ? 'max-pc.lab.example.org' : ip === '192.168.1.10' ? 'srv1.lab.example.org' : 'unknown');
const domainVon = (a: string) => (a.includes('@') ? a.split('@').pop()!.toLowerCase() : '');
const lokalTeil = (a: string) => (a.includes('@') ? a.slice(0, a.lastIndexOf('@')) : a);
type Klasse = 'lokal' | 'virtuell' | 'relay' | 'fremd';
function klasse(w: Welt, c: PConf, adr: string): Klasse {
  const d = domainVon(adr); if (!d) return 'lokal';
  if (liste(wert(w, c, 'mydestination')).map((x) => x.toLowerCase()).includes(d)) return 'lokal';
  if (vDomains(w, c).includes(d)) return 'virtuell';
  if (liste(wert(w, c, 'relay_domains')).map((x) => x.toLowerCase()).includes(d)) return 'relay';
  return 'fremd';
}
function vDomains(w: Welt, c: PConf): string[] {
  const out: string[] = [];
  for (const e of liste(wert(w, c, 'virtual_alias_domains'))) {
    if (/^\w+:/.test(e)) { const k = st(w).pf.karten[karteSpez(e).datei]; if (k) out.push(...Object.keys(k.db).filter((x) => !x.includes('@'))); } else out.push(e.toLowerCase());
  }
  return out;
}
function vAlias(w: Welt, c: PConf, adr: string): string | undefined | null {
  let r: string | undefined | null = undefined;
  for (const sp of liste(wert(w, c, 'virtual_alias_maps'))) {
    const x = nachschlagen(w, sp, adr.toLowerCase()); if (x === null) return null; if (x !== undefined) { r = x; break; }
    const y = nachschlagen(w, sp, '@' + domainVon(adr)); if (y === null) return null; if (y !== undefined) { r = y; break; }
  }
  return r;
}
function lokalBekannt(w: Welt, c: PConf, adr: string): boolean {
  const n = lokalTeil(adr).toLowerCase().split(wert(w, c, 'recipient_delimiter') || '\u0000')[0];
  if (benutzer(w, n)) return true;
  for (const sp of liste(wert(w, c, 'alias_maps'))) { const x = nachschlagen(w, sp, n); if (x) return true; }
  return false;
}
function imMynetworks(w: Welt, c: PConf, ip: string): boolean { return liste(wert(w, c, 'mynetworks')).some((e) => imNetz(ip, e) === true); }

interface Rcpt { code: number; text: string }
function rcptPruefen(w: Welt, c: PConf, cl: Client, von: string, an: string, helo: string, o: Record<string, string>, tls: boolean): Rcpt {
  const g = (k: string) => (k in o ? ausdehnen(w, c, o[k]) : wert(w, c, k));
  const kl = klasse(w, c, an);
  const unauth = kl === 'fremd';
  const relay = liste(g('smtpd_relay_restrictions')); const rcpt = liste(g('smtpd_recipient_restrictions'));
  const hatSchutz = [...relay, ...rcpt].some((x) => ['reject_unauth_destination', 'defer_unauth_destination', 'reject', 'defer', 'defer_if_permit', 'check_relay_domains'].includes(x));
  if (!hatSchutz) return { code: 451, text: '4.3.5 Server configuration error' };
  for (const reihe of [relay, rcpt]) {
    for (const r of reihe) {
      if (r === 'permit_mynetworks' && imMynetworks(w, c, cl.ip)) break;
      if (r === 'permit_sasl_authenticated') continue;
      if (r === 'permit_tls_clientcerts') continue;
      if (r === 'permit') break;
      if (r === 'reject') return { code: 554, text: `5.7.1 <${an}>: Recipient address rejected: Access denied` };
      if (r === 'defer') return { code: 450, text: `4.7.1 <${an}>: Recipient address rejected: Access denied` };
      if (r === 'reject_unauth_destination' && unauth) return { code: 554, text: `5.7.1 <${an}>: Relay access denied` };
      if (r === 'defer_unauth_destination' && unauth) return { code: 454, text: `4.7.1 <${an}>: Relay access denied` };
      if (r === 'reject_non_fqdn_recipient' && !domainVon(an).includes('.')) return { code: 504, text: `5.5.2 <${an}>: Recipient address rejected: need fully-qualified address` };
      if (r === 'reject_unknown_recipient_domain' && kl === 'fremd' && !/\.(example|org|com|net|de)$/.test(domainVon(an))) return { code: 450, text: `4.1.2 <${an}>: Recipient address rejected: Domain not found` };
      if (r === 'reject_non_fqdn_helo_hostname' && !helo.includes('.')) return { code: 504, text: `5.5.2 <${helo}>: Helo command rejected: need fully-qualified hostname` };
    }
  }
  void von; void tls;
  // Empfänger prüfen
  const va = vAlias(w, c, an);
  if (va === null) return { code: 451, text: `4.3.0 <${an}>: Temporary lookup failure` };
  if (kl === 'virtuell' && va === undefined) return { code: 550, text: `5.1.1 <${an}>: Recipient address rejected: User unknown in virtual alias table` };
  if (kl === 'lokal' && va === undefined && !lokalBekannt(w, c, an)) return { code: Number(wert(w, c, 'unknown_local_recipient_reject_code')) || 550, text: `5.1.1 <${an}>: Recipient address rejected: User unknown in local recipient table` };
  return { code: 250, text: '2.1.5 Ok' };
}

const queueId = (w: Welt) => { const s = st(w).pf; s.nr++; return ((0x4C1A39A157 + s.nr * 0x1F3D5) % 0xFFFFFFFFFF).toString(16).toUpperCase().padStart(10, '0'); };
interface Mail { id: string; von: string; an: string[]; kopf: string; body: string; groesse: number; client?: Client; helo?: string; tls?: boolean; uid?: number; msgid: string }
function kopfWert(kopf: string, n: string): string { const m = kopf.replace(/\n[ \t]+/g, ' ').match(new RegExp(`^${n}:\\s*(.*)$`, 'im')); return m ? m[1].trim() : ''; }
function msgId(w: Welt, id: string) { const d = new Date(w.uhr); const z = (x: number) => String(x).padStart(2, '0'); return `<${d.getUTCFullYear()}${z(d.getUTCMonth() + 1)}${z(d.getUTCDate())}${z(d.getUTCHours())}${z(d.getUTCMinutes())}${z(d.getUTCSeconds())}.${id}@${FQDN}>`; }
/** cleanup und qmgr: legt die Mail in die Warteschlange und stellt zu. */
function einreihen(w: Welt, m: Mail) {
  const kopfMid = kopfWert(m.kopf, 'Message-Id');
  if (!kopfMid) m.kopf += `\nMessage-Id: ${m.msgid}`; else m.msgid = kopfMid;
  if (!kopfWert(m.kopf, 'Date')) m.kopf += `\nDate: ${rfcDatum(w.uhr)}`;
  log(w, 'postfix/cleanup', pid(w), `${m.id}: message-id=${m.msgid}`);
  log(w, 'postfix/qmgr', 1420, `${m.id}: from=<${m.von}>, size=${m.groesse}, nrcpt=${m.an.length} (queue active)`);
  for (const r of m.an) zustellen(w, m, r, r, 0);
  log(w, 'postfix/qmgr', 1420, `${m.id}: removed`);
}
function ausliefernText(m: Mail, an: string, orig: string, empfangen: string) {
  return `Return-Path: <${m.von}>\nX-Original-To: ${orig}\nDelivered-To: ${an}\n${empfangen}${m.kopf.trim()}\n\n${m.body.replace(/\n?$/, '\n')}`;
}
function received(w: Welt, m: Mail, an: string) {
  if (!m.client) return `Received: by ${FQDN} (Postfix, from userid ${m.uid ?? 1000})\n\tid ${m.id}; ${rfcDatum(w.uhr)}\n`;
  return `Received: from ${m.helo || 'unknown'} (${m.client.name} [${m.client.ip}])\n\tby ${FQDN} (Postfix) with ${m.tls ? 'ESMTPS' : 'ESMTP'} id ${m.id}\n\tfor <${an}>; ${rfcDatum(w.uhr)}\n`;
}
function zustellen(w: Welt, m: Mail, an: string, orig: string, tiefe: number) {
  if (tiefe > 8) return;
  const c = konfGeladen(w); const kl = klasse(w, c, an);
  const va = vAlias(w, c, an);
  if (va) { for (const z of va.split(/[\s,]+/).filter(Boolean)) zustellen(w, m, z.includes('@') ? z : `${z}@${wert(w, c, 'myhostname')}`, orig, tiefe + 1); return; }
  if (kl === 'lokal') return lokal(w, m, an, orig, tiefe, c);
  if (kl === 'virtuell') { bounce(w, m, an, orig, 'local', '5.1.1', `User unknown in virtual alias table`); return; }
  fremd(w, m, an, orig, c);
}
const delays = (r = 'local') => (r === 'local' ? 'delay=0.03, delays=0.01/0.01/0/0.01' : 'delay=0.42, delays=0.05/0.01/0.21/0.15');
function sent(w: Welt, m: Mail, prog: string, an: string, orig: string, relay: string, text2: string, dsn = '2.0.0') {
  log(w, prog, pid(w), `${m.id}: to=<${an}>${orig.toLowerCase() !== an.toLowerCase() ? `, orig_to=<${orig}>` : ''}, relay=${relay}, ${delays(relay)}, dsn=${dsn}, status=sent (${text2})`);
}
function bounce(w: Welt, m: Mail, an: string, orig: string, relay: string, dsn: string, grund: string) {
  const p = relay === 'local' ? 'postfix/local' : relay === 'none' ? 'postfix/smtp' : relay.includes('dovecot') ? 'postfix/lmtp' : 'postfix/smtp';
  log(w, p, pid(w), `${m.id}: to=<${an}>${orig !== an ? `, orig_to=<${orig}>` : ''}, relay=${relay}, ${delays(relay)}, dsn=${dsn}, status=bounced (${grund})`);
  if (m.von && m.von !== 'MAILER-DAEMON' && klasse(w, konfGeladen(w), m.von) === 'lokal') {
    const id2 = queueId(w);
    log(w, 'postfix/bounce', pid(w), `${m.id}: sender non-delivery notification: ${id2}`);
    const kopf = `From: MAILER-DAEMON@${FQDN} (Mail Delivery System)\nSubject: Undelivered Mail Returned to Sender\nTo: ${m.von}\nAuto-Submitted: auto-replied`;
    const body = `This is the mail system at host ${FQDN}.\n\nI'm sorry to have to inform you that your message could not\nbe delivered to one or more recipients.\n\n<${orig}>: ${grund}\n`;
    const nb: Mail = { id: id2, von: '', an: [m.von], kopf, body, groesse: kopf.length + body.length + 300, msgid: msgId(w, id2) };
    log(w, 'postfix/cleanup', pid(w), `${id2}: message-id=${nb.msgid}`);
    log(w, 'postfix/qmgr', 1420, `${id2}: from=<>, size=${nb.groesse}, nrcpt=1 (queue active)`);
    zustellen(w, nb, m.von, m.von, 7);
    log(w, 'postfix/qmgr', 1420, `${id2}: removed`);
  }
}
function defer(w: Welt, m: Mail, an: string, orig: string, prog: string, relay: string, dsn: string, grund: string) {
  log(w, prog, pid(w), `${m.id}: to=<${an}>${orig !== an ? `, orig_to=<${orig}>` : ''}, relay=${relay}, ${delays(relay)}, dsn=${dsn}, status=deferred (${grund})`);
  st(w).pf.queue.push({ id: m.id, von: m.von, an, groesse: m.groesse, ms: w.uhr, grund });
}
function fremd(w: Welt, m: Mail, an: string, orig: string, c: PConf) {
  const rh2 = wert(w, c, 'relayhost').trim(); const d = domainVon(an);
  if (rh2) {
    const host = rh2.replace(/^\[|\](:\d+)?$/g, '').replace(/:\d+$/, '').replace(/\]$/, ''); const port = rh2.match(/:(\d+)$/)?.[1] ?? '25';
    if (/^(smtp\.provider\.example|198\.51\.100\.25)$/.test(host)) { sent(w, m, 'postfix/smtp', an, orig, `smtp.provider.example[198.51.100.25]:${port}`, `250 2.0.0 Ok: queued as 7F2A01C${m.id.slice(-3)}`); return; }
    defer(w, m, an, orig, 'postfix/smtp', 'none', '4.4.3', `Host or domain name not found. Name service error for name=${host} type=${rh2.startsWith('[') ? 'A' : 'MX'}: Host not found, try again`); return;
  }
  if (d === 'lab.example.org') { bounce(w, m, an, orig, `${FQDN}[${WERKSTATT}]:25`, '5.4.6', `mail for lab.example.org loops back to myself`); return; }
  defer(w, m, an, orig, 'postfix/smtp', 'none', '4.4.3', `Host or domain name not found. Name service error for name=${d} type=MX: Host not found, try again`);
}
function lokal(w: Welt, m: Mail, an: string, orig: string, tiefe: number, c: PConf) {
  const delim = wert(w, c, 'recipient_delimiter');
  const n0 = lokalTeil(an); const n = (delim ? n0.split(delim)[0] : n0).toLowerCase();
  const voll = an.includes('@') ? an : `${an}@${wert(w, c, 'myhostname')}`;
  // Aliase
  if (!n0.startsWith('\\')) {
    for (const sp of liste(wert(w, c, 'alias_maps'))) {
      const x = nachschlagen(w, sp, n);
      if (x) {
        const ziele = x.split(',').map((y) => y.trim()).filter(Boolean);
        for (const z of ziele) {
          if (z.startsWith('|')) { sent(w, m, 'postfix/local', voll, orig, 'local', `delivered to command: ${z.slice(1).replace(/^"|"$/g, '')}`); continue; }
          if (z.startsWith('/')) { const p = z; w.fs[p] = (text(w, p) ?? '') + mbox(w, m, voll, orig); sent(w, m, 'postfix/local', voll, orig, 'local', `delivered to file: ${p}`); continue; }
          if (z.toLowerCase() === n) { lokal(w, m, `\\${z}@${wert(w, c, 'myhostname')}`, orig, tiefe + 1, c); continue; }
          zustellen(w, m, z.includes('@') ? z : `${z}@${wert(w, c, 'myhostname')}`, orig, tiefe + 1);
        }
        return;
      }
    }
  }
  const u = benutzer(w, n.replace(/^\\/, ''));
  if (!u) { bounce(w, m, voll.replace(/^\\/, ''), orig, 'local', '5.1.1', `unknown user: "${n.replace(/^\\/, '')}"`); return; }
  const name = u[0]; const home = u[5];
  const anV = voll.replace(/^\\/, '');
  // ~/.forward
  const fw = text(w, `${home}/.forward`);
  if (!n0.startsWith('\\') && fw && fw.trim() && tiefe < 6) {
    const id2 = queueId(w);
    const ziele = fw.split(/[\n,]/).map((y) => y.trim()).filter(Boolean);
    sent(w, m, 'postfix/local', anV, orig, 'local', `forwarded as ${id2}`);
    for (const z of ziele) { if (z.startsWith('\\')) lokal(w, m, `${z}@${wert(w, c, 'myhostname')}`, orig, tiefe + 1, c); else zustellen(w, m, z.includes('@') ? z : `${z}@${wert(w, c, 'myhostname')}`, orig, tiefe + 1); }
    return;
  }
  const mt = wert(w, c, 'mailbox_transport');
  if (mt) {
    if (/^lmtp:unix:/.test(mt)) { lmtpZustellen(w, m, anV, orig, name, mt.replace(/^lmtp:unix:/, '')); return; }
    defer(w, m, anV, orig, 'postfix/local', 'local', '4.3.0', `mail transport unavailable`); return;
  }
  const cmd = wert(w, c, 'mailbox_command');
  if (cmd) {
    const prog = cmd.split(/\s+/)[0];
    if (!hat(w, prog)) { defer(w, m, anV, orig, 'postfix/local', 'local', '4.3.0', `temporary failure. Command output: sh: 1: ${prog}: not found `); return; }
    spoolSchreiben(w, name, mbox(w, m, anV, orig));
    sent(w, m, 'postfix/local', anV, orig, 'local', `delivered to command: ${cmd}`); return;
  }
  const hm = wert(w, c, 'home_mailbox');
  if (hm.endsWith('/')) { maildirSchreiben(w, name, `${home}/${hm.replace(/\/$/, '')}`, '', ausliefernText(m, anV, orig, received(w, m, orig))); sent(w, m, 'postfix/local', anV, orig, 'local', 'delivered to maildir'); return; }
  if (hm) { const p = `${home}/${hm}`; const neu = !hat(w, p); w.fs[p] = (text(w, p) ?? '') + mbox(w, m, anV, orig); if (neu) { const mm = meta(w, p); mm.mode = 0o600; mm.owner = name; mm.group = name; } sent(w, m, 'postfix/local', anV, orig, 'local', 'delivered to mailbox'); return; }
  const lim = Number(wert(w, c, 'mailbox_size_limit')) || 0; const sp = `${wert(w, c, 'mail_spool_directory')}/${name}`;
  if (lim && (text(w, sp)?.length ?? 0) + m.groesse > lim) { bounce(w, m, anV, orig, 'local', '5.2.2', `cannot update mailbox ${sp} for user ${name}. error writing message: File too large`); return; }
  spoolSchreiben(w, name, mbox(w, m, anV, orig));
  sent(w, m, 'postfix/local', anV, orig, 'local', 'delivered to mailbox');
}
function mbox(w: Welt, m: Mail, an: string, orig: string) { return `From ${m.von || 'MAILER-DAEMON'}  ${ctime(w.uhr)} ${new Date(w.uhr).getUTCFullYear()}\n${ausliefernText(m, an, orig, received(w, m, orig))}\n`; }
function spoolSchreiben(w: Welt, name: string, t: string) {
  const p = `/var/mail/${name}`; const neu = !hat(w, p); w.fs[p] = (text(w, p) ?? '') + t;
  if (neu) { const mm = meta(w, p); mm.mode = 0o600; mm.owner = name; mm.group = 'mail'; }
}
function maildirSchreiben(w: Welt, name: string, basis: string, ordner2: string, t: string) {
  const d = ordner2 ? `${basis}/.${ordner2}` : basis;
  for (const x of [basis, `${basis}/cur`, `${basis}/new`, `${basis}/tmp`, ...(ordner2 ? [d, `${d}/cur`, `${d}/new`, `${d}/tmp`] : [])]) if (!(x in w.fs)) ordner(w, x, 0o700, name, name);
  const sek = Math.floor(w.uhr / 1000); const n = Object.keys(w.fs).filter((p) => p.startsWith(`${d}/new/`) || p.startsWith(`${d}/cur/`)).length;
  const p = `${d}/new/${sek}.V803I${(0x1a2b0 + n).toString(16)}M${String(123456 + n * 7).padStart(6, '0')}.werkstatt`;
  w.fs[p] = t; const mm = meta(w, p); mm.mode = 0o600; mm.owner = name; mm.group = name; mm.mtime = w.uhr;
}

/** Eine eingereichte Mail (sendmail, mail, pickup). */
function einreichen(w: Welt, von: string, an: string[], roh2: string, uid: number) {
  const c = konfGeladen(w);
  const teile = roh2.replace(/\r/g, '').split(/\n\n/); const hatKopf = /^[\w-]+:/.test(teile[0]);
  let kopf = hatKopf ? teile[0] : ''; const body = hatKopf ? teile.slice(1).join('\n\n') : roh2;
  const absender = von.includes('@') ? von : `${von}@${wert(w, c, 'myorigin')}`;
  if (!kopfWert(kopf, 'From')) kopf = (kopf ? kopf + '\n' : '') + `From: ${absender}`;
  if (!kopfWert(kopf, 'To')) kopf += `\nTo: ${an.join(', ')}`;
  const id = queueId(w);
  const m: Mail = { id, von: absender, an: an.map((x) => (x.includes('@') ? x : `${x}@${wert(w, c, 'myorigin')}`)), kopf, body, groesse: kopf.length + body.length + 250, uid, msgid: msgId(w, id) };
  if (!st(w).pf.d.laeuft) { st(w).pf.drop.push(JSON.stringify(m)); return id; }
  log(w, 'postfix/pickup', 1419, `${id}: uid=${uid} from=<${von}>`);
  einreihen(w, m);
  return id;
}

// =====================================================================================================
// SMTP-Dialog
// =====================================================================================================
type Zeile = { r: '<-' | '->' | '<**' | '<~' | '~>' | '<~*' | '==='; t: string };
interface Sitzung { cl: Client; port: number; tls: boolean; helo: string; von: string | null; an: string[]; zaehler: Record<string, [number, number]>; o: Record<string, string>; zu: boolean }
/** Baut eine Verbindung auf. Gibt die Begrüßung oder einen Fehler zurück. */
function verbinden(w: Welt, cl: Client, port: number, ziel: string): { s?: Sitzung; aus: Zeile[]; fehler?: 'refused' | 'closed' } {
  const x = st(w); if (!x.pf.installiert || !x.pf.d.laeuft) return { aus: [], fehler: 'refused' };
  const c = konfGeladen(w);
  const ii = liste(wert(w, c, 'inet_interfaces')).map((y) => y.toLowerCase());
  const lokalZiel = ziel.startsWith('127.') || ziel === 'localhost';
  if (!(ii.includes('all') || ((ii.includes('loopback-only') || ii.includes('localhost') || ii.includes('127.0.0.1')) && lokalZiel) || ii.includes(ziel))) return { aus: [], fehler: 'refused' };
  const md = masterLesen(x.pf.master ?? MASTER_CF);
  const dienst2 = md.find((d) => d.typ === 'inet' && (port === 25 ? /^(smtp|25)$/.test(d.name.replace(/^127\.0\.0\.1:/, '')) : port === 587 ? /^(submission|587)$/.test(d.name.replace(/^127\.0\.0\.1:/, '')) : port === 465 ? /^(submissions|smtps|465)$/.test(d.name.replace(/^127\.0\.0\.1:/, '')) : false));
  if (!dienst2 || (dienst2.name.startsWith('127.0.0.1:') && !lokalZiel)) return { aus: [], fehler: 'refused' };
  const syslog = (dienst2.o.syslog_name ?? 'postfix').replace('$service_name', dienst2.name);
  const p = pid(w);
  const f = smtpdFatal(w, c);
  if (f) { log(w, `${syslog}/smtpd`, p, `fatal: ${f}`); log(w, 'postfix/master', 1301, `warning: process ${PIPELINE}/smtpd pid ${p} exit status 1\nwarning: ${PIPELINE}/smtpd: bad command startup -- throttling`); return { aus: [], fehler: 'closed' }; }
  const tb = tlsBereit(w, c); if (tb.warn) log(w, `${syslog}/smtpd`, p, `warning: ${tb.warn}`);
  log(w, `${syslog}/smtpd`, p, `connect from ${cl.name}[${cl.ip}]`);
  const s: Sitzung = { cl, port, tls: false, helo: '', von: null, an: [], zaehler: {}, o: { ...dienst2.o, _syslog: syslog, _pid: String(p) }, zu: false };
  return { s, aus: [{ r: '<-', t: `220 ${ausdehnen(w, c, wert(w, c, 'smtpd_banner'))}` }] };
}
function zaehle(s: Sitzung, k: string, gut: boolean) { const z = (s.zaehler[k] ??= [0, 0]); z[1]++; if (gut) z[0]++; }
function smtpBefehl(w: Welt, s: Sitzung, zeile: string, daten?: string): Zeile[] {
  const c = konfGeladen(w); const g = (k: string) => (k in s.o ? ausdehnen(w, c, s.o[k]) : wert(w, c, k));
  const sl = s.o._syslog; const p = Number(s.o._pid);
  const R = (t: string): Zeile => ({ r: /^[45]/.test(t) ? '<**' : s.tls ? '<~' : '<-', t });
  const cmd = zeile.trim().split(/\s+/)[0].toUpperCase(); const arg = zeile.trim().slice(cmd.length).trim();
  const lvl = g('smtpd_tls_security_level'); const tlsOk = tlsBereit(w, c).ok;
  switch (cmd) {
    case 'EHLO': case 'HELO': {
      if (!arg) { zaehle(s, cmd.toLowerCase(), false); return [R(`501 Syntax: ${cmd} hostname`)]; }
      s.helo = arg; zaehle(s, cmd.toLowerCase(), true);
      if (cmd === 'HELO') return [R(`250 ${wert(w, c, 'myhostname')}`)];
      const ext = ['PIPELINING', `SIZE ${g('message_size_limit')}`, ...(g('disable_vrfy_command') === 'yes' ? [] : ['VRFY']), 'ETRN', ...(tlsOk && !s.tls ? ['STARTTLS'] : []), ...(g('smtpd_sasl_auth_enable') === 'yes' && (s.tls || g('smtpd_tls_auth_only') !== 'yes') ? ['AUTH PLAIN LOGIN'] : []), 'ENHANCEDSTATUSCODES', '8BITMIME', 'DSN', 'SMTPUTF8', 'CHUNKING'];
      return [wert(w, c, 'myhostname'), ...ext].map((e, i, a) => R(`250${i === a.length - 1 ? ' ' : '-'}${e}`));
    }
    case 'STARTTLS': {
      if (!tlsOk || s.tls) { zaehle(s, 'starttls', false); return [R('502 5.5.1 Error: command not implemented')]; }
      zaehle(s, 'starttls', true); s.tls = true; s.helo = '';
      log(w, `${sl}/smtpd`, p, `Anonymous TLS connection established from ${s.cl.name}[${s.cl.ip}]: TLSv1.3 with cipher TLS_AES_256_GCM_SHA384 (256/256 bits)`);
      return [{ r: '<-', t: '220 2.0.0 Ready to start TLS' }];
    }
    case 'AUTH': zaehle(s, 'auth', false); return [R('503 5.5.1 Error: authentication not enabled')];
    case 'MAIL': {
      const m = arg.match(/^FROM:\s*<([^>]*)>(.*)$/i);
      if (!m) { zaehle(s, 'mail', false); return [R('501 5.5.4 Syntax: MAIL FROM:<address>')]; }
      if (lvl === 'encrypt' && !s.tls) { zaehle(s, 'mail', false); return [R('530 5.7.0 Must issue a STARTTLS command first')]; }
      if (s.von !== null) { zaehle(s, 'mail', false); return [R('503 5.5.1 Error: nested MAIL command')]; }
      const size = Number(m[2].match(/SIZE=(\d+)/i)?.[1] ?? 0); const lim = Number(g('message_size_limit'));
      if (lim && size > lim) { zaehle(s, 'mail', false); log(w, `${sl}/smtpd`, p, `NOQUEUE: reject: MAIL from ${s.cl.name}[${s.cl.ip}]: 552 5.3.4 Message size exceeds fixed limit; proto=ESMTP helo=<${s.helo}>`); return [R('552 5.3.4 Message size exceeds fixed limit')]; }
      s.von = m[1]; s.an = []; zaehle(s, 'mail', true); return [R('250 2.1.0 Ok')];
    }
    case 'RCPT': {
      const m = arg.match(/^TO:\s*<([^>]+)>/i);
      if (s.von === null) { zaehle(s, 'rcpt', false); return [R('503 5.5.1 Error: need MAIL command')]; }
      if (!m) { zaehle(s, 'rcpt', false); return [R('501 5.5.4 Syntax: RCPT TO:<address>')]; }
      const r = rcptPruefen(w, c, s.cl, s.von, m[1], s.helo, s.o, s.tls);
      if (r.code !== 250) { zaehle(s, 'rcpt', false); log(w, `${sl}/smtpd`, p, `NOQUEUE: reject: RCPT from ${s.cl.name}[${s.cl.ip}]: ${r.code} ${r.text}; from=<${s.von}> to=<${m[1]}> proto=ESMTP helo=<${s.helo}>`); return [R(`${r.code} ${r.text}`)]; }
      s.an.push(m[1]); zaehle(s, 'rcpt', true); return [R('250 2.1.5 Ok')];
    }
    case 'DATA': {
      if (s.von === null) { zaehle(s, 'data', false); return [R('503 5.5.1 Error: need RCPT command')]; }
      if (!s.an.length) { zaehle(s, 'data', false); return [R('554 5.5.1 Error: no valid recipients')]; }
      const aus: Zeile[] = [R('354 End data with <CR><LF>.<CR><LF>')];
      if (daten === undefined) return aus;
      const lim = Number(g('message_size_limit')); const groesse = daten.length + 300;
      if (lim && groesse > lim) { zaehle(s, 'data', false); s.von = null; s.an = []; aus.push(R('552 5.3.4 Error: message file too big')); return aus; }
      const id = queueId(w);
      const teile = daten.split(/\n\n/); const hatKopf = /^[\w-]+:/.test(teile[0]);
      const kopf = hatKopf ? teile[0] : ''; const body = hatKopf ? teile.slice(1).join('\n\n') : daten;
      log(w, `${sl}/smtpd`, p, `${id}: client=${s.cl.name}[${s.cl.ip}]`);
      const mail: Mail = { id, von: s.von, an: [...s.an], kopf, body, groesse, client: s.cl, helo: s.helo, tls: s.tls, msgid: msgId(w, id) };
      einreihen(w, mail);
      zaehle(s, 'data', true); s.von = null; s.an = [];
      aus.push(R(`250 2.0.0 Ok: queued as ${id}`)); return aus;
    }
    case 'RSET': zaehle(s, 'rset', true); s.von = null; s.an = []; return [R('250 2.0.0 Ok')];
    case 'NOOP': zaehle(s, 'noop', true); return [R('250 2.0.0 Ok')];
    case 'VRFY': {
      if (g('disable_vrfy_command') === 'yes') { zaehle(s, 'vrfy', false); return [R('502 5.5.1 VRFY command is disabled')]; }
      const a2 = arg.replace(/^<|>$/g, ''); const kl = klasse(w, c, a2.includes('@') ? a2 : `${a2}@${FQDN}`);
      const okk = kl === 'lokal' ? lokalBekannt(w, c, a2) : kl === 'virtuell' ? !!vAlias(w, c, a2) : true;
      zaehle(s, 'vrfy', okk);
      return [okk ? R(`252 2.0.0 ${a2}`) : R(`550 5.1.1 <${a2}>: Recipient address rejected: User unknown in local recipient table`)];
    }
    case 'QUIT': zaehle(s, 'quit', true); s.zu = true; return [R('221 2.0.0 Bye')];
    default: zaehle(s, 'unknown', false); return [R('502 5.5.2 Error: command not recognized')];
  }
}
function trennen(w: Welt, s: Sitzung) {
  const z = Object.entries(s.zaehler); const gut = z.reduce((a, [, v]) => a + v[0], 0); const alle = z.reduce((a, [, v]) => a + v[1], 0);
  log(w, `${s.o._syslog}/smtpd`, Number(s.o._pid), `disconnect from ${s.cl.name}[${s.cl.ip}]${z.map(([k, v]) => ` ${k}=${v[0] === v[1] ? v[0] : `${v[0]}/${v[1]}`}`).join('')} commands=${gut === alle ? gut : `${gut}/${alle}`}`);
}
/** Ein vollständiger Versuch, wie ihn ein Mailprogramm macht. Für Zustände und für die Clients im Labor. */
function versuch(w: Welt, cl: Client, ziel: string, port: number, von: string, an: string, groesse: number, tls: boolean, betreff = 'Test'): { code: number; text: string } {
  const v = verbinden(w, cl, port, ziel); if (!v.s) return { code: 0, text: v.fehler === 'refused' ? 'Connection refused' : 'Connection closed' };
  const s = v.s; const run = (z: string, d?: string) => smtpBefehl(w, s, z, d);
  let r = run(`EHLO ${cl.name === 'localhost' ? 'werkstatt' : cl.name.split('.')[0]}`);
  if (tls) { if (!r.some((x) => x.t.includes('STARTTLS'))) { trennen(w, s); return { code: 28, text: 'STARTTLS not offered' }; } run('STARTTLS'); r = run(`EHLO ${cl.name.split('.')[0]}`); }
  const schritte: [string, string?][] = [[`MAIL FROM:<${von}>`], [`RCPT TO:<${an}>`], ['DATA', `From: ${von}\nTo: ${an}\nSubject: ${betreff}\n\n${'x'.repeat(Math.max(0, groesse - 300))}`]];
  for (const [z, d] of schritte) { const a = run(z, d); const letzte = a[a.length - 1]; if (/^[45]/.test(letzte.t)) { run('QUIT'); trennen(w, s); const m = letzte.t.match(/^(\d+) (.*)$/)!; return { code: Number(m[1]), text: m[2] }; } }
  run('QUIT'); trennen(w, s); return { code: 250, text: 'Ok' };
}
function clientsVersuchen(w: Welt) {
  for (const v of st(w).versuche) { if (v.ok) continue; const r = versuch(w, { ip: v.ip, name: v.name }, WERKSTATT, 25, v.von, v.an, 900, false, v.betreff); if (r.code === 250) v.ok = true; }
}

// =====================================================================================================
// Sieve
// =====================================================================================================
type Tok = { t: 'id' | 'tag' | 'str' | 'num' | 'sym'; v: string; z: number };
type Arg = { t: 'tag'; v: string } | { t: 'str'; v: string[] } | { t: 'num'; v: number };
interface Test { name: string; args: Arg[]; tests: Test[]; z: number }
interface Cmd { name: string; args: Arg[]; test?: Test; block?: Cmd[]; z: number }
const SIEVE_EXT = ['fileinto', 'reject', 'envelope', 'encoded-character', 'vacation', 'subaddress', 'comparator-i;ascii-numeric', 'relational', 'regex', 'imap4flags', 'copy', 'include', 'variables', 'body', 'enotify', 'environment', 'mailbox', 'date', 'index', 'ihave', 'duplicate', 'mime', 'foreverypart', 'extracttext', 'ereject', 'vacation-seconds', 'spamtest', 'virustest'];
function sieveTokens(src: string): Tok[] | { fehler: string; z: number } {
  const out: Tok[] = []; let i = 0; let z = 1;
  while (i < src.length) {
    const ch = src[i];
    if (ch === '\n') { z++; i++; continue; }
    if (/\s/.test(ch)) { i++; continue; }
    if (ch === '#') { while (i < src.length && src[i] !== '\n') i++; continue; }
    if (src.startsWith('/*', i)) { const e = src.indexOf('*/', i + 2); if (e < 0) return { fehler: 'unterminated comment', z }; z += (src.slice(i, e).match(/\n/g) ?? []).length; i = e + 2; continue; }
    if (ch === '"') { let v = ''; let j = i + 1; const z0 = z; while (j < src.length && src[j] !== '"') { if (src[j] === '\\' && j + 1 < src.length) { v += src[j + 1]; j += 2; continue; } if (src[j] === '\n') z++; v += src[j++]; } if (j >= src.length) return { fehler: 'unexpected end of file (unterminated string)', z: z0 }; out.push({ t: 'str', v, z: z0 }); i = j + 1; continue; }
    if (/^text:/i.test(src.slice(i, i + 5))) { const nl = src.indexOf('\n', i); const ende = src.indexOf('\n.\n', nl - 1); const z0 = z; if (nl < 0 || ende < 0) return { fehler: 'unexpected end of file (unterminated multi-line string)', z }; const v = src.slice(nl + 1, ende + 1).replace(/^\.\./gm, '.'); z += (src.slice(i, ende + 3).match(/\n/g) ?? []).length; out.push({ t: 'str', v, z: z0 }); i = ende + 3; continue; }
    if (ch === ':') { const m = src.slice(i + 1).match(/^[A-Za-z_][\w]*/); if (!m) return { fehler: `unexpected character(s) starting with ':'`, z }; out.push({ t: 'tag', v: m[0].toLowerCase(), z }); i += 1 + m[0].length; continue; }
    if (/\d/.test(ch)) { const m = src.slice(i).match(/^(\d+)([KMG]?)/i)!; const f = { '': 1, K: 1024, M: 1048576, G: 1073741824 }[m[2].toUpperCase() as '' | 'K' | 'M' | 'G']; out.push({ t: 'num', v: String(Number(m[1]) * f), z }); i += m[0].length; continue; }
    if (/[A-Za-z_]/.test(ch)) { const m = src.slice(i).match(/^[A-Za-z_][\w]*/)!; out.push({ t: 'id', v: m[0].toLowerCase(), z }); i += m[0].length; continue; }
    if ('[](){};,'.includes(ch)) { out.push({ t: 'sym', v: ch, z }); i++; continue; }
    return { fehler: `unexpected character(s) starting with '${ch}'`, z };
  }
  return out;
}
const tokName = (t?: Tok) => (!t ? 'end of script' : t.t === 'id' ? `identifier '${t.v}'` : t.t === 'str' ? 'string' : t.t === 'num' ? `number ${t.v}` : t.t === 'tag' ? `tag ':${t.v}'` : `'${t.v}'`);
class SieveFehler extends Error { constructor(public z: number, m: string, public art: 'parse' | 'valid' = 'parse') { super(m); } }
function sieveParsen(src: string): Cmd[] {
  const tk = sieveTokens(src); if (!Array.isArray(tk)) throw new SieveFehler(tk.z, tk.fehler);
  let i = 0;
  const args = (): Arg[] => {
    const a: Arg[] = [];
    for (;;) {
      const t = tk[i]; if (!t) break;
      if (t.t === 'tag') { a.push({ t: 'tag', v: t.v }); i++; continue; }
      if (t.t === 'num') { a.push({ t: 'num', v: Number(t.v) }); i++; continue; }
      if (t.t === 'str') { a.push({ t: 'str', v: [t.v] }); i++; continue; }
      if (t.t === 'sym' && t.v === '[') {
        i++; const l: string[] = [];
        for (;;) { const u = tk[i]; if (!u || u.t !== 'str') throw new SieveFehler(u?.z ?? tk[i - 1].z, `expected string in string list, but found ${tokName(u)}.`); l.push(u.v); i++; const s = tk[i]; if (s?.t === 'sym' && s.v === ',') { i++; continue; } if (s?.t === 'sym' && s.v === ']') { i++; break; } throw new SieveFehler(s?.z ?? u.z, `expected ',' or end of string list ']', but found ${tokName(s)}.`); }
        a.push({ t: 'str', v: l }); continue;
      }
      break;
    }
    return a;
  };
  const test = (): Test => {
    const t = tk[i]; if (!t || t.t !== 'id') throw new SieveFehler(t?.z ?? tk[tk.length - 1]?.z ?? 1, `expected test command, but found ${tokName(t)}.`);
    i++; const a = args(); const tests: Test[] = [];
    if (tk[i]?.t === 'sym' && tk[i].v === '(') { i++; for (;;) { tests.push(test()); const s = tk[i]; if (s?.t === 'sym' && s.v === ',') { i++; continue; } if (s?.t === 'sym' && s.v === ')') { i++; break; } throw new SieveFehler(s?.z ?? t.z, `expected ',' or end of test list ')', but found ${tokName(s)}.`); } }
    else if (tk[i]?.t === 'id') tests.push(test());
    return { name: t.v, args: a, tests, z: t.z };
  };
  const befehle = (bisKlammer: boolean): Cmd[] => {
    const out: Cmd[] = [];
    for (;;) {
      const t = tk[i];
      if (!t) { if (bisKlammer) throw new SieveFehler(tk[tk.length - 1]?.z ?? 1, `expected end of compound block '}', but found end of script.`); return out; }
      if (t.t === 'sym' && t.v === '}') { if (bisKlammer) { i++; return out; } throw new SieveFehler(t.z, `unexpected '}' found at end of script.`); }
      if (t.t !== 'id') throw new SieveFehler(t.z, `expected identifier, but found ${tokName(t)}.`);
      i++; const c: Cmd = { name: t.v, args: args(), z: t.z };
      if (['if', 'elsif'].includes(t.v)) c.test = test();
      const n = tk[i];
      if (n?.t === 'sym' && n.v === ';') { i++; }
      else if (n?.t === 'sym' && n.v === '{') { i++; c.block = befehle(true); }
      else throw new SieveFehler(n?.z ?? t.z, `expected end of command ';' or the beginning of a compound block '{', but found ${n && n.t === 'sym' ? `'${n.v}'` : tokName(n)}.`);
      out.push(c);
    }
  };
  return befehle(false);
}
const BEFEHL_EXT: Record<string, string> = { fileinto: 'fileinto', reject: 'reject', ereject: 'ereject', vacation: 'vacation', addflag: 'imap4flags', setflag: 'imap4flags', removeflag: 'imap4flags', set: 'variables', notify: 'enotify' };
const TEST_EXT: Record<string, string> = { envelope: 'envelope', body: 'body', mailboxexists: 'mailbox', date: 'date', currentdate: 'date', duplicate: 'duplicate' };
function sieveValidieren(prog: Cmd[]) {
  const req = new Set<string>(); const gemeldet = new Set<string>(); let erste = true;
  const fehler: SieveFehler[] = [];
  const pruefeTest = (t: Test) => {
    const basis = ['header', 'address', 'exists', 'size', 'true', 'false', 'not', 'anyof', 'allof'];
    if (!basis.includes(t.name) && !(TEST_EXT[t.name] && req.has(TEST_EXT[t.name]))) { if (!gemeldet.has('t:' + t.name)) { gemeldet.add('t:' + t.name); fehler.push(new SieveFehler(t.z, `unknown test '${t.name}' (only reported once at first occurrence).`, 'valid')); } }
    if (t.name === 'size' && !t.args.some((a) => a.t === 'tag' && ['over', 'under'].includes(a.v))) fehler.push(new SieveFehler(t.z, `the size test requires either the :under or the :over tag to be specified.`, 'valid'));
    t.tests.forEach(pruefeTest);
  };
  const lauf = (cs: Cmd[], oben: boolean) => {
    let vorher = '';
    for (const c of cs) {
      if (c.name === 'require') {
        if (!oben || !erste) fehler.push(new SieveFehler(c.z, `require command: the require command can only be placed at top level at the beginning of the file.`, 'valid'));
        for (const a of c.args) if (a.t === 'str') for (const e of a.v) { if (SIEVE_EXT.includes(e.toLowerCase())) req.add(e.toLowerCase()); else fehler.push(new SieveFehler(c.z, `require command: unknown Sieve capability \`${e}'.`, 'valid')); }
        continue;
      }
      erste = false;
      const basis = ['if', 'elsif', 'else', 'keep', 'discard', 'stop', 'redirect'];
      if (!basis.includes(c.name) && !(BEFEHL_EXT[c.name] && req.has(BEFEHL_EXT[c.name]))) { if (!gemeldet.has(c.name)) { gemeldet.add(c.name); fehler.push(new SieveFehler(c.z, `unknown command '${c.name}' (only reported once at first occurrence).`, 'valid')); } }
      if ((c.name === 'elsif' || c.name === 'else') && !['if', 'elsif'].includes(vorher)) fehler.push(new SieveFehler(c.z, `${c.name} command: the ${c.name} command must follow an if or elseif command.`, 'valid'));
      if (['if', 'elsif', 'else'].includes(c.name) && !c.block) fehler.push(new SieveFehler(c.z, `${c.name} command: missing command block.`, 'valid'));
      if (['fileinto', 'redirect', 'reject'].includes(c.name) && !c.args.some((a) => a.t === 'str')) fehler.push(new SieveFehler(c.z, `${c.name} command: missing string argument.`, 'valid'));
      if (c.name === 'fileinto' && c.args.some((a) => a.t === 'tag' && a.v === 'create') && !req.has('mailbox')) fehler.push(new SieveFehler(c.z, `fileinto command: unknown tagged argument ':create' (no extension 'mailbox' loaded?).`, 'valid'));
      if (c.name === 'fileinto' && c.args.some((a) => a.t === 'tag' && a.v === 'copy') && !req.has('copy')) fehler.push(new SieveFehler(c.z, `fileinto command: unknown tagged argument ':copy' (no extension 'copy' loaded?).`, 'valid'));
      if (c.test) pruefeTest(c.test);
      if (c.block) lauf(c.block, false);
      vorher = c.name;
    }
  };
  lauf(prog, true);
  return fehler;
}
export function sieveUebersetzen(src: string): { prog?: Cmd[]; fehler: string[]; art?: 'parse' | 'valid' } {
  try { const prog = sieveParsen(src); const f = sieveValidieren(prog); if (f.length) return { fehler: f.map((e) => `line ${e.z}: error: ${e.message}`), art: 'valid' }; return { prog, fehler: [] }; }
  catch (e) { if (e instanceof SieveFehler) return { fehler: [`line ${e.z}: error: ${e.message}`], art: 'parse' }; throw e; }
}
interface Aktion { art: 'store' | 'redirect' | 'reject' | 'discard' | 'vacation'; ziel?: string; text?: string; tage?: number; betreff?: string; kopie?: boolean; anlegen?: boolean }
interface SMail { kopf: string; body: string; von: string; an: string; groesse: number }
function mailLesen(t: string, an = ''): SMail {
  const teile = t.replace(/\r/g, '').split(/\n\n/); const kopf = teile[0]; const body = teile.slice(1).join('\n\n');
  const rp = kopfWert(kopf, 'Return-Path').replace(/^<|>$/g, ''); const von = rp || (kopfWert(kopf, 'From').match(/<([^>]+)>/)?.[1] ?? kopfWert(kopf, 'From'));
  return { kopf, body, von, an: an || (kopfWert(kopf, 'Delivered-To') || kopfWert(kopf, 'To').match(/<([^>]+)>/)?.[1] || kopfWert(kopf, 'To')), groesse: t.length };
}
function vergleiche(art: string, wert2: string, schluessel: string): boolean {
  const a = wert2.toLowerCase(); const b = schluessel.toLowerCase();
  if (art === 'contains') return a.includes(b);
  if (art === 'matches') return new RegExp('^' + b.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$', 's').test(a);
  if (art === 'regex') { try { return new RegExp(schluessel, 'i').test(wert2); } catch { return false; } }
  return a === b;
}
function sieveAusfuehren(prog: Cmd[], m: SMail): { aktionen: Aktion[]; implizit: boolean } {
  const akt: Aktion[] = []; let implizit = true; let halt = false;
  const strs = (args: Arg[]) => args.filter((a): a is { t: 'str'; v: string[] } => a.t === 'str').map((a) => a.v);
  const tag = (args: Arg[], ...n: string[]) => args.find((a) => a.t === 'tag' && n.includes(a.v))?.v as string | undefined;
  const adressTeil = (adr: string, teil: string) => { const x = (adr.match(/<([^>]+)>/)?.[1] ?? adr).trim(); return teil === 'localpart' ? x.split('@')[0] : teil === 'domain' ? x.split('@')[1] ?? '' : x; };
  const testen = (t: Test): boolean => {
    const art = tag(t.args, 'is', 'contains', 'matches', 'regex') ?? 'is'; const [namen = [], schl = []] = strs(t.args);
    switch (t.name) {
      case 'true': return true; case 'false': return false;
      case 'not': return !testen(t.tests[0]);
      case 'anyof': return t.tests.some(testen);
      case 'allof': return t.tests.every(testen);
      case 'exists': return namen.every((n) => kopfWert(m.kopf, n) !== '');
      case 'size': { const n = (t.args.find((a) => a.t === 'num') as { v: number } | undefined)?.v ?? 0; return tag(t.args, 'over') ? m.groesse > n : m.groesse < n; }
      case 'header': return namen.some((n) => { const v = kopfWert(m.kopf, n); return v !== '' && schl.some((k) => vergleiche(art, v, k)); });
      case 'address': { const teil = tag(t.args, 'all', 'localpart', 'domain') ?? 'all'; return namen.some((n) => { const v = kopfWert(m.kopf, n); return v !== '' && v.split(',').some((x) => schl.some((k) => vergleiche(art, adressTeil(x, teil), k))); }); }
      case 'envelope': { const teil = tag(t.args, 'all', 'localpart', 'domain') ?? 'all'; return namen.some((n) => { const v = n.toLowerCase() === 'from' ? m.von : m.an; return schl.some((k) => vergleiche(art, adressTeil(v, teil), k)); }); }
      case 'body': return schl.some((k) => vergleiche(art === 'is' ? 'contains' : art, m.body, k));
    }
    return false;
  };
  const lauf = (cs: Cmd[]) => {
    let zweig = false;
    for (const c of cs) {
      if (halt) return;
      switch (c.name) {
        case 'require': break;
        case 'if': zweig = testen(c.test!); if (zweig) lauf(c.block!); break;
        case 'elsif': if (!zweig) { zweig = testen(c.test!); if (zweig) lauf(c.block!); } break;
        case 'else': if (!zweig) lauf(c.block!); zweig = true; break;
        case 'keep': akt.push({ art: 'store', ziel: 'INBOX' }); implizit = false; break;
        case 'discard': akt.push({ art: 'discard' }); implizit = false; break;
        case 'stop': halt = true; return;
        case 'fileinto': { const k = !!tag(c.args, 'copy'); akt.push({ art: 'store', ziel: strs(c.args)[0][0], kopie: k, anlegen: !!tag(c.args, 'create') }); if (!k) implizit = false; break; }
        case 'redirect': { const k = !!tag(c.args, 'copy'); akt.push({ art: 'redirect', ziel: strs(c.args)[0][0], kopie: k }); if (!k) implizit = false; break; }
        case 'reject': case 'ereject': akt.push({ art: 'reject', text: strs(c.args)[0][0] }); implizit = false; break;
        case 'vacation': {
          const i = c.args.findIndex((a) => a.t === 'tag' && a.v === 'days'); const tage = i >= 0 ? (c.args[i + 1] as { v: number }).v : 7;
          const si = c.args.findIndex((a) => a.t === 'tag' && a.v === 'subject'); const betreff = si >= 0 ? (c.args[si + 1] as { v: string[] }).v[0] : undefined;
          const rest = c.args.filter((a, k) => a.t === 'str' && !(k > 0 && c.args[k - 1].t === 'tag' && ['subject', 'from', 'handle', 'addresses'].includes((c.args[k - 1] as { v: string }).v)));
          akt.push({ art: 'vacation', text: (rest[rest.length - 1] as { v: string[] } | undefined)?.v[0] ?? '', tage, betreff });
          break;
        }
      }
    }
  };
  lauf(prog);
  // Doppelte Ablage zusammenfassen
  const ein: Aktion[] = []; for (const a of akt) if (!(a.art === 'store' && ein.some((b) => b.art === 'store' && b.ziel === a.ziel))) ein.push(a);
  return { aktionen: ein, implizit };
}
function aktionText(a: Aktion): string {
  switch (a.art) {
    case 'store': return ` * store message in folder: ${a.ziel}`;
    case 'redirect': return ` * redirect message to: <${a.ziel}>`;
    case 'reject': return ` * reject message with reason: ${a.text}`;
    case 'discard': return ' * discard';
    case 'vacation': return ` * send vacation message:\n    => seconds : ${(a.tage ?? 7) * 86400}\n    => subject : ${a.betreff ?? 'Automated reply'}\n    => handle  : ${a.text}${a.betreff ?? ''}<default-from><NO-MIME>\n\nSTART MESSAGE\n${a.text}\nEND MESSAGE`;
  }
}

// =====================================================================================================
// Dovecot
// =====================================================================================================
interface DKonf { w: Record<string, string>; sek: Record<string, Record<string, string>>; reihe: string[]; fehler: string | null }
const DC_DEF: Record<string, string> = {
  listen: '*, ::', protocols: '', mail_location: '', disable_plaintext_auth: 'yes', auth_mechanisms: 'plain', ssl: 'yes', ssl_cert: '', ssl_key: '', ssl_min_protocol: 'TLSv1.2',
  ssl_client_ca_dir: '', ssl_client_ca_file: '', ssl_dh: '', ssl_ca: '', ssl_prefer_server_ciphers: 'no', mail_plugins: '', lda_mailbox_autocreate: 'no', lda_mailbox_autosubscribe: 'no', auth_username_format: '%Lu', first_valid_uid: '500',
  last_valid_uid: '0', mail_privileged_group: '', mail_access_groups: '', login_greeting: 'Dovecot (Debian) ready.', postmaster_address: 'postmaster@%{if;%d;ne;;%d;%{hostname}}', recipient_delimiter: '+',
  log_path: 'syslog', info_log_path: '', debug_log_path: '', auth_verbose: 'no', auth_debug: 'no', auth_debug_passwords: 'no', mail_debug: 'no', verbose_ssl: 'no', mail_uid: '', mail_gid: '',
  mail_home: '', auth_default_realm: '', login_trusted_networks: '', lmtp_save_to_detail_mailbox: 'no', mbox_write_locks: 'fcntl', mail_max_userip_connections: '10', hostname: '',
  submission_host: '', auth_realms: '', base_dir: '/run/dovecot', instance_name: 'dovecot', shutdown_clients: 'yes', imap_idle_notify_interval: '2 mins', pop3_uidl_format: '%08Xu%08Xv',
  quota_full_tempfail: 'no', lmtp_rcpt_check_quota: 'no', sendmail_path: '/usr/sbin/sendmail', ssl_cipher_list: 'ALL:!kRSA:!SRP:!kDHd:!DSS:!aNULL:!eNULL:!EXPORT:!DES:!3DES:!MD5:!PSK:!RC4:!ADH:!LOW@STRENGTH',
  managesieve_notify_capability: '', managesieve_sieve_capability: '', mail_attribute_dict: '', auth_cache_size: '0', namespace: '',
};
const DC_SEKTION = ['protocol', 'service', 'inet_listener', 'unix_listener', 'fifo_listener', 'passdb', 'userdb', 'namespace', 'mailbox', 'plugin', 'dict', 'local', 'remote', 'auth_policy'];
function dcLesen(w: Welt): DKonf {
  const k: DKonf = { w: {}, sek: {}, reihe: [], fehler: null };
  const stapel: string[] = [];
  const lies = (p: string, pflicht: boolean): boolean => {
    const t = text(w, p); if (t === null) { if (pflicht) k.fehler ??= `Error in configuration file ${p}: Couldn't open include file ${p}: No such file or directory`; return true; }
    const zeilen = t.split('\n');
    for (let i = 0; i < zeilen.length; i++) {
      const z = zeilen[i].replace(/(^|\s)#.*$/, '').trim(); if (!z) continue;
      const fz = `Error in configuration file ${p} line ${i + 1}`;
      let m;
      if ((m = z.match(/^!include(_try)?\s+(\S+)$/))) {
        const ziel = m[2].startsWith('/') ? m[2] : `${p.slice(0, p.lastIndexOf('/'))}/${m[2]}`;
        if (ziel.includes('*')) { const re = new RegExp('^' + ziel.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^/]*') + '$'); const treffer = Object.keys(w.fs).filter((x) => re.test(x) && typeof w.fs[x] === 'string').sort(); if (!treffer.length && !m[1]) { k.fehler ??= `${fz}: No matches`; return false; } for (const x of treffer) if (!lies(x, true)) return false; }
        else if (!lies(ziel, !m[1])) return false;
        continue;
      }
      if (z === '}') { if (!stapel.length) { k.fehler ??= `${fz}: Unexpected '}'`; return false; } stapel.pop(); continue; }
      if ((m = z.match(/^([\w-]+)(?:\s+("[^"]*"|[^{\s]+))?\s*\{$/))) {
        if (!DC_SEKTION.includes(m[1])) { k.fehler ??= `${fz}: Unknown section name: ${m[1]}`; return false; }
        stapel.push(`${m[1]}${m[2] ? ' ' + m[2].replace(/^"|"$/g, '') : ''}`); const s = stapel.join('/'); if (!(s in k.sek)) { k.sek[s] = {}; k.reihe.push(s); }
        continue;
      }
      if ((m = z.match(/^([\w-]+)\s*=\s*(.*)$/))) {
        const n = m[1]; let v = m[2].trim().replace(/^"(.*)"$/, '$1');
        const ziel2 = stapel.length ? k.sek[stapel.join('/')] : k.w;
        v = v.replace(/\$(\w+)/g, (_x, a: string) => (stapel.length ? ziel2[a] ?? k.w[a] ?? DC_DEF[a] ?? '' : k.w[a] ?? DC_DEF[a] ?? ''));
        if (!stapel.length && !(n in DC_DEF)) { k.fehler ??= `${fz}: Unknown setting: ${n}`; return false; }
        if (stapel.length && stapel[0].startsWith('protocol') && !(n in DC_DEF)) { k.fehler ??= `${fz}: Unknown setting: ${n}`; return false; }
        if (v.startsWith('<')) { const f = v.slice(1).trim(); if (!hat(w, f)) { k.fehler ??= `${fz}: ${n}: Can't open file ${f}: No such file or directory`; return false; } }
        if (n === 'ssl' && !['yes', 'no', 'required'].includes(v)) { k.fehler ??= `${fz}: ssl: Invalid value: ${v}`; return false; }
        if (['disable_plaintext_auth', 'lda_mailbox_autocreate', 'auth_verbose', 'mail_debug', 'auth_debug'].includes(n) && !['yes', 'no'].includes(v)) { k.fehler ??= `${fz}: ${n}: Invalid boolean value: ${v} (use yes or no)`; return false; }
        ziel2[n] = /^\$/.test(m[2].trim()) ? v : v.trim(); continue;
      }
      k.fehler ??= `${fz}: Expecting '='`; return false;
    }
    return true;
  };
  if (!lies('/etc/dovecot/dovecot.conf', true)) return k;
  if (stapel.length && !k.fehler) k.fehler = `Error in configuration file /etc/dovecot/dovecot.conf: Missing '}'`;
  return k;
}
const dcW = (k: DKonf, n: string) => (n in k.w ? k.w[n] : DC_DEF[n] ?? '');
const dcProtokolle = (k: DKonf) => liste(dcW(k, 'protocols'));
function dcMailOrt(w: Welt, k: DKonf, u: string[]): { art: 'maildir' | 'mbox'; basis: string; inbox: string } {
  const v = dcW(k, 'mail_location') || (rh(w) ? '' : '');
  const home = u[5];
  const ers = (x: string) => x.replace(/^~/, home).replace(/%u/g, u[0]).replace(/%n/g, u[0]).replace(/%h/g, home);
  let m;
  if ((m = v.match(/^maildir:([^:]+)/))) return { art: 'maildir', basis: ers(m[1]), inbox: ers(m[1]) };
  if ((m = v.match(/^mbox:([^:]+)(?::INBOX=([^:]+))?/))) return { art: 'mbox', basis: ers(m[1]), inbox: ers(m[2] ?? `/var/mail/${u[0]}`) };
  // automatische Erkennung wie Dovecot: ~/Maildir, sonst /var/mail
  if (`${home}/Maildir` in w.fs) return { art: 'maildir', basis: `${home}/Maildir`, inbox: `${home}/Maildir` };
  return { art: 'mbox', basis: `${home}/mail`, inbox: `/var/mail/${u[0]}` };
}
function ordnerListe(w: Welt, k: DKonf, u: string[]): string[] {
  const o = dcMailOrt(w, k, u); const out = ['INBOX'];
  if (o.art === 'maildir') { for (const p of Object.keys(w.fs)) { const m = p.match(new RegExp(`^${o.basis.replace(/[.+^${}()|[\]\\]/g, '\\$&')}/\\.([^/]+)$`)); if (m && w.fs[p] === null) out.push(m[1].replace(/\./g, '/')); } }
  else for (const p of Object.keys(w.fs)) { if (p.startsWith(o.basis + '/') && typeof w.fs[p] === 'string' && !p.slice(o.basis.length + 1).startsWith('.')) out.push(p.slice(o.basis.length + 1)); }
  return [...new Set(out)];
}
function anzahl(w: Welt, k: DKonf, u: string[], box: string): { alle: number; neu: number } | null {
  const o = dcMailOrt(w, k, u);
  if (o.art === 'maildir') { const d = box === 'INBOX' ? o.basis : `${o.basis}/.${box.replace(/\//g, '.')}`; if (!(d in w.fs)) return null; const n = Object.keys(w.fs).filter((p) => p.startsWith(`${d}/new/`) && typeof w.fs[p] === 'string').length; const c = Object.keys(w.fs).filter((p) => p.startsWith(`${d}/cur/`) && typeof w.fs[p] === 'string').length; return { alle: n + c, neu: n }; }
  const p = box === 'INBOX' ? o.inbox : `${o.basis}/${box}`; const t = text(w, p); if (t === null) return box === 'INBOX' ? { alle: 0, neu: 0 } : null;
  const n = (t.match(/^From /gm) ?? []).length; return { alle: n, neu: n };
}
function dcStarten(w: Welt): string | null {
  const s = st(w); const d = s.dc.d; if (d.laeuft) return null;
  const k = dcLesen(w);
  if (k.fehler) { log(w, 'doveconf', pid(w), `Fatal: ${k.fehler}`, d); log(w, 'systemd', 1, 'dovecot.service: Main process exited, code=exited, status=89/n/a\ndovecot.service: Failed with result \'exit-code\'.', d); return k.fehler; }
  d.pid = pid(w); d.laeuft = true; s.dc.geladen = k;
  log(w, 'dovecot', d.pid, `master: Dovecot v${dcVersion(w)} starting up for ${dcProtokolle(k).join(', ')}${dcProtokolle(k).length ? '' : ''} (core dumps disabled)`, d);
  w.prozesse.push({ pid: d.pid, user: 'root', cmd: '/usr/sbin/dovecot -F', ppid: 1, ni: 0, tty: '?', stat: 'Ss', start: '08:30', cpu: 0, mem: 0.1, vsz: 7600, rss: 3100 });
  return null;
}
function dcAnhalten(w: Welt) { const d = st(w).dc.d; if (!d.laeuft) return; d.laeuft = false; log(w, 'dovecot', d.pid, 'master: Warning: Killed with signal 15 (by pid=1 uid=0 code=kill)', d); w.prozesse = w.prozesse.filter((p) => !p.cmd.startsWith('/usr/sbin/dovecot')); }
function sitzungSicher(von: string) { return von.startsWith('127.') || von === WERKSTATT || von === 'localhost'; }
function imapLogin(w: Welt, user: string, pw: string, von: string, tls: boolean): { ok: boolean; grund: string } {
  const s = st(w); const k = s.dc.geladen; if (!s.dc.d.laeuft || !k) return { ok: false, grund: 'Connection refused' };
  if (!dcProtokolle(k).includes('imap')) return { ok: false, grund: 'Connection refused' };
  const ssl = dcW(k, 'ssl');
  if (tls && ssl === 'no') return { ok: false, grund: 'STARTTLS not offered' };
  const sicher = sitzungSicher(von) || tls;
  if (!sicher && (dcW(k, 'disable_plaintext_auth') === 'yes' || ssl === 'required')) return { ok: false, grund: 'Plaintext authentication disallowed on non-secure (SSL/TLS) connections.' };
  if (ssl === 'required' && !tls && !sitzungSicher(von)) return { ok: false, grund: 'TLS required' };
  if (!benutzer(w, user) || s.pw[user] !== pw) return { ok: false, grund: 'Authentication failed.' };
  return { ok: true, grund: '' };
}
function lmtpZustellen(w: Welt, m: Mail, an: string, orig: string, name: string, pfad: string) {
  const s = st(w); const k = s.dc.geladen; const relay = `${FQDN}[${pfad}]`;
  const lsn = k ? Object.keys(k.sek).find((x) => x.startsWith('service lmtp/unix_listener ') && x.endsWith(pfad.startsWith('/') ? pfad : `/var/spool/postfix/${pfad}`)) : undefined;
  if (!s.dc.d.laeuft || !k || !dcProtokolle(k).includes('lmtp') || !lsn) { defer(w, m, an, orig, 'postfix/lmtp', 'none', '4.4.1', `connect to ${relay}: No such file or directory`); return; }
  const u = benutzer(w, name)!;
  const lp = pid(w); const sid = `${lp}><${'kL6aMBdHTWnUEAAA5r3KAg'}`;
  const mtext = ausliefernText(m, an, orig, received(w, m, orig));
  const ablegen = (box: string, anlegen: boolean): boolean => {
    const o = dcMailOrt(w, k, u);
    if (box !== 'INBOX' && !ordnerListe(w, k, u).includes(box) && !anlegen && dcW(k, 'lda_mailbox_autocreate') !== 'yes') return false;
    if (o.art === 'maildir') maildirSchreiben(w, name, o.basis, box === 'INBOX' ? '' : box.replace(/\//g, '.'), mtext);
    else { const p = box === 'INBOX' ? o.inbox : `${o.basis}/${box}`; const neu = !hat(w, p); if (p !== o.inbox && !(o.basis in w.fs)) ordner(w, o.basis, 0o700, name, name); w.fs[p] = (text(w, p) ?? '') + mbox(w, m, an, orig); if (neu) { const mm = meta(w, p); mm.mode = 0o600; mm.owner = name; mm.group = p.startsWith('/var/mail') ? 'mail' : name; } }
    return true;
  };
  const plug = liste(k.sek['protocol lmtp']?.mail_plugins ?? dcW(k, 'mail_plugins'));
  const svPfad = ((k.sek.plugin?.sieve ?? '').match(/active=([^;]+)/)?.[1] ?? (k.sek.plugin?.sieve?.startsWith('file:') ? '' : k.sek.plugin?.sieve ?? '')).replace(/^~/, u[5]);
  let erledigt = false;
  if (plug.includes('sieve') && hat(w, '/usr/lib/dovecot/modules/lib90_sieve_plugin.so') && svPfad) {
    const src = lesen(w, svPfad);
    if (src !== null) {
      const r = sieveUebersetzen(src);
      if (!r.prog) { log(w, 'dovecot', lp, `lmtp(${name})<${sid}>: Error: sieve: failed to compile sieve script ${svPfad}`, s.dc.d); log(w, 'dovecot', lp, `lmtp(${name})<${sid}>: Error: sieve: ${svPfad.split('/').pop()?.replace(/\.sieve$/, '')}: ${r.fehler[0]}`, s.dc.d); }
      else {
        const e = sieveAusfuehren(r.prog, mailLesen(mtext, orig)); erledigt = true;
        const akt = [...e.aktionen, ...(e.implizit ? [{ art: 'store', ziel: 'INBOX' } as Aktion] : [])];
        for (const a of akt) {
          if (a.art === 'store') { if (ablegen(a.ziel!, !!a.anlegen)) log(w, 'dovecot', lp, `lmtp(${name})<${sid}>: sieve: msgid=${m.msgid}: ${a.ziel === 'INBOX' && e.implizit && a === akt[akt.length - 1] ? 'stored mail into mailbox \'INBOX\'' : `stored mail into mailbox '${a.ziel}'`}`, s.dc.d); else { log(w, 'dovecot', lp, `lmtp(${name})<${sid}>: Error: sieve: msgid=${m.msgid}: failed to store into mailbox '${a.ziel}': Mailbox doesn't exist: ${a.ziel}`, s.dc.d); ablegen('INBOX', false); log(w, 'dovecot', lp, `lmtp(${name})<${sid}>: sieve: msgid=${m.msgid}: stored mail into mailbox 'INBOX'`, s.dc.d); } }
          else if (a.art === 'discard') log(w, 'dovecot', lp, `lmtp(${name})<${sid}>: sieve: msgid=${m.msgid}: marked message to be discarded if not explicitly delivered (discard action)`, s.dc.d);
          else if (a.art === 'redirect') { log(w, 'dovecot', lp, `lmtp(${name})<${sid}>: sieve: msgid=${m.msgid}: forwarded to <${a.ziel}>`, s.dc.d); einreichen(w, m.von || name, [a.ziel!], `${m.kopf}\n\n${m.body}`, 0); }
          else if (a.art === 'reject') { log(w, 'dovecot', lp, `lmtp(${name})<${sid}>: sieve: msgid=${m.msgid}: rejected message from <${m.von}> (reject)`, s.dc.d); if (m.von) einreichen(w, 'MAILER-DAEMON', [m.von], `Subject: Automatically rejected mail\nAuto-Submitted: auto-replied (rejected)\n\nYour message to <${an}> was automatically rejected:\n${a.text}`, 0); }
          else if (a.art === 'vacation') { if (m.von && !/^(MAILER-DAEMON|.*-request|owner-.*)/i.test(m.von)) { log(w, 'dovecot', lp, `lmtp(${name})<${sid}>: sieve: msgid=${m.msgid}: sent vacation response to <${m.von}>`, s.dc.d); einreichen(w, `${name}@${FQDN}`, [m.von], `Subject: ${a.betreff ?? 'Automated reply'}\nAuto-Submitted: auto-replied (vacation)\n\n${a.text}`, 0); } }
        }
      }
    }
  }
  if (!erledigt) { ablegen('INBOX', false); log(w, 'dovecot', lp, `lmtp(${name})<${sid}>: msgid=${m.msgid}: saved mail to INBOX`, s.dc.d); }
  sent(w, m, 'postfix/lmtp', an, orig, relay, `250 2.0.0 <${an}> kL6aMBdHTWnUEAAA5r3KAg Saved`);
}

// =====================================================================================================
// Start der Welt
// =====================================================================================================
const SNAKE_CERT = '-----BEGIN CERTIFICATE-----\nMIIC2jCCAcKgAwIBAgIUWerkstattSnakeoilZertifikatAAAAAAAAAAAAAAAAAAA\nU25ha2VvaWwgZsO8ciB3ZXJrc3RhdHQubGFiLmV4YW1wbGUub3JnCg==\n-----END CERTIFICATE-----\n';
const SNAKE_KEY = '-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDSnakeoilKeyAAA\nU25ha2VvaWwtU2NobMO8c3NlbAo=\n-----END PRIVATE KEY-----\n';
const ALIASES = `# See man 5 aliases for format
postmaster:    root
`;
const MAILS: Record<string, string> = {
  'rechnung.eml': 'Return-Path: <buchhaltung@lieferant.example>\nFrom: Buchhaltung Lieferant <buchhaltung@lieferant.example>\nTo: lena@lab.example.org\nSubject: Rechnung 2026-1187\nMessage-ID: <r1187@lieferant.example>\nDate: Tue, 01 Dec 2026 09:14:00 +0100\n\nGuten Tag,\nanbei die Rechnung 2026-1187 über 412,30 Euro.\n',
  'newsletter.eml': 'Return-Path: <news@werkzeugmarkt.example>\nFrom: Werkzeugmarkt <news@werkzeugmarkt.example>\nTo: lena@lab.example.org\nSubject: Angebote der Woche\nList-Id: <angebote.werkzeugmarkt.example>\nPrecedence: bulk\nMessage-ID: <n4412@werkzeugmarkt.example>\n\nDiese Woche: Akkuschrauber zum halben Preis.\n',
  'max.eml': 'Return-Path: <max@lab.example.org>\nFrom: Max Brandt <max@lab.example.org>\nTo: lena@lab.example.org\nSubject: Schichtplan Dezember\nMessage-ID: <s12@max-pc.lab.example.org>\n\nHallo Lena, der Schichtplan hängt an der Tür.\n',
  'werbung.eml': 'Return-Path: <gewinn@preise-online.example>\nFrom: Gewinnspiel <gewinn@preise-online.example>\nTo: lena@lab.example.org\nSubject: Sie haben gewonnen!\nX-Spam-Flag: YES\nMessage-ID: <x99@preise-online.example>\n\nKlicken Sie hier.\n',
};
export function mailStarten(w: Welt, o: MailOptionen) {
  const s: MStand = { opt: o, pf: { installiert: false, d: dienst(), konf: null, master: null, karten: {}, queue: [], nr: 0, drop: [] }, dc: { installiert: false, d: dienst(), geladen: null }, pw: { lena: 'geheim', max: 'passwort', anna: 'Buero2026', tom: 'Lager2026' }, versuche: [] };
  (w as MW).mail = s;
  for (const [n, uid, name] of [['max', 1001, 'Max Brandt'], ['anna', 1002, 'Anna Weber'], ['tom', 1003, 'Tom Lager']] as const) {
    if (!benutzer(w, n)) {
      w.fs['/etc/passwd'] = (text(w, '/etc/passwd') ?? '') + `${n}:x:${uid}:${uid}:${name},,,:/home/${n}:/bin/bash\n`;
      w.fs['/etc/group'] = (text(w, '/etc/group') ?? '') + `${n}:x:${uid}:\n`;
      ordner(w, `/home/${n}`, 0o750, n, n);
    }
  }
  const hosts = text(w, '/etc/hosts') ?? '';
  if (!hosts.includes(FQDN)) w.fs['/etc/hosts'] = hosts.replace(/^(127\.0\.1\.1\s+)(\S+)/m, `$1${FQDN} $2`);
  if (!text(w, '/etc/hosts')!.includes('max-pc')) w.fs['/etc/hosts'] += '192.168.1.10\tsrv1.lab.example.org srv1\n192.168.1.41\tmax-pc.lab.example.org max-pc\n';
  datei(w, '/etc/ssl/certs/ssl-cert-snakeoil.pem', SNAKE_CERT); datei(w, '/etc/ssl/private/ssl-cert-snakeoil.key', SNAKE_KEY, 0o640, 'root', 'ssl-cert');
  if (o.postfix || o.boss || o.dovecot || o.sieve || o.lmtp) pfInstallieren(w, true);
  datei(w, '/home/lena/Lageplan.pdf', '\u0007BIN:3145728', 0o644, 'lena', 'lena');
  const c = () => text(w, '/etc/postfix/main.cf') ?? '';
  const setze = (k: string, v: string) => { w.fs['/etc/postfix/main.cf'] = postconfSetzen(c(), k, v); };
  if (o.postfix === 'lan' || o.dovecot || o.sieve || o.lmtp || o.boss) { setze('mynetworks', '127.0.0.0/8 [::ffff:127.0.0.0]/104 [::1]/128 192.168.1.0/24'); setze('mydestination', '$myhostname, $mydomain, werkstatt, localhost.localdomain, localhost'); }
  if (o.maildir || o.lmtp) setze('home_mailbox', 'Maildir/');
  if (o.dovecot || o.sieve || o.lmtp || o.boss) dcInstallieren(w, ['dovecot-core', 'dovecot-imapd']);
  if ((o.maildir || o.lmtp) && hat(w, '/etc/dovecot/conf.d/10-mail.conf')) { const f = '/etc/dovecot/conf.d/10-mail.conf'; w.fs[f] = (text(w, f) ?? '').replace(/^mail_location = .*$/m, 'mail_location = maildir:~/Maildir'); }
  if (o.sieve || o.lmtp || o.boss) dcInstallieren(w, ['dovecot-sieve']);
  if (o.lmtp || o.boss) {
    dcInstallieren(w, ['dovecot-lmtpd']);
    const f = '/etc/dovecot/conf.d/10-master.conf'; w.fs[f] = (text(w, f) ?? '').replace('  unix_listener lmtp {\n    #mode = 0666\n  }', '  unix_listener /var/spool/postfix/private/dovecot-lmtp {\n    mode = 0600\n    user = postfix\n    group = postfix\n  }');
    const g = '/etc/dovecot/conf.d/20-lmtp.conf'; w.fs[g] = (text(w, g) ?? '').replace('  #mail_plugins = $mail_plugins', '  mail_plugins = $mail_plugins sieve');
    setze('mailbox_transport', 'lmtp:unix:private/dovecot-lmtp');
  }
  if (o.sieve || o.lmtp || o.boss) { ordner(w, '/home/lena/mails', 0o755, 'lena', 'lena'); for (const [n, t] of Object.entries(MAILS)) datei(w, `/home/lena/mails/${n}`, t, 0o644, 'lena', 'lena'); }
  if (o.boss) bossWelt(w);
  // Sauber starten: Protokolle leeren, dann die Dienste so starten wie beim Hochfahren
  s.pf.d = { ...dienst(), enabled: true }; s.dc.d = { ...dienst(), enabled: true }; s.dc.geladen = null;
  w.prozesse = w.prozesse.filter((p) => !p.cmd.includes('postfix/sbin/master') && !p.cmd.startsWith('qmgr') && !p.cmd.startsWith('/usr/sbin/dovecot'));
  if (s.pf.installiert) datei(w, logPfad(w), '', 0o640, 'root', 'adm');
  if (s.pf.installiert && !rh(w)) pfStarten(w);
  if (s.dc.installiert && !rh(w)) dcStarten(w);
  if (o.postfix === true && !o.boss) s.versuche.push({ ip: '192.168.1.41', name: 'max-pc.lab.example.org', helo: 'max-pc', von: 'max@lab.example.org', an: 'bestellung@lieferant.example', betreff: 'Bestellung Schrauben' });
  if (o.boss) s.versuche.push({ ip: '192.168.1.41', name: 'max-pc.lab.example.org', helo: 'max-pc', von: 'max@lab.example.org', an: 'versand@lager.example.org', betreff: 'Lieferung Halle 2' });
  if (s.pf.d.laeuft) clientsVersuchen(w);
}
function pfInstallieren(w: Welt, still = false) {
  const s = st(w); if (s.pf.installiert) return; s.pf.installiert = true;
  K.installieren(w, ['postfix']);
  for (const p of ['/usr/sbin/postfix', '/usr/sbin/postconf', '/usr/sbin/postmap', '/usr/sbin/postalias', '/usr/sbin/postsuper', '/usr/sbin/postqueue', '/usr/sbin/sendmail', '/usr/bin/mailq', '/usr/bin/newaliases', '/usr/sbin/postcat', '/usr/sbin/postdrop', `${PIPELINE}/master`, `${PIPELINE}/smtpd`, `${PIPELINE}/local`, `${PIPELINE}/smtp`, `${PIPELINE}/qmgr`, `${PIPELINE}/pickup`, `${PIPELINE}/cleanup`, `${PIPELINE}/lmtp`]) bin(w, p);
  datei(w, '/etc/postfix/main.cf', MAIN_CF(w)); datei(w, '/etc/postfix/master.cf', MASTER_CF);
  if (!rh(w)) datei(w, '/etc/mailname', `${FQDN}\n`);
  datei(w, '/etc/aliases', ALIASES); datei(w, '/etc/aliases.db', '\u0007BIN:12288');
  s.pf.karten['/etc/aliases'] = { quelle: ALIASES, db: karteLesen(ALIASES, '/etc/aliases', true).db };
  for (const d of ['active', 'bounce', 'corrupt', 'defer', 'deferred', 'flush', 'hold', 'incoming', 'private', 'saved', 'trace']) ordner(w, `/var/spool/postfix/${d}`, 0o700, 'postfix', 'root');
  ordner(w, '/var/spool/postfix/maildrop', 0o730, 'postfix', 'postdrop'); ordner(w, '/var/spool/postfix/public', 0o710, 'postfix', 'postdrop');
  ordner(w, '/var/mail', 0o2775, 'root', 'mail');
  if (!(logPfad(w) in w.fs)) datei(w, logPfad(w), '', 0o640, 'root', 'adm');
  bin(w, '/usr/bin/swaks');
  void still;
}
function pfStarten(w: Welt): string | null {
  const s = st(w); const d = s.pf.d; if (d.laeuft) return 'läuft';
  const c = konfJetzt(w); if (c.fatal) return c.fatal;
  d.pid = 1301; d.laeuft = true; s.pf.konf = text(w, '/etc/postfix/main.cf'); s.pf.master = text(w, '/etc/postfix/master.cf');
  for (const x of c.warn) log(w, 'postfix/postfix-script', pid(w), `warning: ${x}`);
  log(w, 'postfix/postfix-script', pid(w), 'starting the Postfix mail system');
  log(w, 'postfix/master', d.pid, `daemon started -- version ${pfVersion(w)}, configuration /etc/postfix`);
  w.prozesse = w.prozesse.filter((p) => !p.cmd.includes('postfix/sbin/master'));
  w.prozesse.push({ pid: d.pid, user: 'root', cmd: `${PIPELINE}/master -w`, ppid: 1, ni: 0, tty: '?', stat: 'Ss', start: '08:30', cpu: 0, mem: 0.1, vsz: 42000, rss: 4600 }, { pid: 1420, user: 'postfix', cmd: 'qmgr -l -t unix -u', ppid: d.pid, ni: 0, tty: '?', stat: 'S', start: '08:30', cpu: 0, mem: 0.1, vsz: 42400, rss: 6900 });
  const drop = s.pf.drop; s.pf.drop = [];
  for (const j of drop) { const m = JSON.parse(j) as Mail; log(w, 'postfix/pickup', 1419, `${m.id}: uid=${m.uid ?? 1000} from=<${m.von}>`); einreihen(w, m); }
  return null;
}
function pfAnhalten(w: Welt) { const s = st(w); if (!s.pf.d.laeuft) return; log(w, 'postfix/postfix-script', pid(w), 'stopping the Postfix mail system'); log(w, 'postfix/master', s.pf.d.pid, 'terminating on signal 15'); s.pf.d.laeuft = false; w.prozesse = w.prozesse.filter((p) => !p.cmd.includes('postfix/sbin/master') && !p.cmd.startsWith('qmgr')); }
function pfNeuLaden(w: Welt): string | null {
  const s = st(w); const c = konfJetzt(w); if (c.fatal) return c.fatal;
  for (const x of c.warn) log(w, 'postfix/postfix-script', pid(w), `warning: ${x}`);
  log(w, 'postfix/postfix-script', pid(w), 'refreshing the Postfix mail system');
  log(w, 'postfix/master', s.pf.d.pid, `reload -- version ${pfVersion(w)}, configuration /etc/postfix`);
  s.pf.konf = text(w, '/etc/postfix/main.cf'); s.pf.master = text(w, '/etc/postfix/master.cf');
  clientsVersuchen(w);
  return null;
}
const DC_CONF = `## Dovecot configuration file

# If you're in a hurry, see http://wiki2.dovecot.org/QuickConfiguration

# "doveconf -n" command gives a clean output of the changed settings. Use it
# instead of copy&pasting files when posting to the Dovecot mailing list.

# Enable installed protocols
!include_try /usr/share/dovecot/protocols.d/*.protocol

# A comma separated list of IPs or hosts where to listen in for connections.
# "*" listens in all IPv4 interfaces, "::" listens in all IPv6 interfaces.
#listen = *, ::

# Base directory where to store runtime data.
#base_dir = /var/run/dovecot/

# Greeting message for clients.
#login_greeting = Dovecot ready.

# Most of the actual configuration gets included below. The filenames are
# first sorted by their ASCII value and parsed in that order. The 00-prefixes
# in filenames are intended to make it easier to understand the ordering.
!include conf.d/*.conf

# A config file can also tried to be included without giving an error if
# it's not found:
!include_try local.conf
`;
const DC_DATEIEN: Record<string, string> = {
  '10-auth.conf': `##
## Authentication processes
##

# Disable LOGIN command and all other plaintext authentications unless
# SSL/TLS is used (LOGINDISABLED capability). Note that if the remote IP
# matches the local IP (ie. you're connecting from the same computer), the
# connection is considered secure and plaintext authentication is allowed.
# See also ssl=required setting.
#disable_plaintext_auth = yes

# Username formatting before it's looked up from databases.
#auth_username_format = %Lu

# Space separated list of wanted authentication mechanisms:
#   plain login digest-md5 cram-md5 ntlm rpa apop anonymous gssapi otp
#   gss-spnego
# NOTE: See also disable_plaintext_auth setting.
auth_mechanisms = plain

##
## Password and user databases
##

#!include auth-deny.conf.ext
#!include auth-master.conf.ext

!include auth-system.conf.ext
#!include auth-sql.conf.ext
#!include auth-ldap.conf.ext
#!include auth-passwdfile.conf.ext
`,
  'auth-system.conf.ext': `# Authentication for system users. Included from 10-auth.conf.

passdb {
  driver = pam
}

userdb {
  driver = passwd
}
`,
  '10-logging.conf': `##
## Log destination.
##

# Log file to use for error messages. "syslog" logs to syslog,
# /dev/stderr logs to stderr.
#log_path = syslog

# Log unsuccessful authentication attempts and the reasons why they failed.
#auth_verbose = no

# Enable mail process debugging. This can help you figure out why Dovecot
# isn't finding your mails.
#mail_debug = no
`,
  '10-mail.conf': `##
## Mailbox locations and namespaces
##

# Location for users' mailboxes. The default is empty, which means that Dovecot
# tries to find the mailboxes automatically. This won't work if the user
# doesn't yet have any mail, so you should explicitly tell Dovecot the full
# location.
#
# If you're using mbox, giving a path to the INBOX file (eg. /var/mail/%u)
# isn't enough. You'll also need to tell Dovecot where the other mailboxes are
# kept. This is called the "root mail directory", and it must be the first
# path given in the mail_location setting.
#
# There are a few special variables you can use, eg.:
#
#   %u - username
#   %n - user part in user@domain, same as %u if there's no domain
#   %d - domain part in user@domain, empty if there's no domain
#   %h - home directory
#
# See doc/wiki/Variables.txt for full list. Some examples:
#
#   mail_location = maildir:~/Maildir
#   mail_location = mbox:~/mail:INBOX=/var/mail/%u
#   mail_location = mbox:/var/mail/%d/%1n/%n:INDEX=/var/indexes/%d/%1n/%n
#
# <doc/wiki/MailLocation.txt>
#
mail_location = mbox:~/mail:INBOX=/var/mail/%u

namespace inbox {
  # Namespace type: private, shared or public
  #type = private

  # There can be only one INBOX, and this setting defines which namespace
  # has it.
  inbox = yes
}

# Group to enable temporarily for privileged operations. Currently this is
# used only with INBOX when either its initial creation or dotlocking fails.
# Typically this is set to "mail" to give access to /var/mail.
mail_privileged_group = mail
`,
  '10-master.conf': `#default_process_limit = 100
#default_client_limit = 1000

service imap-login {
  inet_listener imap {
    #port = 143
  }
  inet_listener imaps {
    #port = 993
    #ssl = yes
  }
}

service pop3-login {
  inet_listener pop3 {
    #port = 110
  }
  inet_listener pop3s {
    #port = 995
    #ssl = yes
  }
}

service lmtp {
  unix_listener lmtp {
    #mode = 0666
  }

  # Create inet listener only if you can't use the above UNIX socket
  #inet_listener lmtp {
    # Avoid making LMTP visible for the entire internet
    #address =
    #port =
  #}
}

service auth {
  # auth_socket_path points to this userdb socket by default. It's typically
  # used by dovecot-lda, doveadm, possibly imap process, etc.
  unix_listener auth-userdb {
    #mode = 0666
    #user =
    #group =
  }

  # Postfix smtp-auth
  #unix_listener /var/spool/postfix/private/auth {
  #  mode = 0666
  #}
}
`,
  '10-ssl.conf': `##
## SSL settings
##

# SSL/TLS support: yes, no, required. <doc/wiki/SSL.txt>
ssl = yes

# PEM encoded X.509 SSL/TLS certificate and private key. They're opened before
# dropping root privileges, so keep the key file unreadable by anyone but
# root. Included doc/mkcert.sh can be used to easily generate self-signed
# certificate, just make sure to update the domains in dovecot-openssl.cnf
ssl_cert = </etc/dovecot/private/dovecot.pem
ssl_key = </etc/dovecot/private/dovecot.key

# Directory and/or file for trusted SSL CA certificates. These are used only
# when Dovecot needs to act as an SSL client (e.g. imapc backend or
# submission service). The directory is usually /etc/ssl/certs in
# Debian-based systems and the file is /etc/pki/tls/cert.pem in
# RedHat-based systems.
ssl_client_ca_dir = /etc/ssl/certs

# SSL DH parameters
# Generate new params with \`openssl dhparam -out /etc/dovecot/dh.pem 4096\`
# Or migrate from old ssl-parameters.dat file with the command dovecot
# gives on startup when ssl_dh is unset.
ssl_dh = </usr/share/dovecot/dh.pem

# Minimum SSL protocol version to use. Potentially recognized values are SSLv3,
# TLSv1, TLSv1.1, TLSv1.2 and TLSv1.3, depending on the OpenSSL version used.
#ssl_min_protocol = TLSv1.2
`,
  '15-lda.conf': `##
## LDA specific settings (also used by LMTP)
##

# Address to use when sending rejection mails.
# Default is postmaster@<your domain>. %d expands to recipient domain.
#postmaster_address =

# Should saving a mail to a nonexistent mailbox automatically create it?
#lda_mailbox_autocreate = no

# Should automatically created mailboxes be also automatically subscribed?
#lda_mailbox_autosubscribe = no

protocol lda {
  # Space separated list of plugins to load (default is global mail_plugins).
  #mail_plugins = $mail_plugins
}
`,
};
const DC_PAKET: Record<string, Record<string, string>> = {
  'dovecot-imapd': { '/usr/share/dovecot/protocols.d/imapd.protocol': 'protocols = $protocols imap\n', '/etc/dovecot/conf.d/20-imap.conf': '##\n## IMAP specific settings\n##\n\nprotocol imap {\n  # Space separated list of plugins to load (default is global mail_plugins).\n  #mail_plugins = $mail_plugins\n}\n' },
  'dovecot-pop3d': { '/usr/share/dovecot/protocols.d/pop3d.protocol': 'protocols = $protocols pop3\n', '/etc/dovecot/conf.d/20-pop3.conf': '##\n## POP3 specific settings\n##\n\nprotocol pop3 {\n  #mail_plugins = $mail_plugins\n}\n' },
  'dovecot-lmtpd': { '/usr/share/dovecot/protocols.d/lmtpd.protocol': 'protocols = $protocols lmtp\n', '/etc/dovecot/conf.d/20-lmtp.conf': '##\n## LMTP specific settings\n##\n\n# Support proxying to other LMTP/SMTP servers by performing passdb lookups.\n#lmtp_proxy = no\n\n# When recipient address includes the detail (e.g. user+detail), try to save\n# the mail to the detail mailbox. See also recipient_delimiter and\n# lda_mailbox_autocreate settings.\n#lmtp_save_to_detail_mailbox = no\n\nprotocol lmtp {\n  # Space separated list of plugins to load (default is global mail_plugins).\n  #mail_plugins = $mail_plugins\n}\n' },
  'dovecot-sieve': { '/etc/dovecot/conf.d/90-sieve.conf': '##\n## Settings for the Sieve interpreter\n##\n\n# Do not forget to enable the Sieve plugin in 15-lda.conf and 20-lmtp.conf\n# by adding it to the respective mail_plugins= settings.\n\nplugin {\n  # The location of the user\'s main Sieve script or script storage. The LDA\n  # Sieve plugin uses this to find the active script for Sieve filtering at\n  # delivery. The "include" extension uses this location for retrieving\n  # :personal" scripts.\n  sieve = file:~/sieve;active=~/.dovecot.sieve\n\n  # Directory for :global include scripts for the "include" extension.\n  #sieve_global =\n}\n', '/usr/lib/dovecot/modules/lib90_sieve_plugin.so': '\u0007BIN:180224' },
  'dovecot-managesieved': { '/usr/share/dovecot/protocols.d/managesieved.protocol': 'protocols = $protocols sieve\n' },
};
function dcInstallieren(w: Welt, pakete: string[]) {
  const s = st(w);
  K.installieren(w, pakete);
  if (!s.dc.installiert && (pakete.includes('dovecot-core') || pakete.some((p) => p.startsWith('dovecot-')))) {
    s.dc.installiert = true;
    for (const p of ['/usr/sbin/dovecot', '/usr/bin/doveconf', '/usr/bin/doveadm']) bin(w, p);
    datei(w, '/etc/dovecot/dovecot.conf', DC_CONF);
    for (const [n, t] of Object.entries(DC_DATEIEN)) datei(w, `/etc/dovecot/conf.d/${n}`, t);
    ordner(w, '/etc/dovecot/private', 0o700);
    datei(w, '/etc/dovecot/private/dovecot.pem', '-> /etc/ssl/certs/ssl-cert-snakeoil.pem'); datei(w, '/etc/dovecot/private/dovecot.key', '-> /etc/ssl/private/ssl-cert-snakeoil.key');
    datei(w, '/usr/share/dovecot/dh.pem', '-----BEGIN DH PARAMETERS-----\nMIIBCAKCAQEA//////////+t+FRYortKmq/cViAnPTzx2LnFg84tNpWp4TZBFGQz\n-----END DH PARAMETERS-----\n');
  }
  for (const p of pakete) for (const [f, t] of Object.entries(DC_PAKET[p] ?? {})) if (!hat(w, f)) datei(w, f, t, f.endsWith('.so') ? 0o644 : 0o644);
  if (pakete.includes('dovecot-sieve')) for (const b of ['sievec', 'sieve-test', 'sieve-dump', 'sieve-filter']) bin(w, `/usr/bin/${b}`);
  if (pakete.some((p) => p !== 'dovecot-sieve' && DC_PAKET[p]) && s.dc.d.laeuft) { dcAnhalten(w); dcStarten(w); }
  else if (!s.dc.d.laeuft && s.dc.installiert && !rh(w)) dcStarten(w);
}
function bossWelt(w: Welt) {
  const s = st(w);
  // Postfix: Tippfehler im Parameternamen, Netz /33, virtual.db fehlt, TLS-Stufe falsch
  const f = '/etc/postfix/main.cf';
  w.fs[f] = postconfSetzen(text(w, f)!, 'virtual_alias_domains', 'lager.example.org');
  w.fs[f] = postconfSetzen(w.fs[f]!, 'virtual_alias_maps', 'hash:/etc/postfix/virtual');
  w.fs[f] = postconfSetzen(w.fs[f]!, 'smtpd_tls_security_level', 'maybe');
  w.fs[f] = w.fs[f]!.replace(/^mynetworks = .*$/m, 'mynetworks = 127.0.0.0/8 [::ffff:127.0.0.0]/104 [::1]/128 192.168.1.0/33');
  datei(w, '/etc/postfix/virtual', '# Lager: virtuelle Adressen\ninfo@lager.example.org      tom\nversand@lager.example.org   tom, max\n');
  // Dovecot: Tippfehler in 10-mail.conf
  const g = '/etc/dovecot/conf.d/10-mail.conf'; w.fs[g] = (text(w, g) ?? '').replace(/^mail_location = .*$/m, 'mail_lokation = maildir:~/Maildir');
  // Sieve: fehlendes require, Ordner fehlt
  datei(w, '/home/lena/sieve/filter.sieve', 'if header :contains "subject" "Rechnung" {\n  fileinto "Rechnungen";\n}\nif exists "x-spam-status" {\n  discard;\n  stop;\n}\n', 0o644, 'lena', 'lena');
  ordner(w, '/home/lena/sieve', 0o700, 'lena', 'lena');
  datei(w, '/home/lena/.dovecot.sieve', '-> sieve/filter.sieve', 0o777, 'lena', 'lena');
}

// =====================================================================================================
// postconf
// =====================================================================================================
export function postconfSetzen(t: string, k: string, v: string): string {
  const zeilen = t.split('\n'); const out: string[] = []; let gesetzt = false;
  for (let i = 0; i < zeilen.length; i++) {
    const m = zeilen[i].match(/^([A-Za-z0-9_.-]+)\s*=/);
    if (m && m[1] === k) { out.push(`${k} = ${v}`); gesetzt = true; while (i + 1 < zeilen.length && /^\s+\S/.test(zeilen[i + 1]) && !/^\s*#/.test(zeilen[i + 1])) i++; continue; }
    out.push(zeilen[i]);
  }
  if (!gesetzt) { while (out.length && out[out.length - 1] === '') out.pop(); out.push(`${k} = ${v}`, ''); }
  return out.join('\n');
}
function postconfLoeschen(t: string, k: string, kommentar: boolean): string {
  const zeilen = t.split('\n'); const out: string[] = [];
  for (let i = 0; i < zeilen.length; i++) {
    const m = zeilen[i].match(/^([A-Za-z0-9_.-]+)\s*=/);
    if (m && m[1] === k) { const block = [zeilen[i]]; while (i + 1 < zeilen.length && /^\s+\S/.test(zeilen[i + 1])) block.push(zeilen[++i]); if (kommentar) out.push(...block.map((z) => '#' + z)); continue; }
    out.push(zeilen[i]);
  }
  return out.join('\n');
}

// =====================================================================================================
// Befehle
// =====================================================================================================
export function mailBefehle(alt: Record<string, B>): Record<string, B> {
  const b: Record<string, B> = {};
  const mit = (name: string, f: B): B => (w, a, i, r) => (mailAktiv(w) ? f(w, a, i, r) : alt[name] ? alt[name](w, a, i, r) : fehler(`bash: ${name}: Befehl nicht gefunden`, 127));
  const nf = (n: string) => fehler(`bash: ${n}: Befehl nicht gefunden`, 127);
  const ich = (w: Welt, r: boolean) => (r || w.root ? 'root' : 'lena');
  const uidVon = (w: Welt, n: string) => Number(benutzer(w, n)?.[2] ?? 1000);
  const istRoot = (w: Welt, r: boolean) => r || w.root;

  // ---------- postconf ----------
  b.postconf = mit('postconf', (w, a, _i, r) => {
    if (!hat(w, '/usr/sbin/postconf')) return nf('postconf');
    const flags = new Set<string>(); const namen: string[] = []; let dir = '/etc/postfix';
    for (let i = 0; i < a.length; i++) { const x = a[i]; if (x === '-c') { dir = (a[++i] ?? '').replace(/\/+$/, '') || dir; continue; } if (/^-[a-zA-Z#]+$/.test(x)) for (const f of x.slice(1)) flags.add(f); else namen.push(x); }
    const mc = `${dir}/main.cf`;
    if (dir !== '/etc/postfix' && !hat(w, mc)) return fehler(`postconf: fatal: open ${mc}: No such file or directory`);
    const t = text(w, mc) ?? ''; const c = pfLesen(t);
    const warn = c.warn.map((x) => `postconf: warning: ${x}`);
    if (dir !== '/etc/postfix' && !hat(w, `${dir}/master.cf`) && !['M', 'e', 'X', '#'].some((f) => flags.has(f))) warn.push(`postconf: warning: open ${dir}/master.cf: No such file or directory`);
    if (c.fatal) return fehler(`postconf: fatal: ${c.fatal.replace('/etc/postfix/main.cf', mc)}`);
    const schreib = (neu: string): Ergebnis | null => { if (!istRoot(w, r)) return fehler(`postconf: fatal: open ${mc}.tmp: Permission denied`); w.fs[mc] = neu; meta(w, mc).mtime = w.uhr; return null; };
    if (flags.has('M')) {
      const md = masterLesen(text(w, `${dir}/master.cf`) ?? MASTER_CF);
      const filt = namen.length ? md.filter((d) => namen.some((n) => n === d.name || n === `${d.name}/${d.typ}`)) : md;
      return ok(filt.map((d) => d.zeile + Object.entries(d.o).map(([k, v]) => ` -o ${k}=${v}`).join('')).join('\n'));
    }
    if (flags.has('e')) {
      let neu = t;
      for (const n of namen) { const m = n.match(/^([\w.-]+)\s*=\s*(.*)$/); if (!m) return fehler(`postconf: fatal: edit attribute: missing '=' after attribute name: "${n}"`); neu = postconfSetzen(neu, m[1], m[2].trim()); }
      return schreib(neu) ?? { out: '', err: warn.join('\n') || undefined, code: 0 };
    }
    if (flags.has('X') || flags.has('#')) { let neu = t; for (const n of namen) neu = postconfLoeschen(neu, n, flags.has('#')); return schreib(neu) ?? ok(); }
    const zeige = (k: string, v: string) => (flags.has('h') ? v : `${k} = ${v}`.replace(/ = $/, ' ='));
    const err: string[] = [...warn];
    if (flags.has('d')) {
      const ks = namen.length ? namen : Object.keys(DEF).sort();
      const out: string[] = []; for (const k of ks) { if (!(k in DEF)) { err.push(`postconf: warning: ${k}: unknown parameter`); continue; } out.push(zeige(k, k === 'mail_version' ? pfVersion(w) : DEF[k])); }
      return { out: out.join('\n'), err: err.join('\n') || undefined, code: 0 };
    }
    if (flags.has('n')) {
      const ks = Object.keys(c.w).filter((k) => !c.unbekannt.includes(k)).sort();
      return { out: ks.map((k) => zeige(k, flags.has('x') ? ausdehnen(w, c, c.w[k]) : c.w[k])).join('\n'), err: err.join('\n') || undefined, code: 0 };
    }
    const ks = namen.length ? namen : [...new Set([...Object.keys(DEF), ...Object.keys(c.w).filter((k) => !c.unbekannt.includes(k))])].sort();
    const out: string[] = [];
    for (const k of ks) {
      if (!(k in DEF) && !(k in c.w)) { err.push(`postconf: warning: ${k}: unknown parameter`); continue; }
      const v = k in c.w ? c.w[k] : k === 'mail_version' ? pfVersion(w) : DEF_WERT[k] ?? DEF[k];
      out.push(zeige(k, flags.has('x') ? ausdehnen(w, c, v) : v));
    }
    return { out: out.join('\n'), err: err.join('\n') || undefined, code: 0 };
  });

  // ---------- postfix ----------
  b.postfix = mit('postfix', (w, a, _i, r) => {
    if (!hat(w, '/usr/sbin/postfix')) return nf('postfix');
    if (!istRoot(w, r)) return fehler('postfix: error: to submit mail, use the Postfix sendmail command\npostfix: fatal: the postfix command is reserved for the superuser');
    const s = st(w); const cmd = a.find((x) => !x.startsWith('-')) ?? '';
    const c = konfJetzt(w);
    const warn = c.warn.map((x) => `postfix/postfix-script: warning: ${x}`).join('\n');
    const mitW = (t: string) => [warn, t].filter(Boolean).join('\n');
    switch (cmd) {
      case 'check': if (c.fatal) return fehler(`postfix: fatal: ${c.fatal}`); return c.warn.length ? { out: '', err: c.warn.map((x) => `postfix: warning: ${x}`).join('\n'), code: 0 } : ok();
      case 'start': if (c.fatal) return fehler(`postfix: fatal: ${c.fatal}`); if (s.pf.d.laeuft) return fehler(mitW('postfix/postfix-script: fatal: the Postfix mail system is already running')); pfStarten(w); return { out: '', err: mitW('postfix/postfix-script: starting the Postfix mail system'), code: 0 };
      case 'stop': if (!s.pf.d.laeuft) return fehler('postfix/postfix-script: fatal: the Postfix mail system is not running'); pfAnhalten(w); return { out: '', err: 'postfix/postfix-script: stopping the Postfix mail system', code: 0 };
      case 'abort': pfAnhalten(w); return { out: '', err: 'postfix/postfix-script: aborting the Postfix mail system', code: 0 };
      case 'reload': if (c.fatal) return fehler(`postfix: fatal: ${c.fatal}`); if (!s.pf.d.laeuft) return fehler(mitW('postfix/postfix-script: fatal: the Postfix mail system is not running')); pfNeuLaden(w); return { out: '', err: mitW('postfix/postfix-script: refreshing the Postfix mail system'), code: 0 };
      case 'status': return s.pf.d.laeuft ? { out: '', err: `postfix/postfix-script: the Postfix mail system is running: PID: ${s.pf.d.pid}`, code: 0 } : fehler('postfix/postfix-script: the Postfix mail system is not running');
      case 'flush': if (!s.pf.d.laeuft) return fehler('postfix/postqueue: fatal: Cannot flush mail queue - mail system is down'); queueFlush(w); return ok();
      case 'set-permissions': case 'upgrade-configuration': return ok();
      default: return fehler(`postfix: fatal: unknown command: '${cmd}'. Usage: postfix start (or stop, reload, abort, flush, check, status, set-permissions, upgrade-configuration)`);
    }
  });
  const queueFlush = (w: Welt) => { const s = st(w); const q = s.pf.queue; s.pf.queue = []; const ids = [...new Set(q.map((x) => x.id))]; for (const id of ids) { const ms = q.filter((x) => x.id === id); const m: Mail = { id, von: ms[0].von, an: ms.map((x) => x.an), kopf: `From: ${ms[0].von}`, body: '', groesse: ms[0].groesse, msgid: msgId(w, id) }; log(w, 'postfix/qmgr', 1420, `${id}: from=<${m.von}>, size=${m.groesse}, nrcpt=${m.an.length} (queue active)`); for (const an of m.an) zustellen(w, m, an, an, 0); if (!st(w).pf.queue.some((x) => x.id === id)) log(w, 'postfix/qmgr', 1420, `${id}: removed`); } };

  // ---------- postmap, postalias, newaliases ----------
  const kartenBefehl = (prog: 'postmap' | 'postalias') => mit(prog, (w, a, _i, r) => {
    if (!hat(w, `/usr/sbin/${prog}`)) return nf(prog);
    const qi = a.indexOf('-q'); const frei = a.filter((x, k) => !x.startsWith('-') && (qi < 0 || k !== qi + 1));
    const alias = prog === 'postalias';
    if (!frei.length) return fehler(`${prog}: fatal: usage: ${prog} [-NfinoprsuUvw] [-c config_dir] [-d key] [-q key] [map_type:]file...`);
    if (qi >= 0) {
      const key = a[qi + 1] ?? ''; const sp = karteSpez(frei[0]); const d = K.pfad(w, sp.datei);
      if (!hat(w, d + DB_ENDUNG(sp.typ))) return fehler(`${prog}: fatal: open database ${d}${DB_ENDUNG(sp.typ)}: No such file or directory`);
      const v = st(w).pf.karten[d]?.db[key.toLowerCase()]; return v === undefined ? { out: '', code: 1 } : ok(v);
    }
    const warn: string[] = [];
    for (const f of frei) {
      const sp = karteSpez(f); const d = K.pfad(w, sp.datei); const t = text(w, d);
      if (t === null) return fehler(`${prog}: fatal: open ${d}: No such file or directory`);
      if (!istRoot(w, r)) return fehler(`${prog}: fatal: open database ${d}${DB_ENDUNG(sp.typ)}: Permission denied`);
      const k = karteLesen(t, d, alias); warn.push(...k.warn.map((x) => `${prog}: warning: ${x}`));
      st(w).pf.karten[d] = { quelle: t, db: k.db }; datei(w, d + DB_ENDUNG(sp.typ), '\u0007BIN:12288');
    }
    return { out: '', err: warn.join('\n') || undefined, code: 0 };
  });
  b.postmap = kartenBefehl('postmap'); b.postalias = kartenBefehl('postalias');
  b.newaliases = mit('newaliases', (w, a, i, r) => (hat(w, '/usr/bin/newaliases') ? b.postalias(w, [...a, '/etc/aliases'], i, r) : nf('newaliases')));

  // ---------- sendmail, mail, mailq ----------
  b.sendmail = mit('sendmail', (w, a, stdin, r) => {
    if (!hat(w, '/usr/sbin/sendmail')) return nf('sendmail');
    if (a.includes('-bp')) return b.mailq(w, [], '', r);
    if (a.includes('-bi')) return b.newaliases(w, [], '', r);
    if (a.includes('-q')) return b.postqueue(w, ['-f'], '', r);
    const fi = a.indexOf('-f'); const von = fi >= 0 ? a[fi + 1] : ich(w, r);
    let an = a.filter((x, k) => !x.startsWith('-') && !(fi >= 0 && k === fi + 1));
    const kopf = stdin.split('\n\n')[0];
    if (a.includes('-t')) an = [...an, ...(kopfWert(kopf, 'To') + ',' + kopfWert(kopf, 'Cc')).split(',').map((x) => (x.match(/<([^>]+)>/)?.[1] ?? x).trim()).filter(Boolean)];
    if (!an.length) return fehler(`sendmail: fatal: ${ich(w, r)}(${uidVon(w, ich(w, r))}): No recipient addresses found in message header`);
    einreichen(w, von, an, stdin, uidVon(w, ich(w, r)));
    return ok();
  });
  b.mail = mit('mail', (w, a, stdin, r) => {
    let betreff = ''; const an: string[] = [];
    for (let i = 0; i < a.length; i++) { if (a[i] === '-s') betreff = a[++i] ?? ''; else if (!a[i].startsWith('-')) an.push(a[i]); }
    if (!an.length || !stdin) return alt.mail ? alt.mail(w, a, stdin, r) : fehler('No mail for ' + ich(w, r));
    einreichen(w, ich(w, r), an, `Subject: ${betreff}\n\n${stdin}`, uidVon(w, ich(w, r)));
    return ok();
  });
  b.mailx = b.mail;
  b.mailq = mit('mailq', (w) => {
    const s = st(w); const q = s.pf.queue; const vorspann = s.pf.d.laeuft ? '' : 'postqueue: warning: Mail system is down -- accessing queue directly\n';
    const drop = s.pf.drop.map((j) => JSON.parse(j) as Mail);
    if (!q.length && !drop.length) return { out: 'Mail queue is empty', err: vorspann.trim() || undefined, code: 0 };
    const ids = [...new Set(q.map((x) => x.id))];
    const bl = [...drop.map((m) => `${m.id}*    ${String(m.groesse).padStart(4)} ${ctime(w.uhr)}  ${m.von}\n                                         ${m.an.join('\n                                         ')}\n`), ...ids.map((id) => { const ms = q.filter((x) => x.id === id); return `${id}      ${String(ms[0].groesse).padStart(4)} ${ctime(ms[0].ms)}  ${ms[0].von}\n(${ms[0].grund})\n${ms.map((x) => `                                         ${x.an}`).join('\n')}\n`; })];
    const n = ids.length + drop.length; const kb = Math.floor((q.reduce((x, y) => x + y.groesse, 0) + drop.reduce((x, y) => x + y.groesse, 0)) / 1024);
    return { out: `-Queue ID-  --Size-- ----Arrival Time---- -Sender/Recipient-------\n${bl.join('\n')}\n-- ${kb} Kbytes in ${n} Request${n === 1 ? '' : 's'}.`, err: vorspann.trim() || undefined, code: 0 };
  });
  b.postqueue = mit('postqueue', (w, a, i, r) => {
    if (a.includes('-p')) return b.mailq(w, a, i, r);
    if (a.includes('-f')) { if (!st(w).pf.d.laeuft) return fehler('postqueue: fatal: Cannot flush mail queue - mail system is down'); queueFlush(w); return ok(); }
    return fehler('postqueue: fatal: usage: postqueue -f | postqueue -i queueid | postqueue -j | postqueue -p | postqueue -s site');
  });
  b.postsuper = mit('postsuper', (w, a, _i, r) => {
    if (!istRoot(w, r)) return fehler('postsuper: fatal: use of this command is reserved for the superuser');
    const di = a.indexOf('-d'); if (di < 0) return ok();
    const id = a[di + 1]; const s = st(w); const vorher = new Set(s.pf.queue.map((x) => x.id));
    s.pf.queue = id === 'ALL' ? [] : s.pf.queue.filter((x) => x.id !== id);
    const n = vorher.size - new Set(s.pf.queue.map((x) => x.id)).size;
    if (n) log(w, 'postfix/postsuper', pid(w), id === 'ALL' ? `Deleted: ${n} message${n === 1 ? '' : 's'}` : `${id}: removed\nDeleted: 1 message`);
    return { out: '', err: n ? `postsuper: ${id === 'ALL' ? '' : `${id}: removed\npostsuper: `}Deleted: ${n} message${n === 1 ? '' : 's'}` : undefined, code: 0 };
  });

  // ---------- swaks ----------
  b.swaks = mit('swaks', (w, a, _i, r) => {
    if (!hat(w, '/usr/bin/swaks')) return nf('swaks');
    if (a.includes('--version')) return ok('swaks version 20201014.0');
    const opt = (lang: string, kurz?: string) => { const i = a.findIndex((x) => x === lang || (kurz && x === kurz)); return i >= 0 ? a[i + 1] : a.find((x) => x.startsWith(lang + '='))?.slice(lang.length + 1); };
    const an = opt('--to', '-t'); if (!an) return fehler('*** You must specify at least one recipient (--to)', 1);
    const ich2 = ich(w, r); const von = opt('--from', '-f') ?? `${ich2}@werkstatt`;
    let server = opt('--server', '-s'); let port = Number(opt('--port', '-p') ?? 0);
    if (server?.includes(':')) { port = Number(server.split(':')[1]); server = server.split(':')[0]; }
    if (!server) { const d = domainVon(an); server = ['localhost', 'werkstatt', FQDN].includes(d) ? 'localhost' : ['lab.example.org', 'lager.example.org'].includes(d) ? FQDN : d; }
    port ||= 25;
    const tls = a.includes('--tls') || a.includes('-tls'); const qa = (opt('--quit-after', '-q') ?? '').toUpperCase();
    const li = opt('--local-interface', '-li');
    const ip = server === 'localhost' || server.startsWith('127.') ? '127.0.0.1' : [FQDN, 'werkstatt', WERKSTATT].includes(server) ? WERKSTATT : null;
    const z: string[] = [`=== Trying ${server === 'localhost' ? '127.0.0.1' : server}:${port}...`];
    if (li && li !== ip && li !== '127.0.0.1' && li !== WERKSTATT) return { out: z.join('\n') + `\n*** Error connecting 0.0.0.0 to ${server}:${port}:\n***\tIO::Socket::INET6: bind: Cannot assign requested address`, code: 2 };
    if (!ip) return { out: z.join('\n') + `\n*** Error connecting to ${server}:${port}:\n***\tIO::Socket::INET6: connect: Connection timed out`, code: 2 };
    const cl: Client = { ip, name: clientName(ip) };
    const v = verbinden(w, cl, port, ip);
    if (!v.s) return { out: z.join('\n') + (v.fehler === 'closed' ? `\n=== Connected to ${server === 'localhost' ? '127.0.0.1' : server}.\n*** Remote host closed connection unexpectedly.` : `\n*** Error connecting to ${server === 'localhost' ? '127.0.0.1' : server}:${port}:\n***\tIO::Socket::INET6: connect: Connection refused`), code: 2 };
    z.push(`=== Connected to ${server === 'localhost' ? '127.0.0.1' : server}.`);
    const s = v.s; const fmt = (x: Zeile[]) => x.map((y) => `${y.r === '<**' ? '<**' : y.r === '<~' ? '<~ ' : '<- '} ${y.t}`);
    const send = (t: string) => z.push(`${s.tls ? ' ~>' : ' ->'} ${t}`);
    z.push(...fmt(v.aus)); if (qa === 'CONNECT' || qa === 'BANNER') { send('QUIT'); z.push(...fmt(smtpBefehl(w, s, 'QUIT'))); trennen(w, s); z.push('=== Connection closed with remote host.'); return ok(z.join('\n')); }
    const helo = opt('--ehlo', '-e') ?? 'werkstatt';
    const schritt = (t: string, d?: string) => { send(t); const x = smtpBefehl(w, s, t, d); return x; };
    const ende = (code: number) => { send('QUIT'); z.push(...fmt(smtpBefehl(w, s, 'QUIT'))); trennen(w, s); z.push('=== Connection closed with remote host.'); return { out: z.join('\n'), code }; };
    let x = schritt(`EHLO ${helo}`); z.push(...fmt(x));
    if (tls) {
      if (!x.some((y) => /STARTTLS/.test(y.t))) { z.push('*** STARTTLS attempted but not advertised'); return ende(28); }
      x = schritt('STARTTLS'); z.push(...fmt(x));
      z.push('=== TLS started with cipher TLSv1.3:TLS_AES_256_GCM_SHA384:256', '=== TLS client certificate not requested and not sent', '=== TLS no client certificate set');
      const cf = wert(w, konfGeladen(w), 'smtpd_tls_cert_file'); const cn = (text(w, cf) ?? '').includes('LTH1') ? 'werkstatt.lab.example.org' : 'werkstatt';
      z.push(`=== TLS peer[0]   subject=[/CN=${cn}]`, `===               commonName=[${cn}], subjectAltName=[DNS:${cn}] notAfter=[2036-11-28T08:12:44Z]`, '=== TLS peer certificate failed CA verification, failed host verification (using host ' + (server === 'localhost' ? '127.0.0.1' : server) + ' to verify)');
      x = schritt(`EHLO ${helo}`); z.push(...fmt(x));
    }
    if (qa === 'EHLO' || qa === 'HELO' || qa === 'TLS') return ende(0);
    const att = opt('--attach'); let groesse = 0; if (att) { const t = text(w, K.pfad(w, att)); if (t === null) return fehler(`*** Can't open ${att}: No such file or directory`, 1); const m = t.match(/^\u0007BIN:(\d+)/); groesse = Math.ceil((m ? Number(m[1]) : t.length) * 1.37); }
    x = schritt(`MAIL FROM:<${von}>`); z.push(...fmt(x)); if (/^[45]/.test(x[x.length - 1].t)) return ende(23);
    if (qa === 'MAIL' || qa === 'FROM') return ende(0);
    const ans = an.split(',').map((y) => y.trim()); let gut = 0;
    for (const y of ans) { x = schritt(`RCPT TO:<${y}>`); z.push(...fmt(x)); if (!/^[45]/.test(x[x.length - 1].t)) gut++; }
    if (!gut) return ende(24);
    if (qa === 'RCPT' || qa === 'TO') return ende(0);
    const kopfe = [`Date: ${rfcDatum(w.uhr).replace(' (CET)', '')}`, `To: ${an}`, `From: ${von}`, `Subject: test ${rfcDatum(w.uhr).replace(' (CET)', '')}`, `Message-Id: <${new Date(w.uhr).toISOString().replace(/[-:T]/g, '').slice(0, 14)}.004740@werkstatt>`, 'X-Mailer: swaks v20201014.0 jetmore.org/john/code/swaks/'];
    for (let i = 0; i < a.length; i++) if ((a[i] === '--header' || a[i] === '-h' || a[i] === '--add-header' || a[i] === '--ah') && a[i + 1]) { const hn = a[i + 1].split(':')[0]; const k = kopfe.findIndex((y) => y.toLowerCase().startsWith(hn.toLowerCase() + ':')); if (k >= 0 && a[i] !== '--add-header' && a[i] !== '--ah') kopfe[k] = a[i + 1]; else kopfe.push(a[i + 1]); }
    let body = opt('--body') ?? 'This is a test mailing';
    if (body && !body.includes(' ') && hat(w, K.pfad(w, body))) body = text(w, K.pfad(w, body))!;
    const dateiDaten = opt('--data', '-d'); const daten = dateiDaten ? (text(w, K.pfad(w, dateiDaten)) ?? '') : `${kopfe.join('\n')}\n\n${body}\n` + (att ? `\n[Anhang ${att}]\n${'x'.repeat(Math.max(0, groesse))}` : '');
    send('DATA'); const dx = smtpBefehl(w, s, 'DATA', daten);
    z.push(...fmt([dx[0]]));
    if (dx.length > 1) { for (const y of daten.split('\n').slice(0, att ? kopfe.length + 4 : 40)) send(y); if (att) send(`[… ${groesse} Bytes Anhang …]`); send('.'); z.push(...fmt(dx.slice(1))); if (/^[45]/.test(dx[dx.length - 1].t)) return ende(25); }
    else return ende(25);
    return ende(0);
  });

  // ---------- nc und telnet für SMTP, IMAP, POP3 ----------
  for (const n of ['nc', 'netcat', 'telnet']) {
    const vorher = alt[n];
    b[n] = (w, a, stdin, r) => {
      if (!mailAktiv(w)) return vorher ? vorher(w, a, stdin, r) : nf(n);
      const frei = a.filter((x, k) => !x.startsWith('-') && !['-p', '-w', '-q'].includes(a[k - 1]));
      const [ziel, portS] = frei; const port = Number(portS);
      if (!ziel || ![25, 587, 143, 110].includes(port) || a.some((x) => /^-\w*[zl]/.test(x))) return vorher ? vorher(w, a, stdin, r) : nf(n);
      const ip = ziel === 'localhost' || ziel.startsWith('127.') ? '127.0.0.1' : [FQDN, 'werkstatt', WERKSTATT].includes(ziel) ? WERKSTATT : null;
      if (!ip) return vorher ? vorher(w, a, stdin, r) : nf(n);
      const kopfT = n === 'telnet' ? `Trying ${ip}...\nConnected to ${ziel}.\nEscape character is '^]'.\n` : '';
      const refused = () => (n === 'telnet' ? fehler(`Trying ${ip}...\ntelnet: Unable to connect to remote host: Connection refused`) : fehler(`nc: connect to ${ziel} port ${port} (tcp) failed: Connection refused`));
      const zeilen = stdin.replace(/\r/g, '').split('\n');
      if (port === 25 || port === 587) {
        const v = verbinden(w, { ip, name: clientName(ip) }, port, ip);
        if (!v.s) return v.fehler === 'closed' ? ok(kopfT + (n === 'telnet' ? 'Connection closed by foreign host.' : '')) : refused();
        const out = v.aus.map((x) => x.t); const s = v.s;
        for (let i = 0; i < zeilen.length && !s.zu; i++) {
          const z = zeilen[i]; if (!z.trim()) continue;
          if (/^DATA\s*$/i.test(z.trim())) { const e = zeilen.findIndex((y, k) => k > i && y === '.'); const daten = zeilen.slice(i + 1, e < 0 ? undefined : e).join('\n'); const x = smtpBefehl(w, s, 'DATA', e < 0 ? undefined : daten); out.push(...x.map((y) => y.t)); i = e < 0 ? zeilen.length : e; continue; }
          out.push(...smtpBefehl(w, s, z).map((y) => y.t));
          if (/^STARTTLS/i.test(z.trim()) && s.tls) { out.push('(Ab hier erwartet der Server einen TLS-Handshake. Das kann ' + n + ' nicht. Für einen Test mit TLS nimm swaks --tls.)'); break; }
        }
        trennen(w, s);
        if (!stdin.trim()) out.push(`(Im Simulator gibst du die SMTP-Befehle über die Standardeingabe, zum Beispiel: printf 'EHLO werkstatt\\nMAIL FROM:<lena@lab.example.org>\\nRCPT TO:<max@lab.example.org>\\nDATA\\nSubject: Test\\n\\nHallo\\n.\\nQUIT\\n' | ${n} ${ziel} ${port})`);
        return ok(kopfT + out.join('\n') + (n === 'telnet' && s.zu ? '\nConnection closed by foreign host.' : ''));
      }
      // IMAP und POP3
      const x = st(w); const k = x.dc.geladen;
      if (!x.dc.d.laeuft || !k || !dcProtokolle(k).includes(port === 143 ? 'imap' : 'pop3')) return refused();
      const sicher = sitzungSicher(ip); const pt = dcW(k, 'disable_plaintext_auth') === 'yes' || dcW(k, 'ssl') === 'required';
      const sslAn = dcW(k, 'ssl') !== 'no'; const gruss = dcW(k, 'login_greeting');
      const out: string[] = []; let user: string | null = null; let pop3User = '';
      const capa = `IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE LITERAL+${sslAn ? ' STARTTLS' : ''}${!sicher && pt ? ' LOGINDISABLED' : ' AUTH=PLAIN'}`;
      if (port === 143) out.push(`* OK [CAPABILITY ${capa}] ${gruss}`); else out.push(`+OK ${gruss}`);
      const u = () => benutzer(w, user!)!;
      for (const z0 of zeilen) {
        const z = z0.trim(); if (!z) continue;
        if (port === 110) {
          const [c0, ...rest] = z.split(/\s+/); const c = c0.toUpperCase();
          if (c === 'USER') { if (!sicher && pt) { out.push('-ERR [AUTH] Plaintext authentication disallowed on non-secure (SSL/TLS) connections.'); continue; } pop3User = rest[0] ?? ''; out.push('+OK'); }
          else if (c === 'PASS') { const l = imapLogin(w, pop3User, rest.join(' '), ip, false); if (l.ok) { user = pop3User; out.push('+OK Logged in.'); log(w, 'dovecot', pid(w), `pop3-login: Login: user=<${user}>, method=PLAIN, rip=${ip}, lip=${ip}, mpid=${pid(w)}, secured, session=<pR8xT2rx>`, x.dc.d); } else { out.push('-ERR [AUTH] Authentication failed.'); log(w, 'dovecot', pid(w), `pop3-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<${pop3User}>, method=PLAIN, rip=${ip}, lip=${ip}, secured, session=<pR8xT2rx>`, x.dc.d); } }
          else if (c === 'STAT') { if (!user) { out.push('-ERR Unknown command.'); continue; } const a2 = anzahl(w, k, u(), 'INBOX'); out.push(`+OK ${a2?.alle ?? 0} ${(a2?.alle ?? 0) * 812}`); }
          else if (c === 'QUIT') { out.push('+OK Logging out.'); break; }
          else if (c === 'CAPA') out.push('+OK', 'CAPA', 'TOP', 'UIDL', 'RESP-CODES', 'PIPELINING', 'AUTH-RESP-CODE', ...(sslAn ? ['STLS'] : []), 'USER', 'SASL PLAIN', '.');
          else out.push('-ERR Unknown command: ' + c);
          continue;
        }
        const [tag2, c0, ...rest] = z.split(/\s+/); const c = (c0 ?? '').toUpperCase();
        if (c === 'CAPABILITY') { out.push(`* CAPABILITY ${capa}`, `${tag2} OK Pre-login capabilities listed, post-login capabilities have more.`); }
        else if (c === 'LOGIN') {
          if (!sicher && pt) { out.push(`* BAD [ALERT] Plaintext authentication not allowed without SSL/TLS, but your client did it anyway. If anyone was listening, the password was exposed.`, `${tag2} NO [PRIVACYREQUIRED] Plaintext authentication disallowed on non-secure (SSL/TLS) connections.`); continue; }
          const [lu, lp] = rest.map((y) => y.replace(/^"|"$/g, '')); const l = imapLogin(w, lu ?? '', lp ?? '', ip, false);
          if (l.ok) { user = lu; out.push(`${tag2} OK [CAPABILITY IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE SORT SORT=DISPLAY THREAD=REFERENCES THREAD=REFS THREAD=ORDEREDSUBJECT MULTIAPPEND URL-PARTIAL CATENATE UNSELECT CHILDREN NAMESPACE UIDPLUS LIST-EXTENDED I18NLEVEL=1 CONDSTORE QRESYNC ESEARCH ESORT SEARCHRES WITHIN CONTEXT=SEARCH LIST-STATUS BINARY MOVE SNIPPET=FUZZY PREVIEW=FUZZY PREVIEW STATUS=SIZE SAVEDATE LITERAL+ NOTIFY SPECIAL-USE] Logged in`); log(w, 'dovecot', pid(w), `imap-login: Login: user=<${lu}>, method=PLAIN, rip=${ip}, lip=${ip}, mpid=${pid(w)}, secured, session=<Qx7bT2rxpL0>`, x.dc.d); }
          else { out.push(`${tag2} NO [AUTHENTICATIONFAILED] Authentication failed.`); log(w, 'dovecot', pid(w), `imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<${lu}>, method=PLAIN, rip=${ip}, lip=${ip}, secured, session=<Qx7bT2rxpL0>`, x.dc.d); }
        }
        else if (c === 'STARTTLS') { if (!sslAn) out.push(`${tag2} BAD TLS support isn't enabled.`); else { out.push(`${tag2} OK Begin TLS negotiation now.`, `(Ab hier erwartet der Server einen TLS-Handshake. Das kann ${n} nicht. Für IMAP mit TLS nimm openssl s_client -starttls imap -connect ${ziel}:143.)`); break; } }
        else if (c === 'LIST') { if (!user) { out.push(`${tag2} BAD Error in IMAP command LIST: Login required.`); continue; } for (const o of ordnerListe(w, k, u())) out.push(`* LIST (\\HasNoChildren) "/" ${o}`); out.push(`${tag2} OK List completed (0.001 + 0.000 secs).`); }
        else if (c === 'SELECT' || c === 'EXAMINE') { if (!user) { out.push(`${tag2} BAD Error in IMAP command ${c}: Login required.`); continue; } const box = (rest[0] ?? '').replace(/^"|"$/g, ''); const a2 = anzahl(w, k, u(), box.toUpperCase() === 'INBOX' ? 'INBOX' : box); if (!a2) { out.push(`${tag2} NO Mailbox doesn't exist: ${box}`); continue; } out.push('* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)', '* OK [PERMANENTFLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft \\*)] Flags permitted.', `* ${a2.alle} EXISTS`, `* ${a2.neu} RECENT`, '* OK [UIDVALIDITY 1796308099] UIDs valid', `* OK [UIDNEXT ${a2.alle + 1}] Predicted next UID`, `${tag2} OK [${c === 'SELECT' ? 'READ-WRITE' : 'READ-ONLY'}] ${c === 'SELECT' ? 'Select' : 'Examine'} completed (0.001 + 0.000 secs).`); }
        else if (c === 'STATUS') { if (!user) { out.push(`${tag2} BAD Error in IMAP command STATUS: Login required.`); continue; } const box = (rest[0] ?? '').replace(/^"|"$/g, ''); const a2 = anzahl(w, k, u(), box); if (!a2) { out.push(`${tag2} NO Mailbox doesn't exist: ${box}`); continue; } out.push(`* STATUS ${box} (MESSAGES ${a2.alle} UNSEEN ${a2.neu})`, `${tag2} OK Status completed (0.001 + 0.000 secs).`); }
        else if (c === 'LOGOUT') { out.push('* BYE Logging out', `${tag2} OK Logout completed (0.001 + 0.000 secs).`); break; }
        else if (c === 'NOOP') out.push(`${tag2} OK NOOP completed (0.001 + 0.000 secs).`);
        else out.push(`${tag2} BAD Error in IMAP command ${c || 'received'}: Unknown command.`);
      }
      if (!stdin.trim()) out.push(`(Im Simulator gibst du die Befehle über die Standardeingabe, zum Beispiel: printf 'a1 LOGIN lena geheim\\na2 LIST "" "*"\\na3 LOGOUT\\n' | ${n} ${ziel} 143)`);
      return ok(kopfT + out.join('\n'));
    };
  }

  // ---------- Sieve ----------
  const sieveName = (p: string) => p.split('/').pop()!.replace(/\.sieve$/, '');
  b.sievec = mit('sievec', (w, a, _i, r) => {
    if (!hat(w, '/usr/bin/sievec')) return nf('sievec');
    const frei = a.filter((x) => !x.startsWith('-')); if (!frei.length) return fehler('Usage: sievec [-c <config-file>] [-d] [-P <plugin>] [-x <extensions>]\n              <script-file> [<out-file>]', 64);
    const p = K.pfad(w, frei[0]); const t = lesen(w, p); if (t === null) return fehler(`sievec: Fatal: failed to compile sieve script '${frei[0]}'\nsievec(${ich(w, r)}): Error: sieve: script file ${p} not found`, 89);
    const e = sieveUebersetzen(t);
    if (!e.prog) return fehler([...e.fehler.map((x) => `${sieveName(p)}: ${x}`), `${sieveName(p)}: error: ${e.art === 'parse' ? 'parse' : 'validation'} failed.`, `sievec: Fatal: failed to compile sieve script '${frei[0]}'`].join('\n'), 89);
    const ziel = frei[1] ? K.pfad(w, frei[1]) : p.replace(/\.sieve$/, '') + '.svbin';
    const f = K.schreiben(w, ziel, '\u0007BIN:' + (400 + t.length), false, r); if (f) return fehler(`sievec: Fatal: failed to save sieve binary: ${f}`, 89);
    return ok();
  });
  b['sieve-test'] = mit('sieve-test', (w, a, _i, r) => {
    if (!hat(w, '/usr/bin/sieve-test')) return nf('sieve-test');
    const frei = a.filter((x, k) => !x.startsWith('-') && !['-r', '-f', '-a', '-m', '-x', '-c'].includes(a[k - 1]));
    if (frei.length < 2) return fehler('Usage: sieve-test [-a <orig-recipient-address] [-c <config-file>]\n                  [-C] [-D] [-d <dump-filename>] [-e]\n                  [-f <envelope-sender>] [-l <mail-location>]\n                  [-m <default-mailbox>] [-P <plugin>]\n                  [-r <recipient-address>] [-s <script-file>]\n                  [-t <trace-file>] [-T <trace-option>]\n                  [-x <extensions>]\n                  <script-file> <mail-file>', 64);
    const u = ich(w, r); const sp = K.pfad(w, frei[0]); const mp = K.pfad(w, frei[1]);
    if (u === 'root') return fehler("sieve-test: Fatal: Couldn't drop privileges: User is missing UID (see mail_uid setting)", 89);
    const t = lesen(w, sp); if (t === null) return fehler(`sieve-test(${u}): Error: sieve: script file ${sp} not found\nsieve-test(${u}): Fatal: failed to compile sieve script`, 89);
    const mt = text(w, mp); if (mt === null) return fehler(`sieve-test(${u}): Fatal: open(${mp}) failed: No such file or directory`, 89);
    const e = sieveUebersetzen(t);
    if (!e.prog) return fehler([...e.fehler.map((x) => `${sieveName(sp)}: ${x}`), `${sieveName(sp)}: error: ${e.art === 'parse' ? 'parse' : 'validation'} failed.`, `sieve-test(${u}): Fatal: failed to compile sieve script`].join('\n'), 89);
    const ri = a.indexOf('-r'); const fi = a.indexOf('-f');
    const m = mailLesen(mt, ri >= 0 ? a[ri + 1] : ''); if (fi >= 0) m.von = a[fi + 1];
    const res = sieveAusfuehren(e.prog, m);
    const pa = res.aktionen.length ? res.aktionen.map(aktionText).join('\n') : '  (none)';
    return ok(`\nPerformed actions:\n\n${pa}\n\nImplicit keep:\n\n${res.implizit ? ' * store message in folder: INBOX' : '  (none)'}\n\nsieve-test(${u}): Info: final result: success`);
  });

  // ---------- Dovecot ----------
  b.doveconf = mit('doveconf', (w, a) => {
    if (!hat(w, '/usr/bin/doveconf')) return nf('doveconf');
    const k = dcLesen(w); if (k.fehler) return fehler(`doveconf: Fatal: ${k.fehler}`, 89);
    const frei = a.filter((x) => !x.startsWith('-')); const h = a.includes('-h');
    if (a.includes('-n') || (!frei.length && !a.includes('-a'))) {
      const out = [`# ${dcVersion(w)}: /etc/dovecot/dovecot.conf`, ...(hat(w, '/usr/bin/sievec') ? [`# Pigeonhole version ${rh(w) ? '0.5.16 (09c29328)' : PIGEONHOLE_VERSION}`] : []), `# OS: Linux 6.1.0-27-amd64 x86_64 ${rh(w) ? 'AlmaLinux release 9.5 (Teal Serval)' : 'Debian 12.8'} `, `# Hostname: ${FQDN}`];
      const geheim = (n: string, v: string) => (['ssl_key', 'ssl_dh'].includes(n) && !a.includes('-P') ? '# hidden, use -P to show it' : v);
      const eintraege: [string, string][] = Object.entries(k.w).filter(([n, v]) => v !== DC_DEF[n]).map(([n, v]) => [n, `${n} = ${geheim(n, /^\s|\s$/.test(v) ? `"${v}"` : v)}`]);
      const oben = k.reihe.filter((x) => !x.includes('/'));
      const kinder = (pfad: string) => k.reihe.filter((x) => x.startsWith(pfad + '/') && !k.reihe.some((y) => y !== pfad && y !== x && y.startsWith(pfad + '/') && x.startsWith(y + '/')));
      const eltern = new Map<string, string>(); for (const x of k.reihe) for (const c of kinder(x)) eltern.set(c, x);
      const name = (pfad: string) => (eltern.has(pfad) ? pfad.slice(eltern.get(pfad)!.length + 1) : pfad);
      for (const s of oben) {
        const block = (pfad: string, tiefe: number): string[] => { const ein = '  '.repeat(tiefe); const z = [`${ein}${name(pfad)} {`]; for (const [n, v] of Object.entries(k.sek[pfad])) z.push(`${ein}  ${n} = ${v}`); for (const u of kinder(pfad)) z.push(...block(u, tiefe + 1)); z.push(`${ein}}`); return z; };
        const hatInhalt = (pfad: string): boolean => Object.keys(k.sek[pfad]).length > 0 || k.reihe.some((x) => x.startsWith(pfad + '/') && hatInhalt(x));
        if (hatInhalt(s)) eintraege.push([s, block(s, 0).join('\n')]);
      }
      eintraege.sort((x, y) => (x[0] < y[0] ? -1 : 1));
      return ok([...out, ...eintraege.map((e) => e[1])].join('\n'));
    }
    const out: string[] = [];
    for (const n of frei) { if (!(n in DC_DEF)) continue; // echt: unbekannte Namen ergeben keine Ausgabe, Rückgabecode 0
      out.push(h ? dcW(k, n) : `${n} = ${dcW(k, n)}`); }
    return ok(out.join('\n'));
  });
  b.dovecot = mit('dovecot', (w, a, i, r) => {
    if (!hat(w, '/usr/sbin/dovecot')) return nf('dovecot');
    if (a.includes('--version')) return ok(dcVersion(w));
    if (a.includes('-n') || a.includes('-a')) return b.doveconf(w, a, i, r);
    if (!istRoot(w, r)) return fehler('Fatal: setgroups(dovecot) failed: Operation not permitted', 89);
    const cmd = a.find((x) => !x.startsWith('-'));
    if (cmd === 'reload') return b.doveadm(w, ['reload'], i, r);
    if (cmd === 'stop') return b.doveadm(w, ['stop'], i, r);
    if (st(w).dc.d.laeuft) return fehler('Fatal: Dovecot is already running with PID ' + st(w).dc.d.pid + ' (read from /run/dovecot/master.pid)', 89);
    const f = dcStarten(w); return f ? fehler(`doveconf: Fatal: ${f}`, 89) : ok();
  });
  b.doveadm = mit('doveadm', (w, a, _i, r) => {
    if (!hat(w, '/usr/bin/doveadm')) return nf('doveadm');
    const s = st(w); const k = s.dc.geladen ?? dcLesen(w);
    const ui = a.indexOf('-u'); const user = ui >= 0 ? a[ui + 1] : null;
    const frei = a.filter((x, j) => !x.startsWith('-') && !(ui >= 0 && j === ui + 1));
    const [c1, c2, ...rest] = frei;
    const laeuft = s.dc.d.laeuft;
    const masterWeg = () => fehler(`doveadm(${user ?? 'root'})<${pid(w)}><>: Error: auth-master: userdb lookup(${user}): connect(/run/dovecot/auth-userdb) failed: Connection refused`, 75);
    switch (c1) {
      case 'reload': if (!istRoot(w, r)) return fehler('Fatal: Permission denied', 75); if (!laeuft) return fehler('Fatal: Dovecot is not running (read from /run/dovecot/master.pid)', 75); { const k2 = dcLesen(w); if (k2.fehler) return fehler(`doveconf: Fatal: ${k2.fehler}\nFatal: doveconf failed`, 89); s.dc.geladen = k2; log(w, 'dovecot', s.dc.d.pid, 'master: Warning: SIGHUP received - reloading configuration', s.dc.d); } return ok();
      case 'stop': if (!istRoot(w, r)) return fehler('Fatal: Permission denied', 75); if (!laeuft) return fehler('Fatal: Dovecot is not running (read from /run/dovecot/master.pid)', 75); dcAnhalten(w); return ok();
      case 'auth': {
        if (c2 !== 'test' && c2 !== 'login') return fehler('doveadm auth: Unknown command. Usage: doveadm auth cache flush|test|login|lookup', 64);
        const [au, apw] = rest;
        if (!au) return fehler('doveadm auth test: Usage: doveadm auth test [-a <auth socket path>] [-x <auth info>] [-M <mechanism>] <user> [<password>]', 64);
        if (!istRoot(w, r)) return fehler('Error: auth-client: conn unix:/run/dovecot/auth-client: connect(/run/dovecot/auth-client) failed: Permission denied', 77);
        if (!laeuft) return fehler('Error: auth-client: conn unix:/run/dovecot/auth-client: connect(/run/dovecot/auth-client) failed: Connection refused', 77);
        const pruefen = (pw: string): Ergebnis => { const gut = !!benutzer(w, au) && s.pw[au] === pw; if (!gut) log(w, 'dovecot', pid(w), `auth-worker(${pid(w)}): pam(${au},127.0.0.1): unknown user`.replace('unknown user', benutzer(w, au) ? 'Password mismatch' : 'unknown user'), s.dc.d); return { out: `passdb: ${au} auth ${gut ? 'succeeded' : 'failed'}\nextra fields:\n  user=${au}${gut && c2 === 'login' ? `\nuserdb extra fields:\n  ${au}\n  system_groups_user=${au}\n  uid=${benutzer(w, au)![2]}\n  gid=${benutzer(w, au)![3]}\n  home=${benutzer(w, au)![5]}` : ''}`, code: gut ? 0 : 77 }; };
        if (apw === undefined) { K.dialog(w, 'Password: ', (z) => { const e = pruefen(z); return e.out; }); return ok(); }
        return pruefen(apw);
      }
      case 'user': {
        const n = c2; if (!n) return fehler('doveadm user: Usage: doveadm user [-a <userdb socket path>] [-x <auth info>] [-f field] [-e <value>] <user mask> [...]', 64);
        if (!istRoot(w, r)) return fehler(`doveadm(${ich(w, r)}): Error: auth-master: userdb lookup(${n}): connect(/run/dovecot/auth-userdb) failed: Permission denied`, 75);
        if (!laeuft) return { out: 'field\tvalue', err: `doveadm(${n})<${pid(w)}><>: Error: auth-master: userdb lookup(${n}): connect(/run/dovecot/auth-userdb) failed: Connection refused`, code: 75 };
        const u = benutzer(w, n); if (!u) return fehler(`userdb lookup: user ${n} doesn't exist`, 67);
        const ml = dcW(k, 'mail_location'); const mlA = ml.replace(/%u/g, n).replace(/%n/g, n);
        return ok(`field\tvalue\nuid\t${u[2]}\ngid\t${u[3]}\nhome\t${u[5]}${ml ? `\nmail\t${mlA}` : ''}\nsystem_groups_user\t${n}`);
      }
      case 'mailbox': {
        // Ohne -u nimmt doveadm den Benutzer aus $USER und greift selbst auf das Postfach zu.
        const lokal = !user && !istRoot(w, r);
        const mu = user ?? (lokal ? ich(w, r) : null);
        if (!mu) return fehler(`doveadm mailbox ${c2 ?? ''}: Usage: doveadm mailbox ${c2 ?? 'list'} [-u <user>|-A] ...`.replace(/ +:/, ':'), 64);
        if (!istRoot(w, r) && mu !== ich(w, r)) return fehler(`doveadm(${mu}): Error: User lookup failed: Permission denied`, 75);
        if (!laeuft && !lokal) return masterWeg();
        const u = benutzer(w, mu); if (!u) return fehler(`doveadm(${mu}): Error: User doesn't exist`, 67);
        if (c2 === 'list') return ok(ordnerListe(w, k, u).join('\n'));
        if (c2 === 'create') {
          for (const n of rest) {
            const o = dcMailOrt(w, k, u);
            if (ordnerListe(w, k, u).includes(n)) return fehler(`doveadm(${mu}): Error: Can't create mailbox ${n}: Mailbox already exists`, 73);
            if (o.art === 'maildir') { for (const x of [o.basis, `${o.basis}/.${n.replace(/\//g, '.')}`]) if (!(x in w.fs)) ordner(w, x, 0o700, mu, mu); for (const x of ['cur', 'new', 'tmp']) ordner(w, `${o.basis}/.${n.replace(/\//g, '.')}/${x}`, 0o700, mu, mu); }
            else { if (!(o.basis in w.fs)) ordner(w, o.basis, 0o700, mu, mu); datei(w, `${o.basis}/${n}`, '', 0o600, mu, mu); }
          }
          return ok();
        }
        if (c2 === 'status') {
          const felder = (rest[0] ?? '').split(/\s+/).filter(Boolean); const boxen = rest.slice(1);
          if (!felder.length || !boxen.length) return fehler('doveadm mailbox status: Usage: doveadm mailbox status [-u <user>|-A] [-S <socket_path>] [-t] <fields> <mailbox mask> [...]', 64);
          const out: string[] = [];
          for (const bx of boxen) { const z = anzahl(w, k, u, bx); if (!z) return fehler(`doveadm(${mu}): Error: Mailbox ${bx}: Failed to lookup mailbox status: Mailbox doesn't exist: ${bx}`, 68); out.push(`${bx} ${felder.map((f) => `${f}=${f === 'messages' ? z.alle : f === 'unseen' || f === 'recent' ? z.neu : f === 'vsize' ? z.alle * 812 : 0}`).join(' ')}`); }
          return ok(out.join('\n'));
        }
        return fehler(`doveadm mailbox: Unknown command '${c2 ?? ''}'`, 64);
      }
      case 'log': return ok('');
      case 'who': return ok('username # proto (pids) (ips)');
      case undefined: return fehler('usage: doveadm [-Dv] [-f <formatter>] <command> [<args>]\n\n  auth cache flush [-a <master socket path>] [<user> [...]]\n  auth login [-a <auth-login socket path>] [-m <auth-master socket path>] [-A] [-x <auth info>] <user> [<password>]\n  auth test [-a <auth socket path>] [-A] [-x <auth info>] <user> [<password>]\n  mailbox create [-u <user>|-A] [-S <socket_path>] [-s] [-g <guid>] <mailbox> [...]\n  mailbox list [-u <user>|-A] [-S <socket_path>] [-7|-8] [-s] [<mailbox mask> [...]]\n  mailbox status [-u <user>|-A] [-S <socket_path>] [-t] <fields> <mailbox mask> [...]\n  reload\n  stop\n  user [-a <userdb socket path>] [-x <auth info>] [-f field] [-e <value>] <user mask> [...]\n  who [-a] [-1] [<user mask>] [<ip/bits>]', 64);
      default: return fehler(`doveadm: Unknown command '${c1}'`, 64);
    }
  });

  // ---------- journalctl ----------
  b.journalctl = (w, a, i, r) => {
    if (!mailAktiv(w)) return alt.journalctl(w, a, i, r);
    const ui = a.findIndex((x) => x === '-u' || x === '--unit' || /^-[a-z]*u$/.test(x)); const u = (ui >= 0 ? a[ui + 1] : a.find((x) => x.startsWith('--unit='))?.slice(7))?.replace(/\.service$/, '');
    const s = st(w); const d = u && /^postfix/.test(u) ? s.pf.d : u === 'dovecot' ? s.dc.d : null;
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
      if (!mailAktiv(w)) return vorher(w, a, i, r);
      const vor = { ...(w.pakete?.installiert ?? {}) };
      const e = vorher(w, a, i, r);
      const p = w.pakete?.installiert ?? {}; const neu = (q: string) => p[q] === 'ii' && vor[q] !== 'ii';
      if (neu('postfix')) { pfInstallieren(w); if (!rh(w)) pfStarten(w); }
      const dc = ['dovecot-core', 'dovecot-imapd', 'dovecot-pop3d', 'dovecot-lmtpd', 'dovecot-sieve', 'dovecot-managesieved', 'dovecot', 'dovecot-pigeonhole'].filter(neu);
      if (dc.length) dcInstallieren(w, dc.map((x) => (x === 'dovecot' ? 'dovecot-core' : x === 'dovecot-pigeonhole' ? 'dovecot-sieve' : x)).concat(dc.includes('dovecot') ? ['dovecot-imapd', 'dovecot-pop3d', 'dovecot-lmtpd'] : []));
      if (neu('swaks')) bin(w, '/usr/bin/swaks');
      if (neu('procmail')) bin(w, '/usr/bin/procmail');
      return e;
    };
  }
  return b;
}

netzExtraSockets((w): Sock[] => {
  if (!mailAktiv(w)) return [];
  const s = st(w); const out: Sock[] = [];
  if (s.pf.d.laeuft) {
    const c = konfGeladen(w); const ii = liste(wert(w, c, 'inet_interfaces'));
    const l = ii.includes('all') ? '0.0.0.0' : '127.0.0.1';
    out.push({ p: 'tcp', s: 'LISTEN', l: `${l}:25`, f: '0.0.0.0:*', prog: 'master', pid: s.pf.d.pid });
    for (const d of masterLesen(s.pf.master ?? MASTER_CF)) { if (d.typ !== 'inet') continue; const n = d.name.replace(/^127\.0\.0\.1:/, ''); const port = n === 'submission' ? 587 : n === 'submissions' || n === 'smtps' ? 465 : null; if (port) out.push({ p: 'tcp', s: 'LISTEN', l: `${d.name.startsWith('127.') ? '127.0.0.1' : l}:${port}`, f: '0.0.0.0:*', prog: 'master', pid: s.pf.d.pid }); }
  }
  if (s.dc.d.laeuft && s.dc.geladen) {
    const pr = dcProtokolle(s.dc.geladen); const p = s.dc.d.pid;
    if (pr.includes('imap')) out.push({ p: 'tcp', s: 'LISTEN', l: '0.0.0.0:143', f: '0.0.0.0:*', prog: 'dovecot', pid: p }, { p: 'tcp', s: 'LISTEN', l: '0.0.0.0:993', f: '0.0.0.0:*', prog: 'dovecot', pid: p });
    if (pr.includes('pop3')) out.push({ p: 'tcp', s: 'LISTEN', l: '0.0.0.0:110', f: '0.0.0.0:*', prog: 'dovecot', pid: p }, { p: 'tcp', s: 'LISTEN', l: '0.0.0.0:995', f: '0.0.0.0:*', prog: 'dovecot', pid: p });
    if (pr.includes('sieve')) out.push({ p: 'tcp', s: 'LISTEN', l: '0.0.0.0:4190', f: '0.0.0.0:*', prog: 'dovecot', pid: p });
  }
  return out;
});

export function mailSystemctl(w: Welt, a: string[], root: boolean): Ergebnis | null {
  if (!mailAktiv(w)) return null;
  const rest = a.filter((x) => !x.startsWith('-')); const [cmd, ...units] = rest;
  const us = units.map((x) => x.replace(/\.service$/, ''));
  if (!cmd || !us.length || !us.every((x) => ['postfix', 'postfix@-', 'dovecot'].includes(x))) return null;
  if (us.length > 1) { const t = us.map((x) => mailSystemctl(w, [...a.filter((y) => y.startsWith('-')), cmd, x], root)!); return { out: t.map((x) => x.out).filter(Boolean).join('\n'), err: t.map((x) => x.err).filter(Boolean).join('\n') || undefined, code: Math.max(...t.map((x) => x.code)) }; }
  const u = us[0]; const s = st(w); const pf = u !== 'dovecot';
  if ((pf && !s.pf.installiert) || (!pf && !s.dc.installiert)) return fehler(`Unit ${u}.service could not be found.`, cmd === 'status' ? 4 : 5);
  const d = pf ? s.pf.d : s.dc.d;
  const darfNicht = () => fehler(`Failed to ${cmd} ${u}.service: Access denied\nSee system logs and 'systemctl status ${u}.service' for details.`);
  const scheitern = () => fehler(`Job for ${u}.service failed because the control process exited with error code.\nSee "systemctl status ${u}.service" and "journalctl -xeu ${u}.service" for details.`);
  const starten = (): string | null => { if (pf) { const c = konfJetzt(w); if (c.fatal) { log(w, 'postfix/postfix-script', pid(w), `fatal: ${c.fatal}`); log(w, 'systemd', 1, `postfix@-.service: Control process exited, code=exited, status=1/FAILURE`); return c.fatal; } return pfStarten(w) === 'läuft' ? null : null; } return dcStarten(w); };
  const anhalten = () => (pf ? pfAnhalten(w) : dcAnhalten(w));
  switch (cmd) {
    case 'start': if (!root) return darfNicht(); return d.laeuft ? ok() : starten() ? scheitern() : ok();
    case 'stop': if (!root) return darfNicht(); anhalten(); return ok();
    case 'restart': if (!root) return darfNicht(); anhalten(); return starten() ? scheitern() : ok();
    case 'reload': case 'force-reload': {
      if (!root) return darfNicht();
      if (!d.laeuft) return fehler(`${u}.service is not active, cannot reload.`);
      if (pf) { const f = pfNeuLaden(w); if (f) { log(w, 'postfix/postfix-script', pid(w), `fatal: ${f}`); return fehler(`Job for ${u}.service failed because the control process exited with error code.\nSee "systemctl status ${u}.service" and "journalctl -xeu ${u}.service" for details.`); } return ok(); }
      const k2 = dcLesen(w); if (k2.fehler) { log(w, 'doveconf', pid(w), `Fatal: ${k2.fehler}`, d); return fehler(`Job for dovecot.service failed because the control process exited with error code.\nSee "systemctl status dovecot.service" and "journalctl -xeu dovecot.service" for details.`); }
      s.dc.geladen = k2; log(w, 'dovecot', d.pid, 'master: Warning: SIGHUP received - reloading configuration', d); return ok();
    }
    case 'enable': case 'disable': if (!root) return fehler(`Failed to ${cmd} unit: Access denied`); d.enabled = cmd === 'enable'; if (a.includes('--now')) { if (cmd === 'enable') { if (!d.laeuft && starten()) return scheitern(); } else anhalten(); } return ok(`Synchronizing state of ${u}.service with SysV service script with /lib/systemd/systemd-sysv-install.\nExecuting: /lib/systemd/systemd-sysv-install ${cmd} ${u}`);
    case 'is-active': return d.laeuft ? ok('active') : { out: d.journal.some((e) => /FAILURE|Fatal|fatal/.test(e.text)) ? 'failed' : 'inactive', code: 3 };
    case 'is-enabled': return d.enabled ? ok('enabled') : { out: 'disabled', code: 1 };
    case 'status': {
      const fehlg = !d.laeuft && d.journal.some((e) => /FAILURE|Fatal|fatal/.test(e.text));
      const titel = pf ? (u === 'postfix' ? 'Postfix Mail Transport Agent' : 'Postfix Mail Transport Agent (instance -)') : 'Dovecot IMAP/POP3 email server';
      const kopf = [`${d.laeuft ? '●' : fehlg ? '×' : '○'} ${u}.service - ${titel}`, `     Loaded: loaded (/lib/systemd/system/${u === 'postfix@-' ? 'postfix@' : u}.service; ${d.enabled ? 'enabled' : 'disabled'}; preset: enabled)`, `     Active: ${d.laeuft ? (u === 'postfix' ? 'active (exited)' : 'active (running)') : fehlg ? 'failed (Result: exit-code)' : 'inactive (dead)'}`];
      if (d.laeuft && u !== 'postfix') kopf.push(`   Main PID: ${d.pid} (${pf ? 'master' : 'dovecot'})`);
      return { out: [...kopf, '', ...d.journal.slice(-10).map((e) => `${dk(e.ms)} ${w.host} ${e.text}`)].join('\n'), code: d.laeuft ? 0 : 3 };
    }
  }
  return null;
}

// =====================================================================================================
// Zustände
// =====================================================================================================
function opt(t: string): Record<string, string> { const r: Record<string, string> = {}; for (const x of t.split(',').filter(Boolean)) { const k = x.indexOf('='); r[k < 0 ? x : x.slice(0, k)] = k < 0 ? '1' : x.slice(k + 1); } return r; }
/** Alle Mails eines Benutzers (Spool, Maildir mit Ordnern, mbox-Ordner) als Text mit Ordnernamen. */
function postVon(w: Welt, n: string, ordner2?: string): string[] {
  const u = benutzer(w, n); if (!u) return [];
  const out: string[] = [];
  for (const [p, t] of Object.entries(w.fs)) {
    if (typeof t !== 'string') continue;
    let box: string | null = null;
    if (p === `/var/mail/${n}`) box = 'INBOX';
    else { const m = p.match(new RegExp(`^${u[5].replace(/[.+^${}()|[\]\\]/g, '\\$&')}/Maildir/(?:\\.([^/]+)/)?(?:new|cur)/[^/]+$`)); if (m) box = m[1] ? m[1].replace(/\./g, '/') : 'INBOX'; else { const m2 = p.match(new RegExp(`^${u[5].replace(/[.+^${}()|[\]\\]/g, '\\$&')}/mail/([^/.][^/]*)$`)); if (m2) box = m2[1]; } }
    if (box === null || (ordner2 && box !== ordner2)) continue;
    if (p.startsWith('/var/mail/') || p.includes('/mail/')) out.push(...t.split(/^(?=From \S+ {2})/m).filter((x) => x.trim()).map((x) => `[${box}] ${x}`));
    else out.push(`[${box}] ${t}`);
  }
  return out;
}
export function zustandMail(w: Welt, s: string): boolean | undefined {
  if (!/^(postfix|postconf|smtp|post|postordner|pfqueue|postmap|dovecot|doveconf|imap|sieve|sievetest|maillog|ziel)[:(~=]/.test(s)) return undefined;
  if (!mailAktiv(w)) return s.startsWith('post:') ? undefined : false; // post: gehört ohne Mail-Welt zu shell-skript.ts
  const x = st(w); let m;
  if (s === 'postfix:laeuft') return x.pf.d.laeuft;
  if (s === 'postfix:geladen') return x.pf.d.laeuft && x.pf.konf === text(w, '/etc/postfix/main.cf') && x.pf.master === text(w, '/etc/postfix/master.cf');
  if ((m = s.match(/^postfix:port=(\d+)$/))) { const kopie = structuredClone(w) as MW; return !!verbinden(kopie, { ip: '127.0.0.1', name: 'localhost' }, Number(m[1]), '127.0.0.1').s; }
  if ((m = s.match(/^ziel\(([^)]*)\)~(.*)$/))) {
    const o = opt(m[1]); const kopie = structuredClone(w) as MW; const p = logPfad(kopie); const vor = (text(kopie, p) ?? '').length;
    if (!st(kopie).pf.d.laeuft) return false;
    const roh2 = o.mail ? text(kopie, o.mail) ?? '' : 'Subject: Test\n\nTest';
    einreichen(kopie, o.von ?? 'test@lab.example.org', [o.an ?? 'lena@lab.example.org'], roh2, 1000);
    return new RegExp(m[2], 's').test((text(kopie, p) ?? '').slice(vor));
  }
  if (s === 'postfix:konf-ok') { const c = konfJetzt(w); return !c.fatal && !c.warn.length && !smtpdFatal(w, c); }
  if ((m = s.match(/^postconf:([\w.-]+)~(.*)$/))) { const c = konfJetzt(w); return new RegExp(m[2]).test(wert(w, c, m[1])); }
  if ((m = s.match(/^postconf:([\w.-]+)=(.*)$/))) { const c = konfJetzt(w); return wert(w, c, m[1]) === m[2]; }
  if ((m = s.match(/^smtp\(([^)]*)\)=(\d+)$/))) {
    const o = opt(m[1]); const kopie = structuredClone(w) as MW;
    const von = o.von ?? '127.0.0.1'; const ziel = von.startsWith('127.') ? '127.0.0.1' : WERKSTATT;
    const r = versuch(kopie, { ip: von, name: clientName(von) }, ziel, Number(o.port ?? 25), o.absender ?? 'test@lab.example.org', o.an ?? 'lena@lab.example.org', Number(o.groesse ?? 900), o.tls === 'ja');
    return String(r.code) === m[2];
  }
  if ((m = s.match(/^post:(\w+)~(.*)$/))) { const re = new RegExp(m[2], 'm'); return postVon(w, m[1]).some((t) => re.test(t)); }
  if ((m = s.match(/^post:(\w+)=(\d+)$/))) return postVon(w, m[1]).length === Number(m[2]);
  if ((m = s.match(/^postordner:(\w+):([^~]+)~(.*)$/))) { const re = new RegExp(m[3], 'm'); return postVon(w, m[1], m[2]).some((t) => re.test(t)); }
  if (s === 'pfqueue:leer') return x.pf.queue.length === 0;
  if ((m = s.match(/^pfqueue~(.+)$/))) { const re = new RegExp(m[1]); return x.pf.queue.some((q) => re.test(`${q.an} ${q.grund}`)); }
  if ((m = s.match(/^postmap:(\S+)=aktuell$/))) { const k = x.pf.karten[m[1]]; return !!k && k.quelle === text(w, m[1]) && hat(w, m[1] + '.db'); }
  if ((m = s.match(/^maillog~(.+)$/))) return new RegExp(m[1], 'm').test(text(w, logPfad(w)) ?? '');
  if (s === 'dovecot:laeuft') return x.dc.d.laeuft;
  if (s === 'dovecot:geladen') { if (!x.dc.d.laeuft || !x.dc.geladen) return false; const k = dcLesen(w); return JSON.stringify(k) === JSON.stringify(x.dc.geladen); }
  if ((m = s.match(/^doveconf:([\w ./-]+?)~(.*)$/))) { const k = x.dc.geladen && x.dc.d.laeuft ? x.dc.geladen : dcLesen(w); const i = m[1].lastIndexOf('/'); const v = i < 0 ? dcW(k, m[1]) : k.sek[m[1].slice(0, i)]?.[m[1].slice(i + 1)] ?? ''; return new RegExp(m[2]).test(v); }
  if ((m = s.match(/^imap\(([^)]*)\)=(ok|nein)$/))) { const o = opt(m[1]); const [u, pw] = (o.u ?? '').split('/'); const r = imapLogin(w, u, pw ?? '', o.von ?? '127.0.0.1', o.tls === 'ja'); return r.ok === (m[2] === 'ok'); }
  if ((m = s.match(/^sieve:(\S+)=(ok|fehler)$/))) { const t = lesen(w, m[1]); if (t === null) return false; return !!sieveUebersetzen(t).prog === (m[2] === 'ok'); }
  if ((m = s.match(/^sievetest\(([^)]*)\)~(.*)$/))) {
    const o = opt(m[1]); const t = text(w, o.skript ?? ''); const mt = text(w, o.mail ?? ''); if (t === null || mt === null) return false;
    const e = sieveUebersetzen(t); if (!e.prog) return false; const r = sieveAusfuehren(e.prog, mailLesen(mt));
    const txt = [...r.aktionen.map((a) => `${a.art}${a.ziel ? ':' + a.ziel : ''}${a.text !== undefined ? ':' + a.text : ''}${a.tage ? ':' + a.tage : ''}`), ...(r.implizit ? ['store:INBOX(implizit)'] : [])].join(' ');
    return new RegExp(m[2]).test(txt);
  }
  return false;
}
