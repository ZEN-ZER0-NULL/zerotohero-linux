// Abgleich mit dem eigenen Sync-Server (PocketBase im Container, siehe server/README.md).
// Nur aktiv, wenn die Seite mit PUBLIC_SYNC=1 gebaut wurde (im Container) und jemand angemeldet ist.
// Ablauf: Lernstand holen, im Browser zusammenführen (zusammenfuehren.ts), beide Seiten auf den gemeinsamen Stand bringen;
// dann neue Antworten hochladen und fremde herunterladen. Ohne Netz passiert nichts, der nächste Abgleich holt es nach.
import { laden, protokoll, zustandErsetzen } from './engine';
import { gleich, zusammenfuehren } from './zusammenfuehren';
import { url } from '../config';

export const SYNC_AN = import.meta.env.PUBLIC_SYNC === '1';
const KEY = 'lth:sync';

export interface Sitzung { token: string; id: string; email: string; zuletzt?: string; hochBis?: string; runterBis?: string; fehler?: string; }

export function sitzung(): Sitzung | undefined {
  try { return JSON.parse(localStorage.getItem(KEY) ?? 'null') ?? undefined; } catch { return undefined; }
}
function merken(s: Sitzung | undefined) {
  try { if (s) localStorage.setItem(KEY, JSON.stringify(s)); else localStorage.removeItem(KEY); } catch { /* egal */ }
  window.dispatchEvent(new CustomEvent('lth:sync', { detail: s }));
}

class ApiFehler extends Error { constructor(public status: number, text: string) { super(text); } }

async function api<T>(pfad: string, opt: { methode?: string; daten?: unknown; token?: string } = {}): Promise<T> {
  const r = await fetch(url(`api/${pfad}`), {
    method: opt.methode ?? (opt.daten ? 'POST' : 'GET'),
    headers: { 'Content-Type': 'application/json', ...(opt.token ? { Authorization: opt.token } : {}) },
    body: opt.daten ? JSON.stringify(opt.daten) : undefined,
  });
  if (!r.ok) throw new ApiFehler(r.status, (await r.json().catch(() => ({})))?.message ?? r.statusText);
  return r.status === 204 ? (undefined as T) : r.json();
}

export async function anmelden(email: string, passwort: string): Promise<{ ok: boolean; fehler?: string }> {
  try {
    const r = await api<{ token: string; record: { id: string; email: string } }>('collections/users/auth-with-password', { daten: { identity: email, password: passwort } });
    merken({ token: r.token, id: r.record.id, email: r.record.email || email });
    await abgleichen();
    return { ok: true };
  } catch (e) {
    return { ok: false, fehler: e instanceof ApiFehler && e.status === 400 ? 'E-Mail oder Passwort stimmen nicht.' : 'Der Server ist gerade nicht erreichbar.' };
  }
}

export function abmelden() { merken(undefined); }

/** Konto samt Lernstand und Antworten auf dem Server löschen. Der Stand im Browser bleibt. */
export async function kontoLoeschen(): Promise<boolean> {
  const s = sitzung(); if (!s) return false;
  try { await api(`collections/users/records/${s.id}`, { methode: 'DELETE', token: s.token }); merken(undefined); return true; }
  catch { return false; }
}

/** Nach dem Laden einer Sicherungsdatei: alle Antworten erneut anbieten (doppelte lehnt der Server ab). */
export function allesErneutHochladen() {
  const s = sitzung(); if (s) merken({ ...s, hochBis: '' });
}

let laeuft: Promise<void> | null = null;
export function abgleichen(): Promise<void> {
  if (!SYNC_AN || !sitzung()) return Promise.resolve();
  laeuft ??= durchlauf().finally(() => { laeuft = null; });
  return laeuft;
}

async function durchlauf() {
  let s = sitzung()!;
  try {
    // Sitzung verlängern
    const r = await api<{ token: string }>('collections/users/auth-refresh', { daten: {}, token: s.token });
    s = { ...s, token: r.token };

    // 1. Lernstand
    const liste = await api<{ items: { id: string; daten: unknown }[] }>(`collections/lernstand/records?perPage=1&skipTotal=1&filter=${encodeURIComponent(`user="${s.id}"`)}`, { token: s.token });
    const fern = liste.items[0];
    const lokal = laden();
    const gemeinsam = zusammenfuehren(lokal, fern?.daten as never);
    if (!gleich(gemeinsam, lokal)) zustandErsetzen(gemeinsam);
    if (!fern) await api('collections/lernstand/records', { daten: { user: s.id, daten: gemeinsam }, token: s.token });
    else if (!gleich(gemeinsam, fern.daten)) await api(`collections/lernstand/records/${fern.id}`, { methode: 'PATCH', daten: { daten: gemeinsam }, token: s.token });

    // 2. Antworten hoch
    const hoch = (await protokoll.alle()).filter((a) => a.t > (s.hochBis ?? ''));
    for (const a of hoch) {
      try { await api('collections/antworten/records', { daten: { user: s.id, aid: a.id, t: a.t, art: a.art, ref: a.ref, ziel: a.ziel ?? '', ok: a.ok }, token: s.token }); }
      catch (e) { if (!(e instanceof ApiFehler && e.status === 400)) throw e; }   // 400: schon vorhanden
      s.hochBis = a.t;
    }

    // 3. Antworten runter (nach Eingang beim Server, damit nachgereichte Antworten anderer Geräte nicht fehlen)
    let letzte = '';
    for (let seite = 1; seite <= 100; seite++) {
      const filter = encodeURIComponent(`user="${s.id}" && created>"${s.runterBis ?? ''}"`);
      const r2 = await api<{ items: { aid: string; t: string; art: protokoll.Art; ref: string; ziel: string; ok: boolean; created: string }[] }>(
        `collections/antworten/records?perPage=500&page=${seite}&skipTotal=1&sort=created&filter=${filter}`, { token: s.token });
      if (!r2.items.length) break;
      await protokoll.uebernehmen(r2.items.map((x) => ({ id: x.aid, t: x.t, art: x.art, ref: x.ref, ziel: x.ziel || undefined, ok: x.ok })));
      letzte = r2.items.at(-1)!.created;
      if (r2.items.length < 500) break;
    }
    if (letzte) s.runterBis = letzte;

    merken({ ...s, zuletzt: new Date().toISOString(), fehler: undefined });
  } catch (e) {
    if (e instanceof ApiFehler && e.status === 401) return merken(undefined);   // abgelaufen oder Konto gelöscht: neu anmelden
    merken({ ...s, fehler: e instanceof ApiFehler ? `Der Server meldet: ${e.message}` : 'Der Server ist gerade nicht erreichbar.' });
  }
}

/** Startet den Abgleich auf jeder Seite: beim Laden, nach Änderungen, beim Verlassen und alle 5 Minuten. */
export function syncStarten() {
  if (!SYNC_AN) return;
  let warte: ReturnType<typeof setTimeout> | undefined;
  const bald = () => { clearTimeout(warte); warte = setTimeout(() => void abgleichen(), 3000); };
  void abgleichen();
  window.addEventListener('lth:change', bald);
  document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'hidden') void abgleichen(); });
  setInterval(() => void abgleichen(), 5 * 60000);
}
