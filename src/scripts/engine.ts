// Spiel-Engine: Fortschritt, Erfahrungspunkte, Freischaltung, Export/Import.
// Alles bleibt im Browser (localStorage). Kein Server, keine Cookies.
import { KAMPAGNEN, LEVEL, missionenVon, vorherige, type TeilKey } from '../data/kampagne';
import { basisAusPlan, normalisieren, planen, pruefungZuMission, pruefungZuZiel, sollIst, termine, vorPruefung, type Plan, type PlanEinstellungen, type SollIst } from './planer';
import * as protokoll from './protokoll';

const KEY = 'linuxtohero:v1';

export type Status = 'real' | 'simuliert';

export interface CheckInfo { id: string; hardware?: boolean; }

export interface Zustand {
  v: 1 | 2;
  ohneHardware: boolean;
  missionen: Record<string, { status: Status; xp: number; am: string }>;
  checks: Record<string, Record<string, { ok: true; ersterVersuch: boolean; uebersprungen?: boolean }>>;
  fehlversuche: Record<string, number>;
  abzeichen: string[];
  wiederholen: Record<string, Wiederholung>;   // Karteikarten und Prüfungsfragen im Wiederholsystem
  proben: { id: string; am: string; prozent: number; proZiel: Record<string, [number, number]> }[];
  frei?: string[];                             // per Sprung-Code freigeschaltete Missionen, '*' = alle
  plan?: PlanEinstellungen;                    // Lernplaner: Prüfungstermine und Lerntage
  tage?: Record<string, Lerntag>;              // Lernhistorie je Kalendertag (Ortszeit)
  zuletzt?: string;                            // letzte Lernaktivität, ISO
  gesichert?: string;                          // letzte Sicherung (Code kopiert oder Datei geladen), ISO
}

/** Ein Tag in der Lernhistorie: aktive Lernzeit in Sekunden, Antworten und davon richtig. */
export interface Lerntag { s: number; n: number; ok: number; }

export interface Wiederholung { box: number; faellig: string; richtig: number; falsch: number; }

const leer = (): Zustand => ({ v: 2, ohneHardware: false, missionen: {}, checks: {}, fehlversuche: {}, abzeichen: [], wiederholen: {}, proben: [] });

let cache: Zustand | null = null;

export function laden(): Zustand {
  if (cache) return cache;
  try {
    const raw = localStorage.getItem(KEY);
    cache = raw ? { ...leer(), ...JSON.parse(raw), v: 2 } : leer();
  } catch {
    cache = leer();
  }
  return cache!;
}

let schreibfehler = false;
/** Speichert den Zustand. `still` meldet keine Änderung (für die Lernzeit, die jede Minute dazukommt). */
function speichern(z: Zustand, still = false) {
  cache = z;
  try { localStorage.setItem(KEY, JSON.stringify(z)); schreibfehler = false; } catch { schreibfehler = true; /* Speicher nicht verfügbar: Fortschritt gilt nur bis zum Neuladen */ }
  if (!still) window.dispatchEvent(new CustomEvent('lth:change', { detail: z }));
}

/** false, wenn der Browser zuletzt nichts speichern konnte (privates Fenster mit gesperrtem Speicher, Speicher voll). */
export function speicherOk(): boolean {
  if (schreibfehler) return false;
  try { localStorage.setItem('lth:probe', '1'); localStorage.removeItem('lth:probe'); return true; } catch { return false; }
}

export function beiAenderung(cb: (z: Zustand) => void) {
  window.addEventListener('lth:change', (e) => cb((e as CustomEvent).detail));
}

// ---------- Missionen registrieren ----------

interface MissionMeta { id: string; xp: number; checks: CheckInfo[]; abzeichen?: string; }
const registry = new Map<string, MissionMeta>();

export function missionRegistrieren(meta: MissionMeta) {
  registry.set(meta.id, meta);
}

export function istFertig(id: string): boolean { return !!laden().missionen[id]; }

export function istFreigeschaltet(id: string): boolean {
  const v = vorherige(id);
  const frei = laden().frei ?? [];
  return !v || istFertig(v.id) || frei.includes(id) || frei.includes('*');
}

// ---------- Sprung-Codes ----------
// Jede Mission hat einen festen Code. Er schaltet nur diese Mission frei: keine Punkte, keine Abzeichen,
// die Missionen davor bleiben offen. ALLE-FREI schaltet alles frei (zum Ausprobieren und Testen).
export const ALLE_FREI = 'ALLE-FREI';
export function sprungCode(id: string): string {
  return `${id.toUpperCase()}-${pruefsumme('sprung:' + id).slice(-3).toUpperCase()}`;
}
export function sprungEinloesen(code: string, ids: string[]): { ok: boolean; id?: string; fehler?: string } {
  const c = code.trim().toUpperCase().replace(/\s+/g, '');
  const z = laden();
  if (c === ALLE_FREI) { speichern({ ...z, frei: ['*'] }); return { ok: true, id: '*' }; }
  const id = ids.find((x) => sprungCode(x) === c);
  if (!id) return { ok: false, fehler: 'Diesen Code gibt es nicht. Er sieht aus wie L2-4-3-K7Q.' };
  speichern({ ...z, frei: [...new Set([...(z.frei ?? []), id])] });
  return { ok: true, id };
}
export function freiZuruecknehmen() { const z = laden(); speichern({ ...z, frei: [] }); }

export function checkBestanden(mid: string, cid: string): boolean {
  return !!laden().checks[mid]?.[cid];
}

export function fehlversuch(mid: string, cid: string) {
  const z = laden();
  const k = `${mid}/${cid}`;
  z.fehlversuche[k] = (z.fehlversuche[k] || 0) + 1;
  speichern(z);
}

/** Testhilfe: Prüfung ohne Lösen als erledigt markieren. Die Mission zählt dann als „im Simulator geschafft“. */
export function checkUeberspringen(mid: string, cid: string) {
  const z = laden();
  z.checks[mid] = z.checks[mid] || {};
  if (!z.checks[mid][cid]) z.checks[mid][cid] = { ok: true, ersterVersuch: false, uebersprungen: true };
  speichern(z);
  auswerten(mid);
}

export function checkUebersprungen(mid: string, cid: string): boolean {
  return !!laden().checks[mid]?.[cid]?.uebersprungen;
}

export function checkBestehen(mid: string, cid: string) {
  const z = laden();
  const k = `${mid}/${cid}`;
  z.checks[mid] = z.checks[mid] || {};
  const alt = z.checks[mid][cid];
  if (!alt || alt.uebersprungen) z.checks[mid][cid] = { ok: true, ersterVersuch: !alt && !z.fehlversuche[k] };
  speichern(z);
  auswerten(mid);
}

export function setOhneHardware(an: boolean) {
  const z = laden();
  z.ohneHardware = an;
  speichern(z);
  for (const id of registry.keys()) auswerten(id);
}

/** Prüft, ob eine Mission jetzt fertig ist, und vergibt Punkte. */
function auswerten(mid: string) {
  const meta = registry.get(mid);
  if (!meta) return;
  const z = laden();
  const ok = (c: CheckInfo) => !!z.checks[mid]?.[c.id];
  const alle = meta.checks.every(ok);
  const ohneHw = meta.checks.filter((c) => !c.hardware).every(ok) && z.ohneHardware;
  if (!alle && !ohneHw) return;

  const geschummelt = meta.checks.some((c) => z.checks[mid]?.[c.id]?.uebersprungen);
  const status: Status = alle && !geschummelt ? 'real' : 'simuliert';
  const vorher = z.missionen[mid];
  if (vorher && (vorher.status === 'real' || status === 'simuliert')) return;

  const ersterVersuch = meta.checks.filter(ok).every((c) => z.checks[mid][c.id].ersterVersuch);
  const xp = meta.xp + (ersterVersuch ? 10 : 0);
  z.missionen[mid] = { status, xp: Math.max(xp, vorher?.xp || 0), am: new Date().toISOString() };
  if (meta.abzeichen && !z.abzeichen.includes(meta.abzeichen)) z.abzeichen.push(meta.abzeichen);
  speichern(z);
  window.dispatchEvent(new CustomEvent('lth:mission-fertig', { detail: { id: mid, status, xp, ersterVersuch, upgrade: !!vorher } }));
}

// ---------- Auswertung für Anzeige ----------

export function xpGesamt(z = laden()): number {
  return Object.values(z.missionen).reduce((s, x) => s + x.xp, 0);
}

export function level(xp: number) {
  let i = 0;
  LEVEL.forEach((l, j) => { if (xp >= l.ab) i = j; });
  const naechstes = LEVEL[i + 1];
  return { nr: i + 1, name: LEVEL[i].name, naechstesAb: naechstes?.ab, naechsterName: naechstes?.name };
}

export type TeilZustand = 'gesperrt' | 'aktiv' | 'simuliert' | 'real';

export function teilZustand(teil: TeilKey, z = laden()): { zustand: TeilZustand; fertig: number; gesamt: number } {
  const akt = KAMPAGNEN.flatMap((k) => k.akte).find((a) => a.teil === teil)!;
  const gesamt = akt.missionen.length;
  const erledigt = akt.missionen.filter((x) => z.missionen[x.id]);
  const fertig = erledigt.length;
  if (fertig === gesamt) {
    return { zustand: erledigt.every((x) => z.missionen[x.id].status === 'real') ? 'real' : 'simuliert', fertig, gesamt };
  }
  const offen = akt.missionen.some((x) => istFreigeschaltet(x.id));
  return { zustand: fertig > 0 || offen ? 'aktiv' : 'gesperrt', fertig, gesamt };
}

// Erste offene Mission einer Kampagne (Standard: Kampagne 1).
export function aktuelleMission(kampagneId = 'lpic1') {
  const liste = missionenVon(KAMPAGNEN.find((k) => k.id === kampagneId) ?? KAMPAGNEN[0]);
  return liste.find((x) => !istFertig(x.id)) ?? liste[liste.length - 1];
}

// ---------- Export / Import ----------

function pruefsumme(s: string): string {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); }
  return (h >>> 0).toString(36);
}

export function exportCode(): string {
  const json = JSON.stringify(laden());
  const b64 = btoa(unescape(encodeURIComponent(json)));
  return `LTH1.${b64}.${pruefsumme(b64)}`;
}

export function importCode(code: string): { ok: boolean; fehler?: string } {
  const teile = code.trim().split('.');
  if (teile.length !== 3 || teile[0] !== 'LTH1') return { ok: false, fehler: 'Das ist kein Fortschritts-Code von dieser Seite. Er beginnt immer mit „LTH1.“' };
  if (pruefsumme(teile[1]) !== teile[2]) return { ok: false, fehler: 'Der Code ist unvollständig. Kopiere ihn noch einmal komplett.' };
  try {
    const z = JSON.parse(decodeURIComponent(escape(atob(teile[1]))));
    if (z.v !== 1 && z.v !== 2) throw new Error();
    speichern({ ...leer(), ...z, v: 2 });
    return { ok: true };
  } catch {
    return { ok: false, fehler: 'Der Code ließ sich nicht lesen. Kopiere ihn noch einmal komplett.' };
  }
}

// ---------- Wiederholen (verteiltes Abrufen) ----------
// Leitner-System: Jede richtige Antwort schiebt die Karte eine Box weiter, der Abstand wächst.
// Eine falsche Antwort holt sie zurück in Box 0. Die Abstände sind ein üblicher Richtwert, kein Studienergebnis:
// Die Meta-Analyse von Latimier et al. (2021) fand keinen klaren Vorteil wachsender gegenüber gleichen Abständen.
export const ABSTAENDE = [1, 3, 7, 14, 30, 60];

export function heute(d = new Date()): string {
  const t = new Date(d.getTime() - d.getTimezoneOffset() * 60000);
  return t.toISOString().slice(0, 10);
}
export function plusTage(tag: string, n: number): string {
  const d = new Date(tag + 'T12:00:00');
  d.setDate(d.getDate() + n);
  return heute(d);
}

export function wiederholungen(): Record<string, Wiederholung> { return laden().wiederholen ?? {}; }

/** Nimmt Einträge ins Wiederholsystem auf, die noch nicht drin sind. */
export function aufnehmen(ids: string[], faellig: string) {
  const z = laden();
  z.wiederholen = z.wiederholen ?? {};
  let neu = false;
  for (const id of ids) if (!z.wiederholen[id]) { z.wiederholen[id] = { box: 0, faellig, richtig: 0, falsch: 0 }; neu = true; }
  if (neu) speichern(z);
}

/** Prüfung, zu der eine Karte (k:MISSION:N) oder Frage gehört, und ihr Termin im Lernplan. */
function terminFuer(id: string, ziel?: string): string | undefined {
  const pid = id.startsWith('k:') ? pruefungZuMission(id.split(':')[1]) : ziel ? pruefungZuZiel(ziel) : undefined;
  if (!pid || !laden().plan) return undefined;
  const plan = aktuellerPlan();
  return plan && !plan.fehler ? termine(plan, heute()).find((t) => t.id === pid)?.datum : undefined;
}

export function bewerten(id: string, richtig: boolean, ziel?: string) {
  const z = laden();
  const e = z.wiederholen[id] ?? { box: 0, faellig: heute(), richtig: 0, falsch: 0 };
  if (richtig) { e.box = Math.min(e.box + 1, ABSTAENDE.length - 1); e.richtig++; e.faellig = vorPruefung(plusTage(heute(), ABSTAENDE[e.box]), heute(), terminFuer(id, ziel)); }
  else { e.box = 0; e.falsch++; e.faellig = plusTage(heute(), 1); }
  z.wiederholen[id] = e;
  speichern(z);
}

export function probeSpeichern(p: Zustand['proben'][number]) {
  const z = laden();
  z.proben = [...(z.proben ?? []), p].slice(-50);
  speichern(z);
}

// ---------- Lernplaner ----------
export function planEinstellungen(): PlanEinstellungen | undefined {
  const p = laden().plan;
  return p ? normalisieren(p) : undefined;
}
/** Speichert die Einstellungen des Planers und hält den Plan, der daraus entsteht, als Ausgangsplan fest. */
export function planSetzen(p: PlanEinstellungen | undefined, erneuern = false) {
  const z = laden();
  if (p) {
    const e = normalisieren(p);
    // Nur das Abhaken einer Wiederholung ändert den Ausgangsplan nicht, sonst verschwände ein Rückstand still.
    const kern = (x?: PlanEinstellungen) => x && JSON.stringify({ ...x, erledigt: [], basis: undefined, basisAm: undefined, geaendert: undefined });
    if (z.plan?.basis && !erneuern && kern(normalisieren(z.plan)) === kern(e)) z.plan = { ...e, basis: z.plan.basis, basisAm: z.plan.basisAm };
    else {
      const plan = planen(e, stand(z), heute(), missionsDauer());
      z.plan = { ...e, basis: plan.fehler ? {} : basisAusPlan(plan), basisAm: heute() };
    }
    z.plan.geaendert = new Date().toISOString();
  } else delete z.plan;
  speichern(z);
}
/** Ausgangsplan neu festhalten, ohne die Einstellungen zu ändern (Knopf „Plan neu aufstellen“). */
export function basisErneuern() {
  const e = planEinstellungen();
  if (e) planSetzen(e, true);
}
/** Geschätzte Minuten je Mission, beim Bauen aus den MDX-Dateien berechnet (Basis.astro, data-dauer). */
export function missionsDauer(): Record<string, number> {
  try { return JSON.parse(document.documentElement.dataset.dauer ?? '{}'); } catch { return {}; }
}
/** Der aktuelle Plan aus dem gespeicherten Fortschritt, oder undefined ohne Einstellungen. */
export function aktuellerPlan(): Plan | undefined {
  const e = planEinstellungen();
  if (!e) return undefined;
  return planen(e, stand(laden()), heute(), missionsDauer());
}
function stand(z: Zustand) {
  const fertig = Object.fromEntries(Object.entries(z.missionen).map(([id, m]) => [id, heute(new Date(m.am))]));
  const proben: Record<string, string[]> = {};
  for (const p of z.proben ?? []) (proben[p.id] ??= []).push(heute(new Date(p.am)));
  return { fertig, proben };
}
/** Soll und Ist gegen den Ausgangsplan. Ältere Pläne ohne Ausgangsplan bekommen beim ersten Aufruf einen. */
export function planStand(): SollIst | undefined {
  const z = laden();
  if (!z.plan) return undefined;
  if (!z.plan.basis) { basisErneuern(); return planStand(); }
  return sollIst(z.plan.basis, stand(z).fertig, heute());
}

export function zuruecksetzen() {
  speichern(leer());
  void protokoll.leeren();
  try { localStorage.removeItem('lth:schritte'); localStorage.removeItem('lth:checklisten'); } catch { /* egal */ }
}

/** Ganzen Zustand ersetzen (Abgleich mit dem Sync-Server). */
export function zustandErsetzen(z: Zustand) {
  speichern({ ...leer(), ...z, v: 2 });
}

// ---------- Lernhistorie ----------
function lerntag(z: Zustand, t = heute()): Lerntag {
  z.tage = z.tage ?? {};
  return (z.tage[t] ??= { s: 0, n: 0, ok: 0 });
}

/** Eine Antwort festhalten: in der Tagesübersicht und im Protokoll. */
export function antwortMerken(a: { art: protokoll.Art; ref: string; ziel?: string; ok: boolean }) {
  const z = laden();
  const t = lerntag(z); t.n++; if (a.ok) t.ok++;
  z.zuletzt = new Date().toISOString();
  speichern(z, true);
  void protokoll.eintragen(a);
}

/** Aktive Lernzeit addieren (Sekunden). Ändert nichts an der Anzeige, darum still. */
export function lernzeitAddieren(sekunden: number) {
  if (sekunden <= 0) return;
  const z = laden();
  lerntag(z).s += Math.round(sekunden);
  z.zuletzt = new Date().toISOString();
  speichern(z, true);
}

/** Letzter Tag mit Lernaktivität vor heute oder heute, mit Minuten. */
export function letzteSitzung(z = laden()): { tag: string; minuten: number; antworten: number } | undefined {
  const tage = Object.entries(z.tage ?? {}).filter(([, t]) => t.s >= 60 || t.n > 0).sort(([a], [b]) => b.localeCompare(a));
  const [tag, t] = tage[0] ?? [];
  if (tag && t) return { tag, minuten: Math.round(t.s / 60), antworten: t.n };
  if (z.zuletzt) return { tag: heute(new Date(z.zuletzt)), minuten: 0, antworten: 0 };
  const fertig = Object.values(z.missionen).map((m) => m.am).sort().at(-1);
  return fertig ? { tag: heute(new Date(fertig)), minuten: 0, antworten: 0 } : undefined;
}

// ---------- Sicherung ----------
export const SICHERN_NACH_TAGEN = 7;

/** Gibt es Fortschritt, der seit der letzten Sicherung dazugekommen ist und älter als eine Woche ungesichert ist? */
export function sicherungFaellig(z = laden(), jetzt = new Date()): boolean {
  // Mit Abgleich liegt der Stand auf dem eigenen Server, der nachts sichert: dann genügt ein Abgleich in der letzten Woche.
  try {
    const s = JSON.parse(localStorage.getItem('lth:sync') ?? 'null');
    if (s?.zuletzt && (jetzt.getTime() - new Date(s.zuletzt).getTime()) / 86400000 < SICHERN_NACH_TAGEN) return false;
  } catch { /* kein Abgleich */ }
  const hat = Object.keys(z.missionen).length > 0 || Object.keys(z.wiederholen ?? {}).length > 0;
  if (!hat) return false;
  const seit = z.gesichert ?? Object.values(z.missionen).map((m) => m.am).sort()[0];
  if (!seit) return false;
  if (z.gesichert && z.zuletzt && z.zuletzt <= z.gesichert) return false;
  return (jetzt.getTime() - new Date(seit).getTime()) / 86400000 >= SICHERN_NACH_TAGEN;
}

export function sicherungMerken() {
  const z = laden();
  z.gesichert = new Date().toISOString();
  speichern(z);
}

/** Sicherung als JSON-Datei: Zustand und Antwortprotokoll. */
export async function sicherungsDatei(): Promise<string> {
  const z = laden();
  const antworten = await protokoll.alle();
  return JSON.stringify({ app: '0-to-hero-linux', format: 2, erstellt: new Date().toISOString(), zustand: z, antworten });
}

/** Liest eine Sicherungsdatei oder einen Fortschritts-Code (auch als Text in einer Datei). */
export async function sicherungLaden(text: string): Promise<{ ok: boolean; fehler?: string }> {
  const t = text.trim();
  if (t.startsWith('LTH1.')) return importCode(t);
  try {
    const d = JSON.parse(t);
    if (d?.app !== '0-to-hero-linux' || !d.zustand || (d.zustand.v !== 1 && d.zustand.v !== 2)) throw new Error();
    speichern({ ...leer(), ...d.zustand, v: 2 });
    if (Array.isArray(d.antworten)) await protokoll.uebernehmen(d.antworten);
    return { ok: true };
  } catch {
    return { ok: false, fehler: 'Die Datei ist keine Sicherung von dieser Seite. Nimm die Datei, die du unter „Fortschritt sichern“ heruntergeladen hast.' };
  }
}

/**
 * Bittet den Browser, die Daten dieser Seite nicht von selbst zu löschen. Wie Browser antworten, unterscheidet sich:
 * Manche entscheiden nach eigenen Regeln, manche fragen nach. Ergebnis: true, false oder undefined (nicht unterstützt).
 */
export async function speicherSchuetzen(): Promise<boolean | undefined> {
  try {
    if (!navigator.storage?.persist) return undefined;
    if (await navigator.storage.persisted()) return true;
    return await navigator.storage.persist();
  } catch { return undefined; }
}
export async function speicherGeschuetzt(): Promise<boolean | undefined> {
  try { return navigator.storage?.persisted ? await navigator.storage.persisted() : undefined; } catch { return undefined; }
}

export { protokoll };
