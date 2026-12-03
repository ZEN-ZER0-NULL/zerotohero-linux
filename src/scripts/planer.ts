// Lernplaner: verteilt die offenen Missionen bis zum Prüfungstermin und plant Wiederholungen der Akte.
// Reine Funktionen ohne Browser-Zugriff, damit tests/planer.mjs sie in Node prüfen kann.
//
// Abstand der Wiederholung: Cepeda et al. (2008, Psychological Science 19(11), 1095–1102, über 1350 Teilnehmende)
// fanden, dass der beste Abstand zwischen Lernen und Wiederholen mit der Zeit bis zum Test wächst, sein Anteil
// daran aber sinkt: etwa 20–40 % bei einer Woche, etwa 5–10 % bei einem Jahr. Der Planer nimmt die Mitte dieser
// Spannen (30 % und 7,5 %) und interpoliert dazwischen auf einer logarithmischen Zeitachse. Die Interpolation ist
// eine Vereinfachung, kein Studienergebnis. Die Studie prüfte eine einzige Wiederholung von Faktenwissen.
import { KAMPAGNEN, missionenVon, type Akt, type Mission } from '../data/kampagne';

export type PruefungId = '101' | '102' | '201' | '202';

export interface Pruefung { id: PruefungId; name: string; kampagne: string; akte: string[]; generalprobe: string; }

export const PRUEFUNGEN: Pruefung[] = [
  { id: '101', name: 'Prüfung 101-500 (LPIC-1)', kampagne: 'lpic1', akte: ['l1-0', 'l1-1', 'l1-2', 'l1-3', 'l1-4'], generalprobe: 'l1-4-probe' },
  { id: '102', name: 'Prüfung 102-500 (LPIC-1)', kampagne: 'lpic1', akte: ['l1-5', 'l1-6', 'l1-7', 'l1-8', 'l1-9', 'l1-10'], generalprobe: 'l1-10-probe' },
  { id: '201', name: 'Prüfung 201-450 (LPIC-2)', kampagne: 'lpic2', akte: ['l2-0', 'l2-1', 'l2-2', 'l2-3', 'l2-4', 'l2-5', 'l2-6', 'l2-7'], generalprobe: 'l2-7-probe' },
  { id: '202', name: 'Prüfung 202-450 (LPIC-2)', kampagne: 'lpic2', akte: ['l2-8', 'l2-9', 'l2-10', 'l2-11', 'l2-12', 'l2-13'], generalprobe: 'l2-13-probe' },
];

export interface PlanEinstellungen {
  pruefungen: Partial<Record<PruefungId, string>>;   // Datum JJJJ-MM-TT
  tage: number[];                                    // Lerntage: 0 = Sonntag … 6 = Samstag
  uhrzeit: string;                                   // Beginn im Kalender, HH:MM
  dauer: number;                                     // Länge des Kalendertermins in Minuten
  erledigt: string[];                                // von Hand abgehakte Wiederholungen
}

export const STANDARD: PlanEinstellungen = { pruefungen: {}, tage: [1, 2, 3, 4, 5], uhrzeit: '18:00', dauer: 60, erledigt: [] };

export type Art = 'mission' | 'wiederholung' | 'generalprobe' | 'karten' | 'pruefung';
export interface Aufgabe { art: Art; id: string; titel: string; mission?: string; hinweis?: string; erledigt?: boolean; }
export interface Tag { datum: string; aufgaben: Aufgabe[]; }
export interface Abschnitt { pruefungen: PruefungId[]; datum: string; missionen: number; lerntage: number; proLerntag: number; }
export interface Plan { tage: Tag[]; abschnitte: Abschnitt[]; hinweise: string[]; fehler?: string; }

/** Eingaben aus dem Fortschritt: fertige Missionen (Tag des Abschlusses) und Tage, an denen Proben liefen. */
export interface Stand { fertig: Record<string, string>; proben: Record<string, string[]>; }

// ---------- Datum ohne Zeitzonen-Ärger: alles als UTC-Mitternacht ----------
const ms = (d: string) => Date.UTC(+d.slice(0, 4), +d.slice(5, 7) - 1, +d.slice(8, 10));
const tag = (t: number) => new Date(t).toISOString().slice(0, 10);
export const plus = (d: string, n: number) => tag(ms(d) + n * 86400000);
export const differenz = (a: string, b: string) => Math.round((ms(b) - ms(a)) / 86400000);
export const wochentag = (d: string) => new Date(ms(d)).getUTCDay();
export const gueltig = (d: unknown): d is string => typeof d === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(d) && tag(ms(d)) === d;

// ---------- Abstand nach Cepeda et al. (2008) ----------
const P1 = { t: 7, r: 0.3 }, P2 = { t: 365, r: 0.075 };
/** Anteil der Zeit bis zur Prüfung, nach dem eine Wiederholung am meisten bringt. */
export function abstandsAnteil(tageBisPruefung: number): number {
  if (tageBisPruefung <= P1.t) return P1.r;
  if (tageBisPruefung >= P2.t) return P2.r;
  const f = (Math.log(tageBisPruefung) - Math.log(P1.t)) / (Math.log(P2.t) - Math.log(P1.t));
  return P1.r + f * (P2.r - P1.r);
}
/** Abstand in Tagen zwischen Abschluss eines Akts und seiner Wiederholung, mindestens ein Tag. */
export function abstand(tageBisPruefung: number): number {
  return Math.max(1, Math.round(tageBisPruefung * abstandsAnteil(tageBisPruefung)));
}

// ---------- Hilfen zur Kampagne ----------
const aktVon = (teil: string): Akt => KAMPAGNEN.flatMap((k) => k.akte).find((a) => a.teil === teil)!;
const zieleVon = (a: Akt) => new Set(a.missionen.flatMap((m) => m.ziele ?? []));

/** Probe, mit der ein Akt wiederholt wird: die erste Probe ab dem Ende des Akts, die eines seiner Lernziele abdeckt. */
export function probeFuer(teil: string): Mission | undefined {
  const a = aktVon(teil);
  const ziele = zieleVon(a);
  if (!ziele.size) return undefined;
  const k = KAMPAGNEN.find((x) => x.akte.includes(a))!;
  const liste = missionenVon(k);
  const ab = liste.indexOf(a.missionen[a.missionen.length - 1]);
  return liste.slice(ab).find((m) => m.probe && m.bereit && (m.ziele ?? []).some((z) => ziele.has(z)))
    ?? liste.slice(0, ab).reverse().find((m) => m.probe && m.bereit && (m.ziele ?? []).some((z) => ziele.has(z)));
}

const missionsTitel = (m: Mission) => `${m.nr}: ${m.titel}`;

// ---------- Planen ----------
export function planen(e: PlanEinstellungen, s: Stand, heute: string): Plan {
  const hinweise: string[] = [];
  const termine = PRUEFUNGEN.filter((p) => gueltig(e.pruefungen[p.id])).map((p) => ({ p, datum: e.pruefungen[p.id]! }));
  if (!termine.length) return { tage: [], abschnitte: [], hinweise, fehler: 'Trag mindestens ein Prüfungsdatum ein.' };
  for (const t of termine.filter((t) => t.datum <= heute)) hinweise.push(`${t.p.name}: Das Datum ${datumLang(t.datum)} liegt nicht in der Zukunft und wird nicht geplant.`);
  const kommend = termine.filter((t) => t.datum > heute);
  if (!kommend.length) return { tage: [], abschnitte: [], hinweise, fehler: 'Alle eingetragenen Prüfungen liegen heute oder in der Vergangenheit.' };
  const lernWochentage = new Set(e.tage);
  if (!lernWochentage.size) return { tage: [], abschnitte: [], hinweise, fehler: 'Wähl mindestens einen Lerntag pro Woche.' };
  const letzte = kommend.map((t) => t.datum).sort().at(-1)!;
  if (differenz(heute, letzte) > 3 * 366) return { tage: [], abschnitte: [], hinweise, fehler: 'Der Planer rechnet höchstens drei Jahre im Voraus.' };

  const tage = new Map<string, Aufgabe[]>();
  const add = (d: string, a: Aufgabe) => { if (!tage.has(d)) tage.set(d, []); tage.get(d)!.push(a); };
  const istLerntag = (d: string) => lernWochentage.has(wochentag(d));
  const zugeteilt = new Set<string>();
  const geplantAm = new Map<string, string>();   // Mission -> Tag (geplant oder erledigt)
  for (const [id, d] of Object.entries(s.fertig)) geplantAm.set(id, d);
  const abschnitte: Abschnitt[] = [];

  const daten = [...new Set(kommend.map((t) => t.datum))].sort();
  let ab = heute;
  for (const datum of daten) {
    const gruppe = kommend.filter((t) => t.datum === datum).map((t) => t.p);
    const pruefTage = new Set(daten);
    const lerntage: string[] = [];
    for (let d = ab; d < datum; d = plus(d, 1)) if (istLerntag(d) && !pruefTage.has(d)) lerntage.push(d);

    // Offene Missionen bis einschließlich Generalprobe, in Kampagnenreihenfolge (die Missionen bauen aufeinander auf)
    const offen: Mission[] = [];
    for (const k of KAMPAGNEN) {
      const ende = gruppe.filter((p) => p.kampagne === k.id).map((p) => missionenVon(k).findIndex((m) => m.id === p.generalprobe));
      if (!ende.length) continue;
      const bis = Math.max(...ende);
      for (const m of missionenVon(k).slice(0, bis + 1)) if (m.bereit && !s.fertig[m.id] && !zugeteilt.has(m.id)) offen.push(m);
    }
    const fremde = offen.filter((m) => !gruppe.some((p) => p.akte.some((a) => m.id.startsWith(a + '-'))));
    if (fremde.length) {
      const namen = [...new Set(fremde.map((m) => PRUEFUNGEN.find((p) => p.akte.some((a) => m.id.startsWith(a + '-')))!.id))];
      hinweise.push(`Vor ${gruppe.map((p) => p.id).join(' und ')} stehen ${fremde.length} offene Missionen aus dem Stoff von ${namen.join(' und ')} im Plan, weil die Missionen einer Kampagne aufeinander aufbauen. Wer den Stoff schon kann, überspringt sie mit einem Sprung-Code.`);
    }

    if (!lerntage.length) {
      hinweise.push(`Bis ${datumLang(datum)} bleibt kein Lerntag. Wähl mehr Lerntage oder ein späteres Datum.`);
      for (const p of gruppe) add(datum, { art: 'pruefung', id: `pr:${p.id}`, titel: p.name });
      ab = plus(datum, 1);
      continue;
    }
    // Der letzte Lerntag bleibt für die Generalprobe frei, wenn es mehr als einen gibt.
    const missionsTage = lerntage.length > 1 ? lerntage.slice(0, -1) : lerntage;
    const n = missionsTage.length;
    offen.forEach((m, i) => {
      // gleichmäßig: Mission i an Tag floor(i·n/k), bei weniger Missionen als Tagen entstehen Lücken
      const d = missionsTage[Math.floor((i * n) / offen.length)];
      add(d, { art: 'mission', id: m.id, titel: missionsTitel(m), mission: m.id });
      zugeteilt.add(m.id); geplantAm.set(m.id, d);
    });
    abschnitte.push({ pruefungen: gruppe.map((p) => p.id), datum, missionen: offen.length, lerntage: n, proLerntag: Math.round((offen.length / n) * 10) / 10 });

    // Wiederholung jedes Akts mit Lernzielen
    const naechsterLerntag = (d: string) => lerntage.find((x) => x >= d);
    for (const p of gruppe) {
      for (const teil of p.akte) {
        const akt = aktVon(teil);
        const probe = probeFuer(teil);
        if (!probe) continue;
        const ende = akt.missionen.filter((m) => m.bereit).map((m) => geplantAm.get(m.id));
        if (ende.some((x) => !x)) continue;
        const fertigAm = ende.sort().at(-1)!;
        const id = `wh:${teil}`;
        const R = differenz(fertigAm, datum);
        let ziel = plus(fertigAm, abstand(R));
        if (ziel < heute) ziel = heute;
        const d = naechsterLerntag(ziel) ?? lerntage.at(-1)!;
        if (d <= fertigAm) continue;   // Akt endet zu knapp vor der Prüfung: die Generalprobe übernimmt
        // Mit der Probe wiederholen, wenn sie schon einmal dran war. Sonst (oder wenn es die Generalprobe ist,
        // die am Ende ohnehin noch einmal kommt) mit dem Bosskampf des Akts.
        const probeAm = geplantAm.get(probe.id);
        const boss = akt.missionen.find((m) => m.boss && m.bereit);
        const mitProbe = probe.id !== p.generalprobe && !!probeAm && probeAm < d;
        const mittel = mitProbe ? probe : boss;
        if (!mittel) continue;
        const erledigt = e.erledigt.includes(id) || (s.proben[probe.id] ?? []).some((x) => x > fertigAm && x < datum);
        if (erledigt) continue;
        add(d, { art: 'wiederholung', id, titel: `Akt ${akt.nr} wiederholen (${akt.teilName})`, mission: mittel.id,
          hinweis: `${mittel.nr} „${mittel.titel}“ noch einmal${mitProbe ? ', danach die schwachen Lernziele in den Missionen nachlesen' : ', dazu die Merksätze der Missionen aus dem Gedächtnis aufsagen'}. Abstand ${differenz(fertigAm, d)} Tage nach dem Abschluss, ${R} Tage vor der Prüfung.` });
      }
      // Generalprobe am letzten Lerntag noch einmal, wenn sie vorher schon dran war
      const gp = p.generalprobe;
      const letzter = lerntage.at(-1)!;
      const erstesMal = geplantAm.get(gp);
      const id = `gp:${p.id}`;
      const laeufe = (s.proben[gp] ?? []).filter((x) => x < datum);
      const schon = e.erledigt.includes(id) || (laeufe.length >= 2 && laeufe.some((x) => x >= plus(datum, -14)));
      if (erstesMal && erstesMal < letzter && !schon) {
        add(letzter, { art: 'generalprobe', id, titel: `Generalprobe ${p.id} noch einmal`, mission: gp, hinweis: `Unter Prüfungsbedingungen: ohne Spickzettel, mit Zeitlimit. Danach nur noch fällige Karten, kein neuer Stoff.` });
      }
      add(datum, { art: 'pruefung', id: `pr:${p.id}`, titel: p.name });
    }
    ab = plus(datum, 1);
  }

  // Jeden Lerntag bis zur letzten Prüfung: fällige Karten
  for (let d = heute; d < letzte; d = plus(d, 1)) if (istLerntag(d) && !daten.includes(d)) add(d, { art: 'karten', id: 'karten', titel: 'Fällige Karten wiederholen' });

  // Doppelte Proben am selben Tag zusammenfassen (Wiederholung eines Akts und Generalprobe = dieselbe Probe)
  const liste: Tag[] = [...tage.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([datum, aufgaben]) => {
    const gp = new Set(aufgaben.filter((a) => a.art === 'generalprobe').map((a) => a.mission));
    const reihenfolge: Art[] = ['pruefung', 'wiederholung', 'mission', 'generalprobe', 'karten'];
    const gesehen = new Set<string>();
    const ohneDoppel = aufgaben.filter((a) => !(a.art === 'wiederholung' && gp.has(a.mission))).filter((a) => {
      const k = a.art === 'wiederholung' ? `p:${a.mission}` : a.id;
      if (gesehen.has(k)) return false; gesehen.add(k); return true;
    });
    return { datum, aufgaben: ohneDoppel.sort((a, b) => reihenfolge.indexOf(a.art) - reihenfolge.indexOf(b.art)) };
  });
  return { tage: liste, abschnitte, hinweise };
}

// ---------- Anzeige ----------
const WT = ['Sonntag', 'Montag', 'Dienstag', 'Mittwoch', 'Donnerstag', 'Freitag', 'Samstag'];
const MO = ['Januar', 'Februar', 'März', 'April', 'Mai', 'Juni', 'Juli', 'August', 'September', 'Oktober', 'November', 'Dezember'];
export function datumLang(d: string, mitWochentag = false): string {
  const s = `${+d.slice(8, 10)}. ${MO[+d.slice(5, 7) - 1]} ${d.slice(0, 4)}`;
  return mitWochentag ? `${WT[wochentag(d)]}, ${s}` : s;
}

/** Kurze Zusammenfassung eines Tages, z. B. „2 Missionen, Wiederholung Akt 3“. */
export function kurzfassung(t: Tag): string {
  const n = t.aufgaben.filter((a) => a.art === 'mission').length;
  const teile: string[] = [];
  for (const a of t.aufgaben) if (a.art === 'pruefung') teile.push(a.titel);
  if (n) teile.push(n === 1 ? '1 Mission' : `${n} Missionen`);
  for (const a of t.aufgaben) if (a.art === 'wiederholung' || a.art === 'generalprobe') teile.push(a.titel);
  if (!teile.length && t.aufgaben.some((a) => a.art === 'karten')) teile.push('fällige Karten');
  return teile.join(', ');
}

// ---------- Kalender (iCalendar, RFC 5545) ----------
const esc = (s: string) => s.replace(/\\/g, '\\\\').replace(/;/g, '\\;').replace(/,/g, '\\,').replace(/\r?\n/g, '\\n');
/** Zeilen nach RFC 5545 auf höchstens 75 Oktette falten, ohne UTF-8-Zeichen zu zerschneiden. */
export function falten(zeile: string): string {
  const enc = new TextEncoder();
  const teile: string[] = [];
  let akt = ''; let len = 0; let max = 75;
  for (const ch of zeile) {
    const b = enc.encode(ch).length;
    if (len + b > max) { teile.push(akt); akt = ''; len = 0; max = 74; }
    akt += ch; len += b;
  }
  teile.push(akt);
  return teile.join('\r\n ');
}
const stempel = (d: Date) => d.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}/, '');
const kompakt = (d: string) => d.replace(/-/g, '');

export function kalender(plan: Plan, e: PlanEinstellungen, basis: string, jetzt = new Date()): string {
  const z: string[] = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//0 to Hero Linux//Lernplaner//DE', 'CALSCALE:GREGORIAN', 'METHOD:PUBLISH', 'X-WR-CALNAME:Linux-Lernplan'];
  const [hh, mm] = (/^\d{2}:\d{2}$/.test(e.uhrzeit) ? e.uhrzeit : '18:00').split(':').map(Number);
  const dauer = Math.min(Math.max(Math.round(e.dauer) || 60, 5), 600);
  const zeit = (d: string, min: number) => {
    const t = new Date(ms(d) + min * 60000);
    return `${tag(t.getTime()).replace(/-/g, '')}T${String(t.getUTCHours()).padStart(2, '0')}${String(t.getUTCMinutes()).padStart(2, '0')}00`;
  };
  const link = (id?: string) => (id ? `${basis}mission/${id}` : `${basis}wiederholen`);
  for (const t of plan.tage) {
    const pruef = t.aufgaben.filter((a) => a.art === 'pruefung');
    for (const a of pruef) {
      z.push('BEGIN:VEVENT', `UID:${t.datum}-${a.id.replace(':', '-')}@zerotohero-linux`, `DTSTAMP:${stempel(jetzt)}`,
        `DTSTART;VALUE=DATE:${kompakt(t.datum)}`, `DTEND;VALUE=DATE:${kompakt(plus(t.datum, 1))}`,
        `SUMMARY:${esc(a.titel)}`, `DESCRIPTION:${esc('Viel Erfolg! Ausweis und Bestätigung von Pearson VUE nicht vergessen.')}`,
        'TRANSP:TRANSPARENT', 'BEGIN:VALARM', 'ACTION:DISPLAY', `DESCRIPTION:${esc(a.titel)}`, 'TRIGGER:-PT15H', 'END:VALARM', 'END:VEVENT');
    }
    const lernen = t.aufgaben.filter((a) => a.art !== 'pruefung');
    if (!lernen.length) continue;
    const zeilen = lernen.map((a) => {
      if (a.art === 'karten') return `• Fällige Karten wiederholen: ${link()}`;
      return `• ${a.art === 'mission' ? 'Mission ' : ''}${a.titel}: ${link(a.mission)}${a.hinweis ? `\n  ${a.hinweis}` : ''}`;
    });
    zeilen.push('', `Ganzer Plan: ${basis}planer`, 'Der Plan rechnet bei jedem Besuch neu. Nach größeren Änderungen den Kalender neu herunterladen.');
    const k = kurzfassung(t);
    z.push('BEGIN:VEVENT', `UID:${t.datum}-lernen@zerotohero-linux`, `DTSTAMP:${stempel(jetzt)}`,
      `DTSTART:${zeit(t.datum, hh * 60 + mm)}`, `DTEND:${zeit(t.datum, hh * 60 + mm + dauer)}`,
      `SUMMARY:${esc(`Linux lernen: ${k}`)}`, `DESCRIPTION:${esc(zeilen.join('\n'))}`, `URL:${basis}planer`,
      'BEGIN:VALARM', 'ACTION:DISPLAY', `DESCRIPTION:${esc(`Linux lernen: ${k}`)}`, 'TRIGGER:-PT15M', 'END:VALARM', 'END:VEVENT');
  }
  z.push('END:VCALENDAR');
  return z.map(falten).join('\r\n') + '\r\n';
}
