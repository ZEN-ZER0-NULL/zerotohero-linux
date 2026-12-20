// Lernplaner: verteilt die offenen Missionen bis zum Prüfungstermin und plant Wiederholungen der Akte.
// Reine Funktionen ohne Browser-Zugriff, damit tests/planer.mjs sie in Node prüfen kann.
//
// Abstand der Wiederholung: Cepeda et al. (2008, Psychological Science 19(11), 1095–1102, über 1350 Teilnehmende)
// fanden, dass der beste Abstand zwischen Lernen und Wiederholen mit der Zeit bis zum Test wächst, sein Anteil
// daran aber sinkt: etwa 20–40 % bei einer Woche, etwa 5–10 % bei einem Jahr. Der Planer nimmt die Mitte dieser
// Spannen (30 % und 7,5 %) und interpoliert dazwischen auf einer logarithmischen Zeitachse. Die Interpolation ist
// eine Vereinfachung, kein Studienergebnis. Die Studie prüfte eine einzige Wiederholung von Faktenwissen.
//
// Dauer: Die Minuten je Mission kommen aus src/scripts/dauer.ts und sind Schätzungen, bis Betatests echte Zeiten liefern.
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
  ausgewaehlt: PruefungId[];                         // Prüfungen, die geplant werden
  pruefungen: Partial<Record<PruefungId, string>>;   // fester Termin JJJJ-MM-TT, fehlt = Planer schlägt vor
  tage: number[];                                    // Lerntage: 0 = Sonntag … 6 = Samstag
  minuten: number;                                   // Lernzeit pro Lerntag
  uhrzeit: string;                                   // Beginn im Kalender, HH:MM
  erledigt: string[];                                // von Hand abgehakte Wiederholungen
  basis?: Record<string, string>;                    // Ausgangsplan: Mission → Tag, an dem sie fertig sein soll (für Soll und Ist)
  basisAm?: string;                                  // Tag, an dem der Ausgangsplan festgehalten wurde
  geaendert?: string;                                // letzte Änderung, ISO (für den Abgleich zwischen Geräten)
}

export const STANDARD: PlanEinstellungen = { ausgewaehlt: [], pruefungen: {}, tage: [1, 2, 3, 4, 5], minuten: 45, uhrzeit: '18:00', erledigt: [] };

/** Ältere gespeicherte Einstellungen (nur Termine, Kalenderlänge) auf das neue Format bringen. */
export function normalisieren(e: Partial<PlanEinstellungen> & { dauer?: number }): PlanEinstellungen {
  const pruefungen = { ...(e.pruefungen ?? {}) };
  const ausgewaehlt = e.ausgewaehlt ?? (Object.keys(pruefungen) as PruefungId[]);
  const { dauer, ...rest } = e;
  return { ...STANDARD, ...rest, pruefungen, ausgewaehlt: PRUEFUNGEN.map((p) => p.id).filter((id) => ausgewaehlt.includes(id)), minuten: e.minuten ?? dauer ?? STANDARD.minuten };
}

/** Schätzung für die täglichen Karten, wird von der Lernzeit abgezogen. Annahme, nicht gemessen. */
export const KARTEN_MINUTEN = 10;

export type Art = 'mission' | 'wiederholung' | 'generalprobe' | 'karten' | 'pruefung';
export interface Aufgabe { art: Art; id: string; titel: string; minuten: number; mission?: string; teil?: string; hinweis?: string; }
export interface Tag { datum: string; aufgaben: Aufgabe[]; minuten: number; }
export interface Abschnitt {
  pruefungen: PruefungId[]; datum: string; vorgeschlagen: boolean;
  missionen: number; minuten: number; lerntage: number;
  knapp?: { brauchtMinuten: number; fruehestens?: string };
}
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
// Vorgehen: Die offenen Missionen laufen der Reihe nach in die Lerntage, jeder Tag fasst die Lernzeit minus die
// Zeit für die Karten. Missionen dürfen sich über mehrere Tage ziehen, Probeprüfungen nicht (Zeitlimit).
// Ist ein Akt fertig, kommt seine Wiederholung nach dem Abstand aus abstand() auf die Warteliste und hat an ihrem
// Tag Vorrang vor neuen Missionen. Der letzte Lerntag vor der Prüfung gehört der Generalprobe.
// Ohne festen Termin sucht der Planer den frühesten Tag, an dem das alles aufgeht.

export const DAUER_STANDARD = 30;
const MAX_TAGE = 3 * 366;

interface Rahmen {
  e: PlanEinstellungen; s: Stand; heute: string; dauer: (id: string) => number;
  gruppe: Pruefung[]; offen: Mission[]; geplantAm: Map<string, string>;
}
interface Ergebnis { eintraege: { datum: string; a: Aufgabe }[]; geht: boolean; geplantAm: Map<string, string>; lerntage: number; }

function lerntageZwischen(ab: string, bis: string, wochentage: Set<number>, sperren: Set<string>): string[] {
  const l: string[] = [];
  for (let d = ab; d < bis; d = plus(d, 1)) if (wochentage.has(wochentag(d)) && !sperren.has(d)) l.push(d);
  return l;
}

function simulieren(r: Rahmen, lerntage: string[], datum: string, kap: number, zwingen = false): Ergebnis {
  const { e, s, heute, dauer, gruppe } = r;
  const geplantAm = new Map(r.geplantAm);
  const eintraege: Ergebnis['eintraege'] = [];
  const add = (datum: string, a: Aufgabe) => eintraege.push({ datum, a });
  const schluss = lerntage.length >= 2 ? lerntage[lerntage.length - 1] : undefined;
  const missionsTage = schluss ? lerntage.slice(0, -1) : lerntage;
  const queue = r.offen.map((m) => ({ m, rest: dauer(m.id) }));
  const akte = gruppe.flatMap((p) => p.akte.map((teil) => ({ teil, gp: p.generalprobe })));

  // Warteliste der Wiederholungen
  const warte: { teil: string; gp: string; ziel: string; fertigAm: string }[] = [];
  const pruefeAkt = (teil: string, gp: string) => {
    const akt = aktVon(teil);
    if (!probeFuer(teil)) return;
    const tage = akt.missionen.filter((m) => m.bereit).map((m) => geplantAm.get(m.id));
    if (tage.some((x) => !x)) return;
    const fertigAm = tage.sort().at(-1)!;
    if (e.erledigt.includes(`wh:${teil}`) || (s.proben[probeFuer(teil)!.id] ?? []).some((x) => x > fertigAm && x < datum)) return;
    let ziel = plus(fertigAm, abstand(differenz(fertigAm, datum)));
    if (ziel < heute) ziel = heute;
    if (schluss && ziel >= schluss) return;   // zu knapp vor der Prüfung: die Generalprobe übernimmt
    warte.push({ teil, gp, ziel, fertigAm });
  };
  for (const a of akte) pruefeAkt(a.teil, a.gp);

  for (const d of missionsTage) {
    let frei = kap;
    // fällige Wiederholungen zuerst
    for (const w of [...warte].sort((a, b) => a.ziel.localeCompare(b.ziel))) {
      if (w.ziel > d) continue;
      const akt = aktVon(w.teil); const probe = probeFuer(w.teil)!;
      const probeAm = geplantAm.get(probe.id);
      const mitProbe = probe.id !== w.gp && !!probeAm && probeAm < d;
      const mittel = mitProbe ? probe : akt.missionen.find((m) => m.boss && m.bereit);
      warte.splice(warte.indexOf(w), 1);
      if (!mittel) continue;
      const min = dauer(mittel.id);
      if (min > frei && frei < kap) { warte.push(w); continue; }   // Tag schon angebrochen: morgen
      frei -= min;
      add(d, { art: 'wiederholung', id: `wh:${w.teil}`, titel: `Akt ${akt.nr} wiederholen (${akt.teilName})`, mission: mittel.id, minuten: min,
        hinweis: `${mittel.nr} „${mittel.titel}“ noch einmal${mitProbe ? ', danach die schwachen Lernziele in den Missionen nachlesen' : ', dazu die Merksätze der Missionen aus dem Gedächtnis aufsagen'}. Abstand ${differenz(w.fertigAm, d)} Tage nach dem Abschluss, ${differenz(w.fertigAm, datum)} Tage vor der Prüfung.` });
    }
    // neue Missionen
    while (queue.length) {
      const q = queue[0];
      let t: number;
      if (q.m.probe) {
        if (q.rest > frei && frei < kap) break;
        t = q.rest;
      } else {
        // passt sie ganz (bis auf 5 Minuten), dann ganz. Sonst nur anfangen, wenn noch 15 Minuten frei sind.
        if (q.rest <= frei + 5) t = q.rest;
        else if (frei >= 15) t = frei;
        else break;
      }
      add(d, { art: 'mission', id: q.m.id, titel: missionsTitel(q.m), mission: q.m.id, minuten: t });
      q.rest -= t; frei -= t;
      if (q.rest > 0) break;
      queue.shift();
      geplantAm.set(q.m.id, d);
      const a = akte.find((x) => q.m.id.startsWith(x.teil + '-'));
      if (a) pruefeAkt(a.teil, a.gp);
    }
  }
  // Notfall bei festem, zu knappem Termin: Rest auf den letzten Missionstag
  if (zwingen && queue.length && missionsTage.length) {
    const d = missionsTage[missionsTage.length - 1];
    for (const q of queue) { add(d, { art: 'mission', id: q.m.id, titel: missionsTitel(q.m), mission: q.m.id, minuten: q.rest }); geplantAm.set(q.m.id, d); }
  }
  const geht = queue.length === 0 && lerntage.length >= (r.offen.length ? 2 : 1);

  // Generalprobe am letzten Lerntag noch einmal
  const letzter = schluss ?? lerntage[lerntage.length - 1];
  if (letzter) for (const p of gruppe) {
    const id = `gp:${p.id}`;
    const laeufe = (s.proben[p.generalprobe] ?? []).filter((x) => x < datum);
    const schon = e.erledigt.includes(id) || (laeufe.length >= 2 && laeufe.some((x) => x >= plus(datum, -14)));
    const erstesMal = geplantAm.get(p.generalprobe);
    if (erstesMal && erstesMal < letzter && !schon) {
      add(letzter, { art: 'generalprobe', id, titel: `Generalprobe ${p.id} noch einmal`, mission: p.generalprobe, minuten: dauer(p.generalprobe),
        hinweis: 'Unter Prüfungsbedingungen: ohne Spickzettel, mit Zeitlimit. Danach nur noch fällige Karten, kein neuer Stoff.' });
    }
  }
  return { eintraege, geht, geplantAm, lerntage: missionsTage.length };
}

export function planen(e: PlanEinstellungen, s: Stand, heute: string, dauerTabelle: Record<string, number> = {}): Plan {
  const hinweise: string[] = [];
  const dauer = (id: string) => dauerTabelle[id] ?? DAUER_STANDARD;
  const auswahl = PRUEFUNGEN.filter((p) => e.ausgewaehlt.includes(p.id));
  if (!auswahl.length) return { tage: [], abschnitte: [], hinweise, fehler: 'Wähl mindestens eine Prüfung aus.' };
  const wochentage = new Set(e.tage);
  if (!wochentage.size) return { tage: [], abschnitte: [], hinweise, fehler: 'Wähl mindestens einen Lerntag pro Woche.' };
  const minuten = Math.min(Math.max(Math.round(e.minuten) || STANDARD.minuten, 15), 600);
  const kap = Math.max(10, minuten - KARTEN_MINUTEN);

  // Gruppen in Kursreihenfolge, gleiche feste Termine zusammen
  const gruppen: { pruefungen: Pruefung[]; fest?: string }[] = [];
  for (const p of auswahl) {
    const fest = e.pruefungen[p.id] || undefined;
    if (fest && !gueltig(fest)) { hinweise.push(`${p.name}: Das Datum ist ungültig.`); continue; }
    if (fest && fest <= heute) { hinweise.push(`${p.name}: Der Termin ${datumLang(fest)} liegt nicht in der Zukunft und wird nicht geplant.`); continue; }
    const vorher = gruppen[gruppen.length - 1];
    if (fest && vorher?.fest === fest) { vorher.pruefungen.push(p); continue; }
    gruppen.push({ pruefungen: [p], fest });
  }
  if (!gruppen.length) return { tage: [], abschnitte: [], hinweise, fehler: 'Für keine der gewählten Prüfungen lässt sich planen.' };

  const alle: { datum: string; a: Aufgabe }[] = [];
  const abschnitte: Abschnitt[] = [];
  const geplantAm = new Map(Object.entries(s.fertig));
  const zugeteilt = new Set<string>();
  const festeTage = new Set(gruppen.map((g) => g.fest).filter(Boolean) as string[]);
  let ab = heute;
  let letzterTermin = '';

  for (const g of gruppen) {
    const gruppe = g.pruefungen;
    const namen = gruppe.map((p) => p.id).join(' und ');
    if (g.fest && letzterTermin && g.fest <= letzterTermin) {
      hinweise.push(`Der Termin für ${namen} liegt vor oder an dem Termin der Prüfung davor. Der Planer plant in der Reihenfolge des Kurses. Lass das Datum frei oder trag die Termine in dieser Reihenfolge ein.`);
      continue;
    }
    // Offene Missionen bis einschließlich Generalprobe, in Kampagnenreihenfolge
    const offen: Mission[] = [];
    for (const k of KAMPAGNEN) {
      const ende = gruppe.filter((p) => p.kampagne === k.id).map((p) => missionenVon(k).findIndex((m) => m.id === p.generalprobe));
      if (!ende.length) continue;
      for (const m of missionenVon(k).slice(0, Math.max(...ende) + 1)) if (m.bereit && !s.fertig[m.id] && !zugeteilt.has(m.id)) offen.push(m);
    }
    const fremde = offen.filter((m) => !gruppe.some((p) => p.akte.some((a) => m.id.startsWith(a + '-'))));
    if (fremde.length) {
      const herkunft = [...new Set(fremde.map((m) => PRUEFUNGEN.find((p) => p.akte.some((a) => m.id.startsWith(a + '-')))!.id))];
      hinweise.push(`Vor ${namen} stehen ${fremde.length} offene Missionen aus dem Stoff von ${herkunft.join(' und ')} im Plan, weil die Missionen einer Kampagne aufeinander aufbauen. Wer den Stoff schon kann, überspringt sie mit einem Sprung-Code.`);
    }
    const r: Rahmen = { e, s, heute, dauer, gruppe, offen, geplantAm };
    const summe = offen.reduce((n, m) => n + dauer(m.id), 0);
    const sperren = new Set([...festeTage].filter((d) => d !== g.fest));

    /** Frühester Termin, an dem der Plan mit dieser Lernzeit aufgeht. */
    const fruehester = (k: number): { datum: string; erg: Ergebnis } | undefined => {
      // Schätzung als Startpunkt, dann tageweise weiter
      const proWoche = Math.max(1, wochentage.size) * k;
      let d = plus(ab, Math.max(1, Math.floor(((summe / proWoche) * 7) * 0.9)));
      for (let i = 0; i < MAX_TAGE && differenz(heute, d) <= MAX_TAGE; i++, d = plus(d, 1)) {
        const lt = lerntageZwischen(ab, d, wochentage, sperren);
        if (lt.length < (offen.length ? 2 : 1)) continue;
        const erg = simulieren(r, lt, d, k);
        if (erg.geht) return { datum: d, erg };
      }
      return undefined;
    };

    let datum: string; let erg: Ergebnis; let knapp: Abschnitt['knapp'];
    if (g.fest) {
      datum = g.fest;
      const lt = lerntageZwischen(ab, datum, wochentage, sperren);
      erg = simulieren(r, lt, datum, kap);
      if (!erg.geht) {
        let braucht: number | undefined;
        for (let m = minuten + 5; m <= 600; m += 5) { if (simulieren(r, lt, datum, m - KARTEN_MINUTEN).geht) { braucht = m; break; } }
        knapp = { brauchtMinuten: braucht ?? 600, fruehestens: fruehester(kap)?.datum };
        erg = simulieren(r, lt, datum, (braucht ?? 600) - KARTEN_MINUTEN, true);
        if (!lt.length) hinweise.push(`Bis ${datumLang(datum)} bleibt kein Lerntag.`);
      }
    } else {
      const f = fruehester(kap);
      if (!f) { hinweise.push(`Für ${namen} findet der Planer innerhalb von drei Jahren keinen Termin. Nimm mehr Lerntage oder mehr Zeit pro Lerntag.`); break; }
      datum = f.datum; erg = f.erg;
    }
    for (const [id, d] of erg.geplantAm) geplantAm.set(id, d);
    for (const m of offen) zugeteilt.add(m.id);
    alle.push(...erg.eintraege);
    for (const p of gruppe) alle.push({ datum, a: { art: 'pruefung', id: `pr:${p.id}`, titel: p.name, minuten: 0 } });
    abschnitte.push({ pruefungen: gruppe.map((p) => p.id), datum, vorgeschlagen: !g.fest, missionen: offen.length, minuten: summe, lerntage: erg.lerntage, knapp });
    festeTage.add(datum);
    ab = plus(datum, 1);
    letzterTermin = datum;
  }

  const langeProbe = alle.filter((x) => (x.a.art === 'generalprobe' || (x.a.art === 'mission' && /-probe$/.test(x.a.id))) && x.a.minuten > minuten).map((x) => x.a.minuten);
  if (langeProbe.length) hinweise.push(`Probeprüfungen lassen sich nicht teilen. Die längsten brauchen etwa ${Math.max(...langeProbe)} Minuten am Stück, mehr als deine ${minuten} Minuten. Nimm dir an diesen Tagen mehr Zeit.`);

  // Teile einer Mission über mehrere Tage nummerieren
  const teile = new Map<string, number>();
  for (const x of alle) if (x.a.art === 'mission') teile.set(x.a.id, (teile.get(x.a.id) ?? 0) + 1);
  const zaehler = new Map<string, number>();
  for (const x of alle) if (x.a.art === 'mission' && teile.get(x.a.id)! > 1) {
    const k = (zaehler.get(x.a.id) ?? 0) + 1; zaehler.set(x.a.id, k);
    x.a = { ...x.a, teil: `Teil ${k} von ${teile.get(x.a.id)}` };
  }

  // Karten an jedem Lerntag bis zur letzten Prüfung
  const letzte = abschnitte.map((a) => a.datum).sort().at(-1);
  const pruefTage = new Set(abschnitte.map((a) => a.datum));
  if (letzte) for (let d = heute; d < letzte; d = plus(d, 1)) if (wochentage.has(wochentag(d)) && !pruefTage.has(d)) alle.push({ datum: d, a: { art: 'karten', id: 'karten', titel: 'Fällige Karten wiederholen', minuten: KARTEN_MINUTEN } });

  const tage = new Map<string, Aufgabe[]>();
  for (const x of alle) { if (!tage.has(x.datum)) tage.set(x.datum, []); tage.get(x.datum)!.push(x.a); }
  const reihenfolge: Art[] = ['pruefung', 'wiederholung', 'mission', 'generalprobe', 'karten'];
  const liste: Tag[] = [...tage.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([datum, aufgaben]) => {
    const gp = new Set(aufgaben.filter((a) => a.art === 'generalprobe').map((a) => a.mission));
    const gesehen = new Set<string>();
    const rein = aufgaben.filter((a) => !(a.art === 'wiederholung' && gp.has(a.mission))).filter((a) => {
      const k = a.art === 'wiederholung' ? `p:${a.mission}` : a.art === 'mission' ? `${a.id}:${a.teil ?? ''}` : a.id;
      if (gesehen.has(k)) return false; gesehen.add(k); return true;
    }).sort((a, b) => reihenfolge.indexOf(a.art) - reihenfolge.indexOf(b.art));
    return { datum, aufgaben: rein, minuten: rein.reduce((n, a) => n + a.minuten, 0) };
  });
  return { tage: liste, abschnitte, hinweise };
}

// ---------- Soll und Ist ----------
// Der Plan selbst rechnet bei jedem Aufruf ab heute neu und verteilt Verpasstes auf die Folgetage. Für den Vergleich
// hält der Kurs deshalb einen Ausgangsplan fest: je Mission den letzten Tag, an dem sie im Plan stand.

/** Ausgangsplan aus einem Plan: Mission → letzter geplanter Tag. */
export function basisAusPlan(plan: Plan): Record<string, string> {
  const b: Record<string, string> = {};
  for (const t of plan.tage) for (const a of t.aufgaben) if (a.art === 'mission' && a.mission) b[a.mission] = t.datum;
  return b;
}

export interface SollIst { rueckstand: string[]; voraus: string[]; differenz: number; geplant: number; fertig: number; }

/** Vergleicht den Ausgangsplan mit den fertigen Missionen. Missionen, die heute dran sind, zählen weder als Rückstand noch als Vorsprung. */
export function sollIst(basis: Record<string, string>, fertig: Record<string, string>, heute: string): SollIst {
  const rueckstand: string[] = []; const voraus: string[] = [];
  let fertigZahl = 0;
  for (const [id, d] of Object.entries(basis)) {
    const ok = id in fertig;
    if (ok) fertigZahl++;
    if (d < heute && !ok) rueckstand.push(id);
    if (d > heute && ok) voraus.push(id);
  }
  return { rueckstand, voraus, differenz: voraus.length - rueckstand.length, geplant: Object.keys(basis).length, fertig: fertigZahl };
}

/** Lerntage von heute (einschließlich) bis vor den Termin. */
export function lerntageBis(tage: number[], heute: string, datum: string): number {
  const w = new Set(tage); let n = 0;
  for (let d = heute; d < datum; d = plus(d, 1)) if (w.has(wochentag(d))) n++;
  return n;
}

/** Prüfungstermine aus dem Plan (fest oder vorgeschlagen), frühester zuerst, nur ab heute. */
export function termine(plan: Plan, heute: string): { id: PruefungId; datum: string; vorgeschlagen: boolean }[] {
  return plan.abschnitte.flatMap((a) => a.pruefungen.map((id) => ({ id, datum: a.datum, vorgeschlagen: a.vorgeschlagen })))
    .filter((t) => t.datum >= heute).sort((a, b) => a.datum.localeCompare(b.datum));
}

/** Prüfung, zu der ein Lernziel gehört (101-500, 102-500, 201-450, 202-450). */
export function pruefungZuZiel(ziel: string): PruefungId | undefined {
  const t = Number(ziel.split('.')[0]);
  if (t >= 101 && t <= 104) return '101';
  if (t >= 105 && t <= 110) return '102';
  if (t >= 200 && t <= 206) return '201';
  if (t >= 207 && t <= 212) return '202';
  return undefined;
}

/** Prüfung, zu der eine Mission gehört, über ihren Akt. */
export function pruefungZuMission(mid: string): PruefungId | undefined {
  const akt = mid.split('-').slice(0, 2).join('-');
  return PRUEFUNGEN.find((p) => p.akte.includes(akt))?.id;
}

/**
 * Nächste Fälligkeit einer Karte, begrenzt auf den Tag vor ihrer Prüfung: Läge die nächste Wiederholung nach dem
 * Termin, kommt sie am Vortag (frühestens morgen). Nach Cepeda et al. (2008) hängt der beste Abstand von der Zeit bis
 * zum Test ab; eine Wiederholung kurz vor dem Test ist eine Festlegung, kein Studienergebnis.
 */
export function vorPruefung(faellig: string, heute: string, pruefung?: string): string {
  if (!pruefung || pruefung <= heute || faellig < pruefung) return faellig;
  const vortag = plus(pruefung, -1);
  return vortag > heute ? vortag : plus(heute, 1);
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
  const lernen = t.aufgaben.some((a) => a.art !== 'pruefung');
  return teile.join(', ') + (lernen && t.minuten ? ` (etwa ${t.minuten} Min.)` : '');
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
      if (a.art === 'karten') return `• Fällige Karten wiederholen, etwa ${a.minuten} Min.: ${link()}`;
      return `• ${a.art === 'mission' ? 'Mission ' : ''}${a.titel}${a.teil ? ` (${a.teil})` : ''}, etwa ${a.minuten} Min.: ${link(a.mission)}${a.hinweis ? `\n  ${a.hinweis}` : ''}`;
    });
    zeilen.push('', `Ganzer Plan: ${basis}planer`, 'Die Minuten sind Schätzungen. Der Plan rechnet bei jedem Besuch neu, nach größeren Änderungen den Kalender neu herunterladen.');
    const dauer = Math.max(15, lernen.reduce((n, a) => n + a.minuten, 0));
    const k = kurzfassung(t);
    z.push('BEGIN:VEVENT', `UID:${t.datum}-lernen@zerotohero-linux`, `DTSTAMP:${stempel(jetzt)}`,
      `DTSTART:${zeit(t.datum, hh * 60 + mm)}`, `DTEND:${zeit(t.datum, hh * 60 + mm + dauer)}`,
      `SUMMARY:${esc(`Linux lernen: ${k}`)}`, `DESCRIPTION:${esc(zeilen.join('\n'))}`, `URL:${basis}planer`,
      'BEGIN:VALARM', 'ACTION:DISPLAY', `DESCRIPTION:${esc(`Linux lernen: ${k}`)}`, 'TRIGGER:-PT15M', 'END:VALARM', 'END:VEVENT');
  }
  z.push('END:VCALENDAR');
  return z.map(falten).join('\r\n') + '\r\n';
}
