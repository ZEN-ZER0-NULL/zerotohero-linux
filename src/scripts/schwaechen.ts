// Schwachstellen nach Lernziel: welche Lernziele zuletzt am häufigsten danebengingen, gewichtet nach ihrem Gewicht in
// der Prüfung. Reine Funktionen ohne Browser-Zugriff, damit tests/planer.mjs sie in Node prüfen kann.
// Das Gewicht steht in src/data/lernziele.ts und entspricht ungefähr der Zahl der Prüfungsfragen zum Lernziel.
// Die Formel Gewicht × Fehlerquote ist eine Festlegung, kein Studienergebnis.
import { lernziel } from '../data/lernziele';
import { partner } from '../data/verwechslung';

export interface Treffer { ziel: string; ok: boolean; t: string; }
export interface Schwaeche { ziel: string; titel: string; gewicht: number; richtig: number; gesamt: number; quote: number; wert: number; }

/** Treffer je Lernziel aus den letzten `letzte` Antworten zu diesem Lernziel. */
export function quoten(antworten: Treffer[], letzte = 20): Record<string, [number, number]> {
  const je: Record<string, Treffer[]> = {};
  for (const a of [...antworten].sort((x, y) => x.t.localeCompare(y.t))) (je[a.ziel] ??= []).push(a);
  const q: Record<string, [number, number]> = {};
  for (const [z, l] of Object.entries(je)) { const r = l.slice(-letzte); q[z] = [r.filter((x) => x.ok).length, r.length]; }
  return q;
}

/** Lernziele mit mindestens `min` Antworten und weniger als 80 % richtig, wichtigste zuerst. */
export function schwaechen(q: Record<string, [number, number]>, min = 3): Schwaeche[] {
  return Object.entries(q).flatMap(([ziel, [richtig, gesamt]]) => {
    const lz = lernziel(ziel);
    if (!lz || gesamt < min) return [];
    const quote = richtig / gesamt;
    if (quote >= 0.8) return [];
    return [{ ziel, titel: lz.titel, gewicht: lz.gewicht, richtig, gesamt, quote, wert: lz.gewicht * (1 - quote) }];
  }).sort((a, b) => b.wert - a.wert || a.quote - b.quote || a.ziel.localeCompare(b.ziel));
}

/** Probeergebnisse (Treffer je Lernziel) in einzelne Treffer umrechnen, für Proben ohne Protokoll. */
export function trefferAusProben(proben: { am: string; proZiel: Record<string, [number, number]> }[]): Treffer[] {
  return proben.flatMap((p) => Object.entries(p.proZiel).flatMap(([ziel, [r, g]]) =>
    Array.from({ length: g }, (_, i) => ({ ziel, ok: i < r, t: p.am }))));
}

/** Lernziele für eine Schwachstellen-Runde: die schwächsten und ihre Verwechslungspartner, soweit schon gelernt. */
export function rundenZiele(s: Schwaeche[], gelernt: Set<string>, anzahl = 3): string[] {
  const z: string[] = [];
  for (const x of s.slice(0, anzahl)) for (const y of [x.ziel, ...partner(x.ziel)]) if ((y === x.ziel || gelernt.has(y)) && !z.includes(y)) z.push(y);
  return z;
}

/** Verschränkt Listen reihum (A B C A B C …), damit ähnliche Themen abwechseln statt im Block zu kommen. */
export function verschraenken<T>(listen: T[][]): T[] {
  const aus: T[] = []; const l = listen.map((x) => [...x]);
  while (l.some((x) => x.length)) for (const x of l) { const e = x.shift(); if (e !== undefined) aus.push(e); }
  return aus;
}
