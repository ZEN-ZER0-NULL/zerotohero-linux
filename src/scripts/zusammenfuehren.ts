// Zwei Lernstände zusammenführen (Gerät und Sync-Server). Reine Funktion ohne Browser-Zugriff, geprüft in tests/sync.mjs.
// Grundsatz: Nichts Gelerntes geht verloren. Fortschritt wird vereinigt, bei Widersprüchen gewinnt der weitere Stand.
// Die Regeln sind Festlegungen:
// - Missionen: vereinigt; „real“ schlägt „simuliert“, dann mehr XP, dann der frühere Abschluss.
// - Prüfungen: vereinigt; ein echtes Bestehen schlägt ein übersprungenes. Fehlversuche: Maximum.
// - Karten: der Stand mit mehr Antworten (richtig + falsch), bei Gleichstand die spätere Fälligkeit.
// - Proben, Abzeichen, Sprung-Freischaltungen: vereinigt.
// - Lernplan: der zuletzt geänderte (plan.geaendert), sonst der lokale.
// - Lernzeit je Tag: Maximum je Feld. Lernen zwei Geräte am selben Tag, zählt nur das mit mehr Zeit (untere Grenze).
import type { Zustand } from './engine';

type Z = Zustand;

const max = (a?: string, b?: string) => (!a ? b : !b ? a : a > b ? a : b);

export function zusammenfuehren(lokal: Z, fern: Partial<Z> | null | undefined): Z {
  if (!fern || typeof fern !== 'object') return lokal;
  const a = lokal, b = fern as Z;

  const missionen: Z['missionen'] = { ...(b.missionen ?? {}) };
  for (const [id, m] of Object.entries(a.missionen ?? {})) {
    const n = missionen[id];
    if (!n) { missionen[id] = m; continue; }
    const rang = (x: typeof m) => (x.status === 'real' ? 1 : 0);
    missionen[id] = rang(m) !== rang(n) ? (rang(m) > rang(n) ? m : n)
      : m.xp !== n.xp ? (m.xp > n.xp ? m : n)
      : (m.am <= n.am ? m : n);
  }

  const checks: Z['checks'] = {};
  for (const mid of new Set([...Object.keys(a.checks ?? {}), ...Object.keys(b.checks ?? {})])) {
    const x = a.checks?.[mid] ?? {}, y = b.checks?.[mid] ?? {};
    checks[mid] = { ...y };
    for (const [cid, c] of Object.entries(x)) {
      const d = y[cid];
      checks[mid][cid] = !d ? c : (d.uebersprungen && !c.uebersprungen) ? c : (!d.uebersprungen && c.uebersprungen) ? d : { ...d, ersterVersuch: d.ersterVersuch || c.ersterVersuch };
    }
  }

  const fehlversuche: Z['fehlversuche'] = { ...(b.fehlversuche ?? {}) };
  for (const [k, n] of Object.entries(a.fehlversuche ?? {})) fehlversuche[k] = Math.max(n, fehlversuche[k] ?? 0);

  const wiederholen: Z['wiederholen'] = { ...(b.wiederholen ?? {}) };
  for (const [id, w] of Object.entries(a.wiederholen ?? {})) {
    const v = wiederholen[id];
    if (!v) { wiederholen[id] = w; continue; }
    const na = w.richtig + w.falsch, nb = v.richtig + v.falsch;
    wiederholen[id] = na !== nb ? (na > nb ? w : v) : (w.faellig >= v.faellig ? w : v);
  }

  const probenMap = new Map<string, Z['proben'][number]>();
  for (const p of [...(b.proben ?? []), ...(a.proben ?? [])]) probenMap.set(`${p.id}@${p.am}`, p);
  const proben = [...probenMap.values()].sort((x, y) => x.am.localeCompare(y.am)).slice(-50);

  const tage: NonNullable<Z['tage']> = { ...(b.tage ?? {}) };
  for (const [d, t] of Object.entries(a.tage ?? {})) {
    const u = tage[d];
    tage[d] = u ? { s: Math.max(t.s, u.s), n: Math.max(t.n, u.n), ok: Math.max(t.ok, u.ok) } : t;
  }

  const pa = a.plan, pb = b.plan;
  const plan = !pa ? pb : !pb ? pa : (pb.geaendert && (!pa.geaendert || pb.geaendert > pa.geaendert)) ? pb : pa;

  const vereint = (x?: string[], y?: string[]) => [...new Set([...(x ?? []), ...(y ?? [])])];
  const frei = vereint(a.frei, b.frei);

  const z: Z = {
    ...a,
    v: 2,
    missionen, checks, fehlversuche, wiederholen, proben, tage,
    abzeichen: vereint(a.abzeichen, b.abzeichen),
    zuletzt: max(a.zuletzt, b.zuletzt),
    gesichert: max(a.gesichert, b.gesichert),
  };
  if (frei.length) z.frei = frei; else delete z.frei;
  if (plan) z.plan = plan; else delete z.plan;
  if (!z.zuletzt) delete z.zuletzt;
  if (!z.gesichert) delete z.gesichert;
  return z;
}

/** Vergleich unabhängig von der Reihenfolge der Schlüssel, um unnötiges Schreiben zu vermeiden. */
export function gleich(x: unknown, y: unknown): boolean {
  const norm = (v: unknown): unknown => Array.isArray(v) ? v.map(norm)
    : v && typeof v === 'object' ? Object.fromEntries(Object.keys(v as object).sort().map((k) => [k, norm((v as Record<string, unknown>)[k])]).filter(([, w]) => w !== undefined))
    : v;
  return JSON.stringify(norm(x)) === JSON.stringify(norm(y));
}
