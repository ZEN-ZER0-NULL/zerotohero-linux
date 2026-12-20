// Prüft das Zusammenführen zweier Lernstände (Gerät und Sync-Server).
// node tests/sync.mjs
import assert from 'node:assert/strict';
import { laden } from './lib/bauen.mjs';
const { zusammenfuehren, gleich } = await laden('src/scripts/zusammenfuehren.ts', 'zusammenfuehren');
let n = 0;
const fall = (name, f) => { try { f(); n++; } catch (e) { console.error(`FEHLER ${name}\n${e.stack}`); process.exitCode = 1; } };
const leer = () => ({ v: 2, ohneHardware: false, missionen: {}, checks: {}, fehlversuche: {}, abzeichen: [], wiederholen: {}, proben: [] });

fall('Ohne Serverstand bleibt alles, wie es ist', () => {
  const a = { ...leer(), missionen: { m1: { status: 'real', xp: 10, am: '2026-12-01T10:00:00Z' } } };
  assert.equal(zusammenfuehren(a, null), a);
  assert.equal(zusammenfuehren(a, undefined), a);
});

fall('Missionen: vereinigt, real vor simuliert, dann mehr XP, dann früher', () => {
  const a = { ...leer(), missionen: { m1: { status: 'simuliert', xp: 20, am: '2026-12-01' }, m2: { status: 'real', xp: 10, am: '2026-12-05' }, m3: { status: 'real', xp: 10, am: '2026-12-02' } } };
  const b = { ...leer(), missionen: { m1: { status: 'real', xp: 10, am: '2026-12-03' }, m2: { status: 'real', xp: 20, am: '2026-12-06' }, m3: { status: 'real', xp: 10, am: '2026-12-01' }, m4: { status: 'real', xp: 5, am: '2026-12-01' } } };
  const z = zusammenfuehren(a, b);
  assert.equal(z.missionen.m1.status, 'real');
  assert.equal(z.missionen.m2.xp, 20);
  assert.equal(z.missionen.m3.am, '2026-12-01');
  assert.ok(z.missionen.m4);
  assert.deepEqual(zusammenfuehren(b, a).missionen, z.missionen, 'Reihenfolge egal');
});

fall('Prüfungen und Fehlversuche', () => {
  const a = { ...leer(), checks: { m1: { c1: { ok: true, ersterVersuch: false, uebersprungen: true }, c2: { ok: true, ersterVersuch: true } } }, fehlversuche: { 'm1/c1': 2 } };
  const b = { ...leer(), checks: { m1: { c1: { ok: true, ersterVersuch: false } }, m2: { c9: { ok: true, ersterVersuch: true } } }, fehlversuche: { 'm1/c1': 1, 'm2/c9': 4 } };
  const z = zusammenfuehren(a, b);
  assert.ok(!z.checks.m1.c1.uebersprungen, 'echtes Bestehen schlägt übersprungen');
  assert.ok(z.checks.m1.c2 && z.checks.m2.c9);
  assert.deepEqual(z.fehlversuche, { 'm1/c1': 2, 'm2/c9': 4 });
});

fall('Karten: mehr Antworten gewinnt, sonst spätere Fälligkeit', () => {
  const a = { ...leer(), wiederholen: { k1: { box: 3, faellig: '2026-12-20', richtig: 3, falsch: 0 }, k2: { box: 1, faellig: '2026-12-10', richtig: 1, falsch: 0 }, k3: { box: 0, faellig: '2026-12-02', richtig: 0, falsch: 0 } } };
  const b = { ...leer(), wiederholen: { k1: { box: 0, faellig: '2026-12-05', richtig: 3, falsch: 1 }, k2: { box: 1, faellig: '2026-12-12', richtig: 0, falsch: 1 } } };
  const z = zusammenfuehren(a, b);
  assert.equal(z.wiederholen.k1.falsch, 1);
  assert.equal(z.wiederholen.k2.faellig, '2026-12-12');
  assert.ok(z.wiederholen.k3);
});

fall('Proben, Abzeichen, Freischaltungen, Tage', () => {
  const p = (am) => ({ id: 'l1-4-probe', am, prozent: 50, proZiel: {} });
  const a = { ...leer(), proben: [p('2026-12-01'), p('2026-12-03')], abzeichen: ['A'], frei: ['x'], tage: { '2026-12-01': { s: 600, n: 5, ok: 4 } } };
  const b = { ...leer(), proben: [p('2026-12-02'), p('2026-12-03')], abzeichen: ['B', 'A'], tage: { '2026-12-01': { s: 300, n: 9, ok: 2 }, '2026-12-02': { s: 60, n: 0, ok: 0 } } };
  const z = zusammenfuehren(a, b);
  assert.deepEqual(z.proben.map((x) => x.am), ['2026-12-01', '2026-12-02', '2026-12-03']);
  assert.deepEqual([...z.abzeichen].sort(), ['A', 'B']);
  assert.deepEqual(z.frei, ['x']);
  assert.deepEqual(z.tage['2026-12-01'], { s: 600, n: 9, ok: 4 });
  assert.ok(z.tage['2026-12-02']);
  const viele = { ...leer(), proben: Array.from({ length: 40 }, (_, i) => p(`2026-01-${String(i + 1).padStart(2, '0')}`)) };
  const mehr = { ...leer(), proben: Array.from({ length: 40 }, (_, i) => p(`2026-02-${String(i % 28 + 1).padStart(2, '0')}x${i}`)) };
  assert.equal(zusammenfuehren(viele, mehr).proben.length, 50);
});

fall('Lernplan: der zuletzt geänderte', () => {
  const plan = (g, m) => ({ ausgewaehlt: ['101'], pruefungen: {}, tage: [1], minuten: m, uhrzeit: '18:00', erledigt: [], geaendert: g });
  assert.equal(zusammenfuehren({ ...leer(), plan: plan('2026-12-01', 30) }, { ...leer(), plan: plan('2026-12-02', 60) }).plan.minuten, 60);
  assert.equal(zusammenfuehren({ ...leer(), plan: plan('2026-12-03', 30) }, { ...leer(), plan: plan('2026-12-02', 60) }).plan.minuten, 30);
  assert.equal(zusammenfuehren(leer(), { ...leer(), plan: plan('2026-12-02', 60) }).plan.minuten, 60);
  assert.equal(zusammenfuehren({ ...leer(), plan: plan(undefined, 45) }, { ...leer(), plan: plan(undefined, 60) }).plan.minuten, 45, 'ohne Zeit gilt der lokale');
});

fall('Zusammenführen ist stabil (zweimal = einmal)', () => {
  const a = { ...leer(), missionen: { m1: { status: 'real', xp: 10, am: '2026-12-01' } }, zuletzt: '2026-12-05T10:00:00Z' };
  const b = { ...leer(), missionen: { m2: { status: 'real', xp: 10, am: '2026-12-02' } }, gesichert: '2026-12-04T10:00:00Z' };
  const z = zusammenfuehren(a, b);
  assert.ok(gleich(zusammenfuehren(z, b), z));
  assert.ok(gleich(zusammenfuehren(z, z), z));
  assert.equal(z.zuletzt, '2026-12-05T10:00:00Z');
  assert.equal(z.gesichert, '2026-12-04T10:00:00Z');
  assert.ok(gleich({ a: 1, b: { c: 2, d: undefined } }, { b: { c: 2 }, a: 1 }));
  assert.ok(!gleich({ a: [1, 2] }, { a: [2, 1] }));
});

console.log(`${n} Fälle bestanden${process.exitCode ? ', es gab Fehler' : ''}.`);
