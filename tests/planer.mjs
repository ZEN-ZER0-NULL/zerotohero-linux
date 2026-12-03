// Prüft den Lernplaner: Termin vorschlagen, Warnung bei knappem Termin, Reihenfolge, Abstände, Kalenderdatei.
// node tests/planer.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { laden, WURZEL } from './lib/bauen.mjs';
const P = await laden('src/scripts/planer.ts', 'planer');
const { dauerSchaetzen } = await laden('src/scripts/dauer.ts', 'dauer');
const { ALLE_MISSIONEN } = await laden('src/data/kampagne.ts', 'kampagne');
const dir = path.join(WURZEL, 'src/missionen');
const DAUER = Object.fromEntries(fs.readdirSync(dir).map((f) => [f.replace('.mdx', ''), dauerSchaetzen(fs.readFileSync(path.join(dir, f), 'utf8'))]));
let n = 0;
const fall = (name, f) => { try { f(); n++; } catch (e) { console.error(`FEHLER ${name}\n${e.stack}`); process.exitCode = 1; } };
const leer = { fertig: {}, proben: {} };
const HEUTE = '2026-12-03';
const E = (x) => ({ ...P.STANDARD, ...x });
const plane = (e, s = leer) => P.planen(E(e), s, HEUTE, DAUER);
const missionen = (plan) => plan.tage.flatMap((t) => t.aufgaben.filter((a) => a.art === 'mission').map((a) => ({ ...a, datum: t.datum })));
const ids = (re) => ALLE_MISSIONEN.filter((x) => re.test(x.id) && x.bereit).map((x) => x.id);

fall('Dauer: Schätzungen plausibel, Probe aus Zeitlimit', () => {
  assert.equal(DAUER['l1-4-probe'], 90 + 10);
  assert.ok(Object.values(DAUER).every((d) => d >= 10 && d <= 150));
  assert.equal(dauerSchaetzen('---\nid: x\ndauer: 42\n---\nText'), 42);
});

fall('Abstand nach Cepeda 2008', () => {
  assert.equal(P.abstandsAnteil(7), 0.3);
  assert.equal(P.abstandsAnteil(365), 0.075);
  assert.ok(P.abstand(100) > P.abstand(30) && P.abstand(100) / 100 < P.abstand(30) / 30);
});

fall('Ohne Termin: Planer schlägt den frühesten passenden Tag vor', () => {
  const plan = plane({ ausgewaehlt: ['101'], minuten: 45 });
  assert.equal(plan.fehler, undefined);
  const a = plan.abschnitte[0];
  assert.ok(a.vorgeschlagen);
  const m = missionen(plan);
  assert.deepEqual([...new Set(m.map((x) => x.id))], ids(/^l1-[0-4]-/), 'alle Missionen in Reihenfolge');
  assert.ok(m.every((x) => x.datum < a.datum));
  // Tagespensum eingehalten (außer unteilbaren Proben)
  for (const t of plan.tage) {
    const lern = t.aufgaben.filter((x) => x.art !== 'karten' && x.art !== 'pruefung' && !/probe/.test(x.mission ?? ''));
    assert.ok(lern.reduce((s, x) => s + x.minuten, 0) <= 45 - P.KARTEN_MINUTEN + 5, `${t.datum} zu voll`);
  }
  // Minuten aller Teile = geschätzte Dauer
  for (const id of ids(/^l1-[0-4]-/)) assert.equal(m.filter((x) => x.id === id).reduce((s, x) => s + x.minuten, 0), DAUER[id], id);
  // Generalprobe am letzten Lerntag, einen Tag früher ginge nicht
  const gp = plan.tage.find((t) => t.aufgaben.some((x) => x.art === 'generalprobe'));
  assert.ok(gp && gp.datum < a.datum && gp.datum > m.at(-1).datum);
  const frueher = plane({ ausgewaehlt: ['101'], minuten: 45, pruefungen: { '101': P.plus(a.datum, -1) } });
  assert.ok(frueher.abschnitte[0].knapp, 'ein Tag früher ist zu knapp');
  // mehr Zeit pro Tag = früherer Termin
  const schnell = plane({ ausgewaehlt: ['101'], minuten: 90 });
  assert.ok(schnell.abschnitte[0].datum < a.datum);
});

fall('Fester Termin, genug Zeit: keine Warnung, Wiederholungen nach dem Akt', () => {
  const plan = plane({ ausgewaehlt: ['101'], pruefungen: { '101': '2027-09-01' }, minuten: 60 });
  const a = plan.abschnitte[0];
  assert.ok(!a.vorgeschlagen && !a.knapp && a.datum === '2027-09-01');
  const m = missionen(plan);
  const wh = plan.tage.flatMap((t) => t.aufgaben.filter((x) => x.art === 'wiederholung').map((x) => ({ ...x, datum: t.datum })));
  assert.ok(wh.length >= 3);
  for (const w of wh) assert.ok(w.datum > m.filter((x) => x.id.startsWith(w.id.slice(3) + '-')).map((x) => x.datum).sort().at(-1), w.id);
});

fall('Fester Termin, zu knapp: Warnung mit nötiger Zeit und frühestem Termin', () => {
  const plan = plane({ ausgewaehlt: ['101'], pruefungen: { '101': '2027-01-15' }, minuten: 30 });
  const k = plan.abschnitte[0].knapp;
  assert.ok(k && k.brauchtMinuten > 30 && k.fruehestens > '2027-01-15');
  assert.deepEqual([...new Set(missionen(plan).map((x) => x.id))], ids(/^l1-[0-4]-/), 'Plan trotzdem vollständig');
  assert.ok(missionen(plan).every((x) => x.datum < '2027-01-15'));
});

fall('Fertige Missionen fallen raus, überfällige Wiederholung kommt sofort', () => {
  const fertig = Object.fromEntries(ids(/^l1-[01]-/).map((x) => [x, '2026-10-01']));
  const plan = plane({ ausgewaehlt: ['101'], pruefungen: { '101': '2027-03-03' } }, { fertig, proben: {} });
  assert.ok(!missionen(plan).some((x) => /^l1-[01]-/.test(x.id)));
  assert.equal(plan.tage.find((t) => t.aufgaben.some((a) => a.id === 'wh:l1-1'))?.datum, '2026-12-03');
  const erledigt = plane({ ausgewaehlt: ['101'], pruefungen: { '101': '2027-03-03' } }, { fertig, proben: { 'l1-1-probe': ['2026-10-01', '2026-10-25'] } });
  assert.ok(!erledigt.tage.some((t) => t.aufgaben.some((a) => a.id === 'wh:l1-1')));
});

fall('Mehrere Prüfungen: nacheinander, 102 ohne 101 bringt die Grundlagen mit', () => {
  const plan = plane({ ausgewaehlt: ['201', '202'], tage: [0, 6], minuten: 120 });
  const [a, b] = plan.abschnitte;
  assert.ok(a.datum < b.datum);
  const m = missionen(plan);
  assert.ok(m.filter((x) => /^l2-[0-7]-/.test(x.id)).every((x) => x.datum < a.datum));
  assert.ok(m.filter((x) => /^l2-(8|9|1[0-3])-/.test(x.id)).every((x) => x.datum > a.datum && x.datum < b.datum));
  const nur102 = plane({ ausgewaehlt: ['102'] });
  assert.equal(missionen(nur102)[0].id, 'l1-0-1');
  assert.ok(nur102.hinweise.some((h) => h.includes('aufeinander auf')));
});

fall('Fehler, Grenzfälle, alte Einstellungen', () => {
  assert.ok(plane({}).fehler);
  assert.ok(plane({ ausgewaehlt: ['101'], tage: [] }).fehler);
  assert.ok(plane({ ausgewaehlt: ['101'], pruefungen: { '101': '2026-12-01' } }).fehler);
  const alt = P.normalisieren({ pruefungen: { '102': '2027-06-01' }, tage: [1], uhrzeit: '19:00', dauer: 90, erledigt: [] });
  assert.deepEqual(alt.ausgewaehlt, ['102']);
  assert.equal(alt.minuten, 90);
  assert.ok(!('dauer' in alt));
  assert.ok(!P.gueltig('2027-02-30'));
});

fall('Kalenderdatei nach RFC 5545', () => {
  const e = E({ ausgewaehlt: ['101'], minuten: 45 });
  const plan = P.planen(e, leer, HEUTE, DAUER);
  const ics = P.kalender(plan, e, 'https://example.org/kurs/', new Date('2026-12-03T10:00:00Z'));
  assert.ok(ics.startsWith('BEGIN:VCALENDAR\r\n') && ics.endsWith('END:VCALENDAR\r\n'));
  assert.ok(ics.split('\r\n').every((z) => new TextEncoder().encode(z).length <= 75));
  assert.ok(!/[^\r]\n/.test(ics));
  const ev = ics.match(/BEGIN:VEVENT/g).length;
  assert.equal(new Set([...ics.matchAll(/^UID:(.*)$/gm)].map((x) => x[1])).size, ev);
  const tag1 = plan.tage[0];
  const ende = 18 * 60 + tag1.minuten;
  assert.ok(ics.includes(`DTEND:20261203T${String(Math.floor(ende / 60)).padStart(2, '0')}${String(ende % 60).padStart(2, '0')}00`), 'Termin so lang wie das Tagespensum');
  assert.ok(ics.includes(`DTSTART;VALUE=DATE:${plan.abschnitte[0].datum.replace(/-/g, '')}`));
  assert.ok(ics.replace(/\r\n /g, '').includes('https://example.org/kurs/mission/l1-0-1'));
});

console.log(`${n} Fälle bestanden${process.exitCode ? ', es gab Fehler' : ''}.`);
