// Prüft den Lernplaner: Verteilung, Abstände, Reihenfolge und Kalenderdatei.
// node tests/planer.mjs
import assert from 'node:assert/strict';
import { laden } from './lib/bauen.mjs';
const P = await laden('src/scripts/planer.ts', 'planer');
const { ALLE_MISSIONEN } = await laden('src/data/kampagne.ts', 'kampagne');
let n = 0;
const fall = (name, f) => { try { f(); n++; } catch (e) { console.error(`FEHLER ${name}\n${e.stack}`); process.exitCode = 1; } };
const leer = { fertig: {}, proben: {} };
const E = (x) => ({ ...P.STANDARD, ...x });
const missionen = (plan) => plan.tage.flatMap((t) => t.aufgaben.filter((a) => a.art === 'mission').map((a) => ({ ...a, datum: t.datum })));

fall('Abstand nach Cepeda 2008', () => {
  assert.equal(P.abstandsAnteil(7), 0.3);
  assert.equal(P.abstandsAnteil(365), 0.075);
  assert.ok(P.abstandsAnteil(60) < 0.3 && P.abstandsAnteil(60) > 0.075);
  assert.equal(P.abstand(1), 1);
  assert.ok(P.abstand(100) > P.abstand(30), 'Abstand wächst mit der Zeit bis zur Prüfung');
  assert.ok(P.abstand(100) / 100 < P.abstand(30) / 30, 'Anteil sinkt');
});

fall('101 in 90 Tagen: alle Missionen bis zur Generalprobe, in Reihenfolge, vor der Prüfung', () => {
  const plan = P.planen(E({ pruefungen: { '101': '2027-03-03' } }), leer, '2026-12-03');
  assert.equal(plan.fehler, undefined);
  const m = missionen(plan);
  const soll = ALLE_MISSIONEN.filter((x) => /^l1-[0-4]-/.test(x.id) && x.bereit).map((x) => x.id);
  assert.deepEqual(m.map((x) => x.id), soll);
  assert.ok(m.every((x) => x.datum >= '2026-12-03' && x.datum < '2027-03-03'));
  assert.ok(m.every((x) => [1, 2, 3, 4, 5].includes(P.wochentag(x.datum))), 'nur an Lerntagen');
  const pr = plan.tage.find((t) => t.aufgaben.some((a) => a.art === 'pruefung'));
  assert.equal(pr.datum, '2027-03-03');
  const gp = plan.tage.find((t) => t.aufgaben.some((a) => a.art === 'generalprobe'));
  assert.ok(gp && gp.datum > m.at(-1).datum, 'Generalprobe nach der letzten Mission');
  const wh = plan.tage.flatMap((t) => t.aufgaben.filter((a) => a.art === 'wiederholung').map((a) => ({ ...a, datum: t.datum })));
  assert.ok(wh.length >= 3, 'Wiederholungen für die Akte');
  for (const w of wh) {
    const teil = w.id.slice(3);
    const ende = m.filter((x) => x.id.startsWith(teil + '-')).map((x) => x.datum).sort().at(-1);
    assert.ok(w.datum > ende, `${w.id} nach dem Akt`);
  }
  assert.equal(plan.abschnitte[0].missionen, soll.length);
});

fall('Fertige Missionen fallen raus, erledigte Wiederholung erscheint nicht', () => {
  const fertig = Object.fromEntries(ALLE_MISSIONEN.filter((x) => /^l1-[01]-/.test(x.id)).map((x) => [x.id, '2026-10-01']));
  const plan = P.planen(E({ pruefungen: { '101': '2027-03-03' } }), { fertig, proben: { 'l1-1-probe': ['2026-10-01', '2026-10-25'] } }, '2026-12-03');
  assert.ok(!missionen(plan).some((x) => /^l1-[01]-/.test(x.id)));
  assert.ok(!plan.tage.some((t) => t.aufgaben.some((a) => a.id === 'wh:l1-1')), 'Probe nach Abschluss wiederholt');
  const plan2 = P.planen(E({ pruefungen: { '101': '2027-03-03' } }), { fertig, proben: {} }, '2026-12-03');
  const w = plan2.tage.find((t) => t.aufgaben.some((a) => a.id === 'wh:l1-1'));
  assert.equal(w?.datum, '2026-12-03', 'überfällige Wiederholung heute');
});

fall('102 ohne 101: offene Missionen von 101 kommen davor, mit Hinweis', () => {
  const plan = P.planen(E({ pruefungen: { '102': '2027-06-01' } }), leer, '2026-12-03');
  assert.equal(missionen(plan)[0].id, 'l1-0-1');
  assert.ok(plan.hinweise.some((h) => h.includes('aufeinander auf')));
});

fall('Zwei Prüfungstermine: 202 beginnt nach 201', () => {
  const plan = P.planen(E({ pruefungen: { '201': '2027-02-01', '202': '2027-05-01' }, tage: [0, 6] }), leer, '2026-12-03');
  const m = missionen(plan);
  assert.ok(m.filter((x) => /^l2-([0-7])-/.test(x.id)).every((x) => x.datum < '2027-02-01'));
  assert.ok(m.filter((x) => /^l2-(8|9|1[0-3])-/.test(x.id)).every((x) => x.datum > '2027-02-01' && x.datum < '2027-05-01'));
  assert.equal(plan.abschnitte.length, 2);
});

fall('Fehler und Grenzfälle', () => {
  assert.ok(P.planen(E({}), leer, '2026-12-03').fehler);
  assert.ok(P.planen(E({ pruefungen: { '101': '2026-12-01' } }), leer, '2026-12-03').fehler);
  assert.ok(P.planen(E({ pruefungen: { '101': '2027-01-01' }, tage: [] }), leer, '2026-12-03').fehler);
  const knapp = P.planen(E({ pruefungen: { '101': '2026-12-05' }, tage: [0, 1, 2, 3, 4, 5, 6] }), leer, '2026-12-03');
  assert.equal(knapp.fehler, undefined);
  assert.equal(missionen(knapp).length, ALLE_MISSIONEN.filter((x) => /^l1-[0-4]-/.test(x.id)).length);
  assert.ok(!P.gueltig('2027-02-30'));
});

fall('Kalenderdatei nach RFC 5545', () => {
  const e = E({ pruefungen: { '101': '2027-03-03' } });
  const plan = P.planen(e, leer, '2026-12-03');
  const ics = P.kalender(plan, e, 'https://example.org/kurs/', new Date('2026-12-03T10:00:00Z'));
  assert.ok(ics.startsWith('BEGIN:VCALENDAR\r\n') && ics.endsWith('END:VCALENDAR\r\n'));
  const zeilen = ics.split('\r\n');
  assert.ok(zeilen.every((z) => new TextEncoder().encode(z).length <= 75), 'Zeilen höchstens 75 Oktette');
  assert.ok(!/[^\r]\n/.test(ics), 'nur CRLF');
  const ev = ics.match(/BEGIN:VEVENT/g).length;
  assert.equal(ev, ics.match(/END:VEVENT/g).length);
  assert.equal(new Set([...ics.matchAll(/^UID:(.*)$/gm)].map((x) => x[1])).size, ev, 'UIDs eindeutig');
  assert.ok(ics.includes('DTSTART;VALUE=DATE:20270303'));
  assert.ok(ics.includes('DTSTART:20261203T180000') && ics.includes('DTEND:20261203T190000'));
  const entfaltet = ics.replace(/\r\n /g, '');
  assert.ok(entfaltet.includes('https://example.org/kurs/mission/l1-0-1'));
  assert.equal(P.falten('ä'.repeat(50)).split('\r\n')[0].length, 37);
});

console.log(`${n} Fälle bestanden${process.exitCode ? ', es gab Fehler' : ''}.`);
