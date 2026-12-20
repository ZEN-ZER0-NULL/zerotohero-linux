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

fall('Ausgangsplan: Mission → letzter geplanter Tag', () => {
  const plan = plane({ ausgewaehlt: ['101'], minuten: 30 });
  const b = P.basisAusPlan(plan);
  const ms = missionen(plan);
  assert.equal(Object.keys(b).length, new Set(ms.map((m) => m.id)).size);
  for (const m of ms) assert.ok(b[m.id] >= m.datum, `${m.id} endet am letzten Teil`);
});

fall('Soll und Ist: Rückstand, Vorsprung, heute neutral', () => {
  const basis = { a: '2026-12-01', b: '2026-12-02', c: '2026-12-03', d: '2026-12-05', e: '2026-12-06' };
  let si = P.sollIst(basis, {}, HEUTE);
  assert.deepEqual(si.rueckstand, ['a', 'b']); assert.equal(si.differenz, -2);
  si = P.sollIst(basis, { a: '2026-12-01', b: '2026-12-03', c: '2026-12-03' }, HEUTE);
  assert.equal(si.differenz, 0); assert.equal(si.fertig, 3);
  si = P.sollIst(basis, { a: '', b: '', d: '' }, HEUTE);
  assert.deepEqual(si.voraus, ['d']); assert.equal(si.differenz, 1);
  si = P.sollIst(basis, { x: '' }, HEUTE);
  assert.equal(si.fertig, 0, 'Missionen außerhalb des Plans zählen nicht');
});

fall('Lerntage bis zum Termin', () => {
  // 2026-12-03 ist ein Donnerstag
  assert.equal(P.wochentag(HEUTE), 4);
  assert.equal(P.lerntageBis([1, 2, 3, 4, 5], HEUTE, '2026-12-10'), 5);
  assert.equal(P.lerntageBis([6], HEUTE, '2026-12-10'), 1);
  assert.equal(P.lerntageBis([1, 2, 3, 4, 5], HEUTE, HEUTE), 0);
});

fall('Termine aus dem Plan, frühester zuerst', () => {
  const plan = plane({ ausgewaehlt: ['101', '102'], pruefungen: { '102': '2027-09-01' } });
  const t = P.termine(plan, HEUTE);
  assert.deepEqual(t.map((x) => x.id), ['101', '102']);
  assert.ok(t[0].vorgeschlagen && !t[1].vorgeschlagen);
  assert.equal(t[1].datum, '2027-09-01');
});

fall('Prüfung zu Lernziel und Mission', () => {
  assert.equal(P.pruefungZuZiel('103.7'), '101');
  assert.equal(P.pruefungZuZiel('110.3'), '102');
  assert.equal(P.pruefungZuZiel('206.2'), '201');
  assert.equal(P.pruefungZuZiel('212.1'), '202');
  assert.equal(P.pruefungZuZiel('331.1'), undefined);
  assert.equal(P.pruefungZuMission('l1-3-5'), '101');
  assert.equal(P.pruefungZuMission('l1-10-boss'), '102');
  assert.equal(P.pruefungZuMission('l2-13-probe'), '202');
});

fall('Karten vor dem Termin', () => {
  assert.equal(P.vorPruefung('2026-12-20', HEUTE, '2026-12-15'), '2026-12-14');
  assert.equal(P.vorPruefung('2026-12-15', HEUTE, '2026-12-15'), '2026-12-14');
  assert.equal(P.vorPruefung('2026-12-10', HEUTE, '2026-12-15'), '2026-12-10');
  assert.equal(P.vorPruefung('2026-12-20', HEUTE, '2026-12-04'), '2026-12-04', 'frühestens morgen');
  assert.equal(P.vorPruefung('2026-12-20', HEUTE, '2026-12-01'), '2026-12-20', 'vergangener Termin zählt nicht');
  assert.equal(P.vorPruefung('2026-12-20', HEUTE, undefined), '2026-12-20');
});

const S = await laden('src/scripts/schwaechen.ts', 'schwaechen');
const { VERWECHSLUNG, partner } = await laden('src/data/verwechslung.ts', 'verwechslung');
const { lernziel } = await laden('src/data/lernziele.ts', 'lernziele');

fall('Verwechslungsgruppen: nur echte Lernziele, keine Dopplung', () => {
  for (const g of VERWECHSLUNG) {
    assert.ok(g.length >= 2);
    assert.equal(new Set(g).size, g.length);
    for (const z of g) assert.ok(lernziel(z), `unbekanntes Lernziel ${z}`);
  }
  assert.deepEqual(partner('102.4'), ['102.5']);
  assert.ok(partner('207.1').includes('109.4'));
});

fall('Schwachstellen: Gewicht × Fehlerquote, letzte Antworten zählen', () => {
  const t = (ziel, ok, i) => ({ ziel, ok, t: `2026-12-0${i}T10:00:00Z` });
  const antworten = [
    t('103.7', false, 1), t('103.7', false, 2), t('103.7', true, 3), t('103.7', false, 4),   // Gewicht 3, 25 %
    t('101.1', false, 1), t('101.1', false, 2), t('101.1', false, 3),                        // Gewicht 2, 0 %
    t('103.1', true, 1), t('103.1', true, 2), t('103.1', true, 3),                           // sitzt
    t('104.6', false, 1), t('104.6', false, 2),                                              // zu wenige
  ];
  const q = S.quoten(antworten);
  assert.deepEqual(q['103.7'], [1, 4]);
  const s = S.schwaechen(q);
  assert.deepEqual(s.map((x) => x.ziel), ['103.7', '101.1'].sort((a, b) => lernziel(b).gewicht * (1 - q[b][0] / q[b][1]) - lernziel(a).gewicht * (1 - q[a][0] / q[a][1])));
  assert.ok(!s.some((x) => x.ziel === '103.1' || x.ziel === '104.6'));
  const nur2 = S.quoten(antworten, 2);
  assert.deepEqual(nur2['103.7'], [1, 2], 'nur die letzten zwei');
});

fall('Schwachstellen: Proben, Runde und Verschränken', () => {
  const tr = S.trefferAusProben([{ am: '2026-12-01T10:00:00Z', proZiel: { '102.4': [1, 3] } }]);
  assert.equal(tr.length, 3); assert.equal(tr.filter((x) => x.ok).length, 1);
  const s = S.schwaechen(S.quoten(tr));
  assert.deepEqual(S.rundenZiele(s, new Set(['102.5'])), ['102.4', '102.5']);
  assert.deepEqual(S.rundenZiele(s, new Set()), ['102.4'], 'ungelernte Partner bleiben draußen');
  assert.deepEqual(S.verschraenken([[1, 2, 3], ['a'], ['x', 'y']]), [1, 'a', 'x', 2, 'y', 3]);
});

console.log(`${n} Fälle bestanden${process.exitCode ? ', es gab Fehler' : ''}.`);
