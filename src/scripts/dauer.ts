// Geschätzte Dauer einer Mission in Minuten, berechnet aus dem MDX-Quelltext.
//
// DAS IST EINE SCHÄTZUNG, KEINE MESSUNG. Die Werte unten sind Annahmen, bis Betatests echte Zeiten liefern.
// Dann hier anpassen (oder pro Mission im Frontmatter `dauer: MINUTEN` setzen, das hat Vorrang).
//
// Lesen: Brysbaert (2019, Journal of Memory and Language 109, 104047, Meta-Analyse über 190 Studien) schätzt
// stilles Lesen englischer Sachtexte auf etwa 238 Wörter pro Minute. Für deutsche Lehrtexte mit Fachbegriffen,
// die man verstehen und behalten will, nimmt der Kurs bewusst weniger an. Der Wert ist nicht gemessen.
// Aufgaben: Minuten pro Frage, Terminal-Aufgabe usw. sind reine Annahmen.
// Probeprüfungen: Das Zeitlimit steht im Quelltext (Standard 1,5 Minuten pro Frage wie in der echten Prüfung),
// dazu kommt Zeit für die Auswertung.

export const ANNAHMEN = {
  woerterProMinute: 150,
  quizFrage: 1,
  terminalAufgabe: 2,
  labor: 15,
  zuordnung: 3,         // auch Reihenfolge und Lückentext
  logFall: 4,
  probeAuswertung: 10,
  minimum: 10,
};

/** Schätzt die Dauer aus dem Quelltext einer Mission. */
export function dauerSchaetzen(mdx: string, a = ANNAHMEN): number {
  const fm = mdx.match(/^---\n([\s\S]*?)\n---\n/);
  const eigen = fm?.[1].match(/^dauer:\s*(\d+)\s*$/m);
  if (eigen) return Number(eigen[1]);
  const body = fm ? mdx.slice(fm[0].length) : mdx;

  const probe = body.match(/<Probe\b[^>]*?anzahl=\{(\d+)\}[^>]*?\/>/);
  if (probe) {
    const min = probe[0].match(/minuten=\{(\d+)\}/);
    return (min ? Number(min[1]) : Math.round(Number(probe[1]) * 1.5)) + a.probeAuswertung;
  }

  // Interaktive Bausteine zählen
  const anzahl = (re: RegExp) => (body.match(re) ?? []).length;
  const quiz = anzahl(/^\s*\{ ?frage:/gm);
  const terminal = anzahl(/^\s*\{ ?text:/gm);
  const labor = anzahl(/<Labor\b/g);
  const zuordnung = anzahl(/<(Zuordnung|Reihenfolge|Lueckentext)\b/g);
  let faelle = 0;
  for (const m of body.matchAll(/<Logdiagnose\b[\s\S]*?anzahl=\{(\d+)\}/g)) faelle += Number(m[1]);
  faelle += anzahl(/<Logdiagnose\b(?![^>]*anzahl=)/g) * 3;

  // Fließtext: Komponenten mit Daten, Code-Blöcke, Importe und Tags heraus
  const text = body
    .replace(/```[\s\S]*?```/g, ' ')
    .replace(/^import .*$/gm, ' ')
    .replace(/<(Quiz|Terminal|Labor|Zuordnung|Reihenfolge|Lueckentext|Logdiagnose|Probe|Checkliste|Bestaetigung)\b[\s\S]*?\/>/g, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/[#*_`|>{}[\]()]/g, ' ');
  const woerter = (text.match(/[\p{L}\p{N}][\p{L}\p{N}.\-/']*/gu) ?? []).length;

  const min = woerter / a.woerterProMinute + quiz * a.quizFrage + terminal * a.terminalAufgabe + labor * a.labor
    + zuordnung * a.zuordnung + faelle * a.logFall;
  return Math.max(a.minimum, Math.round(min / 5) * 5);
}
