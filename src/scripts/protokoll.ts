// Antwortprotokoll: jede beantwortete Karte, Frage und Prüfung mit Zeitpunkt, im IndexedDB dieses Browsers.
// Grundlage für Schwachstellen nach Lernziel und später vielleicht für einen besseren Wiederholungsplan.
// Kein Server: Das Protokoll verlässt den Browser nur über die Sicherungsdatei auf der Seite Fortschritt.

export type Art = 'karte' | 'frage' | 'station' | 'probe' | 'schwach';
export interface Antwort {
  id: string;      // vom Gerät erzeugt, damit eine eingespielte Sicherung nichts doppelt anlegt
  t: string;       // Zeitpunkt, ISO
  art: Art;
  ref: string;     // Karte (k:…), Frage (f:…), Prüfung (MISSION/CHECK) oder Probe-Frage
  ziel?: string;   // Lernziel, z. B. 103.2
  ok: boolean;
}

const DB = 'lth-protokoll'; const STORE = 'antworten';
let offen: Promise<IDBDatabase | null> | null = null;

function db(): Promise<IDBDatabase | null> {
  if (offen) return offen;
  offen = new Promise((fertig) => {
    try {
      const r = indexedDB.open(DB, 1);
      r.onupgradeneeded = () => { const s = r.result.createObjectStore(STORE, { keyPath: 'id' }); s.createIndex('t', 't'); };
      r.onsuccess = () => fertig(r.result);
      r.onerror = () => fertig(null);
      r.onblocked = () => fertig(null);
    } catch { fertig(null); }
  });
  return offen;
}

function vorgang<T>(modus: IDBTransactionMode, f: (s: IDBObjectStore) => IDBRequest<T> | void): Promise<T | undefined> {
  return db().then((d) => new Promise((fertig) => {
    if (!d) return fertig(undefined);
    try {
      const tx = d.transaction(STORE, modus); const r = f(tx.objectStore(STORE));
      tx.oncomplete = () => fertig(r ? r.result : undefined);
      tx.onerror = tx.onabort = () => fertig(undefined);
    } catch { fertig(undefined); }
  }));
}

export function neueId(): string {
  try { return crypto.randomUUID(); } catch { return `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`; }
}

export function eintragen(a: Omit<Antwort, 'id' | 't'> & { t?: string }): Promise<void> {
  const e: Antwort = { id: neueId(), t: a.t ?? new Date().toISOString(), art: a.art, ref: a.ref, ziel: a.ziel, ok: a.ok };
  return vorgang('readwrite', (s) => { s.put(e); }).then(() => undefined);
}

export function alle(): Promise<Antwort[]> {
  return vorgang<Antwort[]>('readonly', (s) => s.getAll()).then((x) => (x ?? []).sort((a, b) => a.t.localeCompare(b.t)));
}

/** Einträge aus einer Sicherung übernehmen. Gleiche IDs werden nicht doppelt angelegt. */
export function uebernehmen(liste: Antwort[]): Promise<void> {
  const gut = liste.filter((a) => a && typeof a.id === 'string' && typeof a.t === 'string' && typeof a.ref === 'string');
  return vorgang('readwrite', (s) => { for (const a of gut) s.put({ id: a.id, t: a.t, art: a.art, ref: a.ref, ziel: a.ziel, ok: !!a.ok }); }).then(() => undefined);
}

export function leeren(): Promise<void> {
  return vorgang('readwrite', (s) => { s.clear(); }).then(() => undefined);
}
