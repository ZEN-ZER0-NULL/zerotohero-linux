/// <reference path="../pb_data/types.d.ts" />

// 0 to Hero – Linux, optionaler Sync-Server (Lernbegleiter, Etappe 5).
// - users: keine freie Registrierung. Konten legt der Betreiber unter /_/ an. Jede Person sieht nur sich selbst
//   und kann ihr Konto löschen; dabei gehen Lernstand und Antworten mit (cascadeDelete).
// - lernstand: ein Datensatz je Person mit dem ganzen Lernstand als JSON. Zusammengeführt wird im Browser.
// - antworten: Antwortprotokoll, nur anhängen. aid ist die ID vom Gerät, darum legt ein erneutes Senden nichts doppelt an.
// - Backups jede Nacht um 03:00 UTC, die letzten 7 bleiben (wie in zerotohero-health).

const EIGEN = '@request.auth.id != "" && user = @request.auth.id'
const NEU = '@request.auth.id != "" && @request.body.user = @request.auth.id'
const AENDERN = EIGEN + ' && (@request.body.user:isset = false || @request.body.user = @request.auth.id)'

migrate(
  (app) => {
    const users = app.findCollectionByNameOrId("users")
    users.listRule = "id = @request.auth.id"
    users.viewRule = "id = @request.auth.id"
    users.createRule = null
    users.updateRule = "id = @request.auth.id"
    users.deleteRule = "id = @request.auth.id"
    app.save(users)

    app.save(new Collection({
      type: "base",
      name: "lernstand",
      listRule: EIGEN, viewRule: EIGEN, createRule: NEU, updateRule: AENDERN, deleteRule: EIGEN,
      fields: [
        { name: "user", type: "relation", collectionId: users.id, maxSelect: 1, required: true, cascadeDelete: true },
        { name: "daten", type: "json", required: true, maxSize: 5000000 },
        { name: "created", type: "autodate", onCreate: true },
        { name: "updated", type: "autodate", onCreate: true, onUpdate: true },
      ],
      indexes: ["CREATE UNIQUE INDEX idx_lernstand_user ON lernstand (user)"],
    }))

    app.save(new Collection({
      type: "base",
      name: "antworten",
      listRule: EIGEN, viewRule: EIGEN, createRule: NEU, updateRule: null, deleteRule: EIGEN,
      fields: [
        { name: "user", type: "relation", collectionId: users.id, maxSelect: 1, required: true, cascadeDelete: true },
        { name: "aid", type: "text", required: true, max: 64 },
        { name: "t", type: "text", required: true, max: 40 },
        { name: "art", type: "select", required: true, maxSelect: 1, values: ["karte", "frage", "station", "probe", "schwach"] },
        { name: "ref", type: "text", required: true, max: 200 },
        { name: "ziel", type: "text", max: 10 },
        { name: "ok", type: "bool" },
        { name: "created", type: "autodate", onCreate: true },
      ],
      indexes: [
        "CREATE UNIQUE INDEX idx_antworten_user_aid ON antworten (user, aid)",
        "CREATE INDEX idx_antworten_user_created ON antworten (user, created)",
      ],
    }))

    const settings = app.settings()
    if (!settings.backups.cron) {
      settings.backups.cron = "0 3 * * *"
      settings.backups.cronMaxKeep = 7
      app.save(settings)
    }
  },
  (app) => {
    app.delete(app.findCollectionByNameOrId("antworten"))
    app.delete(app.findCollectionByNameOrId("lernstand"))
  },
)
