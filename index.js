"use strict";
// saltcorn-imap: IMAP-Postfaecher aus einer Saltcorn-Tabelle abrufen und Anhaenge als Zeilen
// (mit Dateifeld) in eine Zieltabelle schreiben. Allgemein verwendbar.
const Table = require("@saltcorn/data/models/table");
const { abrufKonto, test } = require("./lib/abruf");
const { encrypt, decrypt } = require("./lib/geheim");
const { setCfg } = require("./lib/netz");
const Workflow = require("@saltcorn/data/models/workflow");
const Form = require("@saltcorn/data/models/form");

// Modulkonfiguration (optional): interne Adressen und eigene CA – gilt für alle Konten
const configuration_workflow = () => new Workflow({
  steps: [{
    name: "Netzwerk",
    form: () => new Form({
      labelCols: 3,
      blurb: "Optional. Löst der Container den Namen des Mailservers anders auf als die Rechner im internen Netz (öffentliche statt interne Adresse), hier den internen DNS-Server eintragen oder Name und interne Adresse fest zuordnen. Im Postfach bleibt der Name stehen, die Zertifikatsprüfung bleibt wirksam, verbunden wird mit der internen Adresse.",
      fields: [
        { name: "adressen", label: "Interne Adressen", type: "String", fieldview: "textarea", sublabel: "je Zeile Name=IP, z. B. imap.example.de=192.168.1.10" },
        { name: "dns_server", label: "Interner DNS-Server", type: "String", sublabel: "optional, IP(s) des internen DNS (z. B. Router oder Domänencontroller), kommagetrennt. Servernamen der Postfächer werden darüber aufgelöst statt über das DNS des Containers." },
        { name: "zert_aus_server", label: "Zertifikatsprüfung abschalten für Server", type: "String", sublabel: "optional, Servernamen oder IPs (kommagetrennt, auch *.domain.de), deren Zertifikat nicht geprüft wird – z. B. ein interner Mailserver mit eigenem Zertifikat. Gilt zusätzlich zum Schalter „Zertifikat prüfen“ im Postfach. Die Verbindung bleibt verschlüsselt." },
        { name: "zert_aus", label: "Zertifikatsprüfung für alle Postfächer abschalten", type: "Bool", sublabel: "nur für rein interne Mailserver empfohlen" },
        { name: "ca_pem", label: "Zusätzliche CA-Zertifikate (PEM)", type: "String", fieldview: "textarea", sublabel: "nur für eigene/interne Zertifizierungsstellen oder selbst signierte Serverzertifikate" },
      ],
    }),
  }, {
    name: "Anhänge",
    form: () => new Form({
      labelCols: 3,
      blurb: "Logos und Signaturbilder in E-Mails werden nicht als eigener Eingang angelegt. Als Logo gilt ein Bild, das kleiner als die Mindestgröße ist, ein flaches Banner, eine GIF-Grafik oder ein im Nachrichtentext eingebettetes bzw. typisch benanntes Bild (image001.png, logo…, signatur…) bis zur 1,5-fachen Mindestgröße. Rechnungen als Scan oder Foto sind deutlich größer und bleiben erhalten. PDF- und XML-Anhänge sind nie betroffen.",
      fields: [
        { name: "bild_min_px", label: "Mindestgröße Rechnungsbild (Pixel)", type: "Integer", default: 1000, sublabel: "längere Seite; kleinere Bilder gelten als Logo (Standard 1000, die kürzere Seite muss mindestens 40 % davon haben)" },
        { name: "bild_min_kb", label: "Mindestgröße Rechnungsbild (KB)", type: "Integer", default: 20, sublabel: "kleinere Bilddateien gelten als Logo (Standard 20)" },
        { name: "bilder_behalten", label: "Alle Bilder übernehmen", type: "Bool", sublabel: "schaltet die Erkennung ab – jedes Bild wird ein eigener Eingang" },
      ],
    }),
  }],
});

const PFLICHT = "Erwartete Felder der Kontentabelle: host, port, tls, tls_pruefen, benutzer, passwort, ordner, ziel_ordner, abruf_ab, aktiv, uidvalidity, letzte_uid, letzter_abruf, letzter_fehler";
const tabellen = async () => (await Table.find({})).map((t) => t.name);

const abrufFelder = async () => [
  { name: "konten_tabelle", label: "Kontentabelle", type: "String", required: true, attributes: { options: await tabellen() }, sublabel: PFLICHT },
  { name: "ziel_tabelle", label: "Zieltabelle", type: "String", required: true, attributes: { options: await tabellen() } },
  { name: "datei_feld", label: "Dateifeld (Zieltabelle)", type: "String", required: true },
  { name: "konto_feld", label: "Schlüsselfeld Konto (Zieltabelle)", type: "String", sublabel: "Key-Feld auf die Kontentabelle, optional" },
  { name: "schluessel_feld", label: "Feld Nachrichtenschlüssel", type: "String", sublabel: "verhindert Doppelübernahmen, empfohlen" },
  { name: "teil_feld", label: "Feld Teilnummer", type: "String" },
  { name: "zuordnung", label: "Weitere Zuordnungen", type: "String", fieldview: "textarea",
    sublabel: "je Zeile zielfeld=quelle. Quellen: absender, betreff, empfangen_am, message_id, adressen, dateiname, mime, groesse, sha256, teile, konto.<feld>, text:<Konstante>" },
  { name: "datei_ordner", label: "Ordner im Dateispeicher", type: "String", default: "/eingang/{jahr}/{monat}" },
  { name: "datei_rolle", label: "Leserolle der Dateien (ID)", type: "Integer", default: 1, sublabel: "1 = nur Administratoren; Zugriff für Fachanwender über geschützte Ansichten" },
  { name: "limit", label: "Max. Nachrichten je Konto und Lauf", type: "Integer", default: 50 },
];
async function lauf(cfg, nurKonto) {
  const kt = Table.findOne({ name: cfg.konten_tabelle });
  const ziel = Table.findOne({ name: cfg.ziel_tabelle });
  if (!kt || !ziel) return { error: "Konten- oder Zieltabelle nicht gefunden" };
  const konten = nurKonto ? [await kt.getRow({ id: nurKonto })] : await kt.getRows({ aktiv: true });
  const out = [];
  for (const k of konten.filter(Boolean)) {
    if (!k.host) continue;
    const r = await abrufKonto({ konto: k, kontenTabelle: kt, ziel, cfg });
    out.push(`${k.bezeichnung || k.benutzer}: ${r.uebersprungen || `${r.neu || 0} Nachricht(en)` + (r.bilder ? `, ${r.bilder} Logo/Signaturbild(er) übersprungen` : "") + (r.fehler && r.fehler.length ? `, Fehler: ${r.fehler.join("; ")}` : "")}`);
  }
  return out;
}
const actions = {
  imap_abrufen: {
    description: "Alle aktiven IMAP-Konten einer Tabelle abrufen (für zeitgesteuerte Trigger)",
    configFields: abrufFelder,
    run: async ({ configuration }) => {
      const r = await lauf(configuration);
      return r.error ? r : { notify: r.join(" | ") || "Keine aktiven Konten" };
    },
  },
  imap_konto_abrufen: {
    description: "Dieses IMAP-Konto jetzt abrufen (Schaltfläche in der Kontentabelle)",
    requireRow: true,
    configFields: abrufFelder,
    run: async ({ row, configuration }) => {
      const r = await lauf(configuration, row.id);
      // Meldung erst lesen lassen, dann neu laden (reload_page würde die Meldung sofort verwerfen)
      return r.error ? r : { notify: r.join(" | ") || "Keine neuen Nachrichten", eval_js: "setTimeout(function(){location.reload()},4000)" };
    },
  },
  imap_verbindung_testen: {
    description: "Anmeldung und Ordner des IMAP-Kontos prüfen (Zeile der Kontentabelle)",
    requireRow: true,
    configFields: [],
    run: async ({ row, table }) => {
      try {
        const k = (await table.getRow({ id: row.id })) || row;
        const st = await test(k);
        return { notify: `Verbindung in Ordnung (${st.weg}): ${st.messages} Nachricht(en) in ${k.ordner || "INBOX"}${st.hinweis ? ". " + st.hinweis : ""}` };
      } catch (e) { return { error: "IMAP-Test fehlgeschlagen: " + e.message }; }
    },
  },
  imap_passwort_schuetzen: {
    description: "Validate-Trigger: Passwortfeld vor dem Speichern verschlüsseln; leere Eingabe behält das bisherige Passwort",
    configFields: async ({ table }) => [{ name: "feld", label: "Passwortfeld", type: "String", default: "passwort", attributes: { options: table ? table.getFields().map((f) => f.name) : [] } }],
    run: async ({ row, configuration, old_row }) => {
      const f = configuration.feld || "passwort";
      if (!(f in row)) return;
      // leer oder unverändert (Platzhalter aus der Feldansicht imap_passwort): bisheriges Passwort behalten
      if (row[f] === "" || row[f] == null || (typeof row[f] === "string" && /^\u2022+$/.test(row[f]))) return old_row ? { set_fields: { [f]: old_row[f] } } : undefined;
      return { set_fields: { [f]: encrypt(row[f]) } };
    },
  },
};

// Feldansicht für Passwortfelder: zeigt das gespeicherte Passwort nur als Punkte in seiner tatsächlichen Länge
// (nicht den verschlüsselten Wert); unverändert gespeichert bleibt das bisherige Passwort (Trigger imap_passwort_schuetzen).
const esc = (x) => String(x == null ? "" : x).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fieldviews = {
  imap_passwort: {
    type: "String", isEdit: true, description: "Passwort – zeigt nur die Länge des gespeicherten Passworts, kein automatisches Ausfüllen durch den Browser",
    run: (nm, v, attrs = {}, cls, required, field) => {
      let n = 0; try { n = v ? [...decrypt(v)].length : 0; } catch (_) { n = 0; }
      return `<input type="password" class="form-control ${esc(cls || "")}" data-fieldname="${esc(field ? field.name : nm)}" name="${esc(nm)}" id="input${esc(nm)}" value="${"\u2022".repeat(n)}" autocomplete="new-password" onfocus="this.select()"${attrs.readonly ? " readonly" : ""}${required && !n ? " required" : ""}>`;
    },
  },
};
module.exports = {
  sc_plugin_api_version: 1,
  fieldviews: () => fieldviews,
  plugin_name: "saltcorn-imap",
  configuration_workflow,
  actions: (cfg) => { if (cfg) setCfg(cfg); return actions; },
  onLoad: async (cfg) => { setCfg(cfg); },
};
