# saltcorn-imap 2.0.0

Generisches Saltcorn-Plugin: ruft IMAP-Postfächer ab, die als Datensätze einer beliebigen Saltcorn-Tabelle gepflegt werden, und legt jeden Anhang (bzw. den Nachrichtentext, wenn kein Anhang vorhanden ist) als Datensatz mit Dateifeld in einer Zieltabelle an. Reine npm-Pakete (imapflow, mailparser).

## Kontentabelle

Erwartete Felder: `host`, `port`, `tls`, `tls_pruefen`, `benutzer`, `passwort`, `ordner`, `ziel_ordner`, `abruf_ab`, `aktiv`, `uidvalidity`, `letzte_uid`, `letzter_abruf`, `letzter_fehler`. Weitere Felder (z. B. Firma) sind frei und über `konto.<feld>` zuordenbar. saltcorn-invoicedesk legt diese Tabelle als `postfach` an.

## Aktionen

| Aktion | Einsatz |
|---|---|
| `imap_abrufen` | alle aktiven Konten (zeitgesteuerter Trigger, z. B. Often) |
| `imap_konto_abrufen` | ein Konto (Schaltfläche in der Kontenliste) |
| `imap_verbindung_testen` | Anmeldung und Ordner prüfen |
| `imap_passwort_schuetzen` | Validate-Trigger der Kontentabelle: Passwort verschlüsselt speichern, leere Eingabe behält das bisherige |

Konfiguration je Aktion: Konten- und Zieltabelle, Dateifeld, Schlüsselfeld Konto, Nachrichtenschlüssel (verhindert Doppelübernahmen), Teilnummer, weitere Zuordnungen (`zielfeld=quelle`; Quellen: `absender`, `betreff`, `empfangen_am`, `message_id`, `adressen`, `dateiname`, `mime`, `groesse`, `sha256`, `teile`, `konto.<feld>`, `text:<Konstante>`), Ordner im Dateispeicher (`/eingang/{jahr}/{monat}`), Leserolle der Dateien, Limit je Lauf.

## Verhalten

- Fortschritt je Konto über `uidvalidity`/`letzte_uid`; parallele Läufe je Konto sind per Datenbanksperre ausgeschlossen.
- Nach Übernahme optional Verschieben in `ziel_ordner` (z. B. `Verarbeitet`), sonst bleibt die Nachricht im Postfach.
- Passwörter AES-256-GCM-verschlüsselt (Schlüssel `SALTCORN_PLUGIN_SECRET_KEY`, ersatzweise Sitzungsgeheimnis).

Lizenz: MIT
