# saltcorn-imap 2.0.11

Generisches Saltcorn-Plugin: ruft IMAP-Postfächer ab, die als Datensätze einer beliebigen Saltcorn-Tabelle gepflegt werden, und legt jeden Anhang (bzw. den Nachrichtentext, wenn kein Anhang vorhanden ist) als Datensatz mit Dateifeld in einer Zieltabelle an. Reine npm-Pakete (imapflow, mailparser).

## Kontentabelle

Erwartete Felder: `host`, `port`, `tls`, `tls_pruefen`, `benutzer`, `passwort`, `ordner`, `ziel_ordner`, `abruf_ab`, `aktiv`, `uidvalidity`, `letzte_uid`, `letzter_abruf`, `letzter_fehler`. Optional `tls_name`: Zertifikatsname, wenn als `host` eine interne IP eingetragen ist (TLS-Prüfung bleibt eingeschaltet). Weitere Felder (z. B. Firma) sind frei und über `konto.<feld>` zuordenbar. saltcorn-invoicedesk legt diese Tabelle als `postfach` an.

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

## Verbindungsdiagnose

Scheitert der Verbindungsaufbau (Test oder Abruf), prüft das Plugin Schritt für Schritt Namensauflösung, TCP je Adresse, TLS/Zertifikat und IMAP-Begrüßung und ergänzt die Meldung entsprechend, z. B. „keine Antwort auf Port 993 innerhalb 10 s“ (Firewall, Podman-Netz, NAT-Loopback), „Port geschlossen“, „antwortet nicht mit TLS“, „Zertifikat abgelehnt“ oder „Anmeldung abgelehnt“. Verbindungsaufbau-Zeitlimit 30 s.

Anmeldung: Lehnt der Server die automatisch gewählte Anmeldung (AUTHENTICATE PLAIN) ab, versucht das Plugin ein weiteres vom Server unterstütztes Verfahren (IMAP-LOGIN, sonst AUTHENTICATE LOGIN), höchstens zwei Versuche je Verbindung, um Kontosperren zu vermeiden. Der erfolgreiche Weg steht in der Testmeldung („Anmeldung LOGIN“). Ab 2.0.8 ist die Fehlermeldung einzeilig: „Anmeldung abgelehnt für „Benutzer“ (Server: letzte Antwort) … gespeichertes Passwort: N Zeichen“. Optionales Kontofeld `anmeldung` (`LOGIN`, `AUTH=PLAIN` oder `AUTH=LOGIN`) legt das Verfahren fest.

Feldansicht `imap_passwort` (ab 2.0.8, Typ String): Passwortfeld, das statt des verschlüsselten Werts nur Punkte in der tatsächlichen Länge des gespeicherten Passworts zeigt und vom Browser nicht automatisch ausgefüllt wird (`autocomplete="new-password"`). Bleibt der Inhalt unverändert (nur Punkte) oder leer, behält der Trigger `imap_passwort_schuetzen` das bisherige Passwort; eine neue Eingabe wird verschlüsselt gespeichert. Für eigene Bearbeitungsansichten in der Feldauswahl „imap_passwort“ wählen.

## Modulkonfiguration (optional)

| Feld | Bedeutung |
|---|---|
| Interne Adressen | je Zeile `Name=IP`, z. B. `imap.example.de=192.168.1.10` (auch `Name IP`, `Name: IP` oder hosts-Format `IP Name …`). Hat Vorrang vor dem DNS-Server. Verbunden wird mit der IP, das Zertifikat wird gegen den Namen geprüft. Gilt auch, wenn im Konto die IP steht. |
| Interner DNS-Server | IP(s) des internen DNS, kommagetrennt (auch `ip:port`). Servernamen werden darüber statt über das DNS des Containers aufgelöst; verbunden wird mit der gelieferten IP, geprüft gegen den Namen. Die Zuordnung hat Vorrang. |
| Zertifikatsprüfung abschalten für Server | ab 2.0.9: Servernamen oder IPs (kommagetrennt, auch `*.domain.de`), deren Zertifikat nicht geprüft wird, z. B. ein interner Mailserver mit eigenem Zertifikat; gilt zusätzlich zum Schalter „Zertifikat prüfen“ (`tls_pruefen`) im Postfach, die Verbindung bleibt verschlüsselt |
| Zertifikatsprüfung für alle Postfächer abschalten | ab 2.0.9: schaltet die Prüfung für alle Postfächer ab (nur für rein interne Mailserver) |
| Zusätzliche CA-Zertifikate (PEM) | für eigene/interne Zertifizierungsstellen oder selbst signierte Serverzertifikate |

Hintergrund: Der Container nutzt sein eigenes DNS und erhält oft die öffentliche Adresse, während Rechner im Netz vom internen DNS die interne bekommen. Damit lässt sich ein Mailserver im selben Netz (kein NAT-Loopback) mit eingeschalteter Zertifikatsprüfung nutzen, ohne den Container zu ändern. Bei ausgeschalteter Prüfung meldet der Verbindungstest, auf welche Namen das Zertifikat lautet und was für eine geprüfte Verbindung fehlt.

## Änderungen

- 2.0.5: „Jetzt abrufen“ zeigt die Meldung mit der Anzahl der Nachrichten vier Sekunden lang an und lädt erst danach die Seite neu. Vorher ging die Meldung durch das sofortige Neuladen verloren.
- 2.0.4: Diagnose nennt die tatsächliche Quelle der Adresse (DNS-Server statt „Zuordnung“) und erkennt, wenn auch der eingetragene DNS-Server die öffentliche Adresse liefert; Zuordnung akzeptiert weitere Schreibweisen inkl. hosts-Format, nicht verstandene Zeilen werden im Test gemeldet.

- 2.0.11: Logos und Signaturbilder werden nicht als Eingang angelegt (`lib/bilder.js`: Bildmaße aus dem Dateikopf für PNG/JPEG/GIF/BMP/WebP, Einbettung per `cid:`, typische Dateinamen). Grenzwerte in der Modulkonfiguration, Seite „Anhänge“: `bild_min_px` (Standard 1000), `bild_min_kb` (Standard 20), `bilder_behalten`. Ergebnis von „Jetzt abrufen“ nennt die Zahl übersprungener Bilder.

- 2.0.10: „Abruf ab“ (`abruf_ab`) gilt bei jedem Abruf: nur Nachrichten, deren Eingangsdatum (Server) ab diesem Tag nach deutscher Zeit liegt; Tagesdaten von Saltcorn (PlainDate) werden korrekt gelesen (bisher wurden auch ältere Nachrichten abgerufen).

- 2.0.9: Zertifikatsprüfung in der Modulkonfiguration je Server oder für alle Postfächer abschaltbar; Meldung bei abgelehntem Zertifikat nennt den gespeicherten Wert von „Zertifikat prüfen“ (leer gilt als an) und die Abhilfe.

- 2.0.8: einzeilige Anmeldefehlermeldung, Feldansicht `imap_passwort`.

- 2.0.3: Interner DNS-Server in der Modulkonfiguration; Verbindungstest zeigt den Weg (Name → IP, Quelle); Diagnose erkennt Auflösung zur öffentlichen Adresse.

- 2.0.2: Modulkonfiguration mit Adresszuordnung Name=IP und eigener CA; Zertifikatsprüfung auch bei interner Adresse; Zertifikatshinweis im Verbindungstest; Diagnose-Meldungen auf Deutsch mit technischem Detail.

- 2.0.1: Verbindungsdiagnose, Zeitlimit 30 s statt 90 s, optionales Feld `tls_name`, Server und Benutzer werden um Leerzeichen bereinigt.

Lizenz: MIT
