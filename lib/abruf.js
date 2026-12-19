"use strict";
// IMAP-Abruf: liest Nachrichten ab der letzten UID, legt je Anhang eine Zeile in der Zieltabelle an.
// Das Postfach wird nur gelesen; optional werden verarbeitete Nachrichten in einen Zielordner verschoben.
const { ImapFlow } = require("imapflow");
const { simpleParser } = require("mailparser");
const crypto = require("crypto");
const db = require("@saltcorn/data/db");
const File = require("@saltcorn/data/models/file");
const { decrypt } = require("./geheim");
const { diagnose, zertifikat } = require("./diagnose");
const { zielAufgeloest, pruefen, getCfg } = require("./netz");
const { signaturbild } = require("./bilder");

const SKIP = /\.(p7s|p7m|asc|sig|vcf|ics)$/i;
const sha256 = (b) => crypto.createHash("sha256").update(b).digest("hex");

// Ziel (Adresszuordnung, Zertifikatsname, eigene CA) aus lib/netz; optionales Kontofeld tls_name.
async function client(k, methode) {
  const z = await zielAufgeloest(k);
  const auth = { user: String(k.benutzer || "").trim(), pass: decrypt(k.passwort) };
  if (methode) auth.loginMethod = methode;
  const c = new ImapFlow({ host: z.ip, port: z.port, secure: k.tls !== false, servername: z.tls.servername, tls: z.tls,
    auth, logger: false, connectionTimeout: 30000, greetingTimeout: 15000, socketTimeout: 120000 });
  c.ziel = z; return c;
}
// Anmeldeverfahren: zuerst automatisch (AUTHENTICATE PLAIN, falls angeboten), dann IMAP-LOGIN, dann AUTHENTICATE LOGIN.
// Manche Server (z. B. Exchange, einige Hoster) lehnen PLAIN ab, nehmen aber LOGIN an.
const VERFAHREN = [[null, "AUTHENTICATE PLAIN"], ["LOGIN", "LOGIN"], ["AUTH=LOGIN", "AUTHENTICATE LOGIN"]];
const NAME = Object.fromEntries(VERFAHREN.map(([m, n]) => [m || "", n]));
// Hinweise zum gespeicherten Passwort, ohne es preiszugeben
function pwHinweis(k) {
  let p;
  try { p = decrypt(k.passwort); } catch (e) { return "gespeichertes Passwort nicht entschlüsselbar – neu eingeben"; }
  if (!p) return "kein Passwort gespeichert";
  const h = [`gespeichertes Passwort: ${[...p].length} Zeichen`];
  if (/^\s|\s$/.test(p)) h.push("mit Leerzeichen am Rand");
  if (/^enc:v1:/.test(p)) h.push("doppelt verschlüsselt – neu eingeben");
  return h.join(", ");
}
// Verbindungsfehler (vor der Anmeldung) um eine Diagnose ergänzen
const NETZ = /CONNECT_TIMEOUT|GREETING_TIMEOUT|UPGRADE_TIMEOUT|ETIMEDOUT|ECONNREFUSED|ENOTFOUND|EAI_AGAIN|EHOSTUNREACH|ENETUNREACH|ECONNRESET|CERT|SELF_SIGNED|ALTNAME|UNABLE_TO|EPROTO|ERR_SSL/;
function netzFehler(e, k) {
  return (async () => {
    const code = `${e.code || ""} ${(e._err && e._err.code) || ""} ${e.message}`;
    if (NETZ.test(code)) { let d = ""; try { d = await diagnose(k); } catch (_) {} const kurz = /wrong version number/i.test(e.message) ? "TLS-Handshake fehlgeschlagen" : String(e.message).split("\n")[0].trim(); return new Error(d ? `${d} (technisch: ${kurz})` : kurz); }
    return null;
  })();
}
const istAuth = (e) => e.authenticationFailed || /AUTHENTICATIONFAILED|Authentication failed|AUTHENTICATE failed|LOGIN failed|Invalid credentials|Login is disabled/i.test(`${e.message} ${e.responseText || ""}`);
// Verbindet; bei abgelehnter Anmeldung wird höchstens ein weiteres, vom Server unterstütztes Verfahren versucht
// (zu viele Fehlversuche können das Konto sperren). Liefert den angemeldeten Client.
async function verbinden(c, k) {
  const versuche = []; let caps = null;
  const fest = k.anmeldung ? VERFAHREN.filter(([m]) => (m || "") === k.anmeldung) : [];
  const liste = fest.length ? fest : VERFAHREN;
  for (let i = 0; i < liste.length; i++) {
    const [m, name] = liste[i];
    if (caps && !fest.length) {
      if (m === "AUTH=LOGIN" && !caps.includes("AUTH=LOGIN")) continue;
      if (m === "LOGIN" && caps.includes("LOGINDISABLED")) continue;
      if (versuche.length >= 2) break;
    }
    if (i > 0 || m) c = await client(k, m);
    try { await c.connect(); c.verfahren = !m && /\\|\//.test(String(k.benutzer || "")) ? "LOGIN" : name; return c; }
    catch (e) {
      const n = await netzFehler(e, k); if (n) throw n;
      if (!istAuth(e)) throw e;
      if (c.capabilities && c.capabilities.size) caps = [...c.capabilities.keys()];
      versuche.push(`${name}: ${String(e.response || e.responseText || e.message).replace(/\s+/g, " ").trim().replace(/^\S+ (NO|BAD) /, "").replace(/\.$/, "")}`);
      try { c.close(); } catch (_) {}
      if (/Login is disabled/i.test(e.message)) break;
    }
  }
  const user = String(k.benutzer || "").trim();
  const antwort = versuche.length ? versuche[versuche.length - 1].replace(/^[^:]+: /, "") : "abgelehnt";
  throw new Error(`Anmeldung abgelehnt für „${user}“ (Server: ${antwort}). Benutzer, Passwort und IMAP-Freigabe des Kontos prüfen; ${pwHinweis(k)}.`);
}
async function test(k) {
  let c;
  try { c = await client(k); } catch (e) { throw new Error(`${e.message}. DNS-Server in der Modulkonfiguration saltcorn-imap prüfen.`); }
  c = await verbinden(c, k);
  let st;
  try { st = await c.status(k.ordner || "INBOX", { messages: true, uidValidity: true, uidNext: true }); } finally { await c.logout().catch(() => {}); }
  const z = c.ziel; st.weg = (z.ip !== z.host ? `${z.host} → ${z.ip} (${z.quelle})` : z.host) + `, Anmeldung ${c.verfahren}`;
  if (z.unverstanden && z.unverstanden.length) st.hinweis = `Zeile(n) unter Interne Adressen nicht verstanden: „${z.unverstanden.join("“, „")}“ (Format Name=IP).`;
  if (k.tls !== false && !pruefen(k)) { try { st.hinweis = [st.hinweis, await zertifikat(k)].filter(Boolean).join(" "); } catch (_) {} }
  return st;
}
function adressen(mail) {
  const out = [];
  const add = (a) => { for (const v of (a && a.value) || []) if (v.address) out.push(v.address.toLowerCase()); };
  add(mail.to); add(mail.cc);
  for (const h of ["delivered-to", "x-original-to", "envelope-to"]) { const v = mail.headers.get(h); if (v) [].concat(v).forEach((x) => out.push(String(x.text || x.value || x).replace(/[<>]/g, "").trim().toLowerCase())); }
  return [...new Set(out)];
}
// Zuordnung "zielfeld=quelle" je Zeile; quelle: Metadatum, konto.<feld> oder text:<Konstante>
function parseZuordnung(txt) {
  return String(txt || "").split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith("#")).map((l) => { const i = l.indexOf("="); return [l.slice(0, i).trim(), l.slice(i + 1).trim()]; }).filter(([a, b]) => a && b);
}
function wert(q, meta, konto) {
  if (q.startsWith("text:")) return q.slice(5);
  if (q.startsWith("konto.")) { const v = konto[q.slice(6)]; return v && typeof v === "object" && "id" in v ? v.id : v; }
  return meta[q];
}
// Tagesdatum als „JJJJ-MM-TT“ – Saltcorn liefert Felder mit „nur Tag“ als eigenes Objekt (toJSON), sonst Date oder Text
function tagAus(v) {
  if (v == null || v === "") return "";
  if (typeof v === "string") { const m = v.match(/^(\d{4}-\d{2}-\d{2})/); return m ? m[1] : ""; }
  if (typeof v === "object" && !(v instanceof Date) && typeof v.toJSON === "function") { const t = tagAus(v.toJSON()); if (t) return t; } // z. B. PlainDate
  const d = new Date(v); return isNaN(d) || d.getFullYear() < 1990 ? "" : ymd(d);
}
const ymd = (d) => new Intl.DateTimeFormat("sv-SE", { timeZone: "Europe/Berlin" }).format(d ? new Date(d) : new Date());

async function abrufKonto({ konto, kontenTabelle, ziel, cfg }) {
  const lock = await db.query("SELECT pg_try_advisory_lock(4711300, $1) AS ok", [konto.id]);
  if (!lock.rows[0].ok) return { uebersprungen: "Abruf läuft bereits" };
  let c; let n = 0, bilder = 0; const fehler = [];
  const zuordnung = parseZuordnung(cfg.zuordnung);
  const setKonto = (v) => kontenTabelle.updateRow(v, konto.id, undefined, true);
  try {
    c = await client(konto);
    c = await verbinden(c, konto);
    const box = konto.ordner || "INBOX";
    const mb = await c.mailboxOpen(box);
    const uv = String(mb.uidValidity);
    const from = konto.uidvalidity === uv && konto.letzte_uid ? Number(konto.letzte_uid) + 1 : 1;
    const search = { uid: `${from}:*` };
    // „Abruf ab“ gilt bei jedem Abruf: nur Nachrichten, die ab diesem Tag eingegangen sind (Eingangsdatum des Servers)
    const abTag = tagAus(konto.abruf_ab);
    // Server vergleicht SINCE nach seiner eigenen Zeitzone: einen Tag früher anfragen, danach genau nach deutscher Zeit filtern
    if (abTag) { const [y, m, d] = abTag.split("-").map(Number); search.since = new Date(Date.UTC(y, m - 1, d - 1, 12)); }
    const uids = ((await c.search(search, { uid: true })) || []).filter((u) => u >= from).sort((a, b) => a - b).slice(0, Number(cfg.limit) || 50);
    for (const uid of uids) {
      const msg = await c.fetchOne(String(uid), { source: true, internalDate: true }, { uid: true });
      if (!msg) continue;
      if (abTag && msg.internalDate && ymd(msg.internalDate) < abTag) { await setKonto({ uidvalidity: uv, letzte_uid: uid }); continue; } // vor „Abruf ab“ eingegangen
      try {
        const mail = await simpleParser(msg.source, { skipHtmlToText: true, skipTextToHtml: true, skipImageLinks: true });
        const html = typeof mail.html === "string" ? mail.html : "";
        let teile = (mail.attachments || []).filter((a) => !SKIP.test(a.filename || "") && !/pkcs7-signature/.test(a.contentType || ""))
          .filter((a) => { const g = signaturbild(a, html, getCfg()); if (g) { bilder++; console.log(`[saltcorn-imap] ${konto.id}/${uid}: Bild ${a.filename || a.cid || "ohne Namen"} übersprungen (Logo/Signatur: ${g})`); } return !g; })
          .map((a, i) => ({ name: a.filename || `anhang-${i + 1}`, mime: a.contentType || "application/octet-stream", buf: a.content }));
        if (!teile.length) teile = [{ name: `${String(mail.subject || "nachricht").replace(/[^\w\-. äöüÄÖÜß]/g, "_").slice(0, 60)}.eml`, mime: "message/rfc822", buf: msg.source }];
        const schluessel = `imap:${konto.id}:${uv}:${uid}`;
        const empfangen = msg.internalDate || mail.date || new Date();
        const d = ymd(empfangen);
        const ordner = (cfg.datei_ordner || "/imap").replace("{jahr}", d.slice(0, 4)).replace("{monat}", d.slice(5, 7));
        await ensureFolder(ordner);
        let nr = 0;
        for (const t of teile) {
          nr++;
          if (cfg.schluessel_feld) {
            const ex = await ziel.getRow({ [cfg.schluessel_feld]: schluessel, ...(cfg.teil_feld ? { [cfg.teil_feld]: nr } : {}) });
            if (ex) continue; // bereits uebernommen (Wiederanlauf)
          }
          const f = await File.from_contents(t.name, t.mime, t.buf, undefined, Number(cfg.datei_rolle) || 1, ordner);
          const meta = { mail_schluessel: schluessel, teil_nr: nr, teile: teile.length, absender: mail.from && mail.from.value[0] ? mail.from.value[0].address : null, betreff: (mail.subject || "").slice(0, 250),
            empfangen_am: empfangen, message_id: mail.messageId || null, adressen: adressen(mail).join(", "), dateiname: t.name, mime: t.mime, groesse: t.buf.length, sha256: sha256(t.buf), konto_id: konto.id };
          const row = { [cfg.datei_feld]: f.path_to_serve };
          if (cfg.konto_feld) row[cfg.konto_feld] = konto.id;
          if (cfg.schluessel_feld) row[cfg.schluessel_feld] = schluessel;
          if (cfg.teil_feld) row[cfg.teil_feld] = nr;
          for (const [zf, q] of zuordnung) { const v = wert(q, meta, konto); if (v !== undefined) row[zf] = v; }
          const res = await ziel.insertRow(row);
          if (res && res.error) throw new Error(res.error);
        }
        n++;
        if (konto.ziel_ordner) { try { await c.messageMove(String(uid), konto.ziel_ordner, { uid: true }); } catch (e) { fehler.push(`Verschieben UID ${uid}: ${e.message}`); } }
        await setKonto({ uidvalidity: uv, letzte_uid: uid });
      } catch (e) { fehler.push(`UID ${uid}: ${e.message}`); break; } // Abrufmarke bleibt stehen -> Wiederanlauf
    }
    await setKonto({ uidvalidity: uv, letzter_abruf: new Date(), letzter_fehler: fehler.join("; ").slice(0, 1000) || null });
    return { neu: n, bilder, fehler };
  } catch (e) {
    await setKonto({ letzter_abruf: new Date(), letzter_fehler: String(e.message).slice(0, 1000) });
    return { neu: n, bilder, fehler: [e.message] };
  } finally { if (c) await c.logout().catch(() => {}); await db.query("SELECT pg_advisory_unlock(4711300, $1)", [konto.id]); }
}
async function ensureFolder(folder) {
  const parts = folder.split("/").filter(Boolean); let cur = "";
  for (const p of parts) {
    const next = cur ? `${cur}/${p}` : p;
    // Existenz direkt im Dateispeicher pruefen (File.findOne protokolliert fehlende Ordner als Fehler)
    const dbm = require("@saltcorn/data/db");
    const basis = require("path").join(dbm.connectObj.file_store, dbm.getTenantSchema());
    const ex = require("fs").existsSync(require("path").join(basis, next));
    if (!ex) { try { await File.new_folder(p, cur || "/"); } catch (_) {} }
    cur = next;
  }
}
module.exports = { tagAus, abrufKonto, test, parseZuordnung };
