"use strict";
// AES-256-GCM fuer gespeicherte Zugangsdaten (Plugin-Konfiguration, Passwortfelder in Tabellen).
// Schluessel: SALTCORN_PLUGIN_SECRET_KEY, ersatzweise Saltcorn-Sitzungsgeheimnis.
// Quelle: _gemeinsam/geheim.js (in mehrere Plugins kopiert)
const crypto = require("crypto");
function key() {
  const src = process.env.SALTCORN_PLUGIN_SECRET_KEY || process.env.SALTCORN_SESSION_SECRET ||
    (() => { try { return require("@saltcorn/data/db").connectObj.session_secret; } catch (_) { return null; } })();
  if (!src) throw new Error("Kein Schlüssel für Geheimnisse (SALTCORN_PLUGIN_SECRET_KEY oder Sitzungsgeheimnis)");
  return crypto.createHash("sha256").update("ivd-secret-v1:" + src).digest();
}
const PREFIX = "enc:v1:";
const istVerschluesselt = (s) => typeof s === "string" && s.startsWith(PREFIX);
function encrypt(plain) {
  if (plain == null || plain === "") return null;
  if (istVerschluesselt(plain)) return plain;
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", key(), iv);
  const enc = Buffer.concat([c.update(String(plain), "utf8"), c.final()]);
  return PREFIX + Buffer.concat([iv, c.getAuthTag(), enc]).toString("base64");
}
function decrypt(blob) {
  if (!blob) return "";
  if (!istVerschluesselt(blob)) return String(blob); // unverschluesselt hinterlegt
  const raw = Buffer.from(String(blob).slice(PREFIX.length), "base64");
  const d = crypto.createDecipheriv("aes-256-gcm", key(), raw.subarray(0, 12));
  d.setAuthTag(raw.subarray(12, 28));
  return Buffer.concat([d.update(raw.subarray(28)), d.final()]).toString("utf8");
}
const sha256 = (buf) => crypto.createHash("sha256").update(buf).digest("hex");
module.exports = { encrypt, decrypt, istVerschluesselt, sha256 };
