"use strict";
// Erkennung von Logos und Signaturbildern in E-Mails – diese werden nicht als eigener Eingang angelegt.
// Rechnungen als Bild (Scan, Foto) sind deutlich größer und bleiben erhalten.

// Bildmaße aus dem Dateikopf (PNG, GIF, JPEG, BMP, WebP) – ohne zusätzliche Bibliothek
function masse(buf) {
  try {
    if (!buf || buf.length < 26) return null;
    if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) return [buf.readUInt32BE(16), buf.readUInt32BE(20)];
    if (buf.slice(0, 3).toString("latin1") === "GIF") return [buf.readUInt16LE(6), buf.readUInt16LE(8)];
    if (buf[0] === 0x42 && buf[1] === 0x4d) return [Math.abs(buf.readInt32LE(18)), Math.abs(buf.readInt32LE(22))];
    if (buf.slice(0, 4).toString("latin1") === "RIFF" && buf.slice(8, 12).toString("latin1") === "WEBP") {
      const t = buf.slice(12, 16).toString("latin1");
      if (t === "VP8X") return [1 + buf.readUIntLE(24, 3), 1 + buf.readUIntLE(27, 3)];
      if (t === "VP8L") { const b = buf.readUInt32LE(21); return [1 + (b & 0x3fff), 1 + ((b >> 14) & 0x3fff)]; }
      if (t === "VP8 ") return [buf.readUInt16LE(26) & 0x3fff, buf.readUInt16LE(28) & 0x3fff];
    }
    if (buf[0] === 0xff && buf[1] === 0xd8) {
      let i = 2;
      while (i + 9 < buf.length) {
        if (buf[i] !== 0xff) { i++; continue; }
        const m = buf[i + 1];
        if (m === 0xff) { i++; continue; }
        if (m === 0xd8 || m === 0x01 || (m >= 0xd0 && m <= 0xd7)) { i += 2; continue; }
        if (m >= 0xc0 && m <= 0xcf && m !== 0xc4 && m !== 0xc8 && m !== 0xcc) return [buf.readUInt16BE(i + 7), buf.readUInt16BE(i + 5)];
        i += 2 + buf.readUInt16BE(i + 2);
      }
    }
  } catch (_) { /* unbekanntes Format */ }
  return null;
}

// typische Namen eingebetteter Bilder (Outlook image001.png, Logos, Signaturen, Banner, Social-Media-Symbole)
const NAME = /^(image\d{3}|img\d{3}|logo|signatur|signature|sig[-_]|banner|footer|outlook-|~wrl|facebook|linkedin|xing|twitter|instagram|youtube|icon)/i;

// Ergebnis: Grund (Text) für ein Signaturbild, sonst null
function signaturbild(a, html, cfg = {}) {
  if (cfg.bilder_behalten) return null;
  const mime = String(a.contentType || "").toLowerCase();
  if (!mime.startsWith("image/")) return null;
  const buf = a.content || Buffer.alloc(0);
  const kb = (a.size || buf.length) / 1024;
  const grenze = Number(cfg.bild_min_px) || 1000;          // längere Seite eines Rechnungsbildes mindestens
  const grenzeKurz = Math.round(grenze * 0.4);              // kürzere Seite mindestens (Banner sind flach)
  const minKb = cfg.bild_min_kb == null || cfg.bild_min_kb === "" ? 20 : Number(cfg.bild_min_kb);
  const name = String(a.filename || "");
  const m = masse(buf);
  const lang = m ? Math.max(m[0], m[1]) : null, kurz = m ? Math.min(m[0], m[1]) : null;
  const eingebettet = !!(a.cid && String(html || "").includes("cid:" + a.cid)) || a.related === true;
  if (mime === "image/gif" && (!m || lang < grenze * 1.5)) return "GIF-Grafik";
  if (kb < minKb) return `kleiner als ${minKb} KB`;
  if (m && lang < grenze) return `${m[0]}×${m[1]} Pixel`;
  if (m && kurz < grenzeKurz) return `Banner ${m[0]}×${m[1]} Pixel`;
  if ((eingebettet || NAME.test(name)) && (!m || lang < grenze * 1.5)) return eingebettet ? "im Nachrichtentext eingebettet" : `Dateiname ${name}`;
  return null;
}
module.exports = { masse, signaturbild };
