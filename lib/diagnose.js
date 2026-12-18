"use strict";
// Verbindungsdiagnose bei IMAP-Fehlern: DNS -> TCP je Adresse -> TLS -> Begrüßung.
// Liefert eine deutsche Meldung mit der Stufe, an der die Verbindung scheitert.
const dns = require("dns").promises;
const net = require("net");
const tls = require("tls");
const netz = require("./netz"); const { zielAufgeloest, aufloesen } = netz; 
const T = 10000;
const MK = "Modulkonfiguration saltcorn-imap → Interne Adressen";

function tcp(ip, port) {
  return new Promise((res) => {
    const s = net.connect({ host: ip, port, timeout: T });
    const end = (r) => { s.destroy(); res(r); };
    s.once("connect", () => end({ ok: true }));
    s.once("timeout", () => end({ code: "TIMEOUT" }));
    s.once("error", (e) => end({ code: e.code || e.message }));
  });
}
// TLS-Handshake; liefert Prüfergebnis, Zertifikatsnamen und Begrüßung
function tlsPruefen(ip, z, streng) {
  return new Promise((res) => {
    const s = tls.connect({ host: ip, port: z.port, ...z.tls, rejectUnauthorized: !!streng, timeout: T });
    const end = (r) => { s.destroy(); res(r); };
    s.once("secureConnect", () => {
      const c = s.getPeerCertificate() || {};
      const namen = String(c.subjectaltname || "").split(/,\s*/).map((x) => x.replace(/^(DNS|IP Address):/, "")).filter(Boolean);
      if (!namen.length && c.subject && c.subject.CN) namen.push(c.subject.CN);
      const info = { ok: true, authorized: s.authorized, fehler: s.authorizationError, namen, aussteller: c.issuer && (c.issuer.O || c.issuer.CN), bis: c.valid_to };
      const t = setTimeout(() => end({ ...info, gruss: "" }), T);
      s.once("data", (d) => { clearTimeout(t); end({ ...info, gruss: String(d).split("\r\n")[0] }); });
    });
    s.once("timeout", () => end({ code: "TIMEOUT" }));
    s.once("error", (e) => end({ code: e.code || "TLS", msg: e.message }));
  });
}
const passt = (namen, n) => namen.some((x) => x.toLowerCase() === n.toLowerCase() || (x.startsWith("*.") && n.toLowerCase().endsWith(x.slice(1).toLowerCase()) && n.split(".").length === x.split(".").length));

async function diagnose(k) {
  if (!String(k.host || "").trim()) return "IMAP-Server ist leer.";
  let z; try { z = await zielAufgeloest(k); } catch (e) { return `${e.message}.`; }
  const { host, port } = z;
  let ips, quelle;
  try { ({ ips, quelle } = await aufloesen(z)); }
  catch (e) { return `Servername „${z.ip}“ lässt sich vom Saltcorn-Server aus nicht auflösen (${e.code}). Schreibweise prüfen, internen DNS-Server oder Adresse eintragen (${MK}).`; }
  const via = z.umgeleitet ? ` über ${z.ip}` : "";
  const aufl = net.isIP(host) ? "" : ` Der Name wird hier (${quelle}) zu ${ips.join(", ")} aufgelöst.`;
  const r = [];
  for (const ip of ips) {
    const t = await tcp(ip, port);
    if (t.code === "TIMEOUT" || t.code === "ETIMEDOUT") { r.push(`${ip}: keine Antwort auf Port ${port} innerhalb ${T / 1000} s`); continue; }
    if (t.code === "ECONNREFUSED") { r.push(`${ip}: Port ${port} geschlossen (Verbindung abgewiesen)`); continue; }
    if (t.code === "EHOSTUNREACH" || t.code === "ENETUNREACH") { r.push(`${ip}: Netz/Host nicht erreichbar (${t.code})`); continue; }
    if (!t.ok) { r.push(`${ip}: ${t.code}`); continue; }
    if (k.tls === false) return `TCP-Verbindung zu ${host}${via} (${ip}):${port} steht; Fehler liegt danach (ohne TLS: Port 143 mit STARTTLS verwenden oder TLS einschalten).`;
    const s = await tlsPruefen(ip, z, false);
    if (s.ok) {
      if (z.tls.rejectUnauthorized && !s.authorized) return zertText(z, ip, s, k);
      if (!s.gruss) return `TLS zu ${host}${via} (${ip}):${port} steht, aber keine IMAP-Begrüßung innerhalb ${T / 1000} s.`;
      return `Netzwerk und TLS zu ${host}${via} (${ip}):${port} in Ordnung, Server antwortet „${s.gruss.slice(0, 80)}“. Fehler liegt bei Anmeldung oder Ordner.`;
    }
    if (s.code === "TIMEOUT") return `TCP zu ${host}${via} (${ip}):${port} steht, aber keine TLS-Antwort innerhalb ${T / 1000} s. Port ${port} spricht vermutlich kein IMAP über TLS (993 = TLS, 143 = STARTTLS).`;
    if (/wrong version number|WRONG_VERSION/i.test(`${s.code} ${s.msg}`)) return `${host}${via} (${ip}):${port} antwortet nicht mit TLS. Für Port 993 TLS einschalten, für Port 143 (STARTTLS) TLS ausschalten.`;
    return `TLS zu ${host}${via} (${ip}):${port} fehlgeschlagen: ${String(s.msg || s.code).split("\n")[0]}.`;
  }
  const alle = r.join("; ");
  const unv = z.unverstanden && z.unverstanden.length ? ` Hinweis: Zeile(n) unter Interne Adressen nicht verstanden: „${z.unverstanden.join("“, „")}“ (Format Name=IP).` : "";
  const oeff = ips.some((x) => !netz.privat(x));
  if (/keine Antwort/.test(alle) && !net.isIP(host) && oeff && z.perDns) return `${host} ist vom Saltcorn-Server aus nicht erreichbar – ${alle}.${aufl} Der eingetragene DNS-Server liefert also ebenfalls die öffentliche Adresse; Rechner im Netz (z. B. Thunderbird) erhalten die interne Adresse offenbar aus einer anderen Quelle (anderer DNS-Server, hosts-Datei). Abhilfe: unter Interne Adressen ${host}=<interne IP> eintragen (hat Vorrang vor dem DNS-Server) oder den richtigen DNS-Server angeben.${unv}`;
  if (/keine Antwort/.test(alle) && !net.isIP(host) && oeff && z.umgeleitet) return `${host} ist vom Saltcorn-Server aus nicht erreichbar – ${alle}. Unter Interne Adressen ist für ${host} die öffentliche Adresse ${z.ip} eingetragen; dort die interne IP eintragen.${unv}`;
  if (/keine Antwort/.test(alle) && !net.isIP(host) && oeff) return `${host} ist vom Saltcorn-Server aus nicht erreichbar – ${alle}.${aufl} Das ist die öffentliche Adresse; Rechner im internen Netz (z. B. Thunderbird) erhalten vom internen DNS meist eine interne. Der Container nutzt offenbar einen anderen DNS-Server. Abhilfe ohne Containeränderung: unter Modulkonfiguration saltcorn-imap ${host}=<interne IP> unter Interne Adressen oder den internen DNS-Server eintragen.${unv}`;
  if (/keine Antwort/.test(alle)) return `${host}${via} ist vom Saltcorn-Server aus nicht erreichbar – ${alle}.${aufl} Die Verbindung wird unterwegs verworfen: Firewall bzw. ausgehende Regeln des Saltcorn-Servers/Containers, oder der Mailserver steht im selben Netz und der Router leitet die öffentliche Adresse intern nicht zurück (NAT-Loopback). Abhilfe: interne Adresse des Mailservers zuordnen (${MK}, z. B. ${net.isIP(host) ? "imap.example.de" : host}=192.168.x.y).`;
  return `${host}${via} nicht erreichbar – ${alle}.`;
}
// Abhilfe bei nicht vertrauenswürdigem Aussteller (eigene/interne CA); nennt den gespeicherten Schalterwert des Postfachs
const AUS = (k) => `Abhilfe: im Postfach „Zertifikat prüfen“ ausschalten und speichern (gespeichert ist derzeit: ${k.tls_pruefen === true ? "an" : k.tls_pruefen === false ? "aus" : "leer – gilt als an"}), oder in der Modulkonfiguration saltcorn-imap „Zertifikatsprüfung abschalten für Server“ ${k.host ? `mit ${String(k.host).trim()} ` : ""}füllen, oder das CA-Zertifikat dort hinterlegen.`;
function zertText(z, ip, s, k = {}) {
  const n = s.namen.join(", ") || "–";
  const kopf = `Zertifikat von ${z.host}${z.umgeleitet ? ` (über ${ip})` : ""} lautet auf ${n}, Aussteller ${s.aussteller || "?"}, gültig bis ${s.bis || "?"}`;
  if (/SELF_SIGNED|UNABLE_TO_GET_ISSUER|UNABLE_TO_VERIFY|SELF_SIGNED_CERT_IN_CHAIN/.test(s.fehler || "")) return `${kopf}. Aussteller ist nicht vertrauenswürdig (${s.fehler}). ${AUS(k)}`;
  if (/EXPIRED/.test(s.fehler || "")) return `${kopf}. Zertifikat ist abgelaufen.`;
  if (net.isIP(z.name)) return `${kopf}. Als Server ist eine IP eingetragen, das Zertifikat nennt aber einen Namen: Servernamen ${s.namen[0] || ""} eintragen und ${s.namen[0] || "Name"}=${ip} unter ${MK} zuordnen.`;
  if (!passt(s.namen, z.name)) return `${kopf}; geprüft wurde gegen „${z.name}“. Servernamen passend zum Zertifikat eintragen.`;
  return `${kopf}; Prüfung fehlgeschlagen: ${s.fehler}.`;
}
// Bei ausgeschalteter Prüfung: sagen, ob die Prüfung möglich wäre und welche Einstellung dafür nötig ist
async function zertifikat(k) {
  const z = await zielAufgeloest(k); const ip = net.isIP(z.ip) ? z.ip : (await aufloesen(z)).ips[0];
  const s = await tlsPruefen(ip, z, false); if (!s.ok) return "";
  const kopf = `Zertifikatsprüfung ist ausgeschaltet. Zertifikat lautet auf ${s.namen.join(", ") || "–"} (Aussteller ${s.aussteller || "?"}, gültig bis ${s.bis || "?"})`;
  const name = net.isIP(z.name) ? s.namen.find((x) => !x.startsWith("*.") && !net.isIP(x)) : z.name;
  if (!name) return kopf + ".";
  if (s.authorized && passt(s.namen, name) && !net.isIP(z.name)) return `${kopf}; es ist gültig – „Zertifikat prüfen“ kann eingeschaltet werden.`;
  // Prüfung mit dem Zertifikatsnamen simulieren
  const s2 = await tlsPruefen(ip, { ...z, tls: { ...z.tls, servername: name } }, true);
  const tipp = net.isIP(z.host) ? `IMAP-Server „${name}“ eintragen, unter ${MK} die Zeile ${name}=${ip} ergänzen und „Zertifikat prüfen“ einschalten` : `„Zertifikat prüfen“ einschalten`;
  if (s2.ok && passt(s.namen, name)) return `${kopf}. Mit dem Namen ${name} ist es gültig: ${tipp}.`;
  if (s2.ok) return `${kopf}.`;
  if (/SELF_SIGNED|UNABLE_TO/.test(s2.code || "")) return `${kopf}. Aussteller ist nicht vertrauenswürdig: für eine Prüfung CA-Zertifikat in der Modulkonfiguration saltcorn-imap hinterlegen, dann ${tipp}.`;
  return `${kopf}.`;
}
// Erste Zeile der IMAP-Begrüßung (z. B. zur Erkennung von Microsoft Exchange); leer bei Fehler
async function gruss(k) {
  try {
    const z = await zielAufgeloest(k);
    if (k.tls !== false) return (await tlsPruefen(z.ip, z, false)).gruss || "";
    return await new Promise((res) => {
      const s = net.connect({ host: z.ip, port: z.port, timeout: T });
      const end = (r) => { s.destroy(); res(r); };
      s.once("data", (d) => end(String(d).split("\r\n")[0])); s.once("timeout", () => end("")); s.once("error", () => end(""));
    });
  } catch (_) { return ""; }
}
module.exports = { diagnose, zertifikat, gruss };
