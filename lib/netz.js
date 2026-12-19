"use strict";
// Verbindungsziel eines Kontos: Adresszuordnung (Name=IP) und eigene CA aus der Modulkonfiguration.
// So bleibt im Postfach der öffentliche Servername stehen (Zertifikatsprüfung passt),
// verbunden wird aber mit der internen Adresse – ohne Änderung am Container.
const net = require("net");
const dns = require("dns").promises;
let CFG = {};
const setCfg = (c) => { CFG = c || {}; };
const getCfg = () => CFG;

// Zeilenformate: "name=IP", "name: IP", "name IP" oder wie /etc/hosts "IP name [name2 …]"
function zuordnung() {
  const m = new Map(); const fehler = [];
  for (const l of String(CFG.adressen || "").split(/\r?\n/)) {
    const s = l.replace(/#.*/, "").trim(); if (!s) continue;
    const t = s.split(/\s*=\s*|\s+|\s*;\s*|\s*,\s*/).flatMap((x) => (net.isIP(x) ? [x] : x.split(/:(?=\d+\.\d+\.\d+\.\d+$)/))).map((x) => x.replace(/:$/, "")).filter(Boolean);
    const ips = t.filter((x) => net.isIP(x)); const namen = t.filter((x) => !net.isIP(x));
    if (ips.length !== 1 || !namen.length) { fehler.push(s); continue; }
    for (const n of namen) m.set(n.toLowerCase().replace(/\.$/, ""), ips[0]);
  }
  m.fehler = fehler;
  return m;
}
// Zertifikatsprüfung: Schalter „Zertifikat prüfen“ im Postfach; die Modulkonfiguration kann sie für alle Postfächer
// oder für bestimmte Server (Name oder IP, auch *.domain) abschalten, z. B. für einen internen Mailserver mit eigenem Zertifikat.
function ohnePruefung(namen = []) {
  if (CFG.zert_aus === true || CFG.zert_aus === "on") return "alle";
  const liste = String(CFG.zert_aus_server || "").split(/[\s,;]+/).map((x) => x.trim().toLowerCase()).filter(Boolean);
  for (const n of namen.map((x) => String(x || "").trim().toLowerCase()).filter(Boolean))
    for (const e of liste) if (e === "*" || e === n || (e.startsWith("*.") && n.endsWith(e.slice(1)))) return n;
  return "";
}
function pruefen(k, namen = [k && k.host, k && k.tls_name]) { return k.tls_pruefen !== false && !ohnePruefung(namen); }
function ziel(k) {
  const host = String(k.host || "").trim(); const m = zuordnung();
  let name = String(k.tls_name || "").trim(); let ip = host;
  if (!net.isIP(host)) { ip = m.get(host.toLowerCase()) || host; if (!name) name = host; }
  else if (!name) { for (const [n, a] of m) if (a === host) { name = n; break; } }
  const tls = { rejectUnauthorized: pruefen(k, [host, name]), minVersion: "TLSv1.2" };
  if (name && !net.isIP(name)) tls.servername = name;
  if (String(CFG.ca_pem || "").includes("BEGIN CERTIFICATE")) tls.ca = [...require("tls").rootCertificates, CFG.ca_pem];
  return { host, ip, name: name || host, port: Number(k.port) || 993, tls, umgeleitet: ip !== host, quelle: ip !== host ? "Zuordnung" : net.isIP(host) ? "Eingabe" : "System-DNS des Containers", unverstanden: m.fehler };
}
// Namensauflösung: feste Zuordnung > eigener DNS-Server (Modulkonfiguration) > System (Container)
function dnsServer() { return String(CFG.dns_server || "").split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean); }
async function aufloesen(z) {
  if (net.isIP(z.ip)) return { ips: [z.ip], quelle: z.quelle || (z.umgeleitet ? "Zuordnung" : "Eingabe") };
  const srv = dnsServer();
  if (srv.length) {
    const r = new dns.Resolver({ timeout: 3000, tries: 2 }); r.setServers(srv);
    try { const ips = await r.resolve4(z.ip); if (ips.length) return { ips, quelle: `DNS ${srv.join(", ")}` }; }
    catch (e) { const err = new Error(`Name „${z.ip}“ über DNS-Server ${srv.join(", ")} nicht auflösbar (${e.code})`); err.code = "DNS_INTERN"; throw err; }
  }
  return { ips: (await dns.lookup(z.ip, { all: true })).map((a) => a.address), quelle: "System-DNS des Containers" };
}
// Ziel inkl. aufgelöster Adresse; bei eigenem DNS wird mit der IP verbunden, geprüft wird gegen den Namen
async function zielAufgeloest(k) {
  const z = ziel(k);
  if (dnsServer().length && !net.isIP(z.ip)) { const a = await aufloesen(z); z.ip = a.ips[0]; z.umgeleitet = true; z.quelle = a.quelle; z.perDns = true; }
  return z;
}
const privat = (ip) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|fc|fd|fe80|::1$)/i.test(ip);
module.exports = { setCfg, getCfg, pruefen, ohnePruefung, ziel, zuordnung, aufloesen, zielAufgeloest, privat, dnsServer };
