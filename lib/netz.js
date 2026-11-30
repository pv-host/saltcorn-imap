"use strict";
// Verbindungsziel eines Kontos: Adresszuordnung (Name=IP) und eigene CA aus der Modulkonfiguration.
// So bleibt im Postfach der öffentliche Servername stehen (Zertifikatsprüfung passt),
// verbunden wird aber mit der internen Adresse – ohne Änderung am Container.
const net = require("net");
let CFG = {};
const setCfg = (c) => { CFG = c || {}; };

function zuordnung() {
  const m = new Map();
  for (const l of String(CFG.adressen || "").split(/\r?\n/)) {
    const s = l.replace(/#.*/, "").trim(); if (!s) continue;
    const [a, b] = s.split(/\s*[=\s]\s*/);
    if (a && b) m.set(a.toLowerCase(), b);
  }
  return m;
}
function ziel(k) {
  const host = String(k.host || "").trim(); const m = zuordnung();
  let name = String(k.tls_name || "").trim(); let ip = host;
  if (!net.isIP(host)) { ip = m.get(host.toLowerCase()) || host; if (!name) name = host; }
  else if (!name) { for (const [n, a] of m) if (a === host) { name = n; break; } }
  const tls = { rejectUnauthorized: k.tls_pruefen !== false, minVersion: "TLSv1.2" };
  if (name && !net.isIP(name)) tls.servername = name;
  if (String(CFG.ca_pem || "").includes("BEGIN CERTIFICATE")) tls.ca = [...require("tls").rootCertificates, CFG.ca_pem];
  return { host, ip, name: name || host, port: Number(k.port) || 993, tls, umgeleitet: ip !== host };
}
module.exports = { setCfg, ziel, zuordnung };
