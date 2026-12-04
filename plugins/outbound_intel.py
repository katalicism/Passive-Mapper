"""
Destinos de internet: a dónde se conecta cada dispositivo y qué es el destino

Cada vez que un dispositivo de tu LAN contacta por primera vez con una IP pública,
dice QUIÉN es el destino y DÓNDE está, sin enviar ningún paquete:

  - Dominio:       aprendido de las respuestas DNS que pasan por el cable y del
                   SNI de los TLS ClientHello (TCP). Con DoH/DoT/ECH puede faltar.
  - País y owner:  consulta OFFLINE en una base ASN -> país -> organización
                   (iptoasn.com, fichero ip2asn-v4.tsv.gz, dominio público).
  - Servicio:      por puerto (HTTPS, QUIC/HTTP3, NTP, MQTT, APNs, FCM...).

Opciones (--plugin-opt clave=valor):
  asn_db=ip2asn-v4.tsv.gz    base ASN local (sin ella solo hay dominio y puerto)
  alert_countries=CN,RU,KP   alerta si un dispositivo habla con esos países

Notas:
  - La geolocalización por ASN es a nivel de país/organización, no de ciudad, y una
    IP de CDN (Cloudflare, Akamai...) figura en el país de quien la anuncia.
  - Un destino se anuncia una vez por dispositivo y se acumulan paquetes y bytes
    para el resumen final.
"""
import bisect
import gzip
import ipaddress
import socket
import struct
import time
from collections import defaultdict
from functools import lru_cache

PORT_NAMES = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 123: "NTP", 143: "IMAP", 443: "HTTPS", 465: "SMTPS",
    587: "SMTP submission", 853: "DNS-over-TLS", 993: "IMAPS", 995: "POP3S",
    1194: "OpenVPN", 1883: "MQTT (sin cifrar)", 3389: "RDP", 3478: "STUN/TURN",
    5060: "SIP", 5222: "XMPP", 5223: "Apple push (APNs)", 5228: "Google push (FCM)",
    8080: "HTTP alterno", 8443: "HTTPS alterno", 8883: "MQTT sobre TLS",
    51820: "WireGuard",
}
CLEARTEXT_PORTS = {21, 23, 25, 80, 110, 143, 1883, 8080}

COUNTRIES = {
    "US": "Estados Unidos", "DE": "Alemania", "NL": "Países Bajos", "FR": "Francia",
    "GB": "Reino Unido", "IE": "Irlanda", "ES": "España", "IT": "Italia",
    "CH": "Suiza", "SE": "Suecia", "CN": "China", "RU": "Rusia", "JP": "Japón",
    "KR": "Corea del Sur", "KP": "Corea del Norte", "IN": "India", "SG": "Singapur",
    "HK": "Hong Kong", "AU": "Australia", "CA": "Canadá", "BR": "Brasil",
    "IR": "Irán", "UA": "Ucrania", "TR": "Turquía",
}


@lru_cache(maxsize=65536)
def is_public(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global and not a.is_multicast


def ip2int(ip):
    return struct.unpack("!I", socket.inet_aton(ip))[0]


def fmt_bytes(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def service_name(proto, port):
    if proto == 17 and port == 443:
        return "QUIC/HTTP3"
    return PORT_NAMES.get(port)


def read_name(data, off):
    """Nombre DNS con compresión -> (nombre, offset siguiente)."""
    labels, end, jumps = [], None, 0
    while True:
        ln = data[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            ptr = ((ln & 0x3F) << 8) | data[off + 1]
            if end is None:
                end = off + 2
            off = ptr
            jumps += 1
            if jumps > 10:
                raise ValueError("bucle de compresión")
            continue
        labels.append(data[off + 1:off + 1 + ln].decode("utf-8", "ignore"))
        off += 1 + ln
    return ".".join(labels), (end if end is not None else off)


def tls_sni(p):
    """Extrae el server_name de un TLS ClientHello, o None."""
    try:
        if len(p) < 6 or p[0] != 0x16 or p[5] != 0x01:
            return None
        i = 5 + 4 + 2 + 32                      # cabecera registro + handshake + versión + random
        i += 1 + p[i]                           # session id
        i += 2 + struct.unpack("!H", p[i:i + 2])[0]   # cipher suites
        i += 1 + p[i]                           # compresión
        end = min(i + 2 + struct.unpack("!H", p[i:i + 2])[0], len(p))
        i += 2
        while i + 4 <= end:
            etype, elen = struct.unpack("!HH", p[i:i + 4])
            i += 4
            if etype == 0 and elen >= 5:        # server_name
                nlen = struct.unpack("!H", p[i + 3:i + 5])[0]
                return p[i + 5:i + 5 + nlen].decode("ascii", "ignore").lower()
            i += elen
    except (IndexError, struct.error):
        pass
    return None


class Plugin:
    name = "outbound_intel"

    def __init__(self, opts, host):
        self.host = host
        self.starts, self.rows = [], []
        self.names = {}     # ip -> dominio
        self.flows = {}     # (mac, ip destino) -> estadísticas
        self.watch = {c.strip().upper() for c in opts.get("alert_countries", "").split(",")
                      if c.strip()}
        path = opts.get("asn_db")
        if path:
            self._load_asn(path)
        else:
            host["log"]("outbound_intel: sin asn_db -> solo dominio y puerto "
                        "(sin país ni organización)")

    # ---------------------------------------------------------------- base ASN
    def _load_asn(self, path):
        opener = gzip.open if path.endswith(".gz") else open
        rows = []
        with opener(path, "rt", errors="ignore") as f:
            for line in f:
                p = line.rstrip("\n").split("\t")
                if len(p) < 5 or p[2] == "0":        # AS 0 = no enrutado
                    continue
                try:
                    rows.append((ip2int(p[0]), ip2int(p[1]), p[2], p[3], p[4]))
                except (OSError, ValueError):        # rangos IPv6 u otras líneas
                    continue
        rows.sort()
        self.starts = [r[0] for r in rows]
        self.rows = [(r[1], r[2], r[3], r[4]) for r in rows]
        self.host["log"](f"outbound_intel: {len(rows)} rangos ASN cargados")

    def lookup(self, ip):
        """-> (asn, país, organización) o None."""
        if not self.starts:
            return None
        n = ip2int(ip)
        i = bisect.bisect_right(self.starts, n) - 1
        if i >= 0 and n <= self.rows[i][0]:
            _, asn, cc, org = self.rows[i]
            return asn, cc, org
        return None

    # ---------------------------------------------------------------- DNS
    def _dns_response(self, d):
        try:
            _id, flags, qd, an, _ns, _ar = struct.unpack("!6H", d[:12])
            if not flags & 0x8000 or flags & 0x000F or qd < 1:
                return
            off = 12
            qname, off = read_name(d, off)
            off += 4
            for _ in range(qd - 1):
                _, off = read_name(d, off)
                off += 4
            for _ in range(an):
                _, off = read_name(d, off)
                rtype, _cls, _ttl, rdlen = struct.unpack("!HHIH", d[off:off + 10])
                off += 10
                if rtype == 1 and rdlen == 4:    # A: la IP se asocia al nombre PEDIDO
                    self.names[socket.inet_ntoa(d[off:off + 4])] = qname.lower()
                off += rdlen
            if len(self.names) > 100000:
                self.names.clear()
        except (IndexError, struct.error, ValueError):
            pass

    # ---------------------------------------------------------------- hook principal
    def on_ip(self, src_mac, src_ip, dst_ip, proto, l4):
        if proto == 17 and len(l4) >= 8:
            sport, dport = struct.unpack("!HH", l4[:4])
            payload = l4[8:]
            if sport == 53:                       # respuesta DNS: aprende ip -> nombre
                self._dns_response(payload)
                return
        elif proto == 6 and len(l4) >= 20:
            sport, dport = struct.unpack("!HH", l4[:4])
            payload = l4[(l4[12] >> 4) * 4:]
        else:
            return
        if not payload:                           # SYN/ACK sin datos: aún no es una conexión real
            return
        if not is_public(dst_ip) or is_public(src_ip):
            return                                # solo LAN -> internet

        sni = tls_sni(payload) if proto == 6 else None
        if sni:
            self.names[dst_ip] = sni
        key = (src_mac, dst_ip)
        fl = self.flows.get(key)
        first = fl is None
        if first:
            fl = self.flows[key] = {"first": time.time(), "pkts": 0, "bytes": 0,
                                    "ports": set(), "name": None}
        fl["pkts"] += 1
        fl["bytes"] += len(payload)
        fl["ports"].add(("tcp" if proto == 6 else "udp", dport))
        fl["name"] = sni or self.names.get(dst_ip) or fl["name"]
        if first:
            self._announce(src_mac, dst_ip, proto, dport, fl)

    def _announce(self, mac, dst_ip, proto, dport, fl):
        info = self.lookup(dst_ip)
        svc = service_name(proto, dport)
        parts = [f"{dst_ip}:{dport}/{'tcp' if proto == 6 else 'udp'}"]
        if fl["name"]:
            parts.append(fl["name"])
        if info:
            asn, cc, org = info
            parts.append(f"AS{asn} {org} [{cc}{' ' + COUNTRIES[cc] if cc in COUNTRIES else ''}]")
        if svc:
            parts.append(svc)
        who = self.host["describe"](mac)
        self.host["log"](f"SALIDA {who} -> " + " | ".join(parts))
        if proto == 6 and dport in CLEARTEXT_PORTS:
            self.host["alert"](f"Tráfico sin cifrar ({svc}) de {who} hacia {dst_ip}")
        if info and info[1] in self.watch:
            self.host["alert"](f"{who} habla con {dst_ip} en país vigilado "
                               f"{info[1]} ({info[2]})")

    # ---------------------------------------------------------------- salidas
    def _row(self, dst, fl):
        info = self.lookup(dst)
        return {
            "dst_ip": dst, "domain": fl["name"],
            "asn": info[0] if info else None, "country": info[1] if info else None,
            "org": info[2] if info else None,
            "ports": sorted(f"{p}/{n}" for p, n in fl["ports"]),
            "packets": fl["pkts"], "bytes": fl["bytes"],
        }

    def summary(self):
        if not self.flows:
            return
        print("\n" + "=" * 78)
        print("DESTINOS EXTERNOS POR DISPOSITIVO (de más a menos tráfico)")
        print("=" * 78)
        by_mac = defaultdict(list)
        for (mac, dst), fl in self.flows.items():
            by_mac[mac].append((dst, fl))
        for mac in sorted(by_mac):
            print(f"\n{self.host['describe'](mac)}")
            for dst, fl in sorted(by_mac[mac], key=lambda x: -x[1]["bytes"])[:15]:
                r = self._row(dst, fl)
                print(f"  {dst:<16} {(r['domain'] or '-')[:30]:<30} "
                      f"{(r['org'] or '-')[:24]:<24} {r['country'] or '-':<3} "
                      f"{r['packets']:>6} pkts {fmt_bytes(r['bytes']):>9}")

    def export(self):
        out = defaultdict(list)
        for (mac, dst), fl in self.flows.items():
            out[mac].append(self._row(dst, fl))
        return out
