!/usr/bin/env python3
"""
passive_mapper.py - 100% passive network mapper (Linux, standard library only).

Listens to local network traffic WITHOUT sending any packets and builds a
device inventory from:
  - ARP   -> MAC <-> IP
  - DHCP  -> hostname, vendor class, assigned IP
  - mDNS  -> .local names and advertised services (_airplay._tcp, _ipp._tcp...)
  - SSDP  -> SERVER/USN headers from UPnP devices (TVs, routers, IoT)

It also warns about:
  - IP conflicts (same IP seen with two different MACs -> possible ARP spoofing)
  - Random MACs ("locally administered" bit, typical of modern phones)

Usage (escuchar, salidas and vigilar need root to open the raw socket):
  sudo ./passive_mapper.py escuchar -i eth0 -t 300    passive network inventory
  sudo ./passive_mapper.py salidas  -i br-lan         + where each device connects to
  sudo ./passive_mapper.py vigilar  -i br-lan         + warns about new devices
        ./passive_mapper.py ver inventory.json        shows a saved result
        ./passive_mapper.py plugins                   lists the plugins
  Help for each command: ./passive_mapper.py salidas -h

ONLY on your own networks or with express authorization.
"""
import argparse
import importlib.util
import json
import os
import re
import socket
import struct
import sys
import time
from collections import defaultdict

# Small sample OUI table; use --oui with the IEEE file for full coverage.
OUI_MINI = {
    "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi", "E4:5F:01": "Raspberry Pi",
    "00:50:56": "VMware", "08:00:27": "VirtualBox", "52:54:00": "QEMU/KVM",
    "F0:18:98": "Apple", "3C:22:FB": "Apple", "A4:83:E7": "Apple",
    "FC:A1:83": "Amazon", "44:65:0D": "Amazon", "18:B4:30": "Nest/Google",
    "F4:F5:D8": "Google", "30:FD:38": "Google", "EC:FA:BC": "Espressif (IoT)",
    "24:6F:28": "Espressif (IoT)", "60:01:94": "Espressif (IoT)",
    "00:17:88": "Philips Hue", "B0:BE:76": "TP-Link", "50:C7:BF": "TP-Link",
    "00:1A:11": "Google", "AC:84:C6": "TP-Link", "00:0C:29": "VMware",
}

baseline = None         # set of known MACs (if --baseline is used)
inventory = {}          # mac -> dict
ip_owner = {}           # ip  -> mac
alerts = []
oui_db = dict(OUI_MINI)


# ----------------------------------------------------------------- utilities
def fmt_mac(b):
    return ":".join(f"{x:02X}" for x in b)


def load_oui(path):
    """Loads the IEEE oui.txt file (lines 'AA-BB-CC   (hex)\\tVendor')."""
    n = 0
    with open(path, "r", errors="ignore") as f:
        for line in f:
            if "(hex)" in line:
                left, _, vendor = line.partition("(hex)")
                oui_db[left.strip().replace("-", ":").upper()] = vendor.strip()
                n += 1
    print(f"[+] OUIs loaded: {n}", file=sys.stderr)


def vendor_of(mac):
    return oui_db.get(mac[:8].upper())


def is_random_mac(mac):
    return bool(int(mac[:2], 16) & 0x02)


def now():
    return time.strftime("%H:%M:%S")


def new_device(mac):
    ts = time.time()
    return {
        "mac": mac,
        "vendor": vendor_of(mac),
        "random_mac": is_random_mac(mac),
        "ips": set(), "hostnames": set(), "services": set(),
        "ssdp": set(), "dhcp_vendor_class": set(), "os_hints": set(), "sources": set(),
        "first_seen": ts, "last_seen": ts, "packets": 0,
    }


def record(mac, source, ip=None, hostname=None, service=None,
           ssdp=None, vclass=None, os_hint=None):
    if mac in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
        return
    dev = inventory.get(mac)
    if dev is None:
        dev = inventory[mac] = new_device(mac)
        tag = " (random MAC)" if dev["random_mac"] else ""
        print(f"[{now()}] NEW    {mac}  {dev['vendor'] or 'unknown vendor'}{tag}")
        if baseline is not None and mac not in baseline:
            msg = f"DEVICE NOT PRESENT IN THE BASELINE: {mac} ({dev['vendor'] or '?'})"
            alerts.append(msg)
            print(f"[{now()}] !! {msg}")
    dev["last_seen"] = time.time()
    dev["packets"] += 1
    dev["sources"].add(source)

    def add(field, value, label):
        if value and value not in dev[field]:
            dev[field].add(value)
            print(f"[{now()}]   {mac} {label}: {value}  ({source})")

    if ip and ip != "0.0.0.0":
        add("ips", ip, "IP")
        owner = ip_owner.get(ip)
        if owner and owner != mac:
            msg = f"IP CONFLICT {ip}: seen with {owner} and {mac} (ARP spoofing / duplicate IP?)"
            if msg not in alerts:
                alerts.append(msg)
                print(f"[{now()}] !! {msg}")
        ip_owner[ip] = mac
    add("hostnames", hostname, "hostname")
    add("services", service, "service")
    add("ssdp", ssdp, "SSDP")
    add("dhcp_vendor_class", vclass, "DHCP class")
    add("os_hints", os_hint, "probable OS")


# ----------------------------------------------------------------- parsers
def parse_arp(data):
    if len(data) < 28:
        return
    htype, ptype, hlen, plen, op = struct.unpack("!HHBBH", data[:8])
    if htype != 1 or ptype != 0x0800:
        return
    smac = fmt_mac(data[8:14])
    sip = socket.inet_ntoa(data[14:18])
    record(smac, "ARP", ip=sip)


def guess_os_dhcp(vclass, params):
    """Rough heuristic; the raw fingerprint can be looked up in Fingerbank."""
    v = (vclass or "").lower()
    if v.startswith("msft"):
        return "Windows"
    if v.startswith("android-dhcp"):
        return "Android"
    if v.startswith("dhcpcd"):
        return "Linux (dhcpcd)"
    if params:
        if 249 in params:
            return "Windows (probable)"
        if params[:3] == [1, 28, 2]:
            return "Linux (dhclient, probable)"
        if 95 in params or (params[:3] == [1, 121, 3] and 252 in params):
            return "macOS/iOS (probable)"
        if params[:4] == [1, 3, 6, 15] and 26 in params:
            return "Android (probable)"
    return None


def guess_os_ttl(ttl):
    # Rough guide only: assumes the sender is on the same segment (no hops).
    if ttl > 128:
        return "network device/Solaris (initial TTL 255)"
    if ttl > 64:
        return "Windows (initial TTL 128)"
    return "Linux/macOS/Android/iOS (initial TTL 64)"


def parse_dhcp(data):
    if len(data) < 240 or data[236:240] != b"\x63\x82\x53\x63":
        return
    chaddr = fmt_mac(data[28:34])
    ciaddr = socket.inet_ntoa(data[12:16])
    yiaddr = socket.inet_ntoa(data[16:20])
    hostname = vclass = req_ip = None
    msg_type = None
    params = []
    i = 240
    while i < len(data):
        code = data[i]
        if code == 255:
            break
        if code == 0:
            i += 1
            continue
        if i + 1 >= len(data):
            break
        ln = data[i + 1]
        val = data[i + 2:i + 2 + ln]
        if code == 12:
            hostname = val.decode("utf-8", "ignore")
        elif code == 60:
            vclass = val.decode("utf-8", "ignore")
        elif code == 50 and ln == 4:
            req_ip = socket.inet_ntoa(val)
        elif code == 53 and ln == 1:
            msg_type = val[0]
        elif code == 55:
            params = list(val)
        i += 2 + ln
    # Types 2 (Offer) and 5 (Ack) come from the server: yiaddr is the client's IP.
    ip = ciaddr if ciaddr != "0.0.0.0" else (req_ip or (yiaddr if msg_type in (2, 5) else None))
    record(chaddr, "DHCP", ip=ip, hostname=hostname, vclass=vclass)
    # Only client messages (Discover/Request) carry its parameter list.
    if params and msg_type in (1, 3):
        record(chaddr, "DHCP", os_hint="dhcp-fp:" + ",".join(map(str, params)))
        guess = guess_os_dhcp(vclass, params)
        if guess:
            record(chaddr, "DHCP", os_hint=guess)


def read_name(data, off):
    """Reads a DNS name with compression. Returns (name, next_offset)."""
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
                raise ValueError("compression loop")
            continue
        labels.append(data[off + 1:off + 1 + ln].decode("utf-8", "ignore"))
        off += 1 + ln
    return ".".join(labels), (end if end is not None else off)


def parse_mdns(data, src_mac, src_ip):
    try:
        _id, flags, qd, an, ns, ar = struct.unpack("!6H", data[:12])
        off = 12
        for _ in range(qd):
            _, off = read_name(data, off)
            off += 4
        for _ in range(an + ns + ar):
            name, off = read_name(data, off)
            rtype, _cls, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
            off += 10
            rdata_off = off
            off += rdlen
            if not flags & 0x8000:
                continue  # responses/announcements only
            if rtype == 1 and rdlen == 4:  # A
                record(src_mac, "mDNS", ip=socket.inet_ntoa(data[rdata_off:rdata_off + 4]),
                       hostname=name)
            elif rtype == 12:  # PTR
                target, _ = read_name(data, rdata_off)
                if name.startswith("_services._dns-sd"):
                    record(src_mac, "mDNS", ip=src_ip, service=target)
                elif name.startswith("_"):
                    record(src_mac, "mDNS", ip=src_ip,
                           service=name.replace(".local", ""))
    except (IndexError, struct.error, ValueError):
        pass


def parse_ssdp(data, src_mac, src_ip):
    try:
        text = data.decode("utf-8", "ignore")
    except Exception:
        return
    headers = {}
    for line in text.split("\r\n")[1:]:
        if ":" in line:
            k, _, v = line.partition(":")
            headers[k.strip().upper()] = v.strip()
    desc = headers.get("SERVER") or headers.get("NT") or headers.get("ST")
    if desc:
        record(src_mac, "SSDP", ip=src_ip, ssdp=desc[:100])


def handle_frame(frame):
    if len(frame) < 14:
        return
    src_mac = fmt_mac(frame[6:12])
    ethertype = struct.unpack("!H", frame[12:14])[0]
    off = 14
    if ethertype == 0x8100 and len(frame) >= 18:  # VLAN 802.1Q
        ethertype = struct.unpack("!H", frame[16:18])[0]
        off = 18
    payload = frame[off:]

    if ethertype == 0x0806:
        parse_arp(payload)
    elif ethertype == 0x0800 and len(payload) >= 20:
        ihl = (payload[0] & 0x0F) * 4
        ttl = payload[8]
        proto = payload[9]
        src_ip = socket.inet_ntoa(payload[12:16])
        # TTL is reliable only if the source MAC owns that IP (seen via ARP):
        # if the packet had been routed, the MAC would be the router's.
        if ip_owner.get(src_ip) == src_mac and src_mac in inventory:
            record(src_mac, "TTL", os_hint=guess_os_ttl(ttl))
        if plugins and ihl >= 20 and len(payload) >= 20:
            total = struct.unpack("!H", payload[2:4])[0]  # trims Ethernet padding
            l4 = payload[ihl:total] if total >= ihl else payload[ihl:]
            dst_ip = socket.inet_ntoa(payload[16:20])
            for p in plugins:
                try:
                    p.on_ip(src_mac, src_ip, dst_ip, proto, l4)
                except Exception as exc:  # a broken plugin must not bring down the capture
                    if p.name not in plugin_errors:
                        plugin_errors.add(p.name)
                        print(f"[!] plugin {p.name} failed: {exc!r}", file=sys.stderr)
        if proto == 17 and len(payload) >= ihl + 8:  # UDP
            sport, dport = struct.unpack("!HH", payload[ihl:ihl + 4])
            body = payload[ihl + 8:]
            if 67 in (sport, dport) or 68 in (sport, dport):
                parse_dhcp(body)
            elif 5353 in (sport, dport):
                parse_mdns(body, src_mac, src_ip)
            elif 1900 in (sport, dport):
                parse_ssdp(body, src_mac, src_ip)


# ----------------------------------------------------------------- plugins
plugins = []
plugin_errors = set()


def describe(mac):
    """Readable device name for plugin messages."""
    d = inventory.get(mac)
    if not d:
        return mac
    name = (sorted(d["hostnames"]) or [None])[0] or d["vendor"]
    ip = (sorted(d["ips"]) or [None])[0]
    return " ".join(x for x in (name, ip, f"({mac})") if x)


def plugin_alert(msg):
    alerts.append(msg)
    print(f"[{now()}] !! {msg}")


def load_plugins(names, opts):
    base = plugins_dir()
    host = {"log": lambda m: print(f"[{now()}] {m}"),
            "alert": plugin_alert, "describe": describe}
    for n in names:
        if not re.fullmatch(r"[a-z0-9_]+", n):
            sys.exit(f"Invalid plugin name: {n}")
        path = os.path.join(base, n + ".py")
        if not os.path.isfile(path):
            sys.exit(f"Plugin not found: {path}")
        spec = importlib.util.spec_from_file_location(f"plugin_{n}", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        plugins.append(mod.Plugin(opts, host))
        print(f"[+] Plugin loaded: {n}", file=sys.stderr)


# ----------------------------------------------------------------- output
def serializable():
    out = []
    for d in sorted(inventory.values(), key=lambda x: x["mac"]):
        e = {k: (sorted(v) if isinstance(v, set) else v) for k, v in d.items()}
        e["first_seen"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(d["first_seen"]))
        e["last_seen"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(d["last_seen"]))
        out.append(e)
    return out


def print_summary():
    print("\n" + "=" * 78)
    print(f"INVENTORY: {len(inventory)} devices")
    print("=" * 78)
    for d in sorted(inventory.values(), key=lambda x: sorted(x["ips"])[:1] or [""]):
        name = ", ".join(sorted(d["hostnames"])) or "-"
        ips = ", ".join(sorted(d["ips"])) or "-"
        print(f"{d['mac']}  {ips:<16} {d['vendor'] or '?':<18} {name}")
        if d["services"]:
            print(f"    services:  {', '.join(sorted(d['services']))[:100]}")
        if d["ssdp"]:
            print(f"    upnp:      {', '.join(sorted(d['ssdp']))[:100]}")
        if d["os_hints"]:
            print(f"    OS:        {'; '.join(sorted(d['os_hints']))[:110]}")
        if d["random_mac"]:
            print("    note:      random MAC (phone/laptop with privacy enabled)")
    for p in plugins:
        p.summary()
    if alerts:
        print("\nALERTS:")
        for a in alerts:
            print(f"  !! {a}")


# ----------------------------------------------------------------- commands
EJEMPLOS = """\
examples:
  sudo ./passive_mapper.py escuchar -i eth0 -t 300    who is on the network
  sudo ./passive_mapper.py salidas  -i br-lan         where each device connects to
  sudo ./passive_mapper.py vigilar  -i br-lan         warns about new devices
        ./passive_mapper.py ver inventory.json        review a saved result
        ./passive_mapper.py plugins                   list the plugins

help for each command:  ./passive_mapper.py salidas -h
"""


def plugins_dir():
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "plugins")


def find_asn_db():
    """Looks for the ASN database in the current folder and next to the script."""
    for d in (os.getcwd(), os.path.dirname(os.path.abspath(__file__))):
        for n in ("ip2asn-v4.tsv.gz", "ip2asn-v4.tsv"):
            p = os.path.join(d, n)
            if os.path.isfile(p):
                return p
    return None


def parse_opts(items):
    opts = {}
    for kv in items:
        k, _, v = kv.partition("=")
        opts[k.strip()] = v.strip()
    return opts


def fmt_bytes(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def capturar(args, plugin_names=(), plugin_opts=None):
    """Capture loop shared by escuchar / salidas / vigilar."""
    global baseline
    if args.oui:
        load_oui(args.oui)

    base_path = getattr(args, "baseline", None)
    if base_path:
        try:
            with open(base_path) as f:
                baseline = set(json.load(f).get("known_macs", []))
            print(f"[+] Baseline: {len(baseline)} known devices", file=sys.stderr)
        except FileNotFoundError:
            baseline = set()
            print("[+] No previous baseline: it will be created on exit "
                  "(the first run will flag everything as new)", file=sys.stderr)

    load_plugins(list(plugin_names), plugin_opts or {})

    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    except PermissionError:
        sys.exit("You need to run it as root (sudo).")
    except AttributeError:
        sys.exit("AF_PACKET only exists on Linux.")
    if args.iface:
        sock.bind((args.iface, 0))
    sock.settimeout(1.0)

    print(f"[+] Listening in passive mode ({args.iface or 'all interfaces'})... Ctrl+C to stop")
    end = time.time() + args.duration if args.duration else None
    try:
        while end is None or time.time() < end:
            try:
                frame, _ = sock.recvfrom(65535)
            except socket.timeout:
                continue
            handle_frame(frame)
    except KeyboardInterrupt:
        pass
    finally:
        sock.close()

    print_summary()
    if base_path:
        with open(base_path, "w") as f:
            json.dump({"known_macs": sorted(baseline | set(inventory))}, f, indent=2)
        print(f"[+] Baseline updated in {base_path}")
    if args.out:
        with open(args.out, "w") as f:
            json.dump({"devices": serializable(), "alerts": alerts,
                       "plugins": {p.name: p.export() for p in plugins}}, f, indent=2)
        print(f"\n[+] Saved to {args.out}  (review it with: ./passive_mapper.py ver {args.out})")


def cmd_escuchar(args):
    capturar(args, args.plugin, parse_opts(args.plugin_opt))


def cmd_salidas(args):
    opts = {}
    if args.asn and not os.path.isfile(args.asn):
        sys.exit(f"ASN database does not exist: {args.asn}")
    db = args.asn or find_asn_db()
    if db:
        opts["asn_db"] = db
    else:
        print("[!] Cannot find ip2asn-v4.tsv.gz (iptoasn.com): only domain and port will be shown,\n"
              "    without country or organization. Place it next to the script or use --asn FILE.",
              file=sys.stderr)
    if args.paises:
        opts["alert_countries"] = args.paises
    capturar(args, ["outbound_intel"], opts)


def cmd_vigilar(args):
    args.baseline = args.base
    capturar(args)


def cmd_ver(args):
    try:
        with open(args.fichero) as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        sys.exit(f"Cannot read {args.fichero}: {e}")

    devs = data.get("devices", [])
    label = {}
    print("=" * 78)
    print(f"INVENTORY: {len(devs)} devices")
    print("=" * 78)
    for d in devs:
        name = ", ".join(d.get("hostnames", [])) or "-"
        ips = ", ".join(d.get("ips", [])) or "-"
        label[d["mac"]] = ((d.get("hostnames") or [None])[0] or d.get("vendor") or "?")
        print(f"{d['mac']}  {ips:<16} {d.get('vendor') or '?':<18} {name}")
        if d.get("os_hints"):
            print(f"    OS:        {'; '.join(d['os_hints'])[:110]}")

    for plug, by_mac in data.get("plugins", {}).items():
        if not by_mac:
            continue
        print("\n" + "=" * 78)
        print(f"{plug.upper()}")
        print("=" * 78)
        for mac, rows in sorted(by_mac.items()):
            print(f"\n{label.get(mac, '?')} ({mac})")
            for r in sorted(rows, key=lambda r: -r.get("bytes", 0)):
                print(f"  {r['dst_ip']:<16} {(r.get('domain') or '-')[:30]:<30} "
                      f"{(r.get('org') or '-')[:24]:<24} {r.get('country') or '-':<3} "
                      f"{r.get('packets', 0):>6} pkts {fmt_bytes(r.get('bytes', 0)):>9}")

    if data.get("alerts"):
        print("\nALERTS:")
        for a in data["alerts"]:
            print(f"  !! {a}")


def cmd_plugins(args):
    import ast
    d = plugins_dir()
    files = sorted(f for f in os.listdir(d) if f.endswith(".py") and not f.startswith("_")) \
        if os.path.isdir(d) else []
    if not files:
        print(f"There are no plugins in {d}")
        return
    print("Available plugins (use them with: escuchar --plugin NAME):")
    for fn in files:
        try:
            with open(os.path.join(d, fn)) as f:
                doc = ast.get_docstring(ast.parse(f.read())) or ""
        except (OSError, SyntaxError):
            doc = "(cannot be read)"
        print(f"  {fn[:-3]:<18} {doc.splitlines()[0] if doc else ''}")
    print("\n'salidas' already enables outbound_intel for you.")


def main():
    ap = argparse.ArgumentParser(
        prog="passive_mapper.py",
        description="100% passive network mapper: it listens, it sends no packets.",
        epilog=EJEMPLOS, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", title="commands", metavar="<command>")

    captura = argparse.ArgumentParser(add_help=False)
    captura.add_argument("-i", "--iface", help="interface (default: all; on a router: br-lan)")
    captura.add_argument("-t", "--tiempo", "--duration", dest="duration", type=int, default=0,
                         metavar="SEC", help="capture seconds (0 = until Ctrl+C)")
    captura.add_argument("-o", "--out", metavar="FILE", help="save the result as JSON")
    captura.add_argument("--oui", metavar="FILE", help="IEEE oui.txt for more vendors")

    p = sub.add_parser("escuchar", aliases=["listen"], parents=[captura],
                       help="passive inventory: who is on the network")
    p.add_argument("--plugin", action="append", default=[], metavar="NAME",
                   help="load a plugin from plugins/ (repeatable)")
    p.add_argument("--plugin-opt", action="append", default=[], metavar="KEY=VALUE",
                   help="option for the plugins (repeatable)")
    p.set_defaults(func=cmd_escuchar)

    p = sub.add_parser("salidas", aliases=["outbound"], parents=[captura],
                       help="listen + where each device connects to (country, organization, domain)")
    p.add_argument("--asn", metavar="FILE",
                   help="ip2asn database (by default looks for ip2asn-v4.tsv.gz)")
    p.add_argument("--paises", metavar="CN,RU",
                   help="warn if any device talks to these countries")
    p.set_defaults(func=cmd_salidas)

    p = sub.add_parser("vigilar", aliases=["watch"], parents=[captura],
                       help="listen + warn about devices that were not there before")
    p.add_argument("-b", "--base", default="conocidos.json", metavar="FILE",
                   help="list of known devices (default: conocidos.json)")
    p.set_defaults(func=cmd_vigilar)

    p = sub.add_parser("ver", aliases=["show"], help="show a result saved with -o")
    p.add_argument("fichero", help="JSON generated with -o")
    p.set_defaults(func=cmd_ver)

    p = sub.add_parser("plugins", help="list the available plugins")
    p.set_defaults(func=cmd_plugins)

    argv = sys.argv[1:]
    # Compatibility: "passive_mapper.py -i eth0" is the same as "escuchar -i eth0".
    if argv and argv[0].startswith("-") and argv[0] not in ("-h", "--help"):
        argv.insert(0, "escuchar")
    args = ap.parse_args(argv)
    if not args.cmd:
        ap.print_help()
        return
    args.func(args)


if __name__ == "__main__":
    main()
