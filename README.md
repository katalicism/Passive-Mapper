# passive_mapper

A 100% passive network mapper for Linux. It listens to local network traffic **without sending any packets** and builds an inventory of the devices it sees.

> **Use it only on your own networks, or with express authorization.**

## Features

| Source | Information collected |
|---|---|
| ARP | MAC and IP address pairs |
| DHCP | Hostname, vendor class, assigned IP, OS fingerprint |
| mDNS | `.local` names and advertised services (`_airplay._tcp`, `_ipp._tcp`...) |
| SSDP | `SERVER`, `NT` or `ST` headers from UPnP devices (TVs, routers, IoT) |
| IP TTL | Rough operating system guess |

It also flags:

- **IP conflicts:** the same IP seen with two different MACs (possible ARP spoofing or duplicate IP)
- **Random MACs:** addresses with the "locally administered" bit set
- **New devices:** MACs not present in a saved baseline (`vigilar`)

## Requirements

- Linux (uses `AF_PACKET` raw sockets)
- Python 3, standard library only
- Root privileges for capturing

## Quick start

Make sure the first line of the script is `#!/usr/bin/env python3`, then:

```bash
chmod +x passive_mapper.py
sudo ./passive_mapper.py escuchar -i eth0 -t 300 -o inventory.json
./passive_mapper.py ver inventory.json
```

## Commands

| Command | Alias | Description | Needs root |
|---|---|---|---|
| `escuchar` | `listen` | Passive inventory of the network | Yes |
| `salidas` | `outbound` | Inventory plus the destinations each device connects to | Yes |
| `vigilar` | `watch` | Inventory plus warnings about new devices | Yes |
| `ver FILE` | `show` | Show a saved JSON result | No |
| `plugins` | | List available plugins | No |

Running the script with options only (for example `-i eth0`) is the same as using `escuchar`.

### Capture options (`escuchar`, `salidas`, `vigilar`)

| Option | Description |
|---|---|
| `-i`, `--iface` | Network interface (default: all) |
| `-t`, `--tiempo`, `--duration` | Capture time in seconds (default `0`: until Ctrl+C) |
| `-o`, `--out` | Save the result as JSON |
| `--oui` | IEEE `oui.txt` file for fuller vendor identification |

### Command-specific options

| Command | Option | Description |
|---|---|---|
| `escuchar` | `--plugin NAME` | Load a plugin (repeatable) |
| `escuchar` | `--plugin-opt KEY=VALUE` | Pass an option to plugins (repeatable) |
| `salidas` | `--asn FILE` | ip2asn database |
| `salidas` | `--paises CN,RU` | Warn if a device talks to these countries |
| `vigilar` | `-b`, `--base FILE` | Known devices file (default `conocidos.json`) |

## Examples

```bash
# Inventory on one interface until Ctrl+C
sudo ./passive_mapper.py escuchar -i eth0

# Outbound destinations, with country alerts (on a router)
sudo ./passive_mapper.py salidas -i br-lan --paises CN,RU

# Watch for new devices
sudo ./passive_mapper.py vigilar -i br-lan -b conocidos.json
```

On the first `vigilar` run there is no baseline, so every device is flagged as new. The baseline is updated when the capture ends, adding all devices seen. A new device is therefore treated as known in later runs.

## Outbound analysis

`salidas` loads the `outbound_intel` plugin from the `plugins/` folder. For country and organization data, download `ip2asn-v4.tsv.gz` from [iptoasn.com](https://iptoasn.com) and place it in the current folder or next to the script, or pass it with `--asn`.

## Project structure

```
.
├── passive_mapper.py
├── plugins/
│   └── outbound_intel.py    # required by "salidas"
└── ip2asn-v4.tsv.gz         # optional
```

## Writing plugins

A plugin is a file in `plugins/` whose name uses only lowercase letters, digits and underscores. It must define a `Plugin` class:

| Member | Purpose |
|---|---|
| `__init__(self, opts, host)` | Receives the options and the `log`, `alert` and `describe` helpers |
| `name` | Plugin name |
| `on_ip(src_mac, src_ip, dst_ip, proto, l4)` | Called for IPv4 packets |
| `summary()` | Prints results after the capture |
| `export()` | Returns JSON-serializable data |

The `ver` command expects exported data shaped as `{mac: [rows]}`, where each row has `dst_ip` and optionally `domain`, `org`, `country`, `packets` and `bytes`.

Plugins are Python code that runs with the same privileges as the script (usually root), so load only ones you trust.

## Limitations

- Only traffic that reaches the capturing interface is visible. On a switched network, run it on the router or a mirror port to see more.
- IP analysis covers IPv4 only.
- OS detection is heuristic and may be wrong.
- The built-in vendor table is small; use `--oui` for better coverage.
