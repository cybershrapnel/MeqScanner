<div align="center">

# MeqScanner

**A tiny, no-bloat network scanner for Windows — in one double-clickable `.exe`.**

Find every device on your LAN, see what's listening, map your network, and interrogate it.
No installer. No admin rights. No telemetry. Works fully offline.

![Windows](https://img.shields.io/badge/Windows-10%2F11-0078D6?logo=windows&logoColor=white)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
![Size](https://img.shields.io/badge/size-~190%20KB-orange.svg)
![Telemetry](https://img.shields.io/badge/telemetry-none-brightgreen.svg)

</div>

---

## What is this?

MeqScanner is freeware network discovery &amp; auditing for Windows. It ARP-sweeps your subnet
(and the route table for nearby subnets), identifies devices, guesses the OS, probes common ports,
grabs service banners, and draws the whole thing on topology maps — all from a single executable
that needs no setup and no admin.

Think of it as *Fing for your desktop*: point it at a network, hit **Scan**, and see what's alive.

## Screenshots

**Devices** — every host, its type, MAC, open ports and OS guess:

![Devices](images/devices.png)

**Radial topology** — gateway at the centre, devices riding subnet rings:

![Radial map](images/map-radial.png)

## Features

- **ARP-first discovery** — finds devices that ping alone misses; no admin required
- **Fast** — a full /24 sweep in ~4 seconds on dedicated threads
- **Deep scan** — OS hints, open ports, service banners, HTTP server fingerprints
- **Topology maps** — tree *and* radial views; hover a node for details, click to jump to it
- **Hunt mode** — blast a range of IPs for specific ports / services
- **Activity watch** — passive mDNS / SSDP / LLMNR / NetBIOS + active discovery
- **Device actions** — ping, traceroute, Wake-on-LAN, per-device notes
- **Change detection** — flags what's new since the last scan
- **Dark mode**, 100–200% zoom, grouping, filtering, CSV / clipboard export
- **AI assistant** *(optional)* — plug in any OpenAI-compatible endpoint or Ollama for plain-English analysis; the API key is stored encrypted
- **IPv4 + IPv6**

## Download &amp; run

1. Grab the latest **`MeqScanner.exe`** from the **Releases** page (GitHub sidebar → *Releases*).
2. Double-click it. That's the whole install.

> **SmartScreen note:** Windows may flag an unsigned exe — click **More info → Run anyway**.
> Or build it yourself from source below, so the only thing you're trusting is your own machine.

## A quick tour

| Tab | What it does |
|---|---|
| **Devices** | The main list — IP, name, type, MAC, ports, OS. Sort / filter / group; right-click for ping, traceroute, WoL, notes |
| **Map** | Topology — gateway, subnets, every device. Tree or radial; hover for details; click to jump |
| **Watch** | Live activity from other devices on the network |
| **Hunt** | Scan ranges for specific ports / services |
| **Activity** | Passive + active discovery feed |
| **Assistant** | Optional AI analysis of your network |
| **Help / About** | Built-in docs &amp; credits |

## Build from source

One file, no project system, no SDK — it uses the C# compiler already present on Windows:

```bat
build.cmd
```

…or by hand:

```bat
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /target:winexe /optimize+ ^
  /out:MeqScanner.exe /r:System.dll /r:System.Core.dll /r:System.Drawing.dll ^
  /r:System.Windows.Forms.dll /r:System.Security.dll /r:Microsoft.VisualBasic.dll ^
  MeqScanner.cs
```

## Getting more coverage

Out of the box MeqScanner sees what your NIC and ARP table reveal. To widen the net:

- **Promiscuous mode** on your NIC (needs admin + a driver that supports it)
- **A hub or network tap** splitting the line between router and modem
- **Port mirroring / SPAN** on a managed switch
- **Wi-Fi monitor mode** for wireless analysis

Full details live in the in-app **Help** tab.

## Privacy

- One small `.exe` — no installer, no SDK, no dependencies
- **No telemetry, no phone-home** — works completely offline
- Your network data never leaves your machine
- The optional AI assistant talks only to the endpoint **you** configure, and its key is encrypted with DPAPI (current user only)

## Credits

**Created by cybershrapnel**, with AI collaborators **Eve · Hermes · Qwen4** —
a **NanoCheeZe Software** project.

## License

Released under the **MIT** license — see [LICENSE](LICENSE).