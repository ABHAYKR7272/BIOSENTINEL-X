<div align="center">

# 🧬 BIOSENTINEL X

### A Living Cyber-Immune System — real host telemetry, rendered as a self-aware organism.

[![build](https://img.shields.io/badge/build-passing-00ff9f?style=flat-square)](../../actions)
[![Java](https://img.shields.io/badge/Java-21-00e5ff?style=flat-square&logo=openjdk&logoColor=white)](https://adoptium.net/)
[![dependencies](https://img.shields.io/badge/dependencies-0-b14bff?style=flat-square)](#-zero-dependencies)
[![telemetry](https://img.shields.io/badge/data-100%25%20real-ff2b5e?style=flat-square)](#-everything-is-real)
[![license](https://img.shields.io/badge/license-MIT-ffb020?style=flat-square)](LICENSE)

**BIOSENTINEL X watches your machine's *actual* network and system activity and presents it as a living organism** —
DNA-sequenced connections, a quantum threat-collapse layer, a self-aware monologue, attack precognition,
a real decoy honeypot, and a full host-introspection SOC deck. No agents to install, no capture driver,
**no administrator rights, and not a single byte of fake data.**

</div>

---

## ✨ Everything is real

Most "cyber dashboards" are animated screensavers fed by random numbers. BIOSENTINEL X is the opposite:
every pixel is driven by something genuinely happening on **your** host, read through documented OS interfaces.

| What you see | Where it really comes from |
|---|---|
| Connections / "packets" / DNA strands | `netstat -ano` — live TCP table with owning PID + state |
| Bandwidth (the heartbeat's tempo) | `netstat -e` interface byte counters, diffed per second |
| Process owner of each flow | `tasklist` + Java `ProcessHandle` |
| Reverse-DNS hostnames | real PTR lookups (`InetAddress`, off the hot path) |
| Geo arcs on the globe | offline allocation-based IPv4→country (RIR + curated provider CIDRs) |
| Threat verdicts | genuine host-IDS heuristics over live flow features (below) |
| CPU / RAM / process count | `OperatingSystemMXBean` + `ProcessHandle` |
| Host Processes panel | real running processes, paths, parents, behaviour flags |
| Autostart Persistence panel | real `Run`/`RunOnce` keys + non-Microsoft scheduled tasks |
| DNS Resolutions panel | real `ipconfig /displaydns` cache, with DGA/abuse-TLD flags |
| Security Events panel | real Windows **Event Log** (sign-ins, service installs, log clears) |
| Honeypot maze | a **real** decoy listening on ports 2222/2323/8081/4444/5555/3333 |

> If nothing is happening, nothing is shown. There is no synthetic data path in the backend.

---

## 🚀 Quick start

**Requirements:** Windows 10/11 and a **JDK 17+** (Temurin 21 recommended). No other downloads.

```bash
# 1. Build the single, self-contained JAR (pure JDK — no Maven/Gradle/Internet)
build.bat            # Windows
# or:  ./build.sh    # any OS with a JDK

# 2. Run it — one process serves the dashboard AND streams the live data
java -jar biosentinel-x.jar --web .

# 3. Open the dashboard and click "AWAKEN THE ORGANISM"
#    http://localhost:8765
```

Don't have a JDK? Grab Temurin 21 from <https://adoptium.net/> (or see [`INSTALLED.md`](INSTALLED.md) for the
exact portable, no-admin setup this project used).

### Command-line flags

| Flag | Default | Description |
|---|---|---|
| `--web <dir>` | `.` | directory to serve the dashboard from |
| `--port <n>` | `8765` | HTTP + WebSocket port |
| `--poll <ms>` | `900` | network re-scan interval |
| `--data <dir>` | `bsx-data` | where immune memory + incident logs are written |
| `--enforce` | _off_ | add **real** Windows Firewall block rules (needs admin); otherwise watch-list only |
| `--no-honeypot` | _on_ | don't bind the decoy honeypot sockets |
| `--no-events` | _on_ | disable the Event-Log / persistence / DNS collectors |
| `--no-host` | _on_ | disable the process / system-metabolism collectors |

---

## 🔬 How the detection actually works

The classifier earns every label from real flow features — it never invents a category:

- **Exposed listeners** — services bound to non-loopback addresses = your real attack surface (RDP/VNC/SMB/SSH/DB get extra weight).
- **Inbound to local services** — someone connecting *to* you, weighted by port sensitivity.
- **Control / uncommon ports** — outbound to 4444, 31337, 9001, 1080, … (classic C2 / proxy ranges).
- **Port-scan / fan-out** — one process opening many ports on a host, or sweeping many hosts fast.
- **Beaconing** — low-jitter, regular callbacks to one peer (coefficient-of-variation on inter-arrival times).
- **Connection floods** — bursts to/from a single peer.
- **Unknown peers** — first contact with an unresolved host that isn't a known provider, on an odd port.
- **Multi-signal correlation** — two or more strong signals on one flow escalate to an **APT-class anomaly**.

**Host-behaviour detection** adds: binaries running from `TEMP`/`Downloads`, Office apps that spawn a shell
(the classic macro chain), newly-appeared autostart entries, DGA-style DNS names, and Security-log sign-in
failures / service installs.

---

## 🧠 The biology, decoded

The organism metaphor is a *lens* over real security telemetry — here's the mapping:

| Organ | Real meaning |
|---|---|
| 🧬 **DNA sequencing** | a deterministic fingerprint of each flow (so identical flows always sequence alike — enabling mutation analysis) |
| ⚛️ **Quantum layer** | a SAFE / MALICIOUS / MUTATION probability distribution that "collapses" to the verdict |
| 🧠 **Consciousness** | the explainable reasoning stream behind each decision |
| 🔮 **Precognition** | next-attack forecast from your real observed history (frequency + recency) |
| 🌿 **Evolution** | LCS-based mutation/strain detection vs. immune memory |
| 🕸️ **Neural graph** | a trust graph over endpoints that erodes with danger |
| 🍯 **Honeypot maze** | real decoy sockets; depth/skill come from what a prober actually sends |
| 🌍 **Endpoint map** | the real countries/regions this host talks to |
| 💓 **Vitals / EKG** | real CPU, RAM, bandwidth and threat level |

---

## 🏛️ Architecture

```
                          ┌──────────────────────────────────────────────┐
   Windows OS interfaces  │   biosentinel-x.jar  (one process, pure JDK)  │
   ─────────────────────  │                                              │
   netstat -ano  ───────► │  NetMonitor → Classifier → DnaSequencer      │
   netstat -e    ───────► │       │            │            │            │
   tasklist / PH ───────► │  SystemMonitor  Evolution   Synaptic memory  │
   Event Log     ───────► │  EventLogMonitor  Precognition  Consciousness│
   reg / schtasks───────► │  PersistenceScanner   NeuralGraph            │
   ipconfig      ───────► │  DnsCacheMonitor                             │
   decoy sockets ───────► │  Honeypot                                    │
                          │              │                               │
                          │   {type,data} events ──► WebSocketServer ────┼──► ws://:8765/ws
                          │   dashboard files    ──► HTTP (same port) ───┼──► http://:8765
                          └──────────────────────────────────────────────┘
                                                  │
                                                  ▼
                   Browser dashboard (vanilla JS + hand-written Canvas, no libraries)
                   live.js re-emits every event onto BX.bus → each visualization renders it
```

The frontend is fully decoupled via an event bus, so the same dashboard runs unchanged on the live backend.
Click **anything** in the Host deck or threat feed to open the **Inspector** for full detail (and Block / Kill actions).

### WebSocket event protocol

`packet` · `threat` · `globe:arc` · `hive:share` · `mutation` · `prediction` · `vitals` · `stats` · `uptime` ·
`thought` · `alert` · `honeypot:engage|action|eject` · `host` · `processes` · `persistence` · `dns` · `secalert`

Commands (dashboard → backend): `{action:"block",ip}` · `{action:"kill",pid}` · `{action:"export"}`.

---

## 📂 Project structure

```
src/main/java/com/biosentinel/
  Main.java                 orchestrator: collectors, pipeline, event stream
  core/      Json, Shell     JSON builder + bounded OS-command runner
  model/     Geo, Flow, Verdict, PacketDNA, Profile, World, …
  net/       NetMonitor, Classifier, GeoIP, ReverseDns, Honeypot
  engine/    DnaSequencer, SynapticMemory, EvolutionEngine,
             NeuralGraph, Consciousness, Precognition
  sys/       SystemMonitor, EventLogMonitor, PersistenceScanner,
             DnsCacheMonitor, Responder
  store/     MemoryStore (persistent immune memory), IncidentLog (HTML reports)
  server/    WebSocketServer (RFC 6455 + static HTTP, from scratch)

index.html · css/ · js/      the dashboard (vanilla JS + Canvas)
legacy/cpp-backend/          the original C++ implementation (archived)
```

---

## 🧩 Zero dependencies

- **Backend:** pure JDK only. No Maven, no Gradle, no libraries. The WebSocket server, JSON writer,
  GeoIP, honeypot and every engine are written from scratch.
- **Frontend:** vanilla JavaScript and hand-written `<canvas>` rendering. No React, no D3, no Three.js, no CDN.
- The whole thing is one `.jar` + a folder of static files.

## ⚡ Performance engineering

Built to stay cool and smooth on any machine — no fans, no lag:

- **One shared render loop** for every visualization; it fully stops when the tab is hidden (zero background CPU).
- **Adaptive quality governor** — if frames sustain >24 ms the render rate automatically halves until the
  machine recovers; all animation is time-based, so motion speed never changes.
- **No per-frame GPU traps:** no `backdrop-filter`, no canvas `shadowBlur` (glows are cheap two-pass halos),
  background layers animate via compositor-only transforms, canvas DPR capped at 1.5×.
- **Backend thread isolation:** the 1-second dashboard heartbeat runs on its own thread and can never be
  starved by the slower OS collectors, which run at relaxed cadences (10 s – 5 min) to keep CPU use minimal.
- **Back-pressure-proof streaming:** each WebSocket client gets a bounded outbound queue — a stalled or
  frozen dashboard tab is dropped instead of blocking the stream for everyone else.
- **Fully responsive shell:** `clamp()`/`minmax()`-driven layout fits any desktop resolution with zero panel
  overlap; below 1024 px it degrades into a fixed-height stacked mode.

## 🛡️ Security & ethics

BIOSENTINEL X is a **defensive, read-only** monitor of the machine it runs on — the same class of activity as
`netstat`, Task Manager or GlassWire. It needs **no administrator rights** for monitoring. The honeypot binds only
high, unprivileged decoy ports and never exposes anything real. Active responses are opt-in and conservative:
process termination targets a single PID you click; firewall blocking requires `--enforce` (and admin) and refuses
private/LAN addresses. Persistent data stays local in `bsx-data/`.

## 🗄️ Legacy

The project began as a from-scratch C++ backend (header-only, all data structures hand-built). That code is
preserved under [`legacy/cpp-backend/`](legacy/cpp-backend/) for reference; the Java implementation above is the
current, supported one.

## 📜 License

[MIT](LICENSE) © Abhay Kumar Nishad
