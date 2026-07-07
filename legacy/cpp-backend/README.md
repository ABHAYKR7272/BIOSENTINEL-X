# 🧬 BIOSENTINEL X — C++ Backend Core

The real engine. Every data structure and algorithm is implemented **from
scratch** (no STL containers as primary structures, no Boost, no crow, no
nlohmann/json, no libpcap/Npcap). It reads **this machine's real network state**
through the OS (no admin, no capture driver), classifies it, and the from-scratch
WebSocket+HTTP server lets a **single binary** serve the dashboard *and* stream
the live feed to it.

> Run `biosentinel_x.exe --web .`, open **http://localhost:8765**, and the
> dashboard comes up in **LIVE** — every panel driven by your host's real
> connections, processes, bandwidth and exposed services. `--sim` swaps the real
> source for an offline synthetic stream (the only place the payload-DPI attack
> families appear); everything downstream is identical.

---

## What's inside (all hand-written)

| Layer | Files | DSA / technique |
|---|---|---|
| **Core DSA** | `core/` | Singly/Doubly/Circular linked lists, stack, circular + priority queue, hash map + LRU cache (polynomial hash), bloom filter (5 hashes), trie, AVL BST, segment tree (lazy), min/max heap, suffix array (+Kasai LCP), weighted digraph (BFS, DFS, Dijkstra, Bellman-Ford, Floyd-Warshall, topological sort, cycle detect, Tarjan SCC, Kruskal MST + Union-Find) |
| **Crypto/util** | `core/sha1.hpp`, `core/json.hpp`, `core/rng.hpp` | SHA-1 + Base64 (for the WS handshake), tiny JSON builder, mulberry32 PRNG |
| **Engines** | `engine/` | DNA sequencer + quantum layer, synaptic memory, neural graph, evolution engine (LCS + suffix-array mutation pinpointing), consciousness, precognition |
| **★ Live source** | `net/` | `win_net` (GetExtendedTcpTable + GetIfTable2 + process owners), `geoip` (offline IANA/RIR + provider ranges), `reverse_dns` (async PTR cache), `classifier` (heuristic IDS), `honeypot` (real decoy sockets) |
| **DEMO-only** | `phantom/`, `hive/`, `simulation/` | fake-OS maze, fictional hive R₀, synthetic attack generator — used **only** with `--sim` |
| **Server** | `server/ws_server.hpp` | RFC 6455 WebSocket + static HTTP over raw sockets (Winsock / BSD) |
| **Orchestrator** | `main.cpp` | the packet pipeline; emits the dashboard event stream |

The build is a **single translation unit** (`main.cpp` includes everything),
so there are no link-order surprises.

---

## Prerequisites

You need a C++17 compiler. Pick one:

- **MinGW-w64** (easiest on Windows) — `winget install -e --id BrechtSanders.WinLibs.POSIX.UCRT` (or install via MSYS2), then ensure `g++` is on PATH.
- **Visual Studio 2019/2022** (MSVC, "Desktop development with C++").
- **CMake 3.15+** (optional but recommended) — `winget install -e --id Kitware.CMake`.

---

## Build & run

### Option A — one-line g++ (no CMake needed)

```bash
# from the project root (the folder containing index.html)
# -static makes the .exe self-contained (no MinGW DLLs needed → runs anywhere)
# -liphlpapi links the OS network-telemetry APIs (the real LIVE source)
g++ -std=c++17 -O2 -static -static-libgcc -static-libstdc++ backend/main.cpp -o biosentinel_x.exe -liphlpapi -lws2_32 -pthread
./biosentinel_x.exe --web .
```

On Linux/macOS the live Win32 telemetry compiles to no-ops (LIVE auto-falls back
to `--sim`); drop the Windows-only flags:
```bash
g++ -std=c++17 -O2 backend/main.cpp -o biosentinel_x -pthread && ./biosentinel_x --web . --sim
```

> Windows users without a compiler can also just run the pre-built static
> `biosentinel_x.exe` (built by CI, or via `build.bat`).

### Option B — CMake

```bash
cmake -B build -S .
cmake --build build --config Release
./build/biosentinel_x --web .          # Windows: .\build\Release\biosentinel_x.exe --web .
```

### Then

Open **http://localhost:8765** → the dashboard is served by the C++ binary
itself. Click **LIVE** (top bar) and the globe, DNA stream, consciousness,
precognition, honeypot and hive panels all switch to the real backend feed.

---

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `--web DIR` | `.` | folder to serve the dashboard from (point at the project root) |
| `--port N` | `8765` | HTTP + WebSocket port |
| `--poll MS` | `900` | OS connection-table sampling interval (LIVE) |
| `--sim` | off | offline synthetic stream instead of real telemetry |
| `--no-honeypot` | off | don't bind the decoy honeypot sockets |
| `--enforce` | **off** | add real Windows Firewall block rules on "block" (needs admin) |
| `--intensity 1..10` | `5` | DEMO-only starting threat intensity |

`Ctrl+C` shuts down cleanly and prints a session summary.

---

## How LIVE mode connects

The dashboard's `js/live.js` opens `ws://<host>:8765/ws`. The C++ server
upgrades the connection (SHA-1/Base64 handshake) and then broadcasts the same
`{ "type": ..., "data": ... }` envelopes the dashboard already understands
(`packet`, `threat`, `thought`, `prediction`, `globe:arc`, `honeypot:*`,
`hive:share`, `vitals`, `stats`, …). No visualization code changes between
SIM and LIVE — only the data source.

> **Verified:** compiled with MinGW-w64 **GCC 16.1.0** and tested end-to-end —
> serves the dashboard (HTTP 200), streams real flow/vitals/threat events over
> WebSocket, and the dashboard renders real host data (real processes, remote
> IPs, countries, bandwidth, exposed services). Built **static** so the `.exe`
> is dependency-free and runs anywhere.

### Why connection telemetry, not raw packet capture?
LIVE reads the OS **connection table** + interface counters — real flows,
processes, bytes and endpoints — which needs **no administrator rights and no
capture driver** (Npcap/libpcap), exactly like `netstat -b`, GlassWire or Little
Snitch. That keeps the project dependency-free, instant to start, and safe to run
anywhere. The trade-off: we see flows, not individual packet payloads, so
content-inspection attacks (SQL/command injection, TCP-flag scans) can't be
asserted on real traffic and live **only** in `--sim`. A raw-socket / Npcap
sniffer could be added behind a flag for true packet-level DPI (it would require
elevation); the `net/` layer is structured so a new source drops in cleanly.

### Defensive by design
BIOSENTINEL X inspects **this host's own** network activity only. The honeypot
binds high (>1024) decoy ports (no elevation, no collision with real services),
and IP blocking is watch-list only unless you explicitly pass `--enforce`.
