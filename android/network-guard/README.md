# GraphBurn

**IOC-aware Android network monitor** — a **standalone Android application** (Kotlin, Jetpack Compose, local VPN).  
It lives in the **Pegasus Detector** monorepo as a **separate app** (different package, different runtime). For **authorized security research only**.

**Pegasus Detector** (desktop, Python / PyQt) and **GraphBurn** (this app) do not embed each other. Optional **ADB bridge** (TCP, JSON lines) lets an external desktop tool query status, signals, and blocklists when you run `adb forward` — same pattern as many debug tools, not a hard dependency.

---

## Architecture overview

```
┌─────────────────────────────────────────────────────────┐
│                    ANDROID DEVICE                        │
│                                                          │
│  ┌──────────────┐  ┌──────────────┐  ┌───────────────┐   │
│  │ GuardVpnSvc  │  │ SensorMonitor│  │ SystemEvent │   │
│  │ DNS+TCP+JA3  │  │ AppOps poll  │  │ Monitor     │   │
│  └──────┬───────┘  └──────┬──────┘  └──────┬──────┘   │
│         │                 │                  │         │
│         └────────┬────────┴──────────────────┘         │
│                  ▼                                      │
│         ┌────────────────┐                              │
│         │   Signal Bus   │  ← DetectionSignal events   │
│         └───────┬────────┘                              │
│                 ▼                                       │
│  ┌──────────────────────────┐  ┌────────────────────┐  │
│  │   Correlation Engine     │  │  Behavior Baseline │  │
│  │   4 rules + risk scorer  │  │  z-score drift     │  │
│  └──────────┬───────────────┘  └─────────┬──────────┘  │
│             ▼                            ▼              │
│  ┌──────────────────────────────────────────┐          │
│  │        Detection Orchestrator            │          │
│  └──────────────────┬───────────────────────┘          │
│                     ▼                                   │
│  ┌───────────────┐ ┌───────────────┐ ┌─────────────┐   │
│  │ Response Eng. │ │ ThreatIntel   │ │ Device      │   │
│  │ block/kill    │ │ feeds + IOC   │ │ Auditor     │   │
│  └───────────────┘ └───────────────┘ └─────────────┘   │
│                     │                                   │
│                     ▼                                   │
│         ┌────────────────────┐                          │
│         │  ADB Bridge Svc  │  TCP :38862               │
│         │  JSON-line proto │                          │
│         └─────────┬────────┘                          │
└───────────────────┼────────────────────────────────────┘
                    │ adb forward tcp:38862 tcp:38862
                    ▼
┌───────────────────────────────────────────────────┐
│     DESKTOP (any TCP client — e.g. Pegasus Detector │
│     automation, scripts, or custom tooling)       │
│     → localhost:38862 → JSON commands             │
└───────────────────────────────────────────────────┘
```

---

## Subsystems (11)

| # | Subsystem | Key files | Description |
|---|-----------|-----------|-------------|
| 1 | **VPN service** | `vpn/GuardVpnService.kt` | Split/full tunnel, DNS intercept, TCP RST, JA3, `NetworkMonitor` |
| 2 | **Blocklist** | `data/BlocklistRepository.kt` | Seed JSON, user file merge, SAF / URL import, bridge domain merge |
| 3 | **Signal bus** | `detection/SignalBus.kt` | Shared event backbone; `DetectionSignal` + rolling window |
| 4 | **Correlation** | `detection/CorrelationEngine.kt` + rules | Beacon, post-notif burst, sensor-no-UI, idle activity |
| 5 | **Risk scorer** | `detection/RiskScorer.kt` | Weighted aggregation → `RiskAssessment` |
| 6 | **Orchestrator** | `detection/DetectionOrchestrator.kt` | Wires bus, correlation, risk |
| 7 | **Sensor monitor** | `monitor/SensorMonitor.kt` | AppOps-based mic/camera/location background use |
| 8 | **System events** | `monitor/SystemEventMonitor.kt` | Screen, power, packages, etc. |
| 9 | **Device auditor** | `audit/DeviceAuditor.kt` | Security checks → `AuditReport` |
| 10 | **Threat intel** | `threat/ThreatIntelManager.kt` | Feeds, JSON/STIX2/plaintext, disk cache, O(1) lookup |
| 11 | **Behavior baseline** | `baseline/BehaviorBaseline.kt` | Profiles, drift signals |

## Response and forensics

- **ResponseEngine** — notifications, runtime IP/domain block sets, kill-switch, forensic snapshot trigger, escalation metadata.
- **ForensicsSnapshot** — ZIP export (`forensic_snapshots/`) with signals, risk, audit, device, network, baseline drift, timeline.

## UI (Jetpack Compose)

| Screen | Features |
|--------|----------|
| **Dashboard** | Risk arc gauge, kill-switch / pending actions, VPN toggle, stats, audit + baseline summary |
| **Alerts** | Filter chips, signal cards (batched by type when many repeats) |
| **Audit** | Score ring, grouped checks, expandable recommendations |
| **Settings** | VPN mode, blocklist, feeds, kill-switch / auto kill-switch, snapshots, baseline reset, about |

---

## ADB bridge protocol

Desktop ↔ device over a **local TCP** socket after port forward. **Optional** — GraphBurn works fully without it.

### Setup

```bash
adb forward tcp:38862 tcp:38862
# Desktop client connects to localhost:38862
```

### Transport

- **TCP**, one JSON object per line (newline-delimited).
- **Request → response** (1:1) for commands.
- **`SUBSCRIBE`** on a connection: server may push extra lines with `id: "event"` and `cmd: "SIGNAL"` (and `WELCOME` on connect).

### Commands (v1)

| Command | Params | Description |
|---------|--------|-------------|
| `PING` | — | Heartbeat, version / protocol / uptime |
| `GET_STATUS` | — | VPN, risk category/score, kill-switch, signal count |
| `GET_SIGNALS` | `since`, `limit` | Recent signals (epoch filter, cap 500) |
| `GET_AUDIT` | — | Latest `AuditReport` as JSON |
| `TRIGGER_AUDIT` | — | Run full audit, return same shape as `GET_AUDIT` |
| `TRIGGER_SNAPSHOT` | — | Create forensic ZIP under `filesDir/forensic_snapshots/` |
| `GET_SNAPSHOT_LIST` | — | List snapshot files |
| `PULL_SNAPSHOT` | `filename` | Base64 ZIP (max 50MB) |
| `PUSH_BLOCKLIST` | `domains` (comma-separated) | Merge domains into user blocklist |
| `GET_BLOCKLIST_STATS` | — | Rule count + last update epoch |
| `SET_KILL_SWITCH` | `enabled` | `true` / `false` |
| `SET_VPN_MODE` | `mode` | `simple` or `full` (preference for next VPN start) |
| `GET_BASELINE` | — | Maturity %, known destinations, observations |
| `RESET_BASELINE` | — | Clear learned baseline |
| `REFRESH_FEEDS` | — | Fetch all enabled threat feeds |
| `SUBSCRIBE` | — | Push `SIGNAL` events on this socket |
| `UNSUBSCRIBE` | — | Stop push |

### Example session

```json
{"id":"1","cmd":"PING","params":{}}
```

```json
{"id":"1","status":"ok","cmd":"PING","data":{"pong":true,"version":"3.0.0-research","protocol":1,"uptime":12345},"ts":1700000000}
```

```json
{"id":"2","cmd":"GET_STATUS","params":{}}
```

```json
{"id":"2","status":"ok","cmd":"GET_STATUS","data":{"vpnRunning":true,"vpnMode":"simple","riskCategory":"LOW","riskScore":12.5,"killSwitchActive":false,"signalCount":3,"uptime":12346},"ts":1700000001}
```

After `SUBSCRIBE`, the server may send:

```json
{"id":"event","status":"ok","cmd":"SIGNAL","data":{"type":"beacon_detected","severity":"HIGH","source":"CORRELATION","description":"...","timestamp":1700000010},"ts":1700000010}
```

---

## Build and run

```bash
cd android/network-guard
./gradlew assembleDebug
# Windows: gradlew.bat assembleDebug
```

Install:

```bash
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

Bridge (after app process starts — service is started from `NetworkGuardApp`):

```bash
adb forward tcp:38862 tcp:38862
echo '{"id":"1","cmd":"PING","params":{}}' | nc localhost 38862
```

---

## Blocklist JSON schema

```json
{
  "version": 1,
  "ips": ["203.0.113.1"],
  "domains": ["example.org"]
}
```

Bundled seed: `app/src/main/assets/blocklist_seed.json`.

---

## Limitations

- Does not block zero-click exploit chains by itself; keep OS and apps patched.
- IOCs rotate; lists are illustrative unless you maintain them.
- Large IP blocklists can hit Android per-VPN route limits; full-tunnel mode trades off differently.

---

## License

Align with the parent repository (e.g. MIT) unless specified otherwise.
