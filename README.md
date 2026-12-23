# Wazuh ML Detective 🕵️

An **ML-powered anomaly detector** that sits *next to* your Wazuh setup, watches your
hosts' normal behaviour, and flags the moment something looks out of place — then feeds
those flags back into Wazuh as proper alerts.

This is the **whole project**: the Python **sidecar** (does the ML grading) and the
**Rust dashboard backend** (ingests the graded snapshots and serves a live threat-intel
HTTP API with a fail-closed Active-Response gate and persisted delete + silence ledgers).

Think of it like a security dog that gets to know your house's normal sounds, then barks
the instant it hears a footstep that doesn't belong. No rules to write, no whitelists to
maintain — it learns "normal" from your own telemetry and tells you the moment "normal"
starts to look wrong.

It runs as an **external, read-only** container: it **never modifies** your Wazuh raw
logs, has no open ports, and only writes resolved alerts back into Wazuh's queue socket.

> **TL;DR**: point it at your Wazuh archive, let it learn your baseline, and it turns your
> raw logs into a live RED / AMBER / GREEN threat feed — with brain-smart extra bits like
> MITRE ATT&CK coverage, attack correlation, and an optional AI triage assist.

## What it looks like

The live threat-intel dashboard (served by the Rust backend at `http://<host>:8099`):

![Wazuh ML Detective — live threat-intel dashboard](docs/screenshots/dashboard-insights.png)

The full-width alert list — every graded anomaly in one sortable, filterable table
(RED / AMBER / GREEN, per-tier drill-down):

![Wazuh ML Detective — alert list view](docs/screenshots/dashboard-list.png)

---

## Table of contents

1. [What it looks like](#what-it-looks-like)
2. [What is it?](#what-is-it)
3. [Why would I want this?](#why-would-i-want-this)
4. [How it works (the pipeline)](#how-it-works-the-pipeline)
5. [The turnaround: detection steps](#the-turnaround-detection-steps)
6. [Everything it detects](#everything-it-detects)
7. [The really clever bits](#the-really-clever-bits)
8. [Privacy & security (read this)](#privacy--security-read-this)
9. [What it does NOT do](#what-it-does-not-do)
10. [Requirements](#requirements)
11. [Quickstart with Docker](#quickstart-with-docker)
12. [Running it manually (no Docker)](#running-it-manually-no-docker)
13. [Configuration (every setting explained)](#configuration-every-setting-explained)
14. [Wiring it into Wazuh](#wiring-it-into-wazuh)
15. [Active response (auto-blocking)](#active-response-auto-blocking)
16. [Setting up the dashboard (full guide)](#setting-up-the-dashboard-full-guide)
17. [Testing it](#testing-it)
18. [Project layout](#project-layout)
19. [FAQ](#faq)
20. [License](#license)

---

## What is it?

This is the **Wazuh ML sidecar**: a small set of Python programs that work together like
an assembly line. Raw Wazuh events go in one end, and out the other end come **graded
anomaly alerts** (RED = act now, AMBER = take a look, GREEN = all good, this is now normal).

It's designed to be:
- **External** — it never touches your Wazuh config or raw archives. It just reads them.
- **Least-privilege** — read-only on everything except its own little state folder.
- **Lightweight** — pure Python standard library, no torch, no numpy, no bloated image.
  Runs fine on a single CPU core.
- **Self-teaching** — it learns what "normal" means *for your specific hosts*, and keeps
  learning forever.

---

## Why would I want this?

Default Wazuh is great at spotting **known bad things** (signatures, rules, and indicators
of compromise).
That's the part where a rule says "if you see this exact string, it's bad." But it's blind
to **unknown bad things** — the new attack, the weird behaviour, the thing that's never
been seen before and has no rule yet.

That's exactly what ML anomaly detection is built for. This sidecar answers questions like:

- "This server normally talks to 5 IPs. Why is it suddenly dialing a brand new one?"
- "This box normally produces ~10 log lines a minute. Why is it suddenly doing 1,000?"
- "My program always runs `bash` then `ls`. Why did `bash` just run `curl` to a random
  IP without `ls` in between?"
- "A program I've never seen before just started running on my host — what is it?"

Rules-based detection waits for the threat to be *known*. This learns your *normal* and
catches the first sighting of *something else*.

---

## How it works (the pipeline)

The sidecar is a set of small programs (called **stages**) chained together. Each reads
JSON lines from its input, does ONE job, writes JSON lines to its output, and hands it to
the next stage. It's an assembly line for log data.

```
bearer  ->  normalize  ->  tier0  ->  fanout  ->  tier3  ->  corr  ->  writer
(reader)    (cleaner)     (memory)   (splitter)  (AI)      (packer)  (output)
```

Here's each stage in plain English:

| Stage | File | What it actually does |
|-------|------|----------------------|
| **Read** | `bearer.py` | Watches the newest Wazuh archive file and streams new events, one per line. Remembers where it got to (a cursor) so restarts pick up where they left off, not from the beginning. **Read-only.** |
| **Clean** | `normalize.py` | The privacy hero. Scrubs every event: drops passwords/keys/tokens, hashes IPs/usernames/hostnames so they're irreversible, dedupes repeats, and tries to tag each event with a MITRE ATT&CK tactic (see below). |
| **Remember** | `tier0.py` | A tiny in-line classifier that learns from past "yes this was a real threat" verdicts, so similar-looking events get flagged faster next time. Cheap, no AI call, runs every time. |
| **Split** | `fanout.py` | Copies each clean event to TWO parallel detectors at once (rate + sequence) and collects their answers back into one stream. |
| **Detect** | `tier1.py` + `tier2.py` | The core ML. `tier1` watches *rates and novelty* (is this new? is this suddenly too much?). `tier2` watches *sequences* (is this order of events weird?). Both build a persistent baseline of "normal" and flag deviations. |
| **AI assist** | `tier3.py` | *Optional.* ONLY for RED/AMBER hits, asks a DeepInfra LLM for a quick plain-English verdict ("this looks like a brute-force login attempt"). Never called for normal stuff. Caches answers. |
| **Pack** | `corr.py` | Groups related alerts into ONE incident. A brute-force spray firing 50 nearly-identical alarms becomes **one** "Credential Access incident on host X" with a count. Stops alert fatigue. |
| **Output** | `alert_writer.py` | Turns each graded incident into a real Wazuh alert and sends it to the manager's queue socket. Also logs locally and **records every approved alert as a labelled training example** so the sidecar keeps getting smarter. |

Each stage is its own process. If one crashes, the others keep running and the supervisor
(`run.py`) restarts the broken one — a wedged stage can never silently kill your whole feed.

---

## The turnaround: detection steps

Here's the life of one suspicious event, start to finish:

1. **bearer** notices a new line in the Wazuh archive.
2. **normalize** scrubs any passwords/IPs/usernames out of it, and tags it with a MITRE
   tactic (like "Credential Access" or "Persistence").
3. **tier0** checks: have I seen events that looked like this before, and were they real
   threats? If yes and it's super confident, it flags it RED immediately.
4. **fanout** sends it to both **tier1** (rate/novelty) and **tier2** (sequence).
5. Either detector scores it as an anomaly → it becomes a RED or AMBER record.
6. **tier3** (optional) asks the AI for a short "what is this?" one-liner.
7. **corr** checks if this is part of a bigger attack already open, and bundles them together.
8. **alert_writer** posts the alert into Wazuh as DATA, and saves it as a learning sample.

---

## Everything it detects

| Detection type | Detector | What it means |
|----------------|----------|---------------|
| **Novel event** ⭐ | tier1 | A *kind* of event this host never produced before — a program that's not part of the usual routine just started. **New = the interesting unknown.** |
| **Rate spike** ⚡ | tier1 | A sudden burst of something — like 200 failed logins in a minute. The *flood*, not the event type, is the tell. |
| **New destination** 🌐 | tier1 | This host reached an IP it had never contacted in its baseline. New outbound = worth a look. |
| **Sequence anomaly** 🧩 | tier2 | Each event looks normal alone, but the *order* was one never seen before (e.g. a tool call that never normally follows that action). |
| **Baseline confirmed** 🟢 | tier1 | (Informational GREEN) A source that was new has now been seen enough and long enough that it's officially "normal." Not an alert — a "case closed, it's fine now." |

---

## The really clever bits

### 1. It learns "normal" first, then detects (no false-positive flood) 🧠

The #1 problem with home-lab anomaly detectors is they scream at you on day one because
*everything* looks new. This sidecar has a **learning period** (default 1 hour / 500
events, tunable). During that time it just **observes** and builds its baseline — it fires
NOTHING. Only once "normal" is established does it start flagging anomalies.

And it **persists** that baseline to disk, so if the sidecar restarts it doesn't forget
what "normal" was and start screaming again.

> This is the "detection readiness" habit: don't say anything until you actually know what
> "normal" sounds like — or every first contact from a new source is a fake alarm.

### 2. Novel events "grow up" into normal, automatically 🌱

A new key (event-type + agent + source) is flagged **AMBER** when first seen. But if it's
seen at least **N times** (default 5) over at least **M seconds** (default 600), it's
officially absorbed into the baseline as normal (emits a GREEN "now normal" note) and is
**never flagged novel again**. So routine chatter (sca, syscheck, journald) self-degrades
from AMBER to GREEN on its own within ~10 minutes — no manual whitelisting, no hiding.
BUT a *genuinely* new executable or destination still fires AMBER no matter how baselined
the rest of the box is.

### 3. Correlate-before-notify: one attack = one alert 🔗

A single brute-force spray on `sshd` fires the same `novel_event` + `rate_spike` many
times. Without correlation that's 50 Wazuh alerts and 50 emails. This sidecar **bundles**
all related anomalies from the same agent + MITRE tactic into **one incident** (count +
worst grade + member breakdown), like big-boy SOC tools (Palo Alto, CrowdStrike) do. You
get one clear alert per attack, not a flood. RED is never suppressed.

### 4. MITRE ATT&CK coverage map 🗺️

Every event gets a best-effort **MITRE ATT&CK tactic/technique tag** (based on decoder,
location, and log text — things like "Credential Access", "Persistence", "C2"). This gives
you a **blind-spot radar**: you can see WHICH attack tactics your telemetry can actually
observe, and which ones it *can't see* (the honest gaps where an attack could hide).
Benign infrastructure noise (systemd, kernel, dbus) is deliberately left untagged.

### 5. A distilled classifier that learns from your confirmed verdicts 📈

Every RED/AMBER alert you (or the AI) confirm becomes a **labelled training example**,
stored with the exact hashed "shape" (feature shingles) of the event. `tier0` distils all
those into a tiny in-line Naive Bayes model. Next time an event *looks like* one you
already confirmed as a threat, tier0 flags it RED instantly and cheaply — no AI call
needed. The whole system gets smarter the more you use it. This is the "feedback loop"
pattern (the way Fortinet/SentinelOne self-improve), kept lean enough to run on a potato.

### 6. Optional AI triage in plain English 💬

When a RED or AMBER anomaly fires, the sidecar *can* (if you add a DeepInfra API key) ask
an LLM for a short structured verdict — "threat type, severity, confidence, recommendation."
It's **sparse**: only unusual alerts get an AI call, never normal traffic, and identical
situations are cached so they don't re-cost. If the LLM is down, the alert still flows
(just un-annotated) — a triage outage never hides a detection.

---

## Privacy & security (read this) 🔒

- **Read-only on Wazuh.** The sidecar reads your archives/alerts but NEVER writes to them.
- **No raw secrets leave the box.** `normalize.py` drops known-sensitive fields
  (password, token, api_key, authorization, cookies, keys, sessions…) entirely. Any
  remaining identifier-ish strings (IPs, usernames, hostnames) are **irreversibly hashed**
  with a per-deployment salt. The AI tier only ever sees hashed tokens + coarse labels,
  never raw log text or secrets.
- **No listening ports.** The container publishes nothing inbound (they're inside it). It
  only initiates outbound calls (to DeepInfra, if you enable tier3).
- **Fail-closed write-back.** Writing alerts back into Wazuh is **OFF by default**
  (`WRITE_BACK=0`) until you've let a real baseline train. Even when on, only RED hits are
  candidates for forwarding, and the Active-Response gate is fail-closed (a missing state
  file = not armed = nothing forwarded to the blocking path).
- **Least-privilege runtime.** Runs as a non-root user (`mlsc`), not root.
- **OPTIONAL {dashboard, AI, blocking}** — every one of them degrades gracefully to a no-op
  if you don't configure it. The core anomaly pipeline runs with just the env sample
  defaults.

---

## What it does NOT do

To set honest expectations:

- **Not a signature scanner.** It won't catch the exact known CVE strings Wazuh rules
  already cover — let Wazuh's built-in rules do that. This catches the *novel, unknown*
  stuff rules miss.
- **Not a full SOC.** It's an anomaly-detection layer, not a full SIEM replacement. It
  flags behaviour; it doesn't auto-patch systems (though active-response containment ships
  with it, see below).
- **MITRE tagging is coarse.** With unstructured journald you can't perfectly label every
  tactic. It's directionally useful (coverage + grouping), not a precise technique binder.
- **Not magic.** Anomaly detection finds *unusual* behaviour — sometimes unusual is just a
  noisy cron job, not an attack. That's exactly why the "noise share" + triage + your own
  review exist. It makes you smarter; it doesn't remove judgment.
- **Docker build needs internet if you enable tier3.** Otherwise it's fully offline/local.

---

## Requirements

- Python **3.10+** (the sidecar itself; the Docker image bundles 3.12).
- A **Wazuh** deployment whose raw archive JSON feed is at
  `/var/ossec/logs/archives` (the standard location).
- Read access to that archive (the build mounts it **read-only**).
- (Optional) A writeable path to the manager's queue socket for write-back.
- (Optional) A **DeepInfra** API key, if you want the AI triage tier.
- No GPU, no numpy, no torch. CPU-only, stdlib-only.

---

## Quickstart with Docker

This is the smooth path if you run Wazuh via `wazuh-docker` (the official
`wazuh-docker/single-node` compose).

### 1. Copy the sidecar into place

Put this repo's `sidecar/` folder beside your `docker-compose.yml`, and copy the env
sample to a real env file:

```bash
cp sidecar/sidecar.env.example sidecar/sidecar.env
```

### 2. Set a salt (important)

Edit `sidecar/sidecar.env` and replace `REPLACE_WITH_RANDOM_HEX` with a real random value:

```bash
openssl rand -hex 16
```

This salt irreversibly hashes identifiers. Use it once, keep it secret, never change it
after the cache is built.

### 3. Add the service to your compose

Append the `wazuh.mlsidecar` service block (see `sidecar/compose.service.yml` for the
full snippet) alongside your `wazuh.manager`, with these volumes:

```yaml
wazuh.mlsidecar:
  build:
    context: ./sidecar
  environment: [ ...your env... ]
  env_file:
    - ./sidecar/sidecar.env
  volumes:
    - wazuh_logs:/var/ossec/logs:ro        # read-only telemetry
    - wazuh_queue:/var/ossec/queue         # to write resolved alerts back
    - mlsidecar_data:/data                  # its own state
  depends_on:
    - wazuh.manager
```

(A full copy-paste block is in `sidecar/compose.service.yml`.)

### 4. Build and run

```bash
docker compose up -d --build wazuh.mlsidecar
```

Watch it come up and start learning:

```bash
docker logs -f single-node-wazuh.mlsidecar
```

It will sit quietly during its **learning period** (default ~1h/500 events), then start
firing graded anomalies.

---

## Running it manually (no Docker)

Want to run the stages directly (say, to test locally)? The pipeline is just a chain of
JSON-lines stages. From inside `sidecar/`:

```bash
# Set the env the stages expect
export ARCHIVE_DIR=/var/ossec/logs/archives
export CURSOR_DIR=/tmp/mlsc-cursor
export SQLITE_DB=/tmp/mlsc-cache.sqlite
export ANOMALY_SALT=$(openssl rand -hex 16)

# Run the whole thing
python3 run.py
```

Or pipe synthetic events through a single stage to see it work in isolation:

```bash
# Give normalize a fake event and see the scrubbed output
printf '{"decoder":{"name":"sshd"},"location":"/var/log/auth.log","full_log":"sshd failed for root from 203.0.113.5"}' \
  | python3 normalize.py
```

---

## Configuration (every setting explained)

Copy `sidecar/sidecar.env.example` to `sidecar.env` and tune. Here's everything:

| Env var | Default | What it does |
|---------|---------|--------------|
| `ARCHIVE_DIR` | `/var/ossec/logs/archives` | Where Wazuh's raw archive JSON lives (read-only). |
| `CURSOR_DIR` | `/data/cursor` | Where the sidecar stores its "how far have I read" cursor. Its own state. |
| `POLL_SECONDS` | `1.0` | How often to check the archive for new events (seconds). |
| `SQLITE_DB` | `/data/cache/anomaly_cache.sqlite` | The shared SQLite cache (dedupe, corpus, baselines, verdicts, triage). |
| `ANOMALY_SALT` | *(required — set it!)* | Random value for irreversibly hashing identifiers. **Never commit or change it.** |
| `T1_SENSITIVITY` | `0.5` | Tier-1 sensitivity (0–1). Higher = flags more readily. Tune after a real baseline accumulates. |
| `T1_LEARN_SECS` | `3600` | Learning period in seconds: no detection until this much baseline. |
| `T1_LEARN_EVENTS` | `500` | Learning period in events: no detection until this many normal events observed (whichever's later). |
| `T2_SENSITIVITY` | `0.5` | Tier-2 (sequence) sensitivity. |
| `T2_WINDOW` | `4` | Sequence length (n-gram order) tier2 looks at. |
| `CORR_WINDOW_S` | `90` | Correlation window: anomalies within this many seconds of an incident get bundled into it. |
| `CORR_MAX` | `50` | Force-flush an incident after this many members (stops an endless spray). |
| `T0_MIN_SAMPLES` | `10` | Verdicts required before the distilled classifier (`tier0`) is trusted. |
| `T0_CONFIDENCE` | `0.75` | Confidence threshold to auto-upgrade a match to RED. |
| `T0_SHINGLE` | `word` | Feature tokenizer: `word` or `bigram`. |
| `DEEPINFRA_API_KEY` | *(empty)* | **Optional.** If set, tier3 asks DeepInfra for AI triage. Empty = AI tier off (passthrough). |
| `DEEPINFRA_MODEL` | `deepseek-ai/DeepSeek-V4-Flash-0731` | The LLM model for triage. |
| `DEEPINFRA_URL` | DeepInfra chat endpoint | Where triage calls go. |
| `T3_TOKEN_CAP` | `80` | Max output tokens per triage call. |
| `WRITE_BACK` | `0` | **OFF by default.** Set to `1` ONLY after a real baseline is trained, to let solved alerts actually reach the Wazuh manager. |
| `ALSO_LOG` | `1` | Also log every accepted alert to a local file (drives dashboards too). |
| `QUEUE_SOCKET` | `/var/ossec/queue/sockets/queue` | The manager's analysisd socket for write-back. |

**Tuning golden rule:** leave all the defaults until the sidecar has built a genuine
baseline over a few days. Only *then* tune `T1_SENSITIVITY` up or down based on real
false-positive/false-negative volume. Don't tune on day one — you'll be tuning noise.

---

## Wiring it into Wazuh

So Wazuh knows how to read the sidecar's alerts, install two small config files on the
manager:

1. **Decoder** — tells Wazuh's `analysisd` how to parse sidecar events.
   Copy `manager/0400-ml-sidecar-decoder.xml` into the manager's `decoders` dir.

2. **Rules** — maps the grades to levels so RED/AMBER become actionable alerts.
   Copy `manager/placeholder-rules.xml` into the manager's `rules` dir.
   (There's an identical copy at `sidecar/ml_sidecar_rules.xml`.)

What the rules do:

| Grade | Wazuh level | Behaviour |
|-------|-------------|-----------|
| **RED** | 12 (highest) | Emails + a candidate for active response. **Act on this.** |
| **AMBER** | 7 (medium) | Alert raised, no auto-email below threshold. Review. |
| **GREEN / low** | 3 (info) | Informational "this is now normal" note. Not forwarded as trouble. |

---

## Active response (auto-blocking)

`sidecar/ml-contain.sh` is an **optional, reversible** `active-response` script for RED
anomalies. It runs on every agent but **self-filters**: it only reacts if the alert names
*this host*. Actions:

1. **Always**: append an audit/containment record to a local ledger (so you know it ran).
2. **If the alert carries a remote IP**: null-route (blackhole) that address for a timeout,
   and restore it when the timeout expires. Fully reversible.
3. **If no remote IP** (typical on-host novel event): drop a machine-readable quarantine
   marker so the dashboards can show "this host was flagged."

It never does permanent damage — everything is a reversible marker or a time-boxed
network route. Wire it up as a normal Wazuh `<active-response>` block.

---

## Setting up the dashboard (full guide)

This repo bundles a complete, self-contained **live threat-intel web dashboard** (the
same one you've seen in the mitmlab forensics console). It is a pure HTML/JS page
(`frontend/`) served by the **Rust backend** (`backend/`) — the same binary that also
exposes the API. One command to build, one to run, and the dashboard is at
`http://<host>:8099`. No npm, no Node, no CDN, no build step for the UI — works fully
offline.

The dashboard shows: severity "hot now" volume, top talkers, sidecar source health,
security signals, top programs, network destinations (with GeoLite country), threat
alerts (level ≥ 7), a **MITRE ATT&CK coverage** radar, and detection-health noise share.
It includes the **Active Response Protection** toggle (fail-closed, master-password
gated), plus per-row **delete** and **silence** controls.

### 1. Prerequisites

- **Rust** (edition 2021). If you don't have it: `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh` then open a new terminal. That is the *only* prerequisite.
- The **sidecar** running (sections above) so there's data to show.

### 2. Build + run the backend (which serves the dashboard)

```bash
cd backend
cargo build --release
BIND=0.0.0.0:8099 ./target/release/wazuh-ml-detective-backend
```

The backend serves *both* the API and the dashboard. Confirm it's up:
`curl -s http://localhost:8099/api/health` → `wazuh ml detective backend ok`.

> `BIND` sets the address/port (default `0.0.0.0:8099`). `FRONTEND_DIR` overrides where
> the dashboard lives (auto-detected as `../frontend`, then `./frontend`).

### 3. Open the dashboard

In a browser, go to:

```
http://localhost:8099        (or http://<server-ip>:8099 from another machine)
```

You'll land on the full Wazuh threat-intel view.

### 4. Set the master password (first run, required for delete/silence/AR)

Click the **Active Response Protection** toggle in the top-right. On first run it asks
you to **create a master password** (min 12 chars, mixed cases + digits + a symbol).
It's stored hashed on the server and can only be set once. This key gates danger:
deleting alert rows, silencing rules, and arming the protection toggle.

### 5. Connect the sidecar to the backend (make the data flow)

The dashboard is empty until the sidecar pushes its snapshot here. In the sidecar env
(`sidecar/sidecar.env`), set:

```
STATUS_URL=http://127.0.0.1:8099/api/wazuh/status
```

Optional companion endpoints (toggle + delete ledger round-trip):
```
AR_STATE_URL=http://127.0.0.1:8099/api/wazuh/activeresponse
DELETED_URL=http://127.0.0.1:8099/api/wazuh/deleted
```

Restart the sidecar. Within one cycle (~5s) the KPI strip and every card populate with
live data.

> If the backend runs on a different machine than the sidecar, replace `127.0.0.1` with
> the backend's IP. The snapshot it carries is **sanitised, hashed aggregates only** —
> no raw PII, no secrets ever leave the sidecar.

### 6. Optional: wire in a live Wazuh host (silence + full alert detail)

Out of the box the dashboard works with **no Wazuh-host wiring**: status, gate, delete,
and everything on the cards all work. The **silence** and **alert-detail** actions
report "not configured" until you give the backend a way to reach the real host. That's
a deliberate security default — see [`backend/README.md`](backend/README.md) →
**Wiring it to your real Wazuh host** for the `WAZUH_TRANSPORT=ssh` + `WAZUH_SSH_*`
setup and the `HostOps` trait.

### 7. Quick way to run everything at once (sidecar + dashboard, noob edition)

```bash
# dashboard backend (keeps running)
cd backend && cargo build --release && BIND=0.0.0.0:8099 ./target/release/wazuh-ml-detective-backend &

# point the sidecar at it, then run the sidecar
cd ../sidecar && cp sidecar.env.example sidecar.env
#   edit sidecar.env:  STATUS_URL=http://127.0.0.1:8099/api/wazuh/status
export CURSOR_DIR=/tmp/mlsc-cursor SQLITE_DB=/tmp/mlsc-cache.sqlite
python3 run.py

# open http://localhost:8099, set the master password, done
```

For the API reference (every endpoint + auth semantics), see
[`backend/README.md`](backend/README.md).

---

## Testing it

```bash
# 1. Confirm every stage is valid Python
python3 -m py_compile *.py

# 2. Pipe a synthetic event through normalize to see the scrubbed output
printf '{"decoder":{"name":"sshd"},"location":"/var/log/auth.log","full_log":"sshd failed for root from 203.0.113.5"}' \
  | python3 normalize.py

# 3. Run the whole pipeline with a tiny env pointing at tmp state
export CURSOR_DIR=/tmp/mlsc-cursor SQLITE_DB=/tmp/mlsc-cache.sqlite
ANOMALY_SALT=$(openssl rand -hex 16) python3 run.py
```

For a full run producing anomalies, feed it DISTINCT event text and distinct sequences so
dedupe/learning don't collapse the run into "nothing to see."

---

## Project layout

```
wazuh-ml-detective/
├── README.md                  # this file
├── LICENSE
├── manager/                   # Wazuh manager config
│   ├── 0400-ml-sidecar-decoder.xml   # how Wazuh parses sidecar events
│   └── placeholder-rules.xml         # grade -> level mapping
└── sidecar/                   # the sidecar itself
    ├── run.py                 # supervisor: wires + watches the stages
    ├── bearer.py              # read the archive (resumable cursor)
    ├── normalize.py           # privacy scrub + MITRE tag + cache
    ├── tier0.py               # distilled classifier (learns from verdicts)
    ├── fanout.py              # split stream to tier1 + tier2
    ├── tier1.py               # rate / novelty / new-destination detector
    ├── tier2.py               # sequence (n-gram) anomaly detector
    ├── tier3.py               # optional sparse DeepInfra AI triage
    ├── corr.py                # bundle related alerts into one incident
    ├── alert_writer.py        # write graded alerts back to Wazuh (DATA only)
    ├── status_reporter.py     # optional dashboard snapshot push
    ├── signals.py             # optional human-friendly signal extractor
    ├── ml-contain.sh          # optional reversible active-response containment
    ├── Dockerfile             # lean CPU/st stdlib image
    ├── compose.service.yml    # drop-in docker-compose service block
    ├── ml_sidecar_rules.xml   # rules copy (also at manager/)
    ├── sidecar.env.example    # every config knob documented
    └── requirements.txt       # intentionally empty — stdlib only
├── frontend/                 # THE DASHBOARD — served by backend/, no build step
    ├── index.html            # single page, dark threat-intel theme
    └── app.js                # vanilla-JS; polls API, provision/arm/delete/silence
└── backend/                  # the Rust/axum dashboard backend (serves API + frontend/)
    ├── Cargo.toml            # crate manifest (MIT, edition 2021)
    ├── README.md             # quickstart, endpoints, auth model, host wiring
    └── src/
        ├── main.rs           # entrypoint: picks HostOps transport, serves API + static UI
        ├── lib.rs            # state store, ledgers, crypto, all handlers
        └── host.rs           # HostOps trait + NoopHost (default) + SshHost (env)
```

---

## FAQ

**Q: Do I need an LLM/API key?** No. The AI tier is completely optional. Without a
`DEEPINFRA_API_KEY` the sidecar runs full anomaly detection, just without the plain-English
triage one-liners.

**Q: Will this spam me with false positives?** It's built to resist that: it waits through a
learning period, novel events age out into "normal," and correlation bundles sprays into
single incidents. Start with defaults, review, then tune `T1_SENSITIVITY` once you have data.

**Q: Does it touch my actual Wazuh logs?** No. Read-only on the archive, always. Its only
write path is the queue socket, and that's **off by default** (`WRITE_BACK=0`).

**Q: What makes it different from Wazuh's own anomaly plugin?** It's a purpose-built,
self-contained anomaly layer (novelty, rate, sequence, correlation, feedback-learning,
optional AI) that runs as a separate least-privilege container and doesn't depend on your
Wazuh version's plugin. It complements — not replaces — Wazuh's rules.

**Q: Is it heavy?** No. Pure Python stdlib, no ML frameworks, single CPU core, ~small image.

**Q: Can I trust the AI triage?** Treat it as a suggestion, not a verdict. It's given only
hashed tokens and coarse labels (never raw secrets/logs) and clearly returns confidence.
The RED/AMBER grading is done by your own deterministic detectors; the AI is just a helper.

---

## License

MIT — do what you like, just keep the copyright notice. (Not legal advice; if you ship this
for real, use an OSS-appropriate license for your project.)