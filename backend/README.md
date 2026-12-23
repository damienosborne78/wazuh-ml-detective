# Wazuh ML Detective · backend (Rust / axum)

The **server half** of the Wazuh ML Detective dashboard. It is a thin, self-contained
Rust HTTP service that sits between the ML sidecar and the web dashboard. The sidecar
does the heavy ML grading, this backend stores the latest snapshot, and it guards the
two "dangerous" dashboard actions (deleting alerts, silencing alerts) with a master
password and only ever touches your real Wazuh host through a pluggable trait.

This crate **also serves the dashboard**: a self-contained, no-build vanilla-JS web
page (the `frontend/` folder one level up) is mounted at `/` by the backend, so the
Rust binary *is* the dashboard server. You build it, run it, open `http://<host>` in a
browser, and the dashboard appears — no separate frontend build, no npm, no CDN, no
internet needed.

> Plain-English version: "my Wazuh box is a noisy boi. This little Rust API remembers
> the last clean grade, lets the dashboard hide false positives without losing them,
> and only talks to the real Wazuh host when you explicitly wire it up."

---

## What this actually does

| What | How it works | Why you care |
|---|---|---|
| **Ingest the ML snapshot** | Sidecar `POST`s a graded snapshot every cycle to `/api/wazuh/status` | The dashboard always shows the latest ML view |
| **Serve the snapshot** | `GET /api/wazuh` returns the last snapshot, minus rows you deleted or silenced | Single source of truth for the UI |
| **Active Response (AR) gate** | An on/off "armed" switch, **fail-closed** (defaults OFF), master-password protected | You can't accidentally nuke your box from a mis-click |
| **Delete ledger** | You can permanently hide an alert row. It's persisted to disk so a restart doesn't bring it back | Stop re-seeing the same false positive forever |
| **Silence ledger** | You can silence an alert **at the source** (push a Wazuh `level=0` suppress rule and hot-reload) | Mute a noisy rule properly, not just hide it on-screen |
| **Alert detail** | Look up the full original alert document from the host | See exactly what the ML flagged |

Everything that needs a **live Wazuh host** (writing silence rules, reading full alert
detail) lives behind the `HostOps` trait. Out of the box this crate runs with a
`NoopHost` that says "not configured" — so the whole status / gate / delete side of the
API works with **zero host wiring**, and you can't accidentally leak a host config.

---

## Project layout

This crate lives at `backend/` inside the `wazuh-ml-detective` repo, with the dashboard
one folder up:

```
wazuh-ml-detective/
├── frontend/              # THE DASHBOARD (index.html + app.js) — served by this backend
│   ├── index.html         # single page, embedded CSS, dark threat-intel theme
│   └── app.js             # vanilla-JS, polls the API below every 5s; provision/arm/delete/silence
└── backend/               # THIS crate
    ├── Cargo.toml         # crate manifest (MIT)
    ├── .gitignore         # target/, data/, Cargo.lock
    ├── src/
    │   ├── main.rs        # entrypoint: picks HostOps transport, serves API + static frontend
    │   ├── lib.rs         # state store, silence/delete ledgers, crypto, ALL handlers
    │   └── host.rs        # HostOps trait + NoopHost (default) + SshHost (env-driven)
    └── data/              # created at runtime (gitignored): ledgers + master-pw hash
```

---

## The security model (read this)

### Fail-closed Active Response
The AR "armed" bit defaults to **OFF**. Arming/disarming requires the **master
password**. If no master password has ever been set, the gate refuses with
`provision_required` until you provision one. There is no backdoor, no default
password, no way to arm through a read.

### Master password (sha256, constant-time compare)
You set it **once** on first provision:

```
POST /api/wazuh/activeresponse
{ "provision": true, "armed": false,
  "password": "Your-New-Long-Pass!42", "confirm": "Your-New-Long-Pass!42" }
```

It must be ≥12 chars with at least 3 of: upper / lower / digit / symbol. The stored hash
lives in `data/ar_master_hash` (0600 perms, written atomically). Compare is
constant-time to avoid timing attacks.

> **Important:** provisioning is **one-way**. Re-provisioning a new password is not
> allowed through the API. If you lose the password, delete `data/ar_master_hash`
> manually on the server.

### Delete + silence share one "verified" 60-second window
To delete or silence you must either (a) have a fresh password verify within the last
60s, or (b) send the master password inline. Endpoints are individually clamped by a
`need_password` / `provision_required` / `Unauthorized` response so the UI can prompt.

### Zero secrets in the repo
The crate contains **no** hardcoded host, IP, SSH key, username, or password.
Host wiring is 100% environment-driven and only used when you opt into the SSH host.

---

## Wiring it to your real Wazuh host (optional)

You don't have to. With the default transport the whole API works except
`/api/wazuh/silence`, `/api/wazuh/silence-options` (the exact-match part) and
`/api/wazuh/alert-detail`, which return `not configured`.

To enable the real host transport, set `WAZUH_TRANSPORT=ssh` plus the env vars below.
Every value is read from the environment at startup; **the crate never embeds them**.

| Env var | Meaning |
|---|---|
| `WAZUH_TRANSPORT` | `ssh` to enable; anything else => `NoopHost` |
| `WAZUH_SSH_HOST` | ssh host / IP your Wazuh `analysisd` will accept |
| `WAZUH_SSH_PORT` | ssh port |
| `WAZUH_SSH_KEY` | absolute path to the ssh private key on the **server** |
| `WAZUH_SILENCE_SCRIPT` | path on the host to the apply-silences helper |
| `WAZUH_ALERT_SCRIPT` | path on the host to the alert-detail helper |
| `BIND` | e.g. `0.0.0.0:8099` (default) |
| `FRONTEND_DIR` | where the dashboard lives (default: auto-detected as `../frontend` then `./frontend`) |
| `MASTER_PASSWORD_FILE` | override the stored-hash path (default `data/ar_master_hash`) |
| `WAZUH_DELETED_FILE` | override delete ledger path (default `data/wazuh_deleted.json`) |
| `WAZUH_SILENCE_FILE` | override silence ledger path (default `data/wazuh_silences.json`) |

`SshHost` refuses to start unless every `WAZUH_SSH_*` var is set — missing vars cause a
clear error and a fallback to `NoopHost` rather than a silent mis-config.

---

## Building & running the dashboard

Requirements: **Rust** (edition 2021) + `cargo`. Deps: axum 0.7, tokio 1, serde,
serde_json, sha2, hex, tower-http, tracing. The dashboard itself is plain HTML/JS — no
Node, no npm, no CDN, works fully offline.

> **Small note for absolute beginners:** if you don't have Rust installed,
> [install it in one command](https://rustup.rs): `curl --proto '=https' --tlsv1.2 -sSf
> https://sh.rustup.rs | sh` then open a new terminal. That's the only prerequisite for
> the whole dashboard.

```bash
# 1. build the backend (from inside the backend/ folder)
cd backend
cargo build --release

# 2. test it still works
cargo test

# 3. run it (default: NoopHost — safe, no Wazuh host wiring needed yet)
BIND=0.0.0.0:8099 ./target/release/wazuh-ml-detective-backend
```

Now open a browser to:

```
http://localhost:8099
```

That's your dashboard. Because this backend **serves the dashboard itself** (mounted
at `/`), there is nothing else to install or build for the UI.

### First-run checklist (2 minutes, click-click-click)
1. **Set a master password** — click **"set master password"** in the top-right. This
   is the key that protects delete + active-response. Pick a strong one.
2. **See data** — the cards stay empty until the sidecar pushes a snapshot. Point your
   sidecar's `STATUS_URL` at `http://<host>:8099/api/wazuh/status` (the quickstart
   below shows exactly how), and within a cycle the dashboard fills in.
3. **(Optional) Arm active-response** — "arm" is the protection gate. It's **off by
   default** and stays off until you explicitly arm it with your master password.

Once armed, the dashboard can delete ("del" buttons) and silence (security-signal
"silence" buttons) — each prompts for the master password. With the default `NoopHost`,
deletes + the gate work, but "silence" and "detail" report "not configured" until you
wire a real host (previous section).

---

## Quickstart: run the WHOLE stack (sidecar + dashboard), noob edition

This runs the ML sidecar and this dashboard together, end to end — the way a fresh
user would on one machine.

Requirements: the sidecar needs your **Wazuh archive** (or any folder of JSON events it
can read). It's read-only on telemetry.

```bash
# 1. build + run the dashboard backend
cd backend
cargo build --release
BIND=0.0.0.0:8099 ./target/release/wazuh-ml-detective-backend &   # keep this running

# 2. configure the sidecar to POST to this backend
cd ../sidecar
cp sidecar.env.example sidecar.env
# edit sidecar.env and set:
#   STATUS_URL=http://127.0.0.1:8099/api/wazuh/status
#   (optionally AR_STATE_URL=http://127.0.0.1:8099/api/wazuh/activeresponse
#    and DELETED_URL=http://127.0.0.1:8099/api/wazuh/deleted)
# replace REPLACE_WITH_RANDOM_HEX with:  openssl rand -hex 16

# 3. run the sidecar (seconds, stdlib only — no heavy deps)
export CURSOR_DIR=/tmp/mlsc-cursor SQLITE_DB=/tmp/mlsc-cache.sqlite
python3 run.py

# 4. open the dashboard
#    -> http://localhost:8099
```

Set the master password via the **"set master password"** button, and within a sidecar
cycle the cards, severity bars, signal health, agents and the rest populate with real
data.

For the canonical Docker deployment of the sidecar, see the repo-root `README.md` →
**Quickstart with Docker**; the only difference is `STATUS_URL` points at this backend.

---

## API reference

| Method | Path | AUTH | Purpose |
|---|---|---|---|
| GET | `/api/health` | none | liveness check |
| POST | `/api/wazuh/status` | none | ingest the ML snapshot |
| GET | `/api/wazuh` | none | latest snapshot (deleted+silenced hidden) |
| GET | `/api/wazuh/activeresponse` | none | read AR state |
| POST | `/api/wazuh/activeresponse` | master (or provision) | arm/disarm AR / provision master |
| POST | `/api/wazuh/verify-password` | none (input=password) | verify + open 60s delete window |
| POST | `/api/wazuh/delete` | window or master | persist-delete alert keys |
| GET | `/api/wazuh/deleted` | none | the delete ledger keys |
| GET | `/api/wazuh/silences` | none | current silence ledger |
| POST | `/api/wazuh/silence` | window or master | silence an alert at the source |
| POST | `/api/wazuh/silence-options` | none | what CAN be silenced (narrowest first) |
| POST | `/api/wazuh/alert-detail` | none | full original alert doc |

### Auth semantics
- **provision** → `POST /api/wazuh/activeresponse` with `provision:true`. Returns
  `409` if a password already exists (one-way, non-reprovisionable via API).
- **verify** → `POST /api/wazuh/verify-password`. Right password => `{ok:true, window:60}`.
- **need auth (delete/silence)** → send `password` inline, or rely on a fresh verify.
  Wrong / expired => `401 { ok:false, need_password:true }`.

### Delete-key identity (`wz_del_key`)
Rows are identified with a **stable** string so the dashboard and backend agree:
- `recent_alerts` → `alert|<tier>|<kind>|<key>` (or the longer ts/score/detail form)
- `security_alerts` → `wz|<rule>|<agent>`
- fallback → `x|<ts>|<detail≤40>`

### Silence rules ("narrowest first")
For a native Wazuh alert the API tries to resolve the full event and offers:
1. **exact** — only that specific file/URL/source-IP on that agent (if resolvable)
2. **rule_agent** — every `rule X` alert on agent Y
3. **rule_all** — every `rule X` alert on every agent

For ML anomalies it offers kind scope (that `ml_kind` on this agent, or on all).
`silence-options` returns these; `silence` applies the chosen one.

The silence ledger renders a Wazuh **`level=0` suppress ruleset** (`zz_silences.xml`)
with rule IDs in the dedicated `100700+` block (clear of the sidecar's `100010-100012`),
then `apply_silences` ships it to the host and hot-reloads `analysisd` (agents stay
connected — no manager restart). An **empty** ledger removes the rules file entirely
(an empty `<group>` would be a Wazuh parse error, so empty => delete file).

---

## `HostOps` — the only place a live host is ever mentioned

```rust
pub trait HostOps: Send + Sync {
    fn apply_silences(&self, list: &[SilenceSpec]) -> Result<Value, String>;
    fn fetch_alert_detail(&self, rule, agent, ts, location) -> Result<Value, String>;
}
```

- `NoopHost` (default): returns `Err("not configured")`. Safe standalone.
- `SshHost`: reads every connection detail from the environment; refuses to start
  without all vars set. Use a **least-privilege ssh key** scoped to only what the two
  scripts need.

Implement `HostOps` yourself (HTTP-to-Wazuh API, a socket, a message queue) and pass it
to `router(host)` — the rest of the crate never needs to know *how* the host is reached.

---

## MIT License

Copyright (c) 2026. Released under the MIT License — see `LICENSE`.