# Wazuh ML Detective · backend (Rust / axum)

The **server half** of the Wazuh ML Detective dashboard. It is a thin, self-contained
Rust HTTP service that sits between the ML sidecar and the web dashboard. The sidecar
does the heavy ML grading, this backend stores the latest snapshot, and it guards the
two "dangerous" dashboard actions (deleting alerts, silencing alerts) with a master
password and only ever touches your real Wazuh host through a pluggable trait.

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

```
wazuh-ml-detective-backend/
├── Cargo.toml            # crate manifest (MIT)
├── .gitignore            # target/, data/, Cargo.lock
├── src/
│   ├── main.rs           # entrypoint: picks a HostOps transport, starts the server
│   ├── lib.rs            # state store, silence/delete ledgers, crypto, ALL handlers
│   └── host.rs           # HostOps trait + NoopHost (default) + SshHost (env-driven)
└── data/                 # created at runtime (gitignored): ledgers + master-pw hash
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
| `MASTER_PASSWORD_FILE` | override the stored-hash path (default `data/ar_master_hash`) |
| `WAZUH_DELETED_FILE` | override delete ledger path (default `data/wazuh_deleted.json`) |
| `WAZUH_SILENCE_FILE` | override silence ledger path (default `data/wazuh_silences.json`) |

`SshHost` refuses to start unless every `WAZUH_SSH_*` var is set — missing vars cause a
clear error and a fallback to `NoopHost` rather than a silent mis-config.

---

## Building & running

Requirements: Rust (edition 2021), `cargo`. Deps: axum 0.7, tokio 1, serde, serde_json,
sha2, hex, tower-http, tracing.

```bash
# build
cargo build --release

# test (unit tests: XML generation, silence match, delete-key identity, AR fail-closed)
cargo test

# run (default: NoopHost — safe, no host wiring)
BIND=0.0.0.0:8099 ./target/release/wazuh-ml-detective-backend
```

Then provision a master password (see above), and you're live. The sidecar should
`POST /api/wazuh/status` on your ingest schedule.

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