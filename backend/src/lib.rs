//! Wazuh ML Detective backend (Rust / axum).
//!
//! A standalone thin layer that ingests the graded threat-intel snapshots pushed by the
//! Wazuh ML sidecar and serves a live threat-intel HTTP API for a dashboard:
//!
//!   - `POST /api/wazuh/status` — ingest the sidecar's sanitised snapshot.
//!   - `GET  /api/wazuh`         — read the latest snapshot (deleted+silenced rows hidden).
//!   - Active-Response Protection gate — a validatable on/off switch, fail-closed.
//!   - Server-side delete ledger — persisted, filters rows for every browser/reload.
//!   - Host-side silence ledger — a real Wazuh level-0 suppress rule (via `HostOps`).
//!   - Alert-detail resolver — reads the FULL original alert off the host (via `HostOps`).
//!
//! Nothing sensitive is persisted here: the sidecar already scrubs/hashes before it
//! pushes, this backend keeps the last snapshot in memory and the delete/silence
//! ledgers on disk. Live Wazuh-host operations are behind the [`host::HostOps`] trait so
//! the crate ships with no host/IP/key knowledge.

pub mod host;

use std::sync::Arc;

use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Json, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;

// ---------------------------------------------------------------------------
// time helper (ms)
// ---------------------------------------------------------------------------
fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Shared state
// ---------------------------------------------------------------------------

/// Shared, cloneable handle to the Wazuh state store.
#[derive(Clone, Default)]
pub struct SharedWazuh {
    inner: Arc<RwLock<WazuhState>>,
}

#[derive(Default)]
struct WazuhState {
    last: Option<Value>,
    updated_ms: i64,
    // ---- Active Response Protection arming (fail-closed: default OFF) ----
    ar_armed: bool,
    ar_updated_ms: i64,
    ar_blocks: u64,
    // ---- server-side delete ledger (persisted) ----
    deleted: std::collections::HashSet<String>,
    del_until_ms: i64,
    // ---- host-side SILENCE ledger (persisted): real Wazuh level-0 suppress rules ----
    silences: Vec<SilenceSpec>,
}

impl SharedWazuh {
    pub fn new() -> Self {
        let s = Self::default();
        // Restore persisted deletions + silences so a backend restart keeps them live.
        let del: Vec<String> = deleted_load();
        let sil: Vec<SilenceSpec> = silence_load();
        if let Ok(mut g) = s.inner.try_write() {
            g.deleted = del.into_iter().collect();
            g.silences = sil;
        }
        s
    }

    pub async fn ingest(&self, payload: Value) {
        let now = now_ms();
        let blocks = payload.get("ar_blocks").and_then(|v| v.as_u64());
        let mut g = self.inner.write().await;
        g.last = Some(payload);
        g.updated_ms = now;
        if let Some(n) = blocks {
            g.ar_blocks = n;
        }
    }

    pub async fn ar_state(&self) -> Value {
        let g = self.inner.read().await;
        json!({
            "armed": g.ar_armed,
            "updated_ms": g.ar_updated_ms,
            "blocks": g.ar_blocks,
            "configured": master_configured(),
        })
    }

    pub async fn ar_set(&self, armed: bool) {
        let now = now_ms();
        let mut g = self.inner.write().await;
        g.ar_armed = armed;
        g.ar_updated_ms = now;
    }

    pub async fn del_open_window(&self) {
        let now = now_ms();
        let mut g = self.inner.write().await;
        g.del_until_ms = now + 60_000;
    }

    pub async fn del_window_open(&self) -> bool {
        let g = self.inner.read().await;
        now_ms() < g.del_until_ms
    }

    pub async fn del_add(&self, keys: &[String]) {
        {
            let mut g = self.inner.write().await;
            for k in keys {
                if !k.is_empty() {
                    g.deleted.insert(k.clone());
                }
            }
        }
        // persist best-effort (atomic write)
        let sorted: Vec<String> = {
            let mut v: Vec<String> = self.inner.read().await.deleted.iter().cloned().collect();
            v.sort();
            v
        };
        if let Some(dir) = deleted_file_path().parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let tmp = deleted_file_path().with_extension("tmp");
        if let Ok(j) = serde_json::to_string(&sorted) {
            let _ = std::fs::write(&tmp, j);
            let _ = std::fs::rename(&tmp, deleted_file_path());
        }
    }

    pub async fn snapshot(&self) -> Value {
        let g = self.inner.read().await;
        let mut data = g.last.clone().unwrap_or(Value::Null);
        if let Some(obj) = data.as_object_mut() {
            for arr_key in ["recent_alerts", "security_alerts"] {
                if let Some(arr) = obj.get_mut(arr_key).and_then(|v| v.as_array_mut()) {
                    arr.retain(|rec| {
                        let k = wz_del_key(rec);
                        !g.deleted.contains(&k) && !rec_suppressed(rec, &g.silences)
                    });
                }
            }
        }
        json!({
            "found": g.last.is_some(),
            "updated_ms": g.updated_ms,
            "deleted": g.deleted.len(),
            "silenced": g.silences.len(),
            "data": data,
        })
    }

    pub async fn deleted_keys(&self) -> Value {
        let g = self.inner.read().await;
        let mut v: Vec<String> = g.deleted.iter().cloned().collect();
        v.sort();
        json!({ "keys": v })
    }

    pub async fn silences(&self) -> Value {
        let g = self.inner.read().await;
        json!({
            "count": g.silences.len(),
            "rules_file": "zz_silences.xml",
            "items": g.silences.clone(),
        })
    }

    pub async fn is_silenced(&self, key: &str) -> bool {
        let g = self.inner.read().await;
        g.silences.iter().any(|s| s.key == key)
    }

    pub async fn silences_list(&self) -> Vec<SilenceSpec> {
        self.inner.read().await.silences.clone()
    }

    pub async fn silence_commit(&self, list: Vec<SilenceSpec>) {
        {
            let mut g = self.inner.write().await;
            g.silences = list.clone();
        }
        silence_save(&list);
    }
}

// ---------------------------------------------------------------------------
// Delete-key identity + persistence
// ---------------------------------------------------------------------------

/// Stable identity for an alert/security-signal so deletions are consistent between the
/// dashboard (JS) and this backend.
///   recent_alerts   -> alert|<tier>|<kind>|<key>
///   security_alerts -> wz|<rule>|<agent>|<ts>
pub fn wz_del_key(rec: &Value) -> String {
    let s = |k: &str| rec.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let non_null = |k: &str| {
        rec.get(k)
            .and_then(|v| v.as_str())
            .map(|x| !x.is_empty())
            .unwrap_or(false)
    };
    if rec.get("key").is_some() && non_null("key") {
        format!("alert|{}|{}|{}", s("tier"), s("kind"), s("key"))
    } else if rec.get("kind").is_some() {
        format!(
            "alert|{}|{}|{}|{}|{}",
            s("tier"),
            s("kind"),
            s("ts"),
            rec.get("score").and_then(|v| v.as_f64()).unwrap_or(0.0),
            &s("detail")[..(s("detail").len().min(40))]
        )
    } else if rec.get("rule").is_some() {
        format!("wz|{}|{}", s("rule"), s("agent"))
    } else {
        format!("x|{}|{}", s("ts"), &s("detail")[..(s("detail").len().min(40))])
    }
}

fn deleted_file_path() -> std::path::PathBuf {
    std::path::PathBuf::from(
        std::env::var("WAZUH_DELETED_FILE").unwrap_or_else(|_| "data/wazuh_deleted.json".into()),
    )
}

fn deleted_load() -> Vec<String> {
    std::fs::read_to_string(deleted_file_path())
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Silence ledger
// ---------------------------------------------------------------------------

#[derive(Clone, Serialize, Deserialize, Default, Debug)]
pub struct SilenceSpec {
    #[serde(default)]
    pub key: String,
    /// "wz" = native Wazuh alert (rule+agent) | "ml" = ML sidecar anomaly (kind+agent)
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub rule: String,
    #[serde(default)]
    pub agent: String,
    #[serde(default)]
    pub ml_kind: String,
    /// For PRECISE silences, the exact `ts` of the event that was silenced.
    #[serde(default)]
    pub at: String,
    /// LITERAL substring that must also appear in the event log.
    #[serde(default)]
    pub pat: String,
    #[serde(default)]
    pub desc: String,
    #[serde(default)]
    pub created_ms: i64,
}

fn silence_file_path() -> std::path::PathBuf {
    std::path::PathBuf::from(
        std::env::var("WAZUH_SILENCE_FILE").unwrap_or_else(|_| "data/wazuh_silences.json".into()),
    )
}

fn silence_load() -> Vec<SilenceSpec> {
    std::fs::read_to_string(silence_file_path())
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<SilenceSpec>>(&s).ok())
        .unwrap_or_default()
}

fn silence_save(list: &[SilenceSpec]) {
    if let Some(dir) = silence_file_path().parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let tmp = silence_file_path().with_extension("tmp");
    if let Ok(j) = serde_json::to_string_pretty(list) {
        let _ = std::fs::write(&tmp, j);
        let _ = std::fs::rename(&tmp, silence_file_path());
    }
}

fn xml_esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Render the complete `zz_silences.xml` for the given silences.
/// Empty list => empty string => the actuator removes the file.
pub fn silences_xml(list: &[SilenceSpec]) -> String {
    if list.is_empty() {
        return String::new();
    }
    let mut out = String::from(
        "<!-- Managed by the Wazuh ML Detective dashboard (silence buttons). Do not edit by hand. -->\n\
         <group name=\"local,ml_detective_silence,\">\n",
    );
    for (i, s) in list.iter().enumerate() {
        let id = 100700 + i;
        let desc = if s.desc.trim().is_empty() {
            format!("Silenced from Wazuh ML Detective dashboard ({} {}).", s.scope, s.rule)
        } else {
            s.desc.clone()
        };
        out.push_str(&format!("  <rule id=\"{}\" level=\"0\">\n", id));
        if s.scope == "ml" {
            out.push_str("    <if_sid>100010,100011,100012</if_sid>\n");
            if !s.ml_kind.is_empty() {
                out.push_str(&format!(
                    "    <field name=\"data.ml_kind\">{}</field>\n",
                    xml_esc(&s.ml_kind)
                ));
            }
            if !s.agent.is_empty() {
                out.push_str(&format!(
                    "    <field name=\"data.ml_agent\">{}</field>\n",
                    xml_esc(&s.agent)
                ));
            }
        } else {
            out.push_str(&format!("    <if_sid>{}</if_sid>\n", xml_esc(&s.rule)));
            if !s.agent.is_empty() {
                out.push_str(&format!("    <hostname>{}</hostname>\n", xml_esc(&s.agent)));
            }
            if !s.pat.is_empty() {
                out.push_str(&format!("    <match>{}</match>\n", xml_esc(&s.pat)));
            }
        }
        out.push_str(&format!("    <description>{}</description>\n", xml_esc(&desc)));
        out.push_str("    <group>ml_detective_silence,</group>\n");
        out.push_str("  </rule>\n");
    }
    out.push_str("</group>\n");
    out
}

fn same_target(a: &SilenceSpec, b: &SilenceSpec) -> bool {
    a.scope == b.scope
        && a.rule == b.rule
        && a.agent == b.agent
        && a.ml_kind == b.ml_kind
        && a.pat == b.pat
}

fn derive_signature(alert: &Value) -> Option<(String, String)> {
    if let Some(p) = alert
        .get("syscheck")
        .and_then(|s| s.get("path"))
        .and_then(|v| v.as_str())
    {
        if p.trim().len() >= 6 {
            return Some((p.to_string(), format!("file {p}")));
        }
    }
    let data = alert.get("data");
    for (k, lb) in [("url", "url"), ("srcip", "source IP"), ("file", "file"), ("srcuser", "user")] {
        if let Some(v) = data.and_then(|d| d.get(k)).and_then(|x| x.as_str()) {
            if v.trim().len() >= 6 {
                return Some((v.to_string(), format!("{lb} {v}")));
            }
        }
    }
    None
}

fn rec_suppressed(rec: &Value, silences: &[SilenceSpec]) -> bool {
    if silences.is_empty() {
        return false;
    }
    let rule = rec.get("rule").and_then(|v| v.as_str()).unwrap_or("");
    let kind = rec.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    let agent = rec
        .get("agent")
        .and_then(|v| v.as_str())
        .or_else(|| rec.get("agent_name").and_then(|v| v.as_str()))
        .unwrap_or("");
    let ts = rec.get("ts").and_then(|v| v.as_str()).unwrap_or("");
    silences.iter().any(|s| {
        if !s.pat.is_empty() {
            let rule_ok = s.rule == rule;
            let agent_ok = s.agent.is_empty() || s.agent == agent;
            return rule_ok && agent_ok && !s.at.is_empty() && s.at == ts;
        }
        let agent_ok = s.agent.is_empty() || s.agent == agent;
        if s.scope == "ml" {
            agent_ok && !s.ml_kind.is_empty() && s.ml_kind == kind
        } else {
            agent_ok && !s.rule.is_empty() && s.rule == rule
        }
    })
}

// ---------------------------------------------------------------------------
// Master-password storage (env hash OR provisioned file; sha256, constant-time verify)
// ---------------------------------------------------------------------------

fn hash_file_path() -> std::path::PathBuf {
    std::path::PathBuf::from(
        std::env::var("MASTER_PASSWORD_FILE").unwrap_or_else(|_| "data/ar_master_hash".into()),
    )
}

fn sha256_hex(pw: &str) -> String {
    hex::encode(Sha256::digest(pw.as_bytes()))
}

fn master_configured() -> bool {
    if let Ok(w) = std::env::var("MASTER_PASSWORD_HASH") {
        if !w.trim().is_empty() {
            return true;
        }
    }
    if let Ok(s) = std::fs::read_to_string(hash_file_path()) {
        return !s.trim().is_empty();
    }
    false
}

fn verify_master(pw: &str) -> bool {
    if pw.is_empty() {
        return false;
    }
    let want = if let Ok(w) = std::env::var("MASTER_PASSWORD_HASH") {
        if !w.trim().is_empty() {
            w.trim().to_lowercase()
        } else {
            std::fs::read_to_string(hash_file_path())
                .unwrap_or_default()
                .trim()
                .to_lowercase()
        }
    } else {
        std::fs::read_to_string(hash_file_path())
            .unwrap_or_default()
            .trim()
            .to_lowercase()
    };
    if want.len() != 64 {
        return false;
    }
    let got = sha256_hex(pw);
    let gb = got.as_bytes();
    let wb = want.as_bytes();
    let mut diff = 0u8;
    for i in 0..gb.len() {
        diff |= gb[i] ^ wb[i];
    }
    diff == 0
}

fn provision_master(pw: &str) -> Result<(), String> {
    if verify_master(pw) {
        return Err("password already configured".into());
    }
    let path = hash_file_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, sha256_hex(pw)).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, &path).map_err(|e| e.to_string())
}

fn validate_master_password(pw: &str) -> Result<(), String> {
    let n = pw.chars().count();
    if n < 12 {
        return Err("too short — use at least 12 characters".into());
    }
    if n > 512 {
        return Err("too long — max 512 characters".into());
    }
    let has_upper = pw.chars().any(|c| c.is_uppercase());
    let has_lower = pw.chars().any(|c| c.is_lowercase());
    let has_digit = pw.chars().any(|c| c.is_ascii_digit());
    let has_sym = pw.chars().any(|c| !c.is_alphanumeric());
    let classes = [has_upper, has_lower, has_digit, has_sym]
        .iter()
        .filter(|&&b| b)
        .count();
    if classes < 3 {
        return Err("too weak — use a mix of upper/lowercase, digits and symbols".into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Request types
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
pub struct ArRequest {
    pub armed: bool,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub provision: bool,
    #[serde(default)]
    pub confirm: String,
}

#[derive(Deserialize, Default)]
pub struct VerifyRequest {
    pub password: String,
}

#[derive(Deserialize, Default)]
pub struct DeleteRequest {
    #[serde(default)]
    pub keys: Vec<String>,
    #[serde(default)]
    pub password: String,
}

#[derive(Deserialize, Default)]
pub struct SilenceRequest {
    #[serde(default)]
    pub rec: Value,
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub scope_kind: String,
}

#[derive(Deserialize, Default)]
pub struct SilenceOptionsRequest {
    #[serde(default)]
    pub rule: String,
    #[serde(default)]
    pub agent: String,
    #[serde(default)]
    pub ts: String,
    #[serde(default)]
    pub location: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub is_ml: bool,
}

#[derive(Deserialize, Default)]
pub struct AlertDetailRequest {
    #[serde(default)]
    pub rule: String,
    #[serde(default)]
    pub agent: String,
    #[serde(default)]
    pub ts: String,
    #[serde(default)]
    pub location: String,
}

// ---------------------------------------------------------------------------
// AppState + handlers
// ---------------------------------------------------------------------------

/// App state handed to every handler via `State`.
#[derive(Clone)]
pub struct AppState {
    pub wazuh: SharedWazuh,
    pub host: Arc<dyn host::HostOps>,
}

impl AppState {
    pub fn new(host: Arc<dyn host::HostOps>) -> Self {
        Self {
            wazuh: SharedWazuh::new(),
            host,
        }
    }
}

async fn ar_error(code: StatusCode, msg: &str, extra: Value) -> Response {
    let mut o = json!({ "ok": false, "error": msg });
    if let Some(m) = extra.as_object() {
        for (k, v) in m {
            o[k] = v.clone();
        }
    }
    (code, Json(o)).into_response()
}

/// POST /api/wazuh/status — sidecar pushes its sanitised snapshot here.
pub async fn ingest_status(State(st): State<AppState>, Json(p): Json<Value>) -> impl IntoResponse {
    st.wazuh.ingest(p).await;
    (StatusCode::OK, Json(json!({ "ok": true })))
}

/// GET /api/wazuh — latest snapshot (deleted+silenced rows hidden).
pub async fn get_status(State(st): State<AppState>) -> impl IntoResponse {
    Json(st.wazuh.snapshot().await)
}

/// GET /api/wazuh/activeresponse — AR LED state (no auth; it's just a read of our own state).
pub async fn get_activeresponse(State(st): State<AppState>) -> impl IntoResponse {
    Json(st.wazuh.ar_state().await)
}

/// POST /api/wazuh/activeresponse — toggle AR armed state (master-password gated) or
/// provision the first master password.
pub async fn set_activeresponse(
    State(st): State<AppState>,
    Json(req): Json<ArRequest>,
) -> impl IntoResponse {
    if req.provision {
        if master_configured() {
            return ar_error(
                StatusCode::CONFLICT,
                "master password already set — re-provisioning is not allowed via this endpoint",
                json!({ "need_password": true }),
            )
            .await;
        }
        if req.password != req.confirm {
            return ar_error(StatusCode::BAD_REQUEST, "passwords do not match", json!({})).await;
        }
        if let Err(e) = validate_master_password(&req.password) {
            return ar_error(StatusCode::BAD_REQUEST, &e, json!({ "strength": true })).await;
        }
        if let Err(e) = provision_master(&req.password) {
            return ar_error(StatusCode::INTERNAL_SERVER_ERROR, &e, json!({})).await;
        }
        st.wazuh.ar_set(req.armed).await;
        return (StatusCode::OK, Json(st.wazuh.ar_state().await)).into_response();
    }

    if !master_configured() {
        return ar_error(
            StatusCode::PRECONDITION_REQUIRED,
            "no master password configured yet — provision one first",
            json!({ "provision_required": true }),
        )
        .await;
    }
    if !verify_master(&req.password) {
        return ar_error(
            StatusCode::UNAUTHORIZED,
            "wrong master password",
            json!({ "need_password": true }),
        )
        .await;
    }
    st.wazuh.ar_set(req.armed).await;
    (StatusCode::OK, Json(st.wazuh.ar_state().await)).into_response()
}

/// POST /api/wazuh/verify-password — verify + open the 60s delete window.
pub async fn verify_delete_password(
    State(st): State<AppState>,
    Json(req): Json<VerifyRequest>,
) -> Response {
    if !master_configured() {
        return ar_error(
            StatusCode::PRECONDITION_REQUIRED,
            "no master password configured yet — provision one first",
            json!({ "provision_required": true }),
        )
        .await;
    }
    if verify_master(&req.password) {
        st.wazuh.del_open_window().await;
        (StatusCode::OK, Json(json!({ "ok": true, "window": 60 }))).into_response()
    } else {
        ar_error(
            StatusCode::UNAUTHORIZED,
            "wrong master password",
            json!({ "need_password": true }),
        )
        .await
    }
}

/// POST /api/wazuh/delete — server-side persisted delete of alert keys.
pub async fn delete_alerts(
    State(st): State<AppState>,
    Json(req): Json<DeleteRequest>,
) -> Response {
    if req.keys.is_empty() {
        return ar_error(StatusCode::BAD_REQUEST, "no alert keys supplied", json!({})).await;
    }
    let window_open = st.wazuh.del_window_open().await;
    let authed = window_open || (master_configured() && verify_master(&req.password));
    if !authed {
        if window_open {
            return ar_error(
                StatusCode::UNAUTHORIZED,
                "wrong master password",
                json!({ "need_password": true }),
            )
            .await;
        }
        return ar_error(
            StatusCode::UNAUTHORIZED,
            "master password required (60s window expired)",
            json!({ "need_password": true }),
        )
        .await;
    }
    if master_configured() && !window_open && !req.password.is_empty() && verify_master(&req.password)
    {
        st.wazuh.del_open_window().await;
    }
    st.wazuh.del_add(&req.keys).await;
    (StatusCode::OK, Json(json!({ "ok": true, "deleted": req.keys.len() }))).into_response()
}

/// GET /api/wazuh/deleted — expose the deleted-keys ledger so the sidecar can pull it.
pub async fn get_deleted(State(st): State<AppState>) -> impl IntoResponse {
    Json(st.wazuh.deleted_keys().await)
}

/// GET /api/wazuh/silences — current silence ledger.
pub async fn get_silences(State(st): State<AppState>) -> impl IntoResponse {
    Json(st.wazuh.silences().await)
}

/// POST /api/wazuh/silence-options — tell the UI exactly WHAT can be silenced, narrowest first.
pub async fn silence_options(
    State(st): State<AppState>,
    Json(req): Json<SilenceOptionsRequest>,
) -> Response {
    let agent = req.agent.trim();
    let on_agent = if agent.is_empty() {
        "all agents".to_string()
    } else {
        format!("agent {agent}")
    };
    let mut opts: Vec<Value> = Vec::new();

    // ML sidecar anomaly: kind+agent IS the precise unit.
    if req.is_ml || req.rule.trim().is_empty() {
        let k = req.kind.trim();
        if k.is_empty() {
            return ar_error(StatusCode::BAD_REQUEST, "no anomaly kind supplied", json!({})).await;
        }
        opts.push(json!({
            "kind": "exact", "available": true,
            "label": format!("Only '{k}' anomalies on {on_agent}"),
            "hint": "matches data.ml_kind + data.ml_agent"
        }));
        opts.push(json!({
            "kind": "rule_all", "available": true,
            "label": format!("'{k}' anomalies on every agent"),
            "hint": "drops the agent scope"
        }));
        return (StatusCode::OK, Json(json!({ "ok": true, "options": opts }))).into_response();
    }

    // Native Wazuh alert: try to find a narrower signature than rule+agent.
    let rule = req.rule.trim().to_string();
    let agent_owned = agent.to_string();
    let ts_owned = req.ts.trim().to_string();
    let loc_owned = req.location.trim().to_string();
    let rule_closure = rule.clone();
    let mut pat: Option<(String, String)> = None;
    let mut note = String::new();
    let detail = blocking_host_call(st.host.clone(), move || {
        st.host
            .fetch_alert_detail(&rule_closure, &agent_owned, &ts_owned, &loc_owned)
    })
    .await;
    match detail {
        Ok(v) if v.get("found").and_then(|b| b.as_bool()).unwrap_or(false) => {
            pat = derive_signature(v.get("alert").unwrap_or(&Value::Null));
            if pat.is_none() {
                note = "This event has no distinct identifier (no file path / URL / source IP), so it can only be silenced per rule.".into();
            }
        }
        Ok(_) => note = "Could not load the full event, so the narrow option isn't available.".into(),
        Err(e) => note = format!("Could not load the full event ({e})."),
    }

    if let Some((p, lb)) = &pat {
        opts.push(json!({
            "kind": "exact", "available": true, "pat": p,
            "label": format!("Only {lb} on {on_agent}"),
            "hint": format!("rule {rule} + {lb} — every other alert from rule {rule} still fires")
        }));
    }
    opts.push(json!({
        "kind": "rule_agent", "available": true,
        "label": format!("Any rule {rule} alert on {on_agent}"),
        "hint": "drops the event-level match"
    }));
    opts.push(json!({
        "kind": "rule_all", "available": true,
        "label": format!("Any rule {rule} alert on all agents"),
        "hint": format!("broadest — hides rule {rule} everywhere")
    }));

    (StatusCode::OK, Json(json!({ "ok": true, "options": opts, "note": note }))).into_response()
}

/// POST /api/wazuh/silence — silence one alert AT THE SOURCE via HostOps.
pub async fn silence_alert(
    State(st): State<AppState>,
    Json(req): Json<SilenceRequest>,
) -> Response {
    let window_open = st.wazuh.del_window_open().await;
    let authed = window_open || (master_configured() && verify_master(&req.password));
    if !authed {
        return ar_error(
            StatusCode::UNAUTHORIZED,
            "master password required (60s window expired)",
            json!({ "need_password": true }),
        )
        .await;
    }
    let rec = &req.rec;
    if !rec.is_object() {
        return ar_error(StatusCode::BAD_REQUEST, "no alert record supplied", json!({})).await;
    }
    let s = |k: &str| rec.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();

    let key = if req.key.trim().is_empty() {
        wz_del_key(rec)
    } else {
        req.key.clone()
    };

    let kind_sel = req.scope_kind.trim();
    let is_wz = rec.get("rule").is_some();
    let is_ml = rec.get("kind").is_some();
    if !is_wz && !is_ml {
        return ar_error(StatusCode::BAD_REQUEST, "unrecognised alert record (no rule/kind)", json!({})).await;
    }
    if is_wz && s("rule").is_empty() {
        return ar_error(StatusCode::BAD_REQUEST, "alert has no rule id to suppress", json!({})).await;
    }

    // "exact" needs the REAL event document, resolved from the host.
    let mut pat = String::new();
    let mut pat_label = String::new();
    if kind_sel == "exact" {
        if !is_wz {
            return ar_error(
                StatusCode::BAD_REQUEST,
                "precise silencing applies to native Wazuh alerts (ML anomalies are already narrowed by kind)",
                json!({}),
            )
            .await;
        }
        // Extract owned args so the move-closure doesn't borrow `rec` past this block.
        let host_for_call = st.host.clone();
        let ex_rule = s("rule");
        let ex_agent = s("agent");
        let ex_ts = s("ts");
        let ex_loc = s("location");
        let detail = blocking_host_call(st.host.clone(), move || {
            host_for_call.fetch_alert_detail(&ex_rule, &ex_agent, &ex_ts, &ex_loc)
        })
        .await;
        match detail {
            Ok(v) if v.get("found").and_then(|b| b.as_bool()).unwrap_or(false) => {
                match derive_signature(v.get("alert").unwrap_or(&Value::Null)) {
                    Some((p, lb)) => {
                        pat = p;
                        pat_label = lb;
                    }
                    None => {
                        return ar_error(
                            StatusCode::BAD_REQUEST,
                            "this alert has no narrower signature — only rule+agent silencing is possible",
                            json!({}),
                        )
                        .await;
                    }
                }
            }
            Ok(_) => {
                return ar_error(
                    StatusCode::BAD_REQUEST,
                    "could not load the full event, so it can't be narrowed safely",
                    json!({}),
                )
                .await;
            }
            Err(e) => return ar_error(StatusCode::BAD_GATEWAY, &format!("could not resolve event detail: {e}"), json!({})).await,
        }
    }

    let scoped_agent = if kind_sel == "rule_all" {
        String::new()
    } else if is_wz {
        s("agent")
    } else {
        s("agent_name")
    };

    let pat_at = !pat.is_empty();
    let spec = if is_wz {
        let rule = s("rule");
        let desc = if !pat.is_empty() {
            format!("Silenced from Wazuh ML Detective dashboard: Wazuh rule {rule} on {scoped_agent} for {pat_label} only.")
        } else if scoped_agent.is_empty() {
            format!("Silenced from Wazuh ML Detective dashboard: Wazuh rule {rule} (all agents).")
        } else {
            format!("Silenced from Wazuh ML Detective dashboard: Wazuh rule {rule} on agent {scoped_agent}.")
        };
        SilenceSpec {
            key: key.clone(),
            scope: "wz".into(),
            rule,
            agent: scoped_agent,
            ml_kind: String::new(),
            pat,
            at: if pat_at { s("ts") } else { String::new() },
            desc,
            created_ms: now_ms(),
        }
    } else {
        let k = s("kind");
        let desc = if scoped_agent.is_empty() {
            format!("Silenced from Wazuh ML Detective dashboard: ML {k} (all agents).")
        } else {
            format!("Silenced from Wazuh ML Detective dashboard: ML {k} on agent {scoped_agent}.")
        };
        SilenceSpec {
            key: key.clone(),
            scope: "ml".into(),
            rule: String::new(),
            agent: scoped_agent,
            ml_kind: k,
            pat: String::new(),
            at: String::new(),
            desc,
            created_ms: now_ms(),
        }
    };

    if st.wazuh.silences_list().await.iter().any(|x| same_target(x, &spec)) {
        return (
            StatusCode::OK,
            Json(json!({
                "ok": true, "already": true, "key": key,
                "pat": spec.pat, "desc": spec.desc,
            })),
        )
            .into_response();
    }

    // Build the desired full ruleset and apply it on the host via HostOps.
    let mut list = st.wazuh.silences_list().await;
    list.push(spec.clone());
    let host_for_apply = st.host.clone();
    let list_for_apply = list.clone();
    match blocking_host_call(st.host.clone(), move || host_for_apply.apply_silences(&list_for_apply)).await {
        Ok(verdict) => {
            st.wazuh.silence_commit(list).await;
            (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "key": key,
                    "scope": spec.scope,
                    "pat": spec.pat,
                    "desc": spec.desc,
                    "applied": verdict,
                    "count": st.wazuh.silences_list().await.len(),
                    "note": "Rule dispatched to the Wazuh host.",
                })),
            )
                .into_response()
        }
        Err(e) => ar_error(StatusCode::BAD_GATEWAY, &format!("wazuh host apply failed: {e}"), json!({})).await,
    }
}

/// POST /api/wazuh/alert-detail — full event detail for one security alert (read-only).
pub async fn alert_detail(
    State(st): State<AppState>,
    Json(req): Json<AlertDetailRequest>,
) -> Response {
    if req.rule.trim().is_empty() {
        return ar_error(StatusCode::BAD_REQUEST, "no rule id supplied", json!({})).await;
    }
    let host = st.host.clone();
    let rule = req.rule.trim().to_string();
    let agent = req.agent.trim().to_string();
    let ts = req.ts.trim().to_string();
    let location = req.location.trim().to_string();
    match blocking_host_call(host.clone(), move || {
        host.fetch_alert_detail(&rule, &agent, &ts, &location)
    })
    .await
    {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(e) => ar_error(
            StatusCode::BAD_GATEWAY,
            &format!("wazuh lookup failed: {e}"),
            json!({}),
        )
        .await,
    }
}

/// Run a blocking `HostOps` call off the async runtime (spawn_blocking) so a slow SSH
/// round-trip never stalls the HTTP loop.
async fn blocking_host_call<F>(_host: Arc<dyn host::HostOps>, f: F) -> Result<Value, String>
where
    F: FnOnce() -> Result<Value, String> + Send + 'static,
{
    tokio::task::spawn_blocking(move || f())
        .await
        .map_err(|e| format!("host task join failed: {e}"))?
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

/// Build the full axum router for the Wazuh ML Detective API.
pub fn router(host: Arc<dyn host::HostOps>) -> axum::Router {
    let state = AppState::new(host);
    use axum::routing::{get, post};
    axum::Router::new()
        .route("/api/health", get(|| async { "wazuh ml detective backend ok" }))
        .route("/api/wazuh/status", post(ingest_status))
        .route("/api/wazuh", get(get_status))
        .route("/api/wazuh/activeresponse", get(get_activeresponse).post(set_activeresponse))
        .route("/api/wazuh/verify-password", post(verify_delete_password))
        .route("/api/wazuh/delete", post(delete_alerts))
        .route("/api/wazuh/deleted", get(get_deleted))
        .route("/api/wazuh/silence", post(silence_alert))
        .route("/api/wazuh/silences", get(get_silences))
        .route("/api/wazuh/alert-detail", post(alert_detail))
        .route("/api/wazuh/silence-options", post(silence_options))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wz(rule: &str, agent: &str) -> SilenceSpec {
        SilenceSpec {
            key: format!("wz|{rule}|{agent}"),
            scope: "wz".into(),
            rule: rule.into(),
            agent: agent.into(),
            ml_kind: String::new(),
            pat: String::new(),
            at: String::new(),
            desc: format!("Silenced from Wazuh ML Detective dashboard: Wazuh rule {rule} on agent {agent}."),
            created_ms: 0,
        }
    }

    fn ml(kind: &str, agent: &str) -> SilenceSpec {
        SilenceSpec {
            key: format!("alert|T1|{kind}|{agent}"),
            scope: "ml".into(),
            rule: String::new(),
            agent: agent.into(),
            ml_kind: kind.into(),
            pat: String::new(),
            at: String::new(),
            desc: format!("Silenced from Wazuh ML Detective dashboard: ML {kind} on agent {agent}."),
            created_ms: 0,
        }
    }

    #[test]
    fn xml_shape_is_correct() {
        assert_eq!(silences_xml(&[]), "", "empty ledger must yield empty payload");
        let x = silences_xml(&[wz("510", "monero-miner"), ml("rate_spike", "monero-miner")]);
        assert!(x.contains(r#"<rule id="100700" level="0">"#));
        assert!(x.contains(r#"<rule id="100701" level="0">"#));
        assert!(x.contains("<if_sid>510</if_sid>"));
        assert!(x.contains("<hostname>monero-miner</hostname>"));
        assert!(x.contains("<if_sid>100010,100011,100012</if_sid>"));
        assert!(x.contains(r#"<field name="data.ml_kind">rate_spike</field>"#));
        assert!(x.contains(r#"<field name="data.ml_agent">monero-miner</field>"#));
        let bad = SilenceSpec { desc: "a<b&c\"d".into(), ..wz("510", "x") };
        let e = silences_xml(&[bad]);
        assert!(e.contains("a&lt;b&amp;c&quot;d"), "xml must be escaped: {e}");
    }

    #[test]
    fn rec_suppressed_mirrors_generated_rules() {
        let sil = vec![wz("510", "monero-miner"), ml("rate_spike", "monero-miner")];
        assert!(rec_suppressed(&json!({"rule":"510","agent":"monero-miner"}), &sil));
        assert!(!rec_suppressed(&json!({"rule":"510","agent":"other"}), &sil));
        assert!(!rec_suppressed(&json!({"rule":"5402","agent":"monero-miner"}), &sil));
        assert!(rec_suppressed(&json!({"kind":"rate_spike","agent_name":"monero-miner"}), &sil));
        assert!(!rec_suppressed(&json!({"kind":"novel_event","agent_name":"monero-miner"}), &sil));

        let mut pr = wz("550", "whale-alerts");
        pr.pat = "/etc/resolv.conf".into();
        pr.at = "2026-12-16T00:57:27.278+0000".into();
        let prl = vec![pr];
        assert!(rec_suppressed(&json!({"rule":"550","agent":"whale-alerts","ts":"2026-12-16T00:57:27.278+0000"}), &prl));
        assert!(!rec_suppressed(&json!({"rule":"550","agent":"whale-alerts","ts":"2026-12-15T00:57:21.839+0000"}), &prl));

        assert!(!rec_suppressed(&json!({"rule":"510","agent":"monero-miner"}), &[]));
        let all = vec![wz("510", "")];
        assert!(rec_suppressed(&json!({"rule":"510","agent":"anything"}), &all));
    }

    #[test]
    fn wz_del_key_stable_identity() {
        assert_eq!(
            wz_del_key(&json!({"tier":"t1","kind":"rate_spike","key":"kx"})),
            "alert|t1|rate_spike|kx"
        );
        assert_eq!(
            wz_del_key(&json!({"rule":"510","agent":"box1"})),
            "wz|510|box1"
        );
    }

    #[tokio::test]
    async fn snapshot_hides_deleted_and_silenced() {
        let w = SharedWazuh::new();
        w.ingest(json!({
            "recent_alerts": [
                {"tier":"t1","kind":"rate_spike","key":"a","agent_name":"box1","score":0.9},
                {"tier":"t1","kind":"novel_event","key":"b","agent_name":"box1","score":0.7}
            ],
            "security_alerts": [
                {"rule":"510","agent":"box1","level":10}
            ]
        }))
        .await;
        w.del_add(&["alert|t1|rate_spike|a".to_string()]).await;
        let got = w.snapshot().await;
        let recent = got["data"]["recent_alerts"].as_array().unwrap();
        assert_eq!(recent.len(), 1, "deleted row must be hidden");
        assert_eq!(recent[0]["key"], "b");
        let sec = got["data"]["security_alerts"].as_array().unwrap();
        assert_eq!(sec.len(), 1);
    }

    #[tokio::test]
    async fn ar_is_fail_closed() {
        let w = SharedWazuh::new();
        let s = w.ar_state().await;
        assert_eq!(s["armed"], false, "AR must default OFF (fail-closed)");
    }
}