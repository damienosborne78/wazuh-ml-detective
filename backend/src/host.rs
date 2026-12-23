//! HostOps — the ONLY place that touches a live Wazuh host.
//!
//! Two operations in this backend are host-coupled:
//!   1. `apply_silences`  — take a desired silence ledger, render the level-0 Wazuh
//!      suppress ruleset, write it onto the wazuh host and HOT-RELOAD `analysisd`
//!      (no manager restart, agents stay connected).
//!   2. `fetch_alert_detail` — read the FULL original alert document off the host for
//!      one dashboard security-alert row (rule + agent + ts + location).
//!
//! Both are abstracted behind this trait so the crate ships with NO knowledge of a
//! specific host, IP, SSH key, or user. Operators plug in their own transport.
//!
//! Two built-ins:
//!   - [`NoopHost`] (the default): every call returns `Err("host not configured")`.
//!     Safe for running the status/AR/delete side of the API against nothing live.
//!   - [`SshHost`]: an SSH transport that reads ALL connection details from the
//!     environment (`WAZUH_SSH_*`) and has NO hardcoded host/IP/key/user defaults. It
//!     returns an error until the operator sets those vars. Use at your own risk and
//!     scope it to a least-privilege key.

use std::process::Stdio;

use serde_json::{json, Value};

use crate::SilenceSpec;

/// Where "talk to the live Wazuh host" happens. Sync on purpose so a custom transport
/// (SSH, an API, a Unix socket) is trivial to implement and easy to test.
pub trait HostOps: Send + Sync {
    /// Apply a desired silence ruleset on the host. `list == []` must mean "remove the
    /// rules file entirely" (an empty `<group>` is a hard Wazuh parse error).
    fn apply_silences(&self, list: &[SilenceSpec]) -> Result<Value, String>;
    /// Fetch the full alert document for (rule, agent, ts, location). Returns a JSON
    /// value; the caller expects `found` + `alert` keys, or a reason string.
    fn fetch_alert_detail(
        &self,
        rule: &str,
        agent: &str,
        ts: &str,
        location: &str,
    ) -> Result<Value, String>;
}

/// Default host that refuses everything. Safe standalone default — no host wired up.
#[derive(Default, Clone)]
pub struct NoopHost;

impl HostOps for NoopHost {
    fn apply_silences(&self, _list: &[SilenceSpec]) -> Result<Value, String> {
        Err("wazuh host not configured — this build's HostOps is a NoopHost".into())
    }
    fn fetch_alert_detail(
        &self,
        _rule: &str,
        _agent: &str,
        _ts: &str,
        _location: &str,
    ) -> Result<Value, String> {
        Err("wazuh host not configured — this build's HostOps is a NoopHost".into())
    }
}

/// Everything an SSH transport needs, read from the environment. NOTE: there is
/// deliberately NO hardcoded host / IP / key / user — this crate must never leak a
/// real deployment.
#[derive(Debug, Clone, Default)]
pub struct SshCfg {
    pub host: String,
    pub port: String,
    pub key: String,
    pub silence_script: String,
    pub alert_script: String,
}

impl SshCfg {
    /// Build from `WAZUH_SSH_HOST`, `WAZUH_SSH_PORT`, `WAZUH_SSH_KEY`,
    /// `WAZUH_SILENCE_SCRIPT`, `WAZUH_ALERT_SCRIPT`. Any missing required var -> Err.
    pub fn from_env() -> Result<Self, String> {
        let get = |k: &str| {
            std::env::var(k)
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.trim().to_string())
        };
        let host = get("WAZUH_SSH_HOST")
            .ok_or_else(|| "WAZUH_SSH_HOST is not set (HostOps::SshHost needs it)".to_string())?;
        let port = get("WAZUH_SSH_PORT")
            .ok_or_else(|| "WAZUH_SSH_PORT is not set (HostOps::SshHost needs it)".to_string())?;
        let key = get("WAZUH_SSH_KEY")
            .ok_or_else(|| "WAZUH_SSH_KEY is not set (HostOps::SshHost needs it)".to_string())?;
        let silence_script = get("WAZUH_SILENCE_SCRIPT").ok_or_else(|| {
            "WAZUH_SILENCE_SCRIPT is not set (HostOps::SshHost needs it)".to_string()
        })?;
        let alert_script = get("WAZUH_ALERT_SCRIPT")
            .ok_or_else(|| "WAZUH_ALERT_SCRIPT is not set (HostOps::SshHost needs it)".to_string())?;
        Ok(Self {
            host,
            port,
            key,
            silence_script,
            alert_script,
        })
    }

    fn ssh_base_args(&self) -> Vec<String> {
        vec![
            "-i".to_string(),
            self.key.clone(),
            "-p".to_string(),
            self.port.clone(),
            "-o".to_string(),
            "BatchMode=yes".to_string(),
            "-o".to_string(),
            "StrictHostKeyChecking=no".to_string(),
            "-o".to_string(),
            "UserKnownHostsFile=/dev/null".to_string(),
            "-o".to_string(),
            "LogLevel=ERROR".to_string(),
            "-o".to_string(),
            "ConnectTimeout=12".to_string(),
            self.host.clone(),
        ]
    }
}

/// JSON shell-single-quote an argument so it survives ssh's re-parse on the host.
fn sh_q(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// An SSH transport. All connection details come from `SshCfg` (env-driven); there are
/// NO built-in defaults. It returns an error until configured.
#[derive(Clone, Default)]
pub struct SshHost {
    pub cfg: SshCfg,
}

impl SshHost {
    pub fn from_env() -> Result<Self, String> {
        Ok(Self {
            cfg: SshCfg::from_env()?,
        })
    }
}

impl HostOps for SshHost {
    fn apply_silences(&self, list: &[SilenceSpec]) -> Result<Value, String> {
        let xml = crate::silences_xml(list);
        // remote argv: $1 = the applier script, $2 = the argc sentinel; xml goes on stdin
        let remote = format!("{} argc={}", sh_q(&self.cfg.silence_script), sh_q(&xml));
        // spawn_blocking: this is a blocking ssh round-trip; don't hold an async core.
        let cfg = self.cfg.clone();
        let output = blocking_ssh(&cfg, &remote, Some(&xml))?;
        parse_host_verdict(&output)
    }

    fn fetch_alert_detail(
        &self,
        rule: &str,
        agent: &str,
        ts: &str,
        location: &str,
    ) -> Result<Value, String> {
        let remote = format!(
            "{} {} {} {} {}",
            sh_q(&self.cfg.alert_script),
            sh_q(rule),
            sh_q(agent),
            sh_q(ts),
            sh_q(location)
        );
        let cfg = self.cfg.clone();
        let output = blocking_ssh(&cfg, &remote, None)?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !output.status.success() {
            return Err(format!(
                "alert-detail resolver failed (exit {:?}): {}{}",
                output.status.code(),
                stdout.trim(),
                if stderr.trim().is_empty() {
                    String::new()
                } else {
                    format!(" | {}", stderr.trim())
                }
            ));
        }
        let t = stdout.trim();
        if t.is_empty() {
            return Err("alert-detail resolver returned empty output".into());
        }
        // the script prints either a JSON document or a NOT_FOUND marker
        if t.starts_with('{') {
            return serde_json::from_str(t)
                .map_err(|e| format!("could not parse alert-detail JSON: {e}"));
        }
        Ok(json!({ "found": false, "reason": t }))
    }
}

/// Run one `ssh <base args> <remote>` command synchronously (call from a blocking
/// context / spawn_blocking). `stdin` is optional and written before waiting.
fn blocking_ssh(cfg: &SshCfg, remote: &str, stdin: Option<&str>) -> Result<std::process::Output, String> {
    use std::io::Write;
    let mut cmd = std::process::Command::new("ssh");
    cmd.args(cfg.ssh_base_args());
    cmd.arg(remote);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().map_err(|e| format!("ssh spawn failed: {e}"))?;
    if let (Some(input), Some(child_stdin)) = (stdin, child.stdin.as_mut()) {
        child_stdin
            .write_all(input.as_bytes())
            .map_err(|e| format!("ssh stdin: {e}"))?;
    }
    child.wait_with_output().map_err(|e| format!("ssh wait: {e}"))
}

/// Parse the apply-silences host verdict. Expected stdout is one JSON line of the shape
/// `{ "ok": true, "reload": 200, "restarted": false, "removed": false, "pid": ... }`.
fn parse_host_verdict(out: &std::process::Output) -> Result<Value, String> {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        return Err(format!(
            "silence applier failed (exit {:?}): {}{}",
            out.status.code(),
            stdout.trim(),
            if stderr.trim().is_empty() {
                String::new()
            } else {
                format!(" | {}", stderr.trim())
            }
        ));
    }
    let line = stdout
        .lines()
        .find(|l| l.trim().starts_with('{'))
        .unwrap_or("");
    if line.is_empty() {
        // script may print OK on a single line without braces; tolerate
        if stdout.trim() == "OK" || stdout.trim().is_empty() {
            return Ok(json!({ "ok": true }));
        }
        return Err(format!("no JSON verdict from applier: {}", stdout.trim()));
    }
    serde_json::from_str(line.trim()).map_err(|e| format!("could not parse applier verdict: {e}"))
}