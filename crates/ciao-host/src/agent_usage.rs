//! On-demand, read-only quota probes. Only the normalized result enters the cache or RPC.
use std::{
    ffi::OsStr,
    future::Future,
    path::Path,
    process::{Output, Stdio},
    sync::Arc,
    time::Duration,
};

use anyhow::Result;
use futures_util::{
    FutureExt,
    future::{BoxFuture, Shared},
};
use parking_lot::Mutex;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    time::{Instant, timeout, timeout_at},
};

use crate::{
    agent_protocol::parse_version,
    agy_integration,
    claude_history::rfc3339_seconds,
    claude_integration,
    codex_adapter::PINNED_CODEX_VERSION,
    codex_app_server, codex_hook,
    host_protocol::{
        ACCOUNT_FINGERPRINT_HEX_BYTES, AgentProviderUsage, AgentUsageReadResult,
        HOST_PROTOCOL_VERSION, MAX_USAGE_GROUPS, MAX_USAGE_LABEL_BYTES, MAX_USAGE_WINDOW_MINUTES,
        MAX_USAGE_WINDOW_PERCENT, MAX_USAGE_WINDOWS_PER_GROUP, MIN_VALID_USAGE_UNIX_SECONDS,
        UsageProvider, UsageQuotaGroup, UsageState, UsageWindow, valid_usage_id,
    },
    process::{MAX_VERSION_PROBE_BYTES, VERSION_PROBE_TIMEOUT},
    storage::CiaoPaths,
    vendor_cli::{ProbeBinary, command_output, resolve_binary},
    workspace::sanitize_label,
};

const CACHE_TTL: Duration = Duration::from_secs(60);
const PROVIDER_TIMEOUT: Duration = Duration::from_secs(12);
const PROBE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_OUTPUT_BYTES: usize = 256 * 1024;
/// The identity line comes early in `agy`'s log for a usage run (about line 80 of 120).
const MAX_AGY_LOG_BYTES: u64 = 1024 * 1024;
/// `agy` logs the account each run authenticated as:
/// `server_oauth.go:221] applyAuthResult: email=<address>, authMethod=consumer, …`.
const AGY_ACCOUNT_LOG_MARKER: &str = "applyAuthResult: email=";
const FIVE_HOURS: u32 = 300;
const WEEK: u32 = 10_080;

type Reading = (Instant, AgentUsageReadResult);
type Probe = Arc<dyn Fn() -> BoxFuture<'static, AgentUsageReadResult> + Send + Sync>;

#[derive(Default)]
struct CacheState {
    latest: Option<Reading>,
    flight: Option<Shared<BoxFuture<'static, Reading>>>,
}

pub(crate) struct AgentUsageCache {
    state: Mutex<CacheState>,
    probe: Probe,
}

impl std::fmt::Debug for AgentUsageCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentUsageCache").finish_non_exhaustive()
    }
}

impl AgentUsageCache {
    pub(crate) fn for_host(paths: CiaoPaths) -> Self {
        Self::with_probe(Arc::new(move || {
            let paths = paths.clone();
            Box::pin(async move { probe(&paths).await })
        }))
    }

    fn with_probe(probe: Probe) -> Self {
        Self {
            state: Default::default(),
            probe,
        }
    }

    #[cfg(test)]
    pub(crate) fn empty() -> Self {
        Self::with_probe(Arc::new(|| Box::pin(async { result(vec![]) })))
    }

    pub(crate) async fn read(&self, refresh: bool) -> AgentUsageReadResult {
        let flight = {
            let mut state = self.state.lock();
            // Collect even a probe whose original readers all disconnected. The worker
            // timestamps completion, so an idle cache cannot extend the TTL.
            if let Some(reading) = state.flight.clone().and_then(FutureExt::now_or_never) {
                state.latest = Some(reading);
                state.flight = None;
            }
            if !refresh
                && let Some((at, latest)) = &state.latest
                && at.elapsed() < CACHE_TTL
            {
                return latest.clone();
            }
            state
                .flight
                .get_or_insert_with(|| {
                    let probe = self.probe.clone();
                    let task = tokio::spawn(async move {
                        let result = probe().await;
                        (Instant::now(), result)
                    });
                    async move { task.await.expect("usage probe worker") }
                        .boxed()
                        .shared()
                })
                .clone()
        };
        flight.await.1
    }
}

fn result(providers: Vec<AgentProviderUsage>) -> AgentUsageReadResult {
    AgentUsageReadResult {
        v: HOST_PROTOCOL_VERSION,
        fetched_at_unix_seconds: crate::agent_session::unix_now().max(MIN_VALID_USAGE_UNIX_SECONDS),
        providers,
    }
}

fn provider_usage(provider: UsageProvider, state: UsageState) -> AgentProviderUsage {
    AgentProviderUsage {
        provider,
        state,
        plan_label: None,
        account_fingerprint: None,
        credits_label: None,
        groups: Vec::new(),
    }
}

pub(crate) fn account_fingerprint(provider: &str, raw_identity: &str) -> Option<String> {
    let normalized = raw_identity.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return None;
    }
    let digest = Sha256::new()
        .chain_update(b"ciao-agent-usage-account-v1\0")
        .chain_update(provider)
        .chain_update(b"\0")
        .chain_update(normalized)
        .finalize();
    Some(format!("{digest:x}")[..ACCOUNT_FINGERPRINT_HEX_BYTES].to_owned())
}

pub(crate) async fn probe(paths: &CiaoPaths) -> AgentUsageReadResult {
    probe_with(|provider| {
        let paths = paths.clone();
        async move {
            tokio::task::spawn_blocking(move || resolve_binary(&paths, provider))
                .await
                .ok()
                .flatten()
        }
    })
    .await
}

async fn probe_with<F, Fut>(resolve: F) -> AgentUsageReadResult
where
    F: Fn(UsageProvider) -> Fut,
    Fut: Future<Output = Option<ProbeBinary>>,
{
    let collect = async {
        let (claude, codex, agy) = tokio::join!(
            probe_provider(UsageProvider::Claude, resolve(UsageProvider::Claude)),
            probe_provider(UsageProvider::Codex, resolve(UsageProvider::Codex)),
            probe_provider(UsageProvider::Agy, resolve(UsageProvider::Agy)),
        );
        [claude, codex, agy].into_iter().flatten().collect()
    };
    result(timeout(PROBE_TIMEOUT, collect).await.unwrap_or_default())
}

async fn probe_provider(
    provider: UsageProvider,
    resolve: impl Future<Output = Option<ProbeBinary>>,
) -> Option<AgentProviderUsage> {
    let deadline = Instant::now() + PROVIDER_TIMEOUT;
    let unavailable = || provider_usage(provider.clone(), UsageState::Unavailable);
    let binary = match timeout_at(deadline, resolve).await {
        Ok(binary) => binary?,
        Err(_) => return Some(unavailable()),
    };
    let Ok(Ok(output)) = timeout_at(
        deadline.min(Instant::now() + VERSION_PROBE_TIMEOUT),
        command_output(&binary, &["--version"], MAX_VERSION_PROBE_BYTES),
    )
    .await
    else {
        return Some(unavailable());
    };
    let version = match provider {
        UsageProvider::Claude => claude_integration::parse_claude_version_output(&output),
        UsageProvider::Codex => codex_hook::parse_codex_version_output(&output),
        UsageProvider::Agy => agy_integration::parse_agy_version_output(&output),
        UsageProvider::Other(_) => return Some(unavailable()),
    };
    let Ok(version) = version else {
        return Some(unavailable());
    };
    if !usage_version_supported(&provider, &version) {
        return Some(provider_usage(provider, UsageState::UnsupportedVersion));
    }
    Some(match provider {
        UsageProvider::Claude => claude_probe(&binary, &version, deadline).await,
        UsageProvider::Codex => codex_probe(&binary, deadline)
            .await
            .unwrap_or_else(|_| unavailable()),
        UsageProvider::Agy => timeout_at(deadline, agy_probe(&binary, &version))
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_else(unavailable),
        UsageProvider::Other(_) => unavailable(),
    })
}

fn usage_version_supported(provider: &UsageProvider, version: &str) -> bool {
    match provider {
        UsageProvider::Claude => claude_integration::claude_version_supported(version),
        UsageProvider::Codex => parse_version(version)
            .zip(parse_version(PINNED_CODEX_VERSION))
            .is_some_and(|(running, floor)| running.0 == 0 && running >= floor),
        UsageProvider::Agy => {
            parse_version(version).is_some_and(|v| ((1, 5, 22)..(2, 0, 0)).contains(&v))
        }
        UsageProvider::Other(_) => false,
    }
}

fn label(raw: &str) -> Option<String> {
    sanitize_label(raw.trim(), MAX_USAGE_LABEL_BYTES)
}

fn text<'a>(object: &'a Value, key: &str) -> Option<&'a str> {
    object[key]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn reset_time(raw: &Value) -> Option<u64> {
    rfc3339_seconds(raw.as_str()?).filter(|s| *s >= MIN_VALID_USAGE_UNIX_SECONDS)
}

fn percentage(raw: &Value) -> Option<u8> {
    let percent = raw.as_f64()?;
    (0.0..=f64::from(MAX_USAGE_WINDOW_PERCENT))
        .contains(&percent)
        .then(|| percent.round() as u8)
}

const CLAUDE_USAGE_ARGS: &[&str] = &[
    "-p",
    "--safe-mode",
    "--strict-mcp-config",
    "--tools",
    "",
    "--input-format",
    "stream-json",
    "--output-format",
    "stream-json",
    "--verbose",
];

#[derive(Default)]
struct ClaudeReplies {
    init: Option<Value>,
    usage: Option<Value>,
}

async fn claude_exchange(binary: &ProbeBinary, replies: &mut ClaudeReplies) -> Result<()> {
    let mut child = binary
        .command()
        .args(CLAUDE_USAGE_ARGS)
        // A read-only quota probe must never self-update the user's CLI executable.
        .env("DISABLE_AUTOUPDATER", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let mut stdin = child.stdin.take().expect("piped stdin");
    let stdout = child.stdout.take().expect("piped stdout");
    for (id, request) in [
        ("init-1", json!({"subtype":"initialize"})),
        (
            "usage-1",
            json!({"subtype":"get_usage","skip_behaviors":true}),
        ),
    ] {
        let mut message = serde_json::to_vec(
            &json!({"type":"control_request","request_id":id,"request":request}),
        )?;
        message.push(b'\n');
        stdin.write_all(&message).await?;
    }
    stdin.flush().await?;
    // Bound the entire exchange, including unrelated notifications and unterminated lines.
    let mut reader = BufReader::new(stdout.take(MAX_OUTPUT_BYTES as u64));
    let mut line = Vec::new();
    while replies.init.is_none() || replies.usage.is_none() {
        line.clear();
        if reader.read_until(b'\n', &mut line).await? == 0 {
            break;
        }
        let Ok(message) = serde_json::from_slice::<Value>(&line) else {
            continue;
        };
        if message["type"] != "control_response" {
            continue;
        }
        let response = &message["response"];
        let slot = match response["request_id"].as_str() {
            Some("init-1") => &mut replies.init,
            Some("usage-1") => &mut replies.usage,
            _ => continue,
        };
        *slot = Some(if response["subtype"] == "success" {
            response["response"].clone()
        } else {
            Value::Null
        });
    }
    Ok(())
}

async fn claude_probe(
    binary: &ProbeBinary,
    version: &str,
    deadline: Instant,
) -> AgentProviderUsage {
    let mut replies = ClaudeReplies::default();
    // Keep a successful initialize even if the experimental second reply hangs or closes early.
    let _ = timeout_at(deadline, claude_exchange(binary, &mut replies)).await;
    let mut row = claude_usage(
        &replies.init.unwrap_or_default()["account"],
        &replies.usage.unwrap_or_default(),
    );
    if row.state == UsageState::PlanOnly {
        crate::drift::note(
            "claude",
            "usage",
            "quota",
            "no_usable_windows",
            Some(version),
        );
    } else if row.state == UsageState::Unavailable
        && Instant::now() < deadline
        && let Ok(Ok(status)) = timeout_at(
            deadline,
            command_output(binary, &["auth", "status", "--json"], MAX_OUTPUT_BYTES),
        )
        .await
        && let Ok(status) = serde_json::from_slice::<Value>(&status.stdout)
        && status["loggedIn"] == false
    {
        row.state = UsageState::Unauthenticated;
    }
    row
}

fn claude_usage(account: &Value, usage: &Value) -> AgentProviderUsage {
    let mut row = provider_usage(UsageProvider::Claude, UsageState::Unavailable);
    let available = usage["rate_limits_available"].as_bool();
    let api_provider = text(account, "apiProvider").filter(|p| *p != "firstParty");
    if api_provider.is_some()
        || (available == Some(false)
            && matches!(
                text(account, "apiKeySource"),
                Some("ANTHROPIC_API_KEY" | "apiKeyHelper" | "/login managed key")
            ))
    {
        row.state = UsageState::ApiKey;
        row.plan_label = label(api_provider.unwrap_or("API key"));
        return row;
    }
    row.plan_label = text(account, "subscriptionType")
        .and_then(label)
        .or_else(|| {
            text(usage, "subscription_type").and_then(|tier| {
                let tier = match tier {
                    "pro" => "Pro",
                    "max" => "Max",
                    "team" => "Team",
                    "enterprise" => "Enterprise",
                    other => other,
                };
                label(&format!("Claude {tier}"))
            })
        });
    row.account_fingerprint = text(account, "email")
        .or_else(|| text(account, "organization"))
        .and_then(|id| account_fingerprint(row.provider.as_str(), id));
    let limits = &usage["rate_limits"];
    if available == Some(true) {
        let mut windows = Vec::new();
        for (id, name, minutes) in [
            ("five_hour", "5-hour", FIVE_HOURS),
            ("seven_day", "Weekly", WEEK),
            ("seven_day_opus", "Opus (weekly)", WEEK),
            ("seven_day_sonnet", "Sonnet (weekly)", WEEK),
        ] {
            if let Some(w) = claude_window(&limits[id], id.into(), name.into(), minutes) {
                windows.push(w);
            }
        }
        if let Some(models) = limits["model_scoped"].as_array() {
            let scoped = models.iter().enumerate().filter_map(|(i, model)| {
                let name = text(model, "display_name")?;
                let name = label(&format!("{name} (weekly)"))?;
                claude_window(model, format!("scoped_{i}"), name, WEEK)
            });
            windows.extend(scoped.take(MAX_USAGE_WINDOWS_PER_GROUP - windows.len()));
        }
        if !windows.is_empty() {
            row.groups.push(UsageQuotaGroup {
                id: "all".into(),
                title: None,
                windows,
            });
        }
    }
    let extra = limits
        .get("extra_usage")
        .or_else(|| usage.get("extra_usage"));
    row.credits_label = extra.and_then(claude_credits);
    row.state = if !row.groups.is_empty() {
        UsageState::Available
    } else if row.plan_label.is_some() {
        UsageState::PlanOnly
    } else if available == Some(false) {
        UsageState::Unauthenticated
    } else {
        UsageState::Unavailable
    };
    row
}

fn claude_window(raw: &Value, id: String, label: String, minutes: u32) -> Option<UsageWindow> {
    Some(UsageWindow {
        id,
        label,
        used_percent: percentage(&raw["utilization"])?,
        resets_at_unix_seconds: reset_time(&raw["resets_at"]),
        window_minutes: Some(minutes),
    })
}

fn claude_credits(extra: &Value) -> Option<String> {
    if extra["is_enabled"] != true {
        return None;
    }
    if let (Some(used), Some(limit)) = (
        extra["used_credits"].as_f64(),
        extra["monthly_limit"].as_f64(),
    ) {
        return label(&format!("Extra usage: {used} / {limit} credits"));
    }
    percentage(&extra["utilization"]).map(|p| format!("Extra usage: {p}%"))
}

async fn codex_probe(binary: &ProbeBinary, deadline: Instant) -> Result<AgentProviderUsage> {
    let (account, limits) = codex_app_server::request_pair(
        binary.command(),
        ("account/read", json!({"refreshToken": false})),
        ("account/rateLimits/read", Value::Null),
        deadline,
    )
    .await?;
    Ok(codex_usage(&account?, &limits.unwrap_or_default()))
}

fn codex_usage(account_read: &Value, limits_read: &Value) -> AgentProviderUsage {
    let account = &account_read["account"];
    let limits = &limits_read["rateLimits"];
    let mut row = provider_usage(UsageProvider::Codex, UsageState::Unavailable);
    if account_read.get("account") == Some(&Value::Null)
        && account_read["requiresOpenaiAuth"] == true
    {
        row.state = UsageState::Unauthenticated;
        return row;
    }
    let mode = match text(account, "type") {
        Some("chatgpt") => None,
        Some("apiKey") => Some("API key"),
        Some("amazonBedrock") => Some("Amazon Bedrock"),
        Some("gcp") => Some("Vertex AI"),
        _ => return row,
    };
    if let Some(name) = mode {
        row.state = UsageState::ApiKey;
        row.plan_label = Some(name.into());
        return row;
    }
    let tier = text(account, "planType").unwrap_or_default();
    row.plan_label = Some(
        match tier {
            "pro" => "ChatGPT Pro",
            "plus" => "ChatGPT Plus",
            "prolite" => "ChatGPT Pro Lite",
            "promax" => "ChatGPT Pro Max",
            "team" => "ChatGPT Team",
            s if s == "business" || s.starts_with("self_serve_business_") => "ChatGPT Business",
            s if matches!(s, "enterprise" | "ent26") || s.starts_with("enterprise_") => {
                "ChatGPT Enterprise"
            }
            s if s == "edu" || s.starts_with("edu_") => "ChatGPT Edu",
            "free" => "ChatGPT Free",
            "go" => "ChatGPT Go",
            _ => "ChatGPT",
        }
        .into(),
    );
    row.account_fingerprint = text(limits_read, "accountId")
        .or_else(|| text(limits, "accountId"))
        .or_else(|| text(account, "email"))
        .or_else(|| text(account_read, "userId"))
        .and_then(|id| account_fingerprint(row.provider.as_str(), id));
    row.credits_label = codex_credits(limits_read);
    let windows: Vec<_> = [("primary", "Primary"), ("secondary", "Secondary")]
        .into_iter()
        .filter_map(|(id, fallback)| {
            let raw = &limits[id];
            let minutes = raw["windowDurationMins"]
                .as_u64()
                .and_then(|m| u32::try_from(m).ok())
                .filter(|m| (1..=MAX_USAGE_WINDOW_MINUTES).contains(m));
            let label = match minutes {
                Some(FIVE_HOURS) => "5-hour".into(),
                Some(WEEK) => "Weekly".into(),
                Some(1440) => "Daily".into(),
                Some(m) if m % 1440 == 0 => format!("{}d", m / 1440),
                Some(m) if m % 60 == 0 => format!("{}h", m / 60),
                Some(m) => format!("{m}m"),
                None => fallback.into(),
            };
            Some(UsageWindow {
                id: id.into(),
                label,
                used_percent: percentage(&raw["usedPercent"])?,
                window_minutes: minutes,
                resets_at_unix_seconds: raw["resetsAt"]
                    .as_u64()
                    .filter(|s| *s >= MIN_VALID_USAGE_UNIX_SECONDS),
            })
        })
        .collect();
    if windows.is_empty() {
        row.state = UsageState::PlanOnly;
    } else {
        row.state = UsageState::Available;
        row.groups.push(UsageQuotaGroup {
            id: "codex".into(),
            title: None,
            windows,
        });
    }
    row
}

fn codex_credits(limits_read: &Value) -> Option<String> {
    let limits = &limits_read["rateLimits"];
    let credits = &limits["credits"];
    if credits["unlimited"] == true {
        return Some("Unlimited credits".into());
    }
    if credits["hasCredits"] == true
        && let Some(balance) = text(credits, "balance").filter(|s| *s != "0")
    {
        return label(&format!("Credits: {balance}"));
    }
    let reset_credits = limits_read
        .get("rateLimitResetCredits")
        .unwrap_or(&limits["rateLimitResetCredits"]);
    let count = reset_credits["availableCount"]
        .as_u64()
        .filter(|n| *n > 0)?;
    Some(format!(
        "{count} rate-limit reset{} available",
        if count == 1 { "" } else { "s" }
    ))
}

/// `agy usage --json` names no account, so the same Google account on two hosts would render as
/// two cards. The CLI's own log for the run records the account it authenticated as. The probe
/// sends that log to a private temporary directory, keeps only the fingerprint, and deletes the
/// directory when it returns. If no directory can be made, the probe runs without it.
async fn agy_probe(binary: &ProbeBinary, version: &str) -> Result<AgentProviderUsage> {
    let log_dir = tempfile::Builder::new()
        .prefix("ciao-agy-usage-")
        .tempdir()
        .ok();
    let log_path = log_dir.as_ref().map(|dir| dir.path().join("agy.log"));
    let mut args = Vec::with_capacity(4);
    if let Some(path) = &log_path {
        args.extend([OsStr::new("--log-file"), path.as_os_str()]);
    }
    args.extend([OsStr::new("usage"), OsStr::new("--json")]);
    let output = command_output(binary, &args, MAX_OUTPUT_BYTES).await?;
    let mut row = agy_usage(&output);
    // A missing temporary directory is a local failure, not vendor drift, so it is not noted.
    if matches!(row.state, UsageState::Available | UsageState::PlanOnly)
        && let Some(path) = &log_path
    {
        row.account_fingerprint = read_capped(path, MAX_AGY_LOG_BYTES)
            .await
            .as_deref()
            .and_then(agy_account_identity)
            .and_then(|identity| account_fingerprint(row.provider.as_str(), identity));
        if row.account_fingerprint.is_none() {
            crate::drift::note(
                "agy",
                "usage",
                "account",
                "no_account_identity",
                Some(version),
            );
        }
    }
    Ok(row)
}

async fn read_capped(path: &Path, cap: u64) -> Option<String> {
    let file = tokio::fs::File::open(path).await.ok()?;
    let mut bytes = Vec::new();
    file.take(cap).read_to_end(&mut bytes).await.ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// The last address `agy` logged as authenticated. Only its fingerprint leaves this module.
fn agy_account_identity(log: &str) -> Option<&str> {
    log.lines()
        .rev()
        .filter_map(|line| line.split_once(AGY_ACCOUNT_LOG_MARKER))
        .filter_map(|(_, rest)| rest.split(|c: char| c == ',' || c.is_whitespace()).next())
        .find(|address| {
            address.len() <= 254
                && address.split_once('@').is_some_and(|(local, domain)| {
                    !local.is_empty() && domain.contains('.') && !domain.contains('@')
                })
        })
}

fn agy_usage(output: &Output) -> AgentProviderUsage {
    let document: Value = serde_json::from_slice(&output.stdout).unwrap_or_default();
    let command = &document["command"];
    let data = &command["data"];
    let mut row = provider_usage(UsageProvider::Agy, UsageState::Unavailable);
    let error = !output.status.success()
        || [command, &document].iter().any(|obj| {
            obj.get("error").is_some_and(|e| !e.is_null())
                || text(obj, "status").is_some_and(|s| {
                    s.eq_ignore_ascii_case("error") || s.eq_ignore_ascii_case("failed")
                })
        });
    if !error {
        row.plan_label = text(data, "plan_tier").and_then(label);
        if let Some(groups) = data["groups"].as_array() {
            row.groups = groups
                .iter()
                .enumerate()
                .filter_map(|(i, g)| agy_group(i, g))
                .take(MAX_USAGE_GROUPS)
                .collect();
        }
        if !row.groups.is_empty() {
            row.state = UsageState::Available;
            return row;
        }
    }
    // Diagnostics are classified locally. No vendor error text is logged or returned.
    let stdout = String::from_utf8_lossy(&output.stdout).to_ascii_lowercase();
    let stderr = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
    let mentions = |words: &[&str]| {
        words
            .iter()
            .any(|s| stdout.contains(s) || stderr.contains(s))
    };
    if error
        && mentions(&[
            "sign-in",
            "sign in",
            "signin",
            "log in",
            "login",
            "logged out",
            "unauthenticated",
            "not logged in",
            "not signed in",
        ])
    {
        row.state = UsageState::Unauthenticated;
    } else if mentions(&["gemini_api_key", "api key", "api_key", "api-key"]) {
        row.state = UsageState::ApiKey;
        row.plan_label = Some("API key".into());
    } else if !error && row.plan_label.is_some() {
        row.state = UsageState::PlanOnly;
    }
    row
}

fn agy_group(index: usize, group: &Value) -> Option<UsageQuotaGroup> {
    let buckets = group["buckets"].as_array()?;
    // Only reorder the two known window kinds. Other buckets retain their vendor positions.
    let mut ordered = ["5h", "weekly"].into_iter().flat_map(|kind| {
        buckets
            .iter()
            .enumerate()
            .filter(move |(_, bucket)| text(bucket, "window") == Some(kind))
    });
    let windows: Vec<_> = buckets
        .iter()
        .enumerate()
        .map(|entry| match text(entry.1, "window") {
            Some("5h" | "weekly") => ordered.next().expect("one entry for each known bucket"),
            _ => entry,
        })
        .filter_map(|(i, bucket)| {
            let (name, minutes) = match text(bucket, "window") {
                Some("5h") => ("5-hour".into(), Some(FIVE_HOURS)),
                Some("weekly") => ("Weekly".into(), Some(WEEK)),
                _ => (label(text(bucket, "name")?)?, None),
            };
            let remaining = bucket["remaining_fraction"].as_f64()?.clamp(0.0, 1.0);
            Some(UsageWindow {
                id: usage_id(bucket, "bucket", i),
                label: name,
                window_minutes: minutes,
                used_percent: ((1.0 - remaining) * f64::from(MAX_USAGE_WINDOW_PERCENT)).round()
                    as u8,
                resets_at_unix_seconds: reset_time(&bucket["reset_time"]),
            })
        })
        .take(MAX_USAGE_WINDOWS_PER_GROUP)
        .collect();
    if windows.is_empty() {
        return None;
    }
    Some(UsageQuotaGroup {
        id: usage_id(group, "group", index),
        title: text(group, "name").and_then(label),
        windows,
    })
}

fn usage_id(raw: &Value, fallback: &str, index: usize) -> String {
    text(raw, "id")
        .filter(|id| valid_usage_id(id))
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{fallback}_{index}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        future::ready,
        os::unix::{fs::PermissionsExt, process::ExitStatusExt},
        path::Path,
        process::ExitStatus,
        sync::atomic::{AtomicUsize, Ordering},
        task::Poll,
    };
    use tempfile::tempdir;
    use tokio::sync::Semaphore;

    use crate::vendor_cli::find_binary;

    fn fixture_binary(dir: &Path, name: &str, script: &str) -> ProbeBinary {
        let path = dir.join(name);
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        ProbeBinary {
            path,
            search_path: None,
        }
    }

    fn output(document: Value, success: bool, stderr: &str) -> Output {
        Output {
            stdout: serde_json::to_vec(&document).unwrap(),
            status: ExitStatus::from_raw(if success { 0 } else { 1 << 8 }),
            stderr: stderr.as_bytes().to_vec(),
        }
    }

    #[test]
    fn fingerprints_are_normalized_provider_scoped_and_never_reveal_identity() {
        assert_eq!(
            account_fingerprint("claude", "  User@Example.Test\n").as_deref(),
            Some("5706b772f9ebb765")
        );
        assert_ne!(
            account_fingerprint("codex", "user@example.test"),
            account_fingerprint("claude", "user@example.test")
        );
        assert_eq!(account_fingerprint("agy", " \t"), None);
    }

    #[test]
    fn usage_versions_have_read_only_floors_and_refuse_major_breaks() {
        for (provider, before, floor, later, next) in [
            (
                UsageProvider::Claude,
                "2.1.221",
                "2.1.222",
                "2.8.0",
                "3.0.0",
            ),
            (
                UsageProvider::Codex,
                "0.1.0",
                PINNED_CODEX_VERSION,
                "0.999.0",
                "1.0.0",
            ),
            (UsageProvider::Agy, "1.5.20", "1.5.22", "1.6.0", "2.0.0"),
        ] {
            for version in [before, next, "x.y.z"] {
                assert!(!usage_version_supported(&provider, version));
            }
            for version in [floor, later] {
                assert!(usage_version_supported(&provider, version));
            }
        }
    }

    #[test]
    fn claude_normalizes_scoped_windows_timestamps_and_credits_within_bounds() {
        let models = vec![json!({"display_name": "🟢".repeat(25), "utilization": 12.5}); 10];
        let rate = json!({"utilization": 99.5, "resets_at": "2024-02-28T23:00:00.123-01:00"});
        let usage = json!({"rate_limits_available":true,"subscription_type":"pro","rate_limits":{
            "five_hour":rate,"seven_day":rate,"seven_day_opus":rate,"seven_day_sonnet":rate,
            "model_scoped":models, "extra_usage":{"is_enabled":true,"used_credits":50,"monthly_limit":200}
        }});
        let row = claude_usage(
            &json!({"subscriptionType":"Claude Ultra","email":"u@example.test","organization":"private-org"}),
            &usage,
        );
        assert_eq!(row.plan_label.as_deref(), Some("Claude Ultra"));
        assert_eq!(
            row.credits_label.as_deref(),
            Some("Extra usage: 50 / 200 credits")
        );
        let windows = &row.groups[0].windows;
        assert_eq!(windows.len(), MAX_USAGE_WINDOWS_PER_GROUP);
        assert_eq!(windows[0].resets_at_unix_seconds, Some(1_709_164_800));
        assert_eq!(windows[0].used_percent, 100);
        assert_eq!(windows[2].label, "Opus (weekly)");
        assert_eq!(windows[3].label, "Sonnet (weekly)");
        assert_eq!(windows[4].used_percent, 13);
        assert_eq!(windows[7].id, "scoped_3");
        let encoded = serde_json::to_string(&row).unwrap();
        assert!(!encoded.contains("u@example.test") && !encoded.contains("private-org"));
        result(vec![row]).validate().unwrap();
        assert_eq!(
            claude_usage(&Value::Null, &usage).plan_label.as_deref(),
            Some("Claude Pro")
        );
        assert_eq!(reset_time(&json!("2023-02-29T00:00:00Z")), None);
        assert_eq!(reset_time(&json!("2024-01-01T00:00:00+00:65")), None);
    }

    #[test]
    fn claude_distinguishes_missing_quota_auth_modes_and_missing_identity() {
        let no_limits = json!({"rate_limits_available": false});
        let account =
            json!({"email":"  ","organization":"private-org","subscriptionType":"Claude Max"});
        for usage in [
            &Value::Null,
            &no_limits,
            &json!({"rate_limits_available":true,"rate_limits":{"new":{}}}),
        ] {
            let row = claude_usage(&account, usage);
            assert_eq!(row.state, UsageState::PlanOnly);
            assert_eq!(
                row.account_fingerprint,
                account_fingerprint("claude", "private-org")
            );
            assert!(row.groups.is_empty());
        }
        for source in ["ANTHROPIC_API_KEY", "apiKeyHelper", "/login managed key"] {
            assert_eq!(
                claude_usage(&json!({"apiKeySource":source}), &no_limits).state,
                UsageState::ApiKey
            );
        }
        let row = claude_usage(&json!({"apiProvider":"bedrock"}), &Value::Null);
        assert_eq!(row.plan_label.as_deref(), Some("bedrock"));
        assert_eq!(row.state, UsageState::ApiKey);
        assert_eq!(
            claude_usage(&Value::Null, &no_limits).state,
            UsageState::Unauthenticated
        );
        assert_eq!(
            claude_usage(&Value::Null, &Value::Null).state,
            UsageState::Unavailable
        );
    }

    #[test]
    fn codex_uses_actual_window_duration_and_preserves_plan_on_quota_refusal() {
        let account = json!({"account":{"type":"chatgpt", "email":"private-email", "planType":"self_serve_business_monthly"},"userId":"private-user"});
        for (minutes, name) in [
            (Some(300), "5-hour"),
            (Some(10080), "Weekly"),
            (Some(1440), "Daily"),
            (Some(4320), "3d"),
            (Some(120), "2h"),
            (Some(45), "45m"),
            (None, "Primary"),
        ] {
            let row = codex_usage(
                &account,
                &json!({"accountId":"private-account",
                "rateLimitResetCredits":{"availableCount":2},
                "rateLimits":{"primary":{"windowDurationMins":minutes,"usedPercent":0,"resetsAt":86400}, "secondary":null}}),
            );
            assert_eq!(row.state, UsageState::Available);
            assert_eq!(row.plan_label.as_deref(), Some("ChatGPT Business"));
            assert_eq!(
                row.credits_label.as_deref(),
                Some("2 rate-limit resets available")
            );
            assert_eq!(
                row.account_fingerprint,
                account_fingerprint("codex", "private-account")
            );
            assert_eq!(row.groups[0].windows[0].label, name);
            assert_eq!(row.groups[0].windows[0].resets_at_unix_seconds, None);
            assert!(!serde_json::to_string(&row).unwrap().contains("private-"));
        }
        let row = codex_usage(&account, &Value::Null);
        assert_eq!(row.state, UsageState::PlanOnly);
        assert_eq!(
            row.account_fingerprint,
            account_fingerprint("codex", "private-email")
        );
        for (kind, name) in [
            ("apiKey", "API key"),
            ("amazonBedrock", "Amazon Bedrock"),
            ("gcp", "Vertex AI"),
        ] {
            let row = codex_usage(&json!({"account":{"type":kind}}), &Value::Null);
            assert_eq!(row.state, UsageState::ApiKey);
            assert_eq!(row.plan_label.as_deref(), Some(name));
        }
        for (credits, expected) in [
            (json!({"unlimited":true}), "Unlimited credits"),
            (json!({"hasCredits":true,"balance":"2.50"}), "Credits: 2.50"),
            (
                json!({"hasCredits":true,"balance":"0"}),
                "1 rate-limit reset available",
            ),
        ] {
            assert_eq!(
                codex_credits(
                    &json!({"rateLimits":{"credits":credits},"rateLimitResetCredits":{"availableCount":1}})
                )
                .as_deref(),
                Some(expected)
            );
        }
    }

    #[test]
    fn agy_orders_and_bounds_windows_converts_remaining_and_omits_epoch() {
        let buckets = json!([
            {"id":"week","window":"weekly","remaining_fraction":-0.3,"reset_time":"2026-12-03T00:00:00Z"},
            {"id":"bad id","name":"Daily\n quota","remaining_fraction":0.339},
            {"id":"short","window":"5h","remaining_fraction":1.2,"reset_time":"1970-01-02T00:00:00Z"}
        ]);
        let group = json!({"name":"Gemini Models","buckets":buckets});
        let groups = vec![group; MAX_USAGE_GROUPS + 1];
        let row = agy_usage(&output(
            json!({"command":{"data":{"plan_tier":"Pro","groups":groups}}}),
            true,
            "",
        ));
        assert_eq!(row.plan_label.as_deref(), Some("Pro"));
        assert_eq!(row.groups.len(), MAX_USAGE_GROUPS);
        let windows = &row.groups[0].windows;
        assert_eq!(
            (
                windows[0].label.as_str(),
                windows[0].used_percent,
                windows[0].resets_at_unix_seconds
            ),
            ("5-hour", 0, None)
        );
        assert_eq!(
            (windows[2].label.as_str(), windows[2].used_percent),
            ("Weekly", 100)
        );
        assert!(windows[2].resets_at_unix_seconds.is_some());
        assert_eq!(
            (
                windows[1].id.as_str(),
                windows[1].label.as_str(),
                windows[1].used_percent
            ),
            ("bucket_1", "Daily quota", 66)
        );
        result(vec![row]).validate().unwrap();
        for (status, error, expected) in [
            (false, "please log in", UsageState::Unauthenticated),
            (
                false,
                "Sign in or configure GEMINI_API_KEY",
                UsageState::Unauthenticated,
            ),
            (true, "logged out", UsageState::Unauthenticated),
            (true, "GEMINI_API_KEY mode", UsageState::ApiKey),
            (false, "internal error", UsageState::Unavailable),
        ] {
            let doc = json!({"command":{"status":"error","message":error}});
            assert_eq!(agy_usage(&output(doc, status, "")).state, expected);
        }
    }

    #[test]
    fn agy_account_identity_reads_the_last_authenticated_address_from_the_cli_log() {
        let auth = |address: &str| {
            format!(
                "I1204 07:43:29.541465       1 server_oauth.go:221] {AGY_ACCOUNT_LOG_MARKER}{address}, authMethod=consumer, quotaProject=\n"
            )
        };
        let log = format!(
            "W1204 07:43:29.473096 37 cache.go:269] Cache(userInfo): You are not logged into Antigravity.\n{}I1204 07:43:29.541480 1 server_oauth.go:226] OAuth: authenticated successfully as other@example.test\n",
            auth("User@Example.Test")
        );
        assert_eq!(agy_account_identity(&log), Some("User@Example.Test"));
        assert_eq!(
            agy_account_identity(&(auth("first@example.test") + &auth("second@example.test"))),
            Some("second@example.test")
        );
        let unauthenticated = "I1204 OAuth: authenticated successfully as user@example.test\n";
        for log in [
            String::new(),
            unauthenticated.to_owned(),
            auth(""),
            auth("not-an-address"),
            auth("@example.test"),
            auth("user@"),
            auth("user@localhost"),
            auth(&format!("{}@example.test", "a".repeat(250))),
        ] {
            assert_eq!(agy_account_identity(&log), None, "{log:?}");
        }
    }

    #[tokio::test]
    async fn agy_usage_uses_the_resolved_environment_for_version_and_quota() {
        // The fingerprint comes from the run's own private log, which is gone after the probe.
        for (log_line, expected) in [
            (
                "I1204 07:43:29.541465 1 server_oauth.go:221] applyAuthResult: email=User@Example.Test, authMethod=consumer, quotaProject=",
                account_fingerprint("agy", "user@example.test"),
            ),
            (
                "I1204 07:43:29.541465 1 server.go:3045] Language server version: 1.5.22",
                None,
            ),
        ] {
            let dir = tempdir().unwrap();
            std::os::unix::fs::symlink("/bin/sh", dir.path().join("fixture-shell")).unwrap();
            let mut binary = fixture_binary(
                dir.path(),
                "agy",
                &format!(
                    r#"#!/usr/bin/env fixture-shell
[ "$*" = --version ] && {{ echo '1.5.22'; exit; }}
[ "$1" = --log-file ] && [ "$3 $4" = 'usage --json' ] && [ $# = 4 ] || exit 1
echo "$2" > "$0.log-path"
echo '{log_line}' > "$2"
echo '{{"command":{{"data":{{"groups":[{{"id":"gemini","name":"Gemini Models","buckets":[{{"id":"gemini-5h","window":"5h","remaining_fraction":0.78}}]}}]}}}}}}'
"#
                ),
            );
            binary.search_path = Some(dir.path().as_os_str().to_owned());
            let row = probe_provider(UsageProvider::Agy, ready(Some(binary)))
                .await
                .unwrap();
            assert_eq!(row.state, UsageState::Available);
            assert_eq!(row.groups[0].windows[0].used_percent, 22);
            assert_eq!(row.account_fingerprint, expected);
            let log_path = fs::read_to_string(dir.path().join("agy.log-path")).unwrap();
            let log_path = Path::new(log_path.trim_end());
            assert!(log_path.ends_with("agy.log"));
            assert!(!log_path.parent().unwrap().exists());
            result(vec![row]).validate().unwrap();
        }
    }

    #[tokio::test]
    async fn temporary_binaries_exercise_control_exchange_quota_refusal_and_version_gate() {
        let dir = tempdir().unwrap();
        fixture_binary(
            dir.path(),
            "claude",
            r#"#!/usr/bin/env python3
import json, sys
if sys.argv[1:] == ['--version']:
    print('2.1.222 (Claude Code)')
    sys.exit()
assert sys.argv[1:] == ['-p','--safe-mode','--strict-mcp-config','--tools','','--input-format','stream-json','--output-format','stream-json','--verbose']
init, usage = [json.loads(sys.stdin.readline()) for _ in range(2)]
assert init == dict(type='control_request', request_id='init-1', request=dict(subtype='initialize'))
assert usage == dict(type='control_request', request_id='usage-1', request=dict(subtype='get_usage', skip_behaviors=True))
print(json.dumps(dict(type='system', session_id='private')))
for request_id, data in [('usage-1', dict(rate_limits_available=True, rate_limits=dict(seven_day=dict(utilization=21)))), ('init-1',dict(account=dict(subscriptionType='Claude Ultra',email='User@Example.Test')))]:
    print(json.dumps(dict(type='control_response',response=dict(request_id=request_id,subtype='success',response=data))), flush=True)
sys.stdin.read()
"#,
        );
        fixture_binary(
            dir.path(),
            "codex",
            r#"#!/usr/bin/env python3
import json, pathlib, sys
if sys.argv[1:] == ['--version']:
    print('codex-cli 0.999.0')
    sys.exit()
assert sys.argv[1:] == ['app-server']
with pathlib.Path(__file__).with_suffix('.launches').open('a') as f:
    f.write('started\n')
for method in ['initialize', 'initialized', 'account/read', 'account/rateLimits/read']:
    msg = json.loads(sys.stdin.readline())
    assert msg['method'] == method
    if method == 'initialized':
        continue
    reply = dict(id=msg['id'], result={})
    if method == 'account/read':
        assert msg['params'] == {'refreshToken':False}
        reply['result'] = {'account':None, 'requiresOpenaiAuth':True}
    if method == 'account/rateLimits/read':
        assert msg['params'] is None
        reply = dict(id=msg['id'], error={'message':'private refusal'})
    print(json.dumps(reply), flush=True)
"#,
        );
        fixture_binary(
            dir.path(),
            "agy",
            "#!/bin/sh\n[ \"$1\" = --version ] || exit 71\necho 1.5.20\n",
        );
        let answer = probe_with(|p| {
            ready(
                find_binary(&p, None, [dir.path().into()]).map(|path| ProbeBinary {
                    path,
                    search_path: None,
                }),
            )
        })
        .await;
        answer.validate().unwrap();
        assert_eq!(answer.providers.len(), 3);
        let claude = &answer.providers[0];
        assert_eq!(claude.groups[0].windows[0].used_percent, 21);
        assert_eq!(
            claude.account_fingerprint.as_deref(),
            Some("5706b772f9ebb765")
        );
        assert_eq!(answer.providers[1].state, UsageState::Unauthenticated);
        assert_eq!(answer.providers[2].state, UsageState::UnsupportedVersion);
        assert_eq!(
            fs::read_to_string(dir.path().join("codex.launches")).unwrap(),
            "started\n"
        );
        fs::set_permissions(dir.path().join("agy"), fs::Permissions::from_mode(0o600)).unwrap();
        assert!(find_binary(&UsageProvider::Agy, None, [dir.path().into()]).is_none());
        assert!(probe_with(|_| ready(None)).await.providers.is_empty());
    }

    #[tokio::test]
    async fn codex_keeps_the_plan_when_only_the_quota_request_times_out() {
        let dir = tempdir().unwrap();
        let binary = fixture_binary(
            dir.path(),
            "codex",
            r#"#!/bin/sh
read -r initialize
echo '{"id":1,"result":{}}'
read -r initialized
read -r account
echo '{"id":2,"result":{"account":{"type":"chatgpt","planType":"plus"}}}'
read -r quota
read -r until_closed
"#,
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        let row = codex_probe(&binary, deadline).await.unwrap();
        assert!(Instant::now() >= deadline);
        assert_eq!(row.state, UsageState::PlanOnly);
        assert_eq!(row.plan_label.as_deref(), Some("ChatGPT Plus"));
        assert!(row.groups.is_empty());
    }

    #[tokio::test]
    async fn claude_keeps_initialize_after_oversized_usage_and_checks_auth_on_failure() {
        let dir = tempdir().unwrap();
        let binary = fixture_binary(
            dir.path(),
            "claude",
            r#"#!/usr/bin/env python3
import sys, json
sys.stdin.readline()
sys.stdin.readline()
print(json.dumps(dict(type='control_response',response=dict(request_id='init-1',subtype='success',response=dict(account=dict(subscriptionType='Claude Max'))))))
sys.stdout.write('x' * 300000)
"#,
        );
        let answer = claude_probe(&binary, "2.1.222", Instant::now() + PROVIDER_TIMEOUT).await;
        assert_eq!(answer.state, UsageState::PlanOnly);
        assert_eq!(answer.plan_label.as_deref(), Some("Claude Max"));
        let binary = fixture_binary(
            dir.path(),
            "claude",
            "#!/bin/sh\n[ \"$*\" = 'auth status --json' ] && echo '{\"loggedIn\":false}'\nexit 1\n",
        );
        assert_eq!(
            claude_probe(&binary, "2.1.222", Instant::now() + PROVIDER_TIMEOUT)
                .await
                .state,
            UsageState::Unauthenticated
        );
    }

    #[tokio::test]
    async fn cache_coalesces_cold_refresh_and_expired_reads_across_cancelled_callers() {
        let calls = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(Semaphore::new(0));
        let cache = AgentUsageCache::with_probe(Arc::new({
            let calls = calls.clone();
            let gate = gate.clone();
            move || {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                let gate = gate.clone();
                Box::pin(async move {
                    gate.acquire().await.unwrap().forget();
                    AgentUsageReadResult {
                        fetched_at_unix_seconds: MIN_VALID_USAGE_UNIX_SECONDS + n as u64,
                        ..result(vec![])
                    }
                })
            }
        }));

        let mut cancelled = Box::pin(cache.read(false));
        assert!(matches!(futures_util::poll!(&mut cancelled), Poll::Pending));
        drop(cancelled);
        let mut cold = Box::pin(cache.read(false));
        let mut refresh = Box::pin(cache.read(true));
        assert!(futures_util::poll!(&mut cold).is_pending());
        assert!(futures_util::poll!(&mut refresh).is_pending());
        gate.add_permits(1);
        let first = cold.await;
        assert_eq!(first, refresh.await);
        assert_eq!(first, cache.read(false).await);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let mut refresh = Box::pin(cache.read(true));
        assert!(futures_util::poll!(&mut refresh).is_pending());
        assert_eq!(first, cache.read(false).await);
        cache.state.lock().latest.as_mut().unwrap().0 = Instant::now() - CACHE_TTL;
        let mut expired = Box::pin(cache.read(false));
        assert!(futures_util::poll!(&mut expired).is_pending());
        gate.add_permits(1);
        let second = refresh.await;
        assert_ne!(second, first);
        assert_eq!(second, expired.await);
        assert_eq!(second, cache.read(false).await);
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        cache.state.lock().latest.as_mut().unwrap().0 = Instant::now() - CACHE_TTL;
        gate.add_permits(1);
        assert_ne!(second, cache.read(false).await);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }
}
