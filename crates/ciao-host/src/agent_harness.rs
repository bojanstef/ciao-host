//! Unified registry of user-facing coding harnesses (`AgentHarness` implementations).
//!
//! Each harness owns its own detection, merge-safe installation, removal, CLI status wording,
//! Spec 029 wire state mapping, Spec 017 drift-ledger vendor attribution, and daemon-startup
//! refresh. CLI setup, `ciao agent`, the Spec 029 status probe, and daemon startup all iterate
//! `PRODUCTION_HARNESSES` instead of duplicating per-vendor branches.

use anyhow::{Context, Result, anyhow};

use crate::{
    agent_adapter::{AgentHarness, HarnessFuture},
    agy_adapter::PINNED_AGY_VERSION,
    agy_integration::{
        AgyIntegrationStatus, agy_integration_status, agy_integration_status_with_version,
        install_agy_hooks, installed_agy_version, refresh_installed_agy_hooks,
        require_pinned_agy_version, uninstall_agy_hooks,
    },
    claude_adapter::PINNED_CLAUDE_VERSION,
    claude_integration::{
        ClaudeIntegrationStatus, claude_integration_status, claude_integration_status_with_version,
        install_claude_plugin, installed_claude_version, refresh_installed_claude_plugin,
        uninstall_claude_plugin,
    },
    claude_managed_integration::{
        install_managed_claude, managed_claude_status, uninstall_managed_claude,
    },
    codex_adapter::PINNED_CODEX_VERSION,
    codex_integration::{
        CodexIntegrationStatus, codex_integration_status, codex_integration_status_with_version,
        install_codex_hooks, installed_codex_version, require_pinned_codex_version,
        uninstall_codex_hooks,
    },
    host_protocol::{IntegrationAgent, IntegrationState},
    opencode_adapter::PINNED_OPENCODE_VERSION,
    opencode_integration::{
        OpencodeIntegrationStatus, install_opencode_plugin, installed_opencode_version,
        opencode_integration_status, opencode_integration_status_with_version,
        refresh_installed_opencode_plugin, require_pinned_opencode_version,
        uninstall_opencode_plugin,
    },
    pi_integration::{
        PiIntegrationStatus, install_pi_extension, pi_detected, pi_integration_status,
        uninstall_pi_extension,
    },
    storage::CiaoPaths,
};

pub(crate) struct ClaudeHarness;
pub(crate) struct CodexHarness;
pub(crate) struct PiHarness;
pub(crate) struct AgyHarness;
pub(crate) struct OpencodeHarness;

pub(crate) static CLAUDE_HARNESS: ClaudeHarness = ClaudeHarness;
pub(crate) static CODEX_HARNESS: CodexHarness = CodexHarness;
pub(crate) static PI_HARNESS: PiHarness = PiHarness;
pub(crate) static AGY_HARNESS: AgyHarness = AgyHarness;
pub(crate) static OPENCODE_HARNESS: OpencodeHarness = OpencodeHarness;

/// Canonical order for setup detection, Spec 029 snapshots, and daemon-startup refreshes.
pub(crate) static PRODUCTION_HARNESSES: [&'static dyn AgentHarness; 5] = [
    &CLAUDE_HARNESS,
    &CODEX_HARNESS,
    &PI_HARNESS,
    &AGY_HARNESS,
    &OPENCODE_HARNESS,
];

/// Refreshes every already-installed harness integration on daemon startup without opting in any
/// host that never installed it.
pub(crate) fn refresh_installed_harnesses(paths: &CiaoPaths) {
    for harness in PRODUCTION_HARNESSES {
        match harness.refresh_installed(paths) {
            Ok(true) => tracing::info!(
                harness = harness.cli_name(),
                family = harness.family(),
                "installed agent hooks refreshed to this Ciao version"
            ),
            Ok(false) => {}
            Err(error) => tracing::warn!(
                harness = harness.cli_name(),
                family = harness.family(),
                "installed agent hooks were left as they are: {error}"
            ),
        }
    }
}

pub(crate) fn claude_state(status: ClaudeIntegrationStatus) -> Option<IntegrationState> {
    Some(match status {
        ClaudeIntegrationStatus::NotInstalled => IntegrationState::Missing,
        ClaudeIntegrationStatus::Installed | ClaudeIntegrationStatus::AheadOfTested => {
            IntegrationState::Installed
        }
        ClaudeIntegrationStatus::UpdateAvailable => IntegrationState::Outdated,
        ClaudeIntegrationStatus::UnsupportedClaudeVersion => IntegrationState::UnsupportedVersion,
        ClaudeIntegrationStatus::ClaudeUnavailable => return None,
    })
}

pub(crate) fn codex_state(status: CodexIntegrationStatus) -> Option<IntegrationState> {
    Some(match status {
        CodexIntegrationStatus::NotInstalled => IntegrationState::Missing,
        CodexIntegrationStatus::Installed | CodexIntegrationStatus::CarriedVerified => {
            IntegrationState::Installed
        }
        CodexIntegrationStatus::AwaitingTrust => IntegrationState::NeedsApproval,
        CodexIntegrationStatus::UpdateAvailable => IntegrationState::Outdated,
        CodexIntegrationStatus::UnsupportedCodexVersion => IntegrationState::UnsupportedVersion,
        CodexIntegrationStatus::CodexUnavailable => return None,
    })
}

pub(crate) fn pi_state(status: PiIntegrationStatus) -> IntegrationState {
    match status {
        PiIntegrationStatus::NotInstalled => IntegrationState::Missing,
        PiIntegrationStatus::Installed => IntegrationState::Installed,
        PiIntegrationStatus::UpdateAvailable => IntegrationState::Outdated,
    }
}

pub(crate) fn agy_state(status: AgyIntegrationStatus) -> Option<IntegrationState> {
    Some(match status {
        AgyIntegrationStatus::NotInstalled => IntegrationState::Missing,
        AgyIntegrationStatus::Installed | AgyIntegrationStatus::AheadOfTested => {
            IntegrationState::Installed
        }
        AgyIntegrationStatus::UpdateAvailable => IntegrationState::Outdated,
        AgyIntegrationStatus::UnsupportedAgyVersion => IntegrationState::UnsupportedVersion,
        AgyIntegrationStatus::AgyUnavailable => return None,
    })
}

pub(crate) fn opencode_state(status: OpencodeIntegrationStatus) -> Option<IntegrationState> {
    Some(match status {
        OpencodeIntegrationStatus::NotInstalled => IntegrationState::Missing,
        OpencodeIntegrationStatus::Installed | OpencodeIntegrationStatus::AheadOfTested => {
            IntegrationState::Installed
        }
        OpencodeIntegrationStatus::UpdateAvailable => IntegrationState::Outdated,
        OpencodeIntegrationStatus::UnsupportedOpencodeVersion => {
            IntegrationState::UnsupportedVersion
        }
        OpencodeIntegrationStatus::OpencodeUnavailable => return None,
    })
}

pub(crate) fn install_claude_components(
    install_attached: impl FnOnce() -> Result<()>,
    install_managed: impl FnOnce() -> Result<()>,
) -> Result<String> {
    let managed = install_managed();
    let attached = install_attached();
    match (attached, managed) {
        (Ok(()), Ok(())) => Ok("✓ Claude is set up. The Agents tab can start sessions on this host, and sessions you start in your own terminal appear in the app too.".into()),
        (Err(reason), Ok(())) => Ok(format!(
            "✓ Managed Claude runtime installed — the Agents tab can start sessions on this host.\n○ Read-only hooks skipped: {reason:#}.\n  Sessions you start in your own terminal won't appear in the app; everything the Agents tab starts will."
        )),
        (Ok(()), Err(error)) => {
            Err(error
                .context("Claude's read-only hooks are installed, but the managed runtime is not"))
        }
        (Err(attached), Err(managed)) => Err(anyhow!(
            "neither Claude component could be installed; read-only hooks: {attached:#}; managed runtime: {managed:#}"
        )),
    }
}

pub(crate) fn uninstall_claude_components(
    uninstall_attached: impl FnOnce() -> Result<bool>,
    uninstall_managed: impl FnOnce() -> Result<bool>,
) -> Result<bool> {
    let managed = uninstall_managed();
    let attached = uninstall_attached();
    match (attached, managed) {
        (Ok(attached), Ok(managed)) => Ok(attached || managed),
        (Err(error), Ok(managed_removed)) => Err(error.context(if managed_removed {
            "the managed runtime was removed, but the read-only hooks were not"
        } else {
            "the managed runtime was not installed, and the read-only hooks could not be removed"
        })),
        (Ok(attached_removed), Err(error)) => Err(error.context(if attached_removed {
            "the read-only hooks were removed, but the managed runtime was not"
        } else {
            "the read-only hooks were not installed, and the managed runtime could not be removed"
        })),
        (Err(attached), Err(managed)) => Err(anyhow!(
            "neither Claude component could be removed; read-only hooks: {attached:#}; managed runtime: {managed:#}"
        )),
    }
}

pub(crate) fn codex_pin_miss_note(reason: &anyhow::Error) -> String {
    format!(
        "○ Codex read-only hooks skipped: {reason:#}.\n  Your own Codex sessions won't appear in the app until Ciao on this host supports that version. Nothing else about Ciao is affected."
    )
}

pub(crate) fn agy_pin_miss_note(reason: &anyhow::Error) -> String {
    format!(
        "○ Antigravity read-only hooks skipped: {reason:#}.\n  Your own Antigravity sessions won't appear in the app until Ciao on this host supports that version. Nothing else about Ciao is affected."
    )
}

pub(crate) fn opencode_pin_miss_note(reason: &anyhow::Error) -> String {
    format!(
        "○ OpenCode plugin skipped: {reason:#}.\n  Your OpenCode sessions won't appear in the app until Ciao on this host supports that version. Nothing else about Ciao is affected."
    )
}

pub(crate) fn format_claude_status(attached: &str, managed: &str) -> String {
    format!(
        "Ciao Claude integrations:\n  Attached hooks (read-only, Claude Code {PINNED_CLAUDE_VERSION}+): {attached}\n  Managed runtime (headless, no terminal window): {managed}"
    )
}

impl AgentHarness for ClaudeHarness {
    fn cli_name(&self) -> &'static str {
        "claude"
    }

    fn family(&self) -> &'static str {
        "Claude"
    }

    fn integration_agent(&self) -> IntegrationAgent {
        IntegrationAgent::Claude
    }

    fn drift_vendors(&self) -> &'static [&'static str] {
        &["claude", "claude-managed"]
    }

    fn detect(&self, paths: &CiaoPaths) -> bool {
        installed_claude_version(paths).ok().flatten().is_some()
    }

    fn install<'a>(&'a self, paths: &'a CiaoPaths) -> HarnessFuture<'a, Result<String>> {
        Box::pin(async move {
            let managed = install_managed_claude(paths).await;
            let paths = paths.clone();
            tokio::task::spawn_blocking(move || {
                install_claude_components(|| install_claude_plugin(&paths).map(|_| ()), || managed)
            })
            .await
            .context("install attached Claude hooks")?
        })
    }

    fn uninstall<'a>(&'a self, paths: &'a CiaoPaths) -> HarnessFuture<'a, Result<String>> {
        Box::pin(async move {
            let paths = paths.clone();
            let removed = tokio::task::spawn_blocking(move || {
                uninstall_claude_components(
                    || uninstall_claude_plugin(&paths),
                    || uninstall_managed_claude(&paths),
                )
            })
            .await
            .context("uninstall Claude integrations")??;
            if removed {
                Ok("Ciao's Claude integrations were removed. Your Claude installation, configuration, sessions, and other skills/plugins were preserved.".into())
            } else {
                Ok("Ciao's Claude integrations are not installed.".into())
            }
        })
    }

    fn cli_status<'a>(&'a self, paths: &'a CiaoPaths) -> HarnessFuture<'a, Result<String>> {
        Box::pin(async move {
            let paths = paths.clone();
            tokio::task::spawn_blocking(move || {
                Ok(format_claude_status(
                    claude_integration_status(&paths)?.label(),
                    &managed_claude_status(&paths),
                ))
            })
            .await
            .context("inspect Claude integration status")?
        })
    }

    fn integration_state<'a>(
        &'a self,
        paths: &'a CiaoPaths,
    ) -> HarnessFuture<'a, Result<Option<IntegrationState>>> {
        Box::pin(async move {
            let paths = paths.clone();
            let status = tokio::task::spawn_blocking(move || {
                let Some(version) = installed_claude_version(&paths).ok().flatten() else {
                    return Ok(None);
                };
                claude_integration_status_with_version(&paths, Some(Some(version))).map(Some)
            })
            .await
            .context("probe Claude integration status")??;
            Ok(status.and_then(claude_state))
        })
    }

    fn refresh_installed(&self, paths: &CiaoPaths) -> Result<bool> {
        refresh_installed_claude_plugin(paths)
    }
}

impl AgentHarness for CodexHarness {
    fn cli_name(&self) -> &'static str {
        "codex"
    }

    fn family(&self) -> &'static str {
        "Codex"
    }

    fn integration_agent(&self) -> IntegrationAgent {
        IntegrationAgent::Codex
    }

    fn drift_vendors(&self) -> &'static [&'static str] {
        &["codex"]
    }

    fn detect(&self, paths: &CiaoPaths) -> bool {
        installed_codex_version(paths).ok().flatten().is_some()
    }

    fn install<'a>(&'a self, paths: &'a CiaoPaths) -> HarnessFuture<'a, Result<String>> {
        Box::pin(async move {
            if let Err(reason) = require_pinned_codex_version(paths).await {
                return Ok(codex_pin_miss_note(&reason));
            }
            Ok(match install_codex_hooks(paths).await? {
                CodexIntegrationStatus::AwaitingTrust => {
                    "Ciao's read-only Codex hooks are installed, but Codex has not been told to trust them yet, so nothing is being observed. Start `codex` once and approve the new hooks when it asks."
                        .into()
                }
                _ => "Ciao's read-only Codex Agent Session hooks are installed. Start Codex normally; your own hooks were left untouched."
                    .to_owned(),
            })
        })
    }

    fn uninstall<'a>(&'a self, paths: &'a CiaoPaths) -> HarnessFuture<'a, Result<String>> {
        Box::pin(async move {
            let paths = paths.clone();
            let removed = tokio::task::spawn_blocking(move || uninstall_codex_hooks(&paths))
                .await
                .context("uninstall Codex hooks")??;
            if removed {
                Ok(
                    "Ciao's Codex Agent Session hooks were removed. Every other hook in that file, and its ordering, were preserved."
                        .into(),
                )
            } else {
                Ok("Ciao's Codex Agent Session hooks are not installed.".into())
            }
        })
    }

    fn cli_status<'a>(&'a self, paths: &'a CiaoPaths) -> HarnessFuture<'a, Result<String>> {
        Box::pin(async move {
            Ok(format!(
                "Ciao Codex Agent Session hooks (read-only, Codex {PINNED_CODEX_VERSION}): {}",
                codex_integration_status(paths).await?.label()
            ))
        })
    }

    fn integration_state<'a>(
        &'a self,
        paths: &'a CiaoPaths,
    ) -> HarnessFuture<'a, Result<Option<IntegrationState>>> {
        Box::pin(async move {
            let owned = paths.clone();
            let version = tokio::task::spawn_blocking(move || installed_codex_version(&owned))
                .await
                .context("probe Codex version")?;
            let Some(version) = version.ok().flatten() else {
                return Ok(None);
            };
            let status = codex_integration_status_with_version(paths, Some(Some(version))).await?;
            Ok(codex_state(status))
        })
    }
}

impl AgentHarness for PiHarness {
    fn cli_name(&self) -> &'static str {
        "pi"
    }

    fn family(&self) -> &'static str {
        "Pi"
    }

    fn integration_agent(&self) -> IntegrationAgent {
        IntegrationAgent::Pi
    }

    fn drift_vendors(&self) -> &'static [&'static str] {
        &["pi"]
    }

    fn detect(&self, paths: &CiaoPaths) -> bool {
        pi_detected(paths)
    }

    fn install<'a>(&'a self, paths: &'a CiaoPaths) -> HarnessFuture<'a, Result<String>> {
        Box::pin(async move {
            let paths = paths.clone();
            tokio::task::spawn_blocking(move || install_pi_extension(&paths))
                .await
                .context("install Pi extension")??;
            Ok("Ciao's Pi Agent Session extension is installed. Start Pi normally, or use /reload in an existing Pi TUI.".into())
        })
    }

    fn uninstall<'a>(&'a self, paths: &'a CiaoPaths) -> HarnessFuture<'a, Result<String>> {
        Box::pin(async move {
            let paths = paths.clone();
            let removed = tokio::task::spawn_blocking(move || uninstall_pi_extension(&paths))
                .await
                .context("uninstall Pi extension")??;
            if removed {
                Ok("Ciao's Pi Agent Session extension was removed. Existing Pi sessions and other extensions were preserved.".into())
            } else {
                Ok("Ciao's Pi Agent Session extension is not installed.".into())
            }
        })
    }

    fn cli_status<'a>(&'a self, paths: &'a CiaoPaths) -> HarnessFuture<'a, Result<String>> {
        Box::pin(async move {
            let paths = paths.clone();
            let status = tokio::task::spawn_blocking(move || pi_integration_status(&paths))
                .await
                .context("inspect Pi integration status")??;
            Ok(format!(
                "Ciao Pi Agent Session extension: {}",
                status.label()
            ))
        })
    }

    fn integration_state<'a>(
        &'a self,
        paths: &'a CiaoPaths,
    ) -> HarnessFuture<'a, Result<Option<IntegrationState>>> {
        Box::pin(async move {
            let paths = paths.clone();
            let status = tokio::task::spawn_blocking(move || {
                if !pi_detected(&paths) {
                    return Ok(None);
                }
                pi_integration_status(&paths).map(Some)
            })
            .await
            .context("probe Pi integration status")??;
            Ok(status.map(pi_state))
        })
    }
}

impl AgentHarness for AgyHarness {
    fn cli_name(&self) -> &'static str {
        "agy"
    }

    fn family(&self) -> &'static str {
        "Agy"
    }

    fn integration_agent(&self) -> IntegrationAgent {
        IntegrationAgent::Agy
    }

    fn drift_vendors(&self) -> &'static [&'static str] {
        &["agy"]
    }

    fn detect(&self, paths: &CiaoPaths) -> bool {
        installed_agy_version(paths).ok().flatten().is_some()
    }

    fn install<'a>(&'a self, paths: &'a CiaoPaths) -> HarnessFuture<'a, Result<String>> {
        Box::pin(async move {
            let paths = paths.clone();
            tokio::task::spawn_blocking(move || {
                if let Err(reason) = require_pinned_agy_version(&paths) {
                    return Ok(agy_pin_miss_note(&reason));
                }
                install_agy_hooks(&paths)?;
                Ok("Ciao's read-only Antigravity CLI (`agy`) Agent Session hooks are installed. Start `agy` normally; your other hooks were left untouched.".into())
            })
            .await
            .context("install Antigravity hooks")?
        })
    }

    fn uninstall<'a>(&'a self, paths: &'a CiaoPaths) -> HarnessFuture<'a, Result<String>> {
        Box::pin(async move {
            let paths = paths.clone();
            let removed = tokio::task::spawn_blocking(move || uninstall_agy_hooks(&paths))
                .await
                .context("uninstall Antigravity hooks")??;
            if removed {
                Ok("Ciao's Antigravity CLI (`agy`) Agent Session hooks were removed. Every other hook in `~/.gemini/config/hooks.json` was preserved.".into())
            } else {
                Ok("Ciao's Antigravity CLI (`agy`) Agent Session hooks are not installed.".into())
            }
        })
    }

    fn cli_status<'a>(&'a self, paths: &'a CiaoPaths) -> HarnessFuture<'a, Result<String>> {
        Box::pin(async move {
            let paths = paths.clone();
            let status = tokio::task::spawn_blocking(move || agy_integration_status(&paths))
                .await
                .context("inspect Antigravity integration status")??;
            Ok(format!(
                "Ciao Antigravity CLI (`agy`) Agent Session hooks (read-only, agy {PINNED_AGY_VERSION}+): {}",
                status.label()
            ))
        })
    }

    fn integration_state<'a>(
        &'a self,
        paths: &'a CiaoPaths,
    ) -> HarnessFuture<'a, Result<Option<IntegrationState>>> {
        Box::pin(async move {
            let paths = paths.clone();
            let status = tokio::task::spawn_blocking(move || {
                let Some(version) = installed_agy_version(&paths).ok().flatten() else {
                    return Ok(None);
                };
                agy_integration_status_with_version(&paths, Some(Some(version))).map(Some)
            })
            .await
            .context("probe Antigravity integration status")??;
            Ok(status.and_then(agy_state))
        })
    }

    fn refresh_installed(&self, paths: &CiaoPaths) -> Result<bool> {
        refresh_installed_agy_hooks(paths)
    }
}

impl AgentHarness for OpencodeHarness {
    fn cli_name(&self) -> &'static str {
        "opencode"
    }

    fn family(&self) -> &'static str {
        crate::opencode_adapter::OPENCODE_FAMILY
    }

    fn integration_agent(&self) -> IntegrationAgent {
        IntegrationAgent::Opencode
    }

    fn drift_vendors(&self) -> &'static [&'static str] {
        &["opencode"]
    }

    fn detect(&self, paths: &CiaoPaths) -> bool {
        installed_opencode_version(paths).ok().flatten().is_some()
    }

    fn install<'a>(&'a self, paths: &'a CiaoPaths) -> HarnessFuture<'a, Result<String>> {
        Box::pin(async move {
            let paths = paths.clone();
            tokio::task::spawn_blocking(move || {
                if let Err(reason) = require_pinned_opencode_version(&paths) {
                    return Ok(opencode_pin_miss_note(&reason));
                }
                install_opencode_plugin(&paths)?;
                Ok("Ciao's read-only OpenCode plugin is installed. Open a new `opencode` window to load it; your other plugins and settings were left untouched.".into())
            })
            .await
            .context("install the OpenCode plugin")?
        })
    }

    fn uninstall<'a>(&'a self, paths: &'a CiaoPaths) -> HarnessFuture<'a, Result<String>> {
        Box::pin(async move {
            let paths = paths.clone();
            let removed = tokio::task::spawn_blocking(move || uninstall_opencode_plugin(&paths))
                .await
                .context("uninstall the OpenCode plugin")??;
            if removed {
                Ok("Ciao's OpenCode plugin was removed. Every other entry in OpenCode's `cli.json` was preserved.".into())
            } else {
                Ok("Ciao's OpenCode plugin is not installed.".into())
            }
        })
    }

    fn cli_status<'a>(&'a self, paths: &'a CiaoPaths) -> HarnessFuture<'a, Result<String>> {
        Box::pin(async move {
            let paths = paths.clone();
            let status = tokio::task::spawn_blocking(move || opencode_integration_status(&paths))
                .await
                .context("inspect OpenCode integration status")??;
            Ok(format!(
                "Ciao OpenCode plugin (read-only, OpenCode {PINNED_OPENCODE_VERSION}+): {}",
                status.label()
            ))
        })
    }

    fn integration_state<'a>(
        &'a self,
        paths: &'a CiaoPaths,
    ) -> HarnessFuture<'a, Result<Option<IntegrationState>>> {
        Box::pin(async move {
            let paths = paths.clone();
            let status = tokio::task::spawn_blocking(move || {
                let Some(version) = installed_opencode_version(&paths).ok().flatten() else {
                    return Ok(None);
                };
                opencode_integration_status_with_version(&paths, Some(Some(version))).map(Some)
            })
            .await
            .context("probe OpenCode integration status")??;
            Ok(status.and_then(opencode_state))
        })
    }

    fn refresh_installed(&self, paths: &CiaoPaths) -> Result<bool> {
        refresh_installed_opencode_plugin(paths)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use crate::agent_bridge::PRODUCTION_ADAPTERS;

    #[test]
    fn production_harnesses_have_unique_identities_and_matching_adapters() {
        let mut names = HashSet::new();
        let mut families = HashSet::new();
        for harness in PRODUCTION_HARNESSES {
            assert!(
                names.insert(harness.cli_name()),
                "duplicate cli_name {}",
                harness.cli_name()
            );
            assert!(
                families.insert(harness.family()),
                "duplicate family {}",
                harness.family()
            );
            assert_eq!(harness.integration_agent().as_str(), harness.cli_name());
            assert!(
                PRODUCTION_ADAPTERS
                    .iter()
                    .any(|adapter| adapter.id() == harness.cli_name()),
                "harness {} has no registered AttachedAgentAdapter",
                harness.cli_name()
            );
        }
        assert_eq!(names.len(), 5);
    }

    #[test]
    fn agy_pin_miss_note_is_a_skip_not_a_failure() {
        let note = agy_pin_miss_note(&anyhow!(
            "Antigravity CLI 2.0.0 is installed, but this Ciao build supports 1.5.20 and later 1.x releases"
        ));
        assert!(note.starts_with("○ "));
        assert!(note.contains("2.0.0"));
        assert!(note.contains("won't appear in the app"));
        assert!(!note.contains("not installed"));
    }
}
