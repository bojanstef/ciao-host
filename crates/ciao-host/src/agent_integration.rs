//! Explicit CLI dispatch for installed agent integrations, backed by `AgentHarness`.
//!
//! Installation remains vendor-specific and merge-safe. One provider token may orchestrate
//! multiple Ciao-owned surfaces for that provider, but each harness keeps its own ownership
//! boundary and never turns into an implicit universal integration.

use anyhow::Result;
use clap::ValueEnum;

use crate::{
    agent_adapter::AgentHarness,
    agent_harness::{
        AGY_HARNESS, CLAUDE_HARNESS, CODEX_HARNESS, OPENCODE_HARNESS, PI_HARNESS,
        PRODUCTION_HARNESSES,
    },
    claude_managed_integration::{
        install_managed_claude, managed_claude_status, uninstall_managed_claude,
    },
    storage::CiaoPaths,
};

/// Vendor presence, not integration state: the pre-selection a person confirms or edits.
pub(crate) fn detect_agents(paths: &CiaoPaths) -> Vec<AgentIntegration> {
    PRODUCTION_HARNESSES
        .iter()
        .filter(|harness| harness.detect(paths))
        .filter_map(|harness| AgentIntegration::from_cli_name(harness.cli_name()))
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum AgentIntegration {
    Pi,
    /// Both Ciao-owned Claude surfaces: attached read-only hooks and the managed runtime.
    Claude,
    // Preserve the old managed-only operation for deployed scripts, but do not list it as a
    // second integration. New instructions and UI always name `claude`.
    #[value(hide = true)]
    ClaudeManaged,
    /// Read-only attached Codex sessions (Spec 012). Merges into the user's own
    /// `~/.codex/hooks.json` alongside herdr's entry rather than owning a directory.
    Codex,
    /// Read-only attached Antigravity CLI (`agy`) sessions. Merges Ciao's own named entry into
    /// `~/.gemini/config/hooks.json` without touching other hooks.
    Agy,
    /// Read-only attached OpenCode sessions. Installs Ciao's own terminal plugin directory and
    /// adds its one entry to OpenCode's `cli.json` without touching other plugins.
    Opencode,
}

impl AgentIntegration {
    /// Visible integrations in canonical setup/status order (derived from `PRODUCTION_HARNESSES`).
    pub(crate) fn all_visible() -> Vec<Self> {
        PRODUCTION_HARNESSES
            .iter()
            .filter_map(|harness| Self::from_cli_name(harness.cli_name()))
            .collect()
    }

    /// Resolves a user-typed lowercase/mixed-case integration token (setup prompt & registry lookup).
    pub(crate) fn from_cli_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "claude" => Some(Self::Claude),
            "codex" => Some(Self::Codex),
            "pi" => Some(Self::Pi),
            "agy" => Some(Self::Agy),
            "opencode" => Some(Self::Opencode),
            _ => None,
        }
    }

    fn harness(self) -> Option<&'static dyn AgentHarness> {
        match self {
            Self::Claude => Some(&CLAUDE_HARNESS),
            Self::Codex => Some(&CODEX_HARNESS),
            Self::Pi => Some(&PI_HARNESS),
            Self::Agy => Some(&AGY_HARNESS),
            Self::Opencode => Some(&OPENCODE_HARNESS),
            Self::ClaudeManaged => None,
        }
    }

    /// The token a person types for this integration — `ciao agent install <this>` — so setup's
    /// picker and error lines speak the same vocabulary as the CLI surface.
    pub(crate) fn cli_name(self) -> &'static str {
        match self.harness() {
            Some(harness) => harness.cli_name(),
            None => "claude-managed",
        }
    }

    pub(crate) async fn install(self, paths: &CiaoPaths) -> Result<String> {
        if let Some(harness) = self.harness() {
            return harness.install(paths).await;
        }
        install_managed_claude(paths).await?;
        Ok("Ciao's managed Claude runtime is installed. The `claude-managed` spelling is retained for compatibility; use `ciao agent install claude` for normal setup.".into())
    }

    pub(crate) async fn uninstall(self, paths: &CiaoPaths) -> Result<String> {
        if let Some(harness) = self.harness() {
            return harness.uninstall(paths).await;
        }
        if uninstall_managed_claude(paths)? {
            Ok(
                "Ciao's managed Claude runtime was removed. Your own Claude installation, configuration, and sessions were preserved."
                    .into(),
            )
        } else {
            Ok("Ciao's managed Claude runtime is not installed.".into())
        }
    }

    pub(crate) async fn status(self, paths: &CiaoPaths) -> Result<String> {
        let mut message = match self.harness() {
            Some(harness) => harness.cli_status(paths).await?,
            None => format!(
                "Ciao managed Claude runtime (headless, no terminal window): {}",
                managed_claude_status(paths)
            ),
        };
        // Spec 017 §4.5: the tally of what this vendor sent that the build did not recognize.
        // Absence of the ledger is absence of drift, never an error.
        if let Some(ledger) =
            crate::drift::load(&paths.run_dir.join(crate::drift::LEDGER_FILE_NAME))
        {
            for vendor in self.drift_vendors() {
                let distinct = ledger.distinct_for(vendor);
                if distinct > 0 {
                    message.push_str(&format!(
                        "\n  {vendor} sent {distinct} kinds of input this build does not recognize. Run `ciao drift` for the list."
                    ));
                }
            }
        }
        Ok(message)
    }

    /// The drift-ledger vendor tokens this integration answers for.
    fn drift_vendors(self) -> &'static [&'static str] {
        match self.harness() {
            Some(harness) => harness.drift_vendors(),
            None => &["claude-managed"],
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use anyhow::anyhow;

    use super::*;
    use crate::agent_harness::{
        codex_pin_miss_note, format_claude_status, install_claude_components,
        uninstall_claude_components,
    };

    #[test]
    fn provider_tokens_are_explicit_and_stable() {
        assert_eq!(
            AgentIntegration::from_str("pi", false),
            Ok(AgentIntegration::Pi)
        );
        assert_eq!(
            AgentIntegration::from_str("claude", false),
            Ok(AgentIntegration::Claude)
        );
        assert_eq!(
            AgentIntegration::from_str("claude-managed", false),
            Ok(AgentIntegration::ClaudeManaged),
            "the former managed-only command remains compatible"
        );
        assert_eq!(
            AgentIntegration::from_str("codex", false),
            Ok(AgentIntegration::Codex)
        );
        assert_eq!(
            AgentIntegration::from_str("agy", false),
            Ok(AgentIntegration::Agy)
        );
        assert_eq!(
            AgentIntegration::from_str("opencode", false),
            Ok(AgentIntegration::Opencode)
        );
        let visible: Vec<_> = AgentIntegration::value_variants()
            .iter()
            .copied()
            .filter(|integration| {
                !integration
                    .to_possible_value()
                    .expect("every integration has a value")
                    .is_hide_set()
            })
            .collect();
        assert_eq!(
            visible,
            [
                AgentIntegration::Pi,
                AgentIntegration::Claude,
                AgentIntegration::Codex,
                AgentIntegration::Agy,
                AgentIntegration::Opencode,
            ],
            "help and completions expose each registered harness once"
        );
    }

    #[test]
    fn one_claude_install_orchestrates_both_internal_components_in_order() {
        let calls = RefCell::new(Vec::new());
        install_claude_components(
            || {
                calls.borrow_mut().push("attached");
                Ok(())
            },
            || {
                calls.borrow_mut().push("managed");
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(calls.into_inner(), ["managed", "attached"]);

        let error =
            install_claude_components(|| Ok(()), || Err(anyhow!("synthetic managed failure")))
                .unwrap_err();
        assert!(error.to_string().contains("read-only hooks are installed"));
    }

    #[test]
    fn attached_pin_miss_is_a_skip_note_on_success_not_a_failure() {
        let message = install_claude_components(
            || {
                Err(anyhow!(
                    "Claude Code 2.2.4 is installed, but this Ciao build supports 2.1.222 and later patches of that same minor"
                ))
            },
            || Ok(()),
        )
        .unwrap();
        assert!(message.contains("Managed Claude runtime installed"));
        assert!(message.contains("2.2.4"));
        assert!(message.contains("won't appear in the app"));

        let error = install_claude_components(
            || Err(anyhow!("synthetic attached failure")),
            || Err(anyhow!("synthetic managed failure")),
        )
        .unwrap_err();
        assert!(error.to_string().contains("neither Claude component"));
    }

    #[test]
    fn a_codex_pin_miss_is_a_skip_note_not_a_red_line() {
        let note = codex_pin_miss_note(&anyhow!(
            "Codex 0.148.0 is installed, but this Ciao build supports 0.147.0 and later patches of that same minor"
        ));
        assert!(note.starts_with("○ "), "a skip glyph, not a failure glyph");
        assert!(note.contains("0.148.0"), "names the version it found");
        assert!(
            note.contains("won't appear in the app"),
            "states the one consequence"
        );
        assert!(!note.contains("Agents tab"));
        assert!(
            !note.contains("not installed"),
            "the old red line's wording must not come back"
        );
    }

    #[test]
    fn one_claude_status_names_both_component_states() {
        let status = format_claude_status("installed", "installed but unusable: fixture");
        assert!(status.contains("Attached hooks (read-only"));
        assert!(status.contains("Managed runtime (headless"));
        assert!(status.contains("installed but unusable: fixture"));
    }

    #[test]
    fn one_claude_uninstall_removes_whichever_components_exist() {
        let calls = RefCell::new(Vec::new());
        let removed = uninstall_claude_components(
            || {
                calls.borrow_mut().push("attached");
                Ok(false)
            },
            || {
                calls.borrow_mut().push("managed");
                Ok(true)
            },
        )
        .unwrap();
        assert!(removed);
        assert_eq!(calls.into_inner(), ["managed", "attached"]);

        let error =
            uninstall_claude_components(|| Err(anyhow!("synthetic attached failure")), || Ok(true))
                .unwrap_err();
        assert!(error.to_string().contains("managed runtime was removed"));
    }
}
