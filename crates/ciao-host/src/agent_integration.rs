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
    /// Read-only attached Claude Code sessions.
    Claude,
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

    fn harness(self) -> &'static dyn AgentHarness {
        match self {
            Self::Claude => &CLAUDE_HARNESS,
            Self::Codex => &CODEX_HARNESS,
            Self::Pi => &PI_HARNESS,
            Self::Agy => &AGY_HARNESS,
            Self::Opencode => &OPENCODE_HARNESS,
        }
    }

    /// The token a person types for this integration — `ciao agent install <this>` — so setup's
    /// picker and error lines speak the same vocabulary as the CLI surface.
    pub(crate) fn cli_name(self) -> &'static str {
        self.harness().cli_name()
    }

    pub(crate) async fn install(self, paths: &CiaoPaths) -> Result<String> {
        self.harness().install(paths).await
    }

    pub(crate) async fn uninstall(self, paths: &CiaoPaths) -> Result<String> {
        self.harness().uninstall(paths).await
    }

    pub(crate) async fn status(self, paths: &CiaoPaths) -> Result<String> {
        let mut message = self.harness().cli_status(paths).await?;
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
        self.harness().drift_vendors()
    }
}

#[cfg(test)]
mod tests {
    use anyhow::anyhow;

    use super::*;
    use crate::agent_harness::{
        claude_pin_miss_note, codex_pin_miss_note, format_claude_status,
        remove_retired_managed_runtime,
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
        assert!(
            AgentIntegration::from_str("claude-managed", false).is_err(),
            "the managed runtime is retired (Spec 033), so its token is gone"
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
    fn a_claude_pin_miss_is_a_skip_note_not_a_red_line() {
        let note = claude_pin_miss_note(&anyhow!(
            "Claude Code 3.0.1 is installed, but this Ciao build supports 2.1.222 and later releases of the same major version"
        ));
        assert!(note.starts_with("○ "), "a skip glyph, not a failure glyph");
        assert!(note.contains("3.0.1"), "names the version it found");
        assert!(note.contains("won't appear in the app"));
        assert!(
            !note.contains("Managed"),
            "no managed runtime remains to mention"
        );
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
    fn claude_status_names_only_the_attached_hooks() {
        let status = format_claude_status("installed");
        assert!(status.contains("Attached hooks (read-only"));
        assert!(!status.contains("Managed runtime"));
    }

    /// Spec 033 §2.1: the retired runtime's directory goes, and nothing beside it does.
    #[test]
    fn the_retired_managed_runtime_is_removed_and_nothing_else() {
        let state = tempfile::tempdir().unwrap();
        assert!(!remove_retired_managed_runtime(state.path()).unwrap());
        let runtime = state.path().join("managed/claude-sdk/node_modules");
        std::fs::create_dir_all(&runtime).unwrap();
        std::fs::write(state.path().join("managed/worker.mjs"), "// fixture").unwrap();
        std::fs::write(state.path().join("peers.json"), "{}").unwrap();
        assert!(remove_retired_managed_runtime(state.path()).unwrap());
        assert!(!state.path().join("managed").exists());
        assert!(state.path().join("peers.json").is_file());
        assert!(!remove_retired_managed_runtime(state.path()).unwrap());
    }
}
