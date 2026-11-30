//! Spec 029: which agent integrations this host has, as `workspace.snapshot.v3` tells the phone.
//!
//! A host learns that an attached Claude, Codex, Pi, or Antigravity session exists only through
//! Ciao's integration for that agent. This module delegates straight to `PRODUCTION_HARNESSES`,
//! so the phone's view and `ciao agent status` always share one owner and one answer.
//!
//! Detection spawns vendor CLIs while snapshots run on every sweep, so a snapshot only ever reads
//! a cached answer; the probe runs in the background, once at start and then at most every
//! `REFRESH_INTERVAL`, and only when a v3+ snapshot asks.

use std::{future::Future, pin::Pin, sync::Arc, time::Duration};

use parking_lot::Mutex;
use tokio::time::Instant;

use crate::{
    agent_harness::PRODUCTION_HARNESSES, host_protocol::AgentIntegrationEntry, storage::CiaoPaths,
};

/// Integrations change when a person runs a command; `ciao setup` restarts the daemon, which
/// probes again at once. Five minutes stale is the cost of never making a sweep wait.
pub(crate) const REFRESH_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// One entry per harness `ciao setup` would detect, in `PRODUCTION_HARNESSES` order. An agent
/// that is absent gets no entry; a status that fails to read is logged and left out rather than
/// guessed.
pub(crate) async fn probe(paths: &CiaoPaths) -> Vec<AgentIntegrationEntry> {
    let blocking = paths.clone();
    let detected = tokio::task::spawn_blocking(move || {
        PRODUCTION_HARNESSES
            .iter()
            .copied()
            .filter(|harness| harness.detect(&blocking))
            .collect::<Vec<_>>()
    })
    .await;
    let Ok(detected) = detected else {
        tracing::warn!("agent integration probe stopped before it finished");
        return Vec::new();
    };
    let mut entries = Vec::new();
    for harness in detected {
        match harness.integration_state(paths).await {
            Ok(Some(state)) => entries.push(AgentIntegrationEntry {
                agent: harness.integration_agent(),
                state,
            }),
            Ok(None) => {}
            Err(error) => tracing::debug!(
                harness = harness.cli_name(),
                %error,
                "agent integration status unreadable"
            ),
        }
    }
    tracing::debug!(entries = entries.len(), "agent integrations probed");
    entries
}

type ProbeFuture = Pin<Box<dyn Future<Output = Vec<AgentIntegrationEntry>> + Send>>;
type Probe = Arc<dyn Fn() -> ProbeFuture + Send + Sync>;

#[derive(Default)]
struct Cached {
    entries: Option<Vec<AgentIntegrationEntry>>,
    probed_at: Option<Instant>,
    probing: bool,
}

/// The daemon's one copy of the answer. `current` never waits: it returns what the last probe
/// found, nothing before the first probe lands, and starts a fresh probe in the background when
/// none has run within `REFRESH_INTERVAL` and none is running.
pub(crate) struct IntegrationStatusCache {
    probe: Option<Probe>,
    cached: Arc<Mutex<Cached>>,
}

impl std::fmt::Debug for IntegrationStatusCache {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let cached = self.cached.lock();
        formatter
            .debug_struct("IntegrationStatusCache")
            .field("enabled", &self.probe.is_some())
            .field("entries", &cached.entries)
            .field("probing", &cached.probing)
            .finish()
    }
}

impl IntegrationStatusCache {
    pub(crate) fn for_host(paths: CiaoPaths) -> Self {
        Self::with_probe(Arc::new(move || {
            let paths = paths.clone();
            Box::pin(async move { probe(&paths).await })
        }))
    }

    pub(crate) fn with_probe(probe: Probe) -> Self {
        Self {
            probe: Some(probe),
            cached: Arc::new(Mutex::new(Cached::default())),
        }
    }

    /// A cache that never probes: fixtures and tests that must not run agent CLIs.
    #[cfg(test)]
    pub(crate) fn disabled() -> Self {
        Self {
            probe: None,
            cached: Arc::new(Mutex::new(Cached::default())),
        }
    }

    pub(crate) fn current(&self) -> Option<Vec<AgentIntegrationEntry>> {
        let mut cached = self.cached.lock();
        let stale = cached
            .probed_at
            .is_none_or(|at| at.elapsed() >= REFRESH_INTERVAL);
        if stale
            && !cached.probing
            && let Some(probe) = &self.probe
        {
            cached.probing = true;
            let slot = self.cached.clone();
            let running = tokio::spawn(probe());
            tokio::spawn(async move {
                let outcome = running.await;
                let mut cached = slot.lock();
                match outcome {
                    Ok(entries) => cached.entries = Some(entries),
                    Err(_) => {
                        tracing::warn!("agent integration probe failed; keeping the last answer")
                    }
                }
                cached.probed_at = Some(Instant::now());
                cached.probing = false;
            });
        }
        cached.entries.clone()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::sync::Notify;

    use super::*;
    use crate::{
        agent_harness::{agy_state, claude_state, codex_state, pi_state},
        agy_integration::AgyIntegrationStatus,
        claude_integration::ClaudeIntegrationStatus,
        codex_integration::CodexIntegrationStatus,
        host_protocol::{IntegrationAgent, IntegrationState},
        pi_integration::PiIntegrationStatus,
    };

    fn entry(agent: IntegrationAgent, state: IntegrationState) -> AgentIntegrationEntry {
        AgentIntegrationEntry { agent, state }
    }

    fn sample() -> Vec<AgentIntegrationEntry> {
        vec![entry(IntegrationAgent::Claude, IntegrationState::Missing)]
    }

    fn gated(gate: Arc<Notify>, calls: Arc<AtomicUsize>) -> Probe {
        Arc::new(move || {
            calls.fetch_add(1, Ordering::SeqCst);
            let gate = gate.clone();
            Box::pin(async move {
                gate.notified().await;
                sample()
            })
        })
    }

    async fn settle() {
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn the_first_answer_is_absent_and_never_waits_for_the_probe() {
        let gate = Arc::new(Notify::new());
        let calls = Arc::new(AtomicUsize::new(0));
        let cache = IntegrationStatusCache::with_probe(gated(gate.clone(), calls.clone()));

        assert_eq!(cache.current(), None, "answered before any probe landed");
        assert_eq!(cache.current(), None);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "a running probe is not doubled"
        );

        gate.notify_one();
        settle().await;
        assert_eq!(cache.current(), Some(sample()));
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "a fresh answer is not re-probed"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_fresh_answer_is_reused_until_the_interval_passes() {
        let gate = Arc::new(Notify::new());
        let calls = Arc::new(AtomicUsize::new(0));
        let cache = IntegrationStatusCache::with_probe(gated(gate.clone(), calls.clone()));
        cache.current();
        gate.notify_one();
        settle().await;

        tokio::time::advance(REFRESH_INTERVAL - Duration::from_secs(1)).await;
        assert_eq!(cache.current(), Some(sample()));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(
            cache.current(),
            Some(sample()),
            "the stale answer stands while the refresh runs"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_panicking_probe_does_not_wedge_the_cache() {
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = calls.clone();
        let cache = IntegrationStatusCache::with_probe(Arc::new(move || {
            counted.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { panic!("probe exploded") })
        }));
        cache.current();
        settle().await;
        assert_eq!(cache.current(), None);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "retried before the interval"
        );
        tokio::time::advance(REFRESH_INTERVAL).await;
        cache.current();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_disabled_cache_answers_nothing() {
        assert_eq!(IntegrationStatusCache::disabled().current(), None);
    }

    #[test]
    fn every_cli_status_maps_to_one_wire_state() {
        use ClaudeIntegrationStatus as C;
        assert_eq!(
            claude_state(C::NotInstalled),
            Some(IntegrationState::Missing)
        );
        assert_eq!(
            claude_state(C::Installed),
            Some(IntegrationState::Installed)
        );
        assert_eq!(
            claude_state(C::AheadOfTested),
            Some(IntegrationState::Installed)
        );
        assert_eq!(
            claude_state(C::UpdateAvailable),
            Some(IntegrationState::Outdated)
        );
        assert_eq!(
            claude_state(C::UnsupportedClaudeVersion),
            Some(IntegrationState::UnsupportedVersion)
        );
        assert_eq!(claude_state(C::ClaudeUnavailable), None);

        use CodexIntegrationStatus as X;
        assert_eq!(
            codex_state(X::NotInstalled),
            Some(IntegrationState::Missing)
        );
        assert_eq!(codex_state(X::Installed), Some(IntegrationState::Installed));
        assert_eq!(
            codex_state(X::CarriedVerified),
            Some(IntegrationState::Installed)
        );
        assert_eq!(
            codex_state(X::AwaitingTrust),
            Some(IntegrationState::NeedsApproval)
        );
        assert_eq!(
            codex_state(X::UpdateAvailable),
            Some(IntegrationState::Outdated)
        );
        assert_eq!(
            codex_state(X::UnsupportedCodexVersion),
            Some(IntegrationState::UnsupportedVersion)
        );
        assert_eq!(codex_state(X::CodexUnavailable), None);

        use PiIntegrationStatus as P;
        assert_eq!(pi_state(P::NotInstalled), IntegrationState::Missing);
        assert_eq!(pi_state(P::Installed), IntegrationState::Installed);
        assert_eq!(pi_state(P::UpdateAvailable), IntegrationState::Outdated);

        use AgyIntegrationStatus as A;
        assert_eq!(agy_state(A::NotInstalled), Some(IntegrationState::Missing));
        assert_eq!(agy_state(A::Installed), Some(IntegrationState::Installed));
        assert_eq!(
            agy_state(A::AheadOfTested),
            Some(IntegrationState::Installed)
        );
        assert_eq!(
            agy_state(A::UpdateAvailable),
            Some(IntegrationState::Outdated)
        );
        assert_eq!(
            agy_state(A::UnsupportedAgyVersion),
            Some(IntegrationState::UnsupportedVersion)
        );
        assert_eq!(agy_state(A::AgyUnavailable), None);
    }

    #[test]
    fn every_emitted_token_is_a_valid_wire_token() {
        let result = crate::host_protocol::WorkspaceSnapshotResult {
            v: crate::host_protocol::HOST_PROTOCOL_VERSION,
            providers: crate::host_protocol::WorkspaceProviders {
                orca: None,
                tmux: crate::host_protocol::TmuxProviderSnapshot {
                    state: "not_installed".into(),
                    version: None,
                    sessions: None,
                },
                herdr: crate::host_protocol::HerdrProviderSnapshot {
                    state: "not_installed".into(),
                    version: None,
                    sessions: None,
                },
                herdr_core: None,
            },
            omitted_sessions: 0,
            agent_integrations: Some(
                [
                    IntegrationState::Installed,
                    IntegrationState::Missing,
                    IntegrationState::NeedsApproval,
                    IntegrationState::Outdated,
                    IntegrationState::UnsupportedVersion,
                ]
                .into_iter()
                .map(|state| entry(IntegrationAgent::Codex, state))
                .chain([
                    entry(IntegrationAgent::Claude, IntegrationState::Installed),
                    entry(IntegrationAgent::Pi, IntegrationState::Installed),
                    entry(IntegrationAgent::Agy, IntegrationState::Installed),
                ])
                .collect(),
            ),
        };
        result.validate().unwrap();
    }
}
