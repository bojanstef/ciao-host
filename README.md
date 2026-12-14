# Ciao host

Observe and act on an agent session already running on a machine you own, from your iPhone, with a real terminal as the fallback.

This is the Rust `ciao` CLI/daemon and its Ciao-authored Claude Code, Codex and Pi integrations. The iOS app is **closed source** and is not included. Source availability makes the host inspectable; it is not an independent security audit or a guarantee of security.

[<img src="assets/demo-preview.png" width="220" alt="Staged Ciao demo: Claude Code asks permission, and Allow once answers it">](assets/demo.mp4)

[Watch the 6.6-second demo](assets/demo.mp4). Scripted example, not a live production deployment. [Media attribution](assets/README.md).

## Use the official app and host

[Get Ciao on the App Store](https://apps.apple.com/app/id6793695487) (iOS 26+).

On your machine:

```sh
curl -fsSL https://ciaooo.app/install.sh | sh
```

This downloads and runs an installer; read [the script](scripts/install.sh) first if you prefer. It installs per-user, without root. Follow its setup/pairing prompt, or run `ciao pair`, then scan the QR with Ciao. `ciao update` explicitly updates an existing install through the same official channel, preserving identity and pairings with a rollback slot.

**Distribution:** the official channel is `https://ciaooo.app/dist`. Each release archive carries `<archive>.sig`, an OpenSSH signature made in the release workflow with a key that lives in neither the channel's storage nor the site; its public half is [scripts/release-signing.pub](scripts/release-signing.pub), fingerprint `SHA256:S4mAFd8JKny6Z/5V3b/ZNEY6vABypJAq6Pszn7bKF4k`. `install.sh` (with `ssh-keygen -Y verify`, OpenSSH 8.1+), `ciao install` and `ciao update` refuse an archive without a good one; the checksums beside the archives only detect corruption. The macOS binary is Developer ID signed and notarized. This source export does not establish reproducible binary equivalence with a released build.

### Platforms and integrations

- **macOS, Apple silicon** (`aarch64-apple-darwin`): official artifact; the physically qualified host profile uses launchd.
- **Linux, x86-64/glibc** (`x86_64-unknown-linux-gnu`): official artifact; bounded Debian/LXC and Rocky installation/service evidence exists. Full Linux PTY, tmux/Herdr and phone acceptance is incomplete, including newer workspace behavior. Compilation is not runtime qualification.
- No official Intel Mac, Linux ARM, musl or native Windows artifact. WSL is not separately runtime-qualified by this export.
- Terminals support a login shell, tmux, the Herdr TUI, Herdr Core (used by the desktop app), Orca and Rex. A plain shell is not resumable after actual stream loss; use a multiplexer for durable work. Hosts must remain awake and reachable. iOS does not promise a live connection while suspended.
- Herdr Core requires **0.1.19 or newer, API generation 1**, and a Ciao app that requests `workspace.snapshot.v2`. Ciao discovers existing terminals in the user's standard Core socket locations and reconnects to the selected terminal. It does not start Core or create terminals. Custom socket/state/runtime-directory overrides are outside automatic discovery; the legacy Herdr provider remains separate.
- Attached **Claude Code and Codex are observed read-only**; the app opens every agent session in its terminal, which is where you interact. Linked hosts can start a fresh native Codex thread with the peer CLI. See [Linked computers](PEERS.md).
- Attached **Pi** supports bounded commands only when the host proves the live route. Other extensions' custom UI can be only partially observed. Ciao adds no Pi permission gate or model switch.
- Integration support is version-gated; unsupported input does not authorize new controls. `ciao agent status` and `ciao drift` explain the local verdict. Do not widen pins to bypass a refusal. Full attached and peer-created physical acceptance matrices remain incomplete.
- Agent CLIs and their accounts are your own. Agent-provider traffic remains subject to each provider's own terms and privacy policy.

The host is free software, **MIT OR Apache-2.0**. In the app, pairing, watching, notifications and interrupting are free. Native message sends and interaction answers get 20 free actions, then require Pro; model/effort/permission-mode changes are not metered. Subscription introductory offers depend on Apple eligibility. See the app for current local pricing; host licensing is separate from app purchases.

### Launch ownership on macOS

Ciao skips attached agents it can trace to Fraktal’s signed app or terminal and provider helpers. This includes commands typed in a Fraktal shell. Ciao checks the live process again during recovery. The same project or conversation can still appear when opened outside Fraktal. This requires no change to hooks, approvals, history or Orca pairing.

A shared Codex listener can serve multiple applications. Ciao observes its authenticated hooks even when it cannot identify a client. A shared thread appears in the terminal directory only while it has a verified terminal route. A live Rex tab remains accessible even when Codex sends no thread report.

## Orca terminals

On a host running Orca, Ciao lists local Git projects and ordinary folder projects under **Hosts → Orca workspaces** and in **New Session**. Expand the workspace and tab to open a split pane. Git projects also offer worktree creation and removal. The app negotiates `workspace.snapshot.v5` for folder support and falls back to v4 for Git projects on older hosts. The host reads Orca’s private runtime metadata from the standard desktop profile, headless `orcad`’s `~/.orca` directory, or an absolute `ORCA_USER_DATA_PATH` / `ORCA_USER_DATA` override set for the Ciao daemon. Discovery and management use the authenticated local Unix socket.

To enable live terminal viewing, create a dedicated **runtime access link** in Orca for this Ciao host. The Orca CLI generates this kind of link with `orca pair`. Orca controls its own listener settings when it creates a link. On macOS, copy the link and run the following command.

```sh
pbpaste | ciao orca-pair
```

On Linux, pipe the link from your clipboard utility or redirect a private file into `ciao orca-pair`. The command verifies the local Orca runtime and stores the credential in the Ciao user state directory with mode `0600`. Revoke this client in Orca to stop live access. A Ciao host reset also removes its local copy. The iPhone uses its existing Ciao pairing.

For an attached Claude Code, Codex or Pi conversation, **Show terminal** in the conversation header opens its live pane when Ciao can verify the process there. This works even when a shell started in a folder project and changed directories. Ciao uses the paired runtime and Orca 1.4.273’s local PTY daemon inventory (protocol 62) to match the process to the pane. The one-time host pairing enables both entry points.

Live viewing uses Orca’s encrypted WebSocket on loopback. Detaching closes the viewer and keeps the shell running. Closing a tab ends its processes. Removing a worktree runs Orca’s archive hooks, honors dirty-checkout refusals and keeps the Git branch. The removal action requires Orca’s explicit branch-retention capability.

## Rex terminals

On a host running a personal Rex server (API revision 31 or newer), Ciao lists local Rex sessions, tabs and split panes under **Hosts**, surfaces live detected agents and program status (OSC 7501 `program_status` verified against live `process` ownership, with `process` fallback) under **Agents**, and supports creating, renaming and closing sessions and tabs from the app. The app requests `workspace.snapshot.v8` for live titles and program identity and falls back to earlier snapshots on older hosts.

Ciao connects directly to the effective user's personal Rex Unix socket (`~/Library/Application Support/Rex/server.sock` on macOS; `/run/user/<uid>/rex/server.sock` or `~/.local/state/rex/run/server.sock` on Linux) using Rex's published control and terminal data WebSocket protocols (`rex.control.v1` and `rex.data.terminal.v1`). It ignores Rex environment overrides, refuses sockets not owned by the daemon's user, never invokes the `rex` CLI, never autostarts or stops the server, and exposes local terminal blocks only. Each attached viewer claims pane ownership while open so the terminal tracks the phone's size; closing the viewer returns ownership and size to the previous viewer while keeping the Rex session running. Attached Claude Code, standalone Codex and Pi conversations resolve by process ancestry and kernel start time.

For shared Codex, only a unique thread report from the live client can join a conversation to its Rex tab. Otherwise **Agents** shows the running tab by title and status. When a program ID is available, Ciao checks it before and after capturing a preview or opening a terminal. After `/exit`, the tab's shell remains available under **Hosts**. The shared server can keep a thread loaded without leaving an extra row in **Agents**.

## What can read what?

| Component | Access |
|---|---|
| Host daemon and local integrations | Run as your user, not in a security sandbox. They can read agent content and files accessible to that account, and spawn shells/agent processes with that account's privileges. |
| Paired phone | Pairing is effectively an interactive-shell grant as the host user. The expiring, one-use QR pins the host identity; the host's local paired-device allowlist authorizes later connections. Endpoint identity or relay admission alone does not grant access. Use `ciao unpair <endpoint-id>` to revoke a device. |
| Direct/relayed transport | Iroh mutually authenticates endpoints and encrypts live terminal, agent, file and RPC traffic end to end, whether direct QUIC or relayed. This does not protect a compromised host or paired phone. |
| Iroh relay | Can see endpoint IDs, client IPs, routing relationships, timing and byte counts, but cannot decrypt the application traffic. It can disrupt availability; the transport is not anonymous. |
| Notification service and Apple | Bounded summaries are separately sealed by the host under a pairing-derived key (X25519 derivation, ChaCha20-Poly1305 payloads); they decrypt on the phone. The push service can open routing tickets/device tokens, not those summaries. Push timing/size and delivery metadata remain visible. Decrypted content may appear on the Lock Screen. |
| Address resolution | Still depends on Number 0's `dns.iroh.link` infrastructure. Ciao-operated packet relays do **not** remove this third-party dependency. |

Local credentials, pairings and notification keys are sensitive. Never attach them, QR payloads, endpoint tickets, transcripts or raw logs to an issue. The host's UDP listener/NAT traversal is a network attack surface even though no SSH service or inbound firewall configuration is required.

## Build and test from source

Use the pinned **Rust 1.98.1** toolchain (rustfmt and Clippy), a native C compiler/linker, Python 3, **Bun 1.2.23**, and ShellCheck. Tests use Unix sockets and PTYs; macOS tests also need tmux. No `bun install` or vendor CLI login is needed for the checks below.

From this tree, with no private environment files:

```sh
unset CIAO_RELAY_TOKEN CIAO_TEST_CLAUDE_CLI CIAO_TEST_CODEX_CLI CIAO_TEST_CODEX_E2E
unset CIAO_TEST_SYSTEM_TMUX CIAO_TEST_SLASH_PROBE CIAO_TEST_HERDR_CORE_BIN CIAO_TEST_REX_LIVE CIAO_TEST_REX_BIN
cargo metadata --locked --format-version 1 > /dev/null
cargo build --locked
cargo fmt --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked -p ciao-host -- --test-threads=1
shellcheck --severity=warning scripts/install.sh
python3 scripts/host_notices.py --check
bun test \
  scripts/install.test.js \
  integrations/pi/ciao-agent-session.test.ts \
  integrations/claude/attached-hook-conformance.test.ts \
  integrations/codex/attached-hook-conformance.test.ts \
  integrations/codex/write-conformance.test.ts \
  integrations/codex/generate-conformance.test.ts
```

Cargo downloads locked registry dependencies. Local tests use disposable files, loopback listeners, PTYs and synthetic agents; do not enable live-test environment gates or `--ignored` as part of routine checks. Some environment-gated Rust cases return early and still count as passed: a green summary is not live-vendor evidence. Manual live conformance probes are deliberately not exported or automated; they can consume model turns and throttle an account.

For an explicit native Core check, set `CIAO_TEST_HERDR_CORE_BIN` to an absolute path to a verified Core executable and run `cargo test --locked -p ciao-host grounded_core_roundtrip_reconnect_and_route_when_explicitly_enabled -- --nocapture`. This test owns a disposable Core server and two synthetic shells; it checks input/output, resize, selected-terminal routing, detach survival, reconnect and cleanup without using existing Core sessions or model turns.

For an explicit live Rex check, set `CIAO_TEST_REX_LIVE=1` (and optionally `CIAO_TEST_REX_BIN` to the path of a `rex` binary when it is not on `PATH`) and run `cargo test --locked -p ciao-host -- --ignored live_disposable_rex_end_to_end --nocapture`. This test spawns and stops its own isolated disposable Rex server (`--autostart=false`) without touching any existing personal Rex server.

Keep `Cargo.lock`, exact transport pins, and both `[patch.crates-io]` overrides. `vendor/iroh/CIAO-PATCH.md` and `vendor/noq-proto/CIAO-PATCH.md` describe the narrow patches. **Crates alone cannot build:** the host embeds `worker.mjs`, the Pi extension and Codex protocol pins from `integrations/` and tests read `protocol/fixtures/`.

### Compilation is not production relay access

`src/relay.rs` (under `crates/ciao-host/`) embeds `CIAO_RELAY_TOKEN` at compile time. With it unset, a **debug** build explicitly falls back to Number 0 relays. A **release** build refuses compilation without a nonempty token. Those gates are intentionally unchanged.

This export supplies **no production token** and no private packaging/signing configuration. Public self-build access to Ciao's relays is an unresolved maintainer policy decision. A dummy token might satisfy compilation but would not prove admission or connectivity. Tokenless debug interoperability with the released app over relays has **not** been established. For normal app use, use the official installer; do not replace a working daemon merely to try a source build.

## Contributing and reporting security issues

This repository is the authoritative home for host code, integration sources, vendor pins and shared protocol fixtures. For non-sensitive bugs or proposed host patches, use its issues/PRs. Small, tested changes are welcome. The private app repository consumes a pinned host revision; it does not maintain another host implementation. Protocol changes must be tested against the app before inclusion. See [source ownership and publication boundaries](EXPORT.md).

For a suspected vulnerability, contact **[privacy@ciaooo.app](mailto:privacy@ciaooo.app)** privately (the published Ciao privacy contact). Send a minimal description first, with no credentials or private content. This is ordinary email, not an advertised encrypted channel, bug bounty or response-time guarantee. Do not post exploit details or sensitive logs publicly while coordinating a report.

[LICENSE-MIT](LICENSE-MIT) · [LICENSE-APACHE](LICENSE-APACHE) · [Third-party notices](THIRD-PARTY-NOTICES.md)
