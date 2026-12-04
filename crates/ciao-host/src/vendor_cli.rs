//! Finding and running a vendor's own CLI for a read-only probe. The usage read and slash-command
//! discovery both start the binary the user installed, so both resolve and cap it here.
use std::{
    env,
    ffi::{OsStr, OsString},
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::{Output, Stdio},
};

use anyhow::{Result, bail};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::Command,
};

use crate::{
    agy_integration, claude_integration, codex_integration, host_protocol::UsageProvider,
    storage::CiaoPaths, workspace::PROVIDER_BINARY_DIRS,
};

fn trusted_executable(path: &Path) -> bool {
    path.is_absolute()
        && fs::metadata(path).is_ok_and(|m| {
            m.is_file()
                && m.mode() & 0o111 != 0
                && (m.uid() == 0 || m.uid() == nix::unistd::Uid::effective().as_raw())
        })
}

pub(crate) fn find_binary(
    provider: &UsageProvider,
    preferred: Option<PathBuf>,
    directories: impl IntoIterator<Item = PathBuf>,
) -> Option<PathBuf> {
    preferred
        .into_iter()
        .chain(
            directories
                .into_iter()
                .map(|dir| dir.join(provider.as_str())),
        )
        .find(|p| trusted_executable(p))
}

/// A package-manager CLI can be an env shebang that also needs a standard runtime PATH.
pub(crate) struct ProbeBinary {
    pub(crate) path: PathBuf,
    pub(crate) search_path: Option<OsString>,
}

impl ProbeBinary {
    pub(crate) fn command(&self) -> Command {
        let mut cmd = Command::new(&self.path);
        if let Some(path) = &self.search_path {
            cmd.env("PATH", path);
        }
        cmd
    }
}

pub(crate) fn resolve_binary(paths: &CiaoPaths, provider: UsageProvider) -> Option<ProbeBinary> {
    let preferred = match provider {
        UsageProvider::Claude => claude_integration::claude_binary(paths),
        UsageProvider::Codex => codex_integration::codex_binary(paths),
        UsageProvider::Agy => agy_integration::agy_binary(paths),
        UsageProvider::Other(_) => return None,
    };
    let inherited = env::var_os("PATH").unwrap_or_default();
    let fallback: Vec<_> = PROVIDER_BINARY_DIRS
        .iter()
        .map(PathBuf::from)
        .chain(env::split_paths(&inherited))
        .filter(|dir| dir.is_absolute())
        .collect();
    let path = find_binary(&provider, preferred, fallback)?;
    let search_path = env::join_paths(
        env::split_paths(&inherited)
            .filter(|dir| dir.is_absolute())
            .chain(PROVIDER_BINARY_DIRS.iter().map(PathBuf::from)),
    )
    .ok();
    Some(ProbeBinary { path, search_path })
}

async fn capped_output(pipe: impl AsyncRead + Unpin, cap: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    pipe.take(cap as u64 + 1).read_to_end(&mut bytes).await?;
    if bytes.len() > cap {
        bail!("vendor CLI probe exceeded its output limit");
    }
    Ok(bytes)
}

pub(crate) async fn command_output(
    binary: &ProbeBinary,
    args: &[impl AsRef<OsStr>],
    cap: usize,
) -> Result<Output> {
    let mut child = binary
        .command()
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    let (stdout, stderr, status) = tokio::try_join!(
        capped_output(stdout, cap),
        capped_output(stderr, cap),
        async { Ok(child.wait().await?) }
    )?;
    Ok(Output {
        stdout,
        stderr,
        status,
    })
}
