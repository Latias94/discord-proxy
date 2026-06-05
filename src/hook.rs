use crate::discord::DiscordInstall;
use anyhow::{Context, Result, bail};
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Debug)]
pub struct HookInstallReport {
    pub source_dll: PathBuf,
    pub target_dll: PathBuf,
    pub proxy_ini: PathBuf,
}

pub fn install_hook(
    install: &DiscordInstall,
    proxy_url: &str,
    hook_dll: Option<&Path>,
) -> Result<HookInstallReport> {
    let source_dll = resolve_hook_dll(hook_dll)?;
    let target_dll = install.app_dir().join("version.dll");
    let proxy_ini = install.app_dir().join("proxy.ini");

    fs::copy(&source_dll, &target_dll).with_context(|| {
        format!(
            "failed to copy hook DLL from {} to {}; close Discord if the file is locked",
            source_dll.display(),
            target_dll.display()
        )
    })?;

    fs::write(&proxy_ini, format!("[Config]\nProxy={proxy_url}\n"))
        .with_context(|| format!("failed to write {}", proxy_ini.display()))?;

    Ok(HookInstallReport {
        source_dll,
        target_dll,
        proxy_ini,
    })
}

fn resolve_hook_dll(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        if path.is_file() {
            return Ok(path.to_path_buf());
        }
        bail!("hook DLL does not exist: {}", path.display());
    }

    for candidate in hook_dll_candidates() {
        if candidate.is_file() {
            return Ok(candidate);
        }
    }

    try_build_hook_dll().context("hook DLL was not found and automatic build failed")?;

    for candidate in hook_dll_candidates() {
        if candidate.is_file() {
            return Ok(candidate);
        }
    }

    let candidates = hook_dll_candidates()
        .into_iter()
        .map(|path| format!("- {}", path.display()))
        .collect::<Vec<_>>()
        .join("\n");

    bail!(
        "hook DLL version.dll was not found; build it with `cargo build -p discord-proxy-hook` or pass --hook-dll\n{candidates}"
    )
}

fn try_build_hook_dll() -> Result<()> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let hook_manifest = manifest_dir
        .join("crates")
        .join("discord-proxy-hook")
        .join("Cargo.toml");

    if !hook_manifest.is_file() {
        return Ok(());
    }

    tracing::info!("hook DLL not found; building discord-proxy-hook");
    let status = Command::new("cargo")
        .args(["build", "-p", "discord-proxy-hook"])
        .current_dir(&manifest_dir)
        .status()
        .context("failed to run cargo build -p discord-proxy-hook")?;

    if !status.success() {
        bail!("cargo build -p discord-proxy-hook exited with {status}");
    }

    Ok(())
}

fn hook_dll_candidates() -> Vec<PathBuf> {
    let mut candidates = Vec::new();

    if let Ok(current_exe) = env::current_exe()
        && let Some(bin_dir) = current_exe.parent()
    {
        candidates.push(bin_dir.join("version.dll"));
        candidates.push(bin_dir.join("hook").join("version.dll"));
    }

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };

    candidates.push(
        manifest_dir
            .join("target")
            .join(profile)
            .join("version.dll"),
    );
    candidates.push(
        manifest_dir
            .join("target")
            .join(profile)
            .join("deps")
            .join("version.dll"),
    );

    candidates
}

#[cfg(test)]
mod tests {
    use super::hook_dll_candidates;

    #[test]
    fn default_candidates_include_workspace_target_dll() {
        let candidates = hook_dll_candidates();

        assert!(
            candidates
                .iter()
                .any(|path| path.ends_with(r"target\debug\version.dll")
                    || path.ends_with(r"target\release\version.dll")),
            "{candidates:?}"
        );
    }
}
