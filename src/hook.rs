use crate::discord::DiscordInstall;
use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::{
    env,
    fs::{self, OpenOptions},
    io::{self, Write as _},
    path::{Path, PathBuf},
    process::{Child as StdChild, Command},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const HOOK_CONFIG_NAME: &str = "discord-proxy-hook.ini";
pub const HOOK_OWNER_NAME: &str = "discord-proxy-hook.owner";
pub const LEGACY_CONFIG_NAME: &str = "proxy.ini";
const DEPLOYED_HOOK_DLL_NAME: &str = "version.dll";
const BUNDLED_HOOK_DLL_NAME: &str = "discord_proxy_hook.dll";
const OWNER_PRODUCT: &str = "discord-proxy";
const OWNER_SCHEMA: &str = "1";
const HOOK_BINARY_MARKER: &[u8] = b"discord-proxy-hook:binary:v1";
const HOOK_STATUS_PREFIX: &str = "discord-proxy-hook.";
const HOOK_STATUS_SUFFIX: &str = ".status";
const HOOK_LOAD_TIMEOUT: Duration = Duration::from_secs(60);
const HOOK_TERMINAL_TIMEOUT: Duration = Duration::from_secs(15);
const HOOK_BUILD_TIMEOUT: Duration = Duration::from_secs(120);
const HOOK_BUILD_POLL_INTERVAL: Duration = Duration::from_millis(50);
const LAUNCH_MUTEX_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
const PATCH_CONNECT: u32 = 0x0000_0002;
const PATCH_WSA_CONNECT: u32 = 0x0000_0004;
const PATCH_SEND: u32 = 0x0000_0008;
const PATCH_WSA_SEND: u32 = 0x0000_0010;
const PATCH_GETADDRINFO: u32 = 0x0000_0020;
const PATCH_CLOSESOCKET: u32 = 0x0000_0040;
const PATCH_CREATE_PROCESS: u32 = 0x0000_0080;
const PATCH_CONNECT_ANY: u32 = PATCH_CONNECT | PATCH_WSA_CONNECT;
const PATCH_SEND_ANY: u32 = PATCH_SEND | PATCH_WSA_SEND;
const PATCH_REQUIRED_FIXED: u32 = PATCH_GETADDRINFO | PATCH_CLOSESOCKET | PATCH_CREATE_PROCESS;
static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

#[cfg(windows)]
#[derive(Debug)]
struct BuildJob {
    handle: std::os::windows::io::OwnedHandle,
}

#[cfg(windows)]
impl BuildJob {
    fn new() -> Result<Self> {
        use std::{
            mem::size_of,
            os::windows::io::{AsRawHandle, FromRawHandle},
            ptr,
        };
        use windows_sys::Win32::System::JobObjects::{
            CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        };

        let raw_handle = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if raw_handle.is_null() {
            return Err(io::Error::last_os_error()).context("failed to create Cargo build job");
        }
        // SAFETY: CreateJobObjectW returned an owned, non-null handle.
        let handle = unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(raw_handle) };
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if unsafe {
            SetInformationJobObject(
                handle.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error()).context("failed to configure Cargo build job");
        }
        Ok(Self { handle })
    }

    fn assign(&self, child: &StdChild) -> Result<()> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;

        if unsafe { AssignProcessToJobObject(self.handle.as_raw_handle(), child.as_raw_handle()) }
            == 0
        {
            return Err(io::Error::last_os_error())
                .context("failed to assign Cargo to its build job");
        }
        Ok(())
    }

    fn terminate(&self) -> Result<()> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::JobObjects::TerminateJobObject;

        if unsafe { TerminateJobObject(self.handle.as_raw_handle(), 1) } == 0 {
            return Err(io::Error::last_os_error()).context("failed to terminate Cargo build job");
        }
        Ok(())
    }
}

#[cfg(not(windows))]
#[derive(Debug)]
struct BuildJob;

#[cfg(not(windows))]
impl BuildJob {
    fn new() -> Result<Self> {
        Ok(Self)
    }

    fn assign(&self, _child: &StdChild) -> Result<()> {
        Ok(())
    }

    fn terminate(&self) -> Result<()> {
        Ok(())
    }
}

#[cfg(windows)]
#[derive(Debug)]
pub struct InstallLaunchGuard {
    release: Option<std::sync::mpsc::Sender<()>>,
    worker: Option<std::thread::JoinHandle<()>>,
    mutex_name: String,
}

#[cfg(windows)]
impl Drop for InstallLaunchGuard {
    fn drop(&mut self) {
        if let Some(release) = self.release.take() {
            let _ = release.send(());
        }
        if self
            .worker
            .take()
            .is_some_and(|worker| worker.join().is_err())
        {
            tracing::warn!("launch mutex worker panicked for {}", self.mutex_name);
        }
    }
}

#[cfg(not(windows))]
#[derive(Debug)]
pub struct InstallLaunchGuard;

pub async fn acquire_install_launch_guard(root: &Path) -> Result<InstallLaunchGuard> {
    let canonical_root = canonical_install_root(root)?;
    let mutex_name = install_launch_mutex_name(&canonical_root);
    acquire_named_launch_mutex(mutex_name).await
}

fn canonical_install_root(root: &Path) -> Result<PathBuf> {
    root.canonicalize()
        .with_context(|| format!("failed to canonicalize Discord root {}", root.display()))
}

fn install_launch_mutex_name(canonical_root: &Path) -> String {
    format!(
        r"Local\discord-proxy-launch-{}",
        sha256_hex(&canonical_root_identity(canonical_root))
    )
}

#[cfg(windows)]
fn canonical_root_identity(canonical_root: &Path) -> Vec<u8> {
    use std::os::windows::ffi::OsStrExt;

    canonical_root
        .as_os_str()
        .encode_wide()
        .flat_map(u16::to_le_bytes)
        .collect()
}

#[cfg(not(windows))]
fn canonical_root_identity(canonical_root: &Path) -> Vec<u8> {
    canonical_root.as_os_str().as_encoded_bytes().to_vec()
}

#[cfg(windows)]
async fn acquire_named_launch_mutex(mutex_name: String) -> Result<InstallLaunchGuard> {
    let (acquired_tx, acquired_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let worker_mutex_name = mutex_name.clone();
    let worker = std::thread::Builder::new()
        .name("discord-proxy-launch-lock".to_string())
        .spawn(move || {
            let acquisition = OwnedLaunchMutex::acquire(&worker_mutex_name);
            match acquisition {
                Ok((mutex, abandoned)) => {
                    if acquired_tx.send(Ok(abandoned)).is_ok() {
                        let _ = release_rx.recv();
                    }
                    drop(mutex);
                }
                Err(error) => {
                    let _ = acquired_tx.send(Err(error));
                }
            }
        })
        .context("failed to start launch mutex worker")?;

    let abandoned = match acquired_rx.await {
        Ok(result) => result.with_context(|| format!("failed to acquire {mutex_name}"))?,
        Err(error) => {
            let _ = worker.join();
            return Err(error).context("launch mutex worker exited before reporting acquisition");
        }
    };
    if abandoned {
        tracing::warn!(
            "acquired abandoned launch mutex {mutex_name}; the previous launcher did not finish cleanly"
        );
    }

    Ok(InstallLaunchGuard {
        release: Some(release_tx),
        worker: Some(worker),
        mutex_name,
    })
}

#[cfg(windows)]
#[derive(Debug)]
struct OwnedLaunchMutex(std::os::windows::io::OwnedHandle);

#[cfg(windows)]
impl OwnedLaunchMutex {
    fn acquire(mutex_name: &str) -> Result<(Self, bool)> {
        use std::{io, os::windows::io::FromRawHandle};
        use windows_sys::Win32::{
            Foundation::{WAIT_ABANDONED, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT},
            System::Threading::{CreateMutexW, WaitForSingleObject},
        };

        let wide_name = mutex_name.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
        let raw_handle = unsafe { CreateMutexW(std::ptr::null(), 0, wide_name.as_ptr()) };
        if raw_handle.is_null() {
            return Err(io::Error::last_os_error()).context("CreateMutexW failed");
        }

        // SAFETY: CreateMutexW returned an owned, non-null mutex handle.
        let mutex = unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(raw_handle) };
        let wait_result = unsafe {
            WaitForSingleObject(
                std::os::windows::io::AsRawHandle::as_raw_handle(&mutex),
                duration_millis(LAUNCH_MUTEX_WAIT_TIMEOUT),
            )
        };
        match wait_result {
            WAIT_OBJECT_0 => Ok((Self(mutex), false)),
            WAIT_ABANDONED => Ok((Self(mutex), true)),
            WAIT_TIMEOUT => {
                bail!("timed out after {LAUNCH_MUTEX_WAIT_TIMEOUT:?} waiting for another launcher")
            }
            WAIT_FAILED => Err(io::Error::last_os_error()).context("WaitForSingleObject failed"),
            result => bail!("unexpected launch mutex wait result {result:#x}"),
        }
    }
}

#[cfg(windows)]
impl Drop for OwnedLaunchMutex {
    fn drop(&mut self) {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::Threading::ReleaseMutex;

        if unsafe { ReleaseMutex(self.0.as_raw_handle()) } == 0 {
            tracing::warn!(
                "failed to release launch mutex: {}",
                std::io::Error::last_os_error()
            );
        }
    }
}

#[cfg(windows)]
fn duration_millis(duration: Duration) -> u32 {
    duration.as_millis().clamp(1, (u32::MAX - 1) as u128) as u32
}

#[cfg(not(windows))]
async fn acquire_named_launch_mutex(_mutex_name: String) -> Result<InstallLaunchGuard> {
    Ok(InstallLaunchGuard)
}

#[derive(Debug, Clone, Copy)]
pub enum HookDesiredState<'a> {
    Enabled {
        proxy_url: &'a str,
        hook_dll: Option<&'a Path>,
    },
    Disabled,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum HookAction {
    Installed,
    Updated,
    Removed,
    Unchanged,
    ForeignDllPreserved,
}

#[derive(Debug, Eq, PartialEq)]
pub struct HookTargetReport {
    pub app_dir: PathBuf,
    pub action: HookAction,
}

#[derive(Debug)]
pub struct HookReconcileReport {
    pub source_dll: Option<PathBuf>,
    pub run_id: Option<String>,
    pub targets: Vec<HookTargetReport>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct HookReadyReport {
    pub process_id: u32,
    pub status_path: PathBuf,
    pub applied: u32,
}

#[derive(Debug, Eq, PartialEq)]
struct ParsedHookStatus {
    role: String,
    state: String,
    seen: u32,
    applied: u32,
    failed: u32,
    error: u32,
}

#[derive(Debug, Clone, Copy)]
struct HookHandshakeDeadlines {
    load_deadline: tokio::time::Instant,
    terminal_deadline: Option<tokio::time::Instant>,
}

impl HookHandshakeDeadlines {
    fn new(now: tokio::time::Instant) -> Self {
        Self {
            load_deadline: now + HOOK_LOAD_TIMEOUT,
            terminal_deadline: None,
        }
    }

    fn observe_starting(&mut self, now: tokio::time::Instant) {
        self.terminal_deadline
            .get_or_insert(now + HOOK_TERMINAL_TIMEOUT);
    }

    fn current(self) -> tokio::time::Instant {
        self.terminal_deadline.unwrap_or(self.load_deadline)
    }

    fn is_terminal(self) -> bool {
        self.terminal_deadline.is_some()
    }
}

pub fn reconcile_hook(
    install: &DiscordInstall,
    desired_state: HookDesiredState<'_>,
) -> Result<HookReconcileReport> {
    reconcile_hook_paths(
        install.root(),
        install.app_dir(),
        install.exe_name(),
        desired_state,
    )
}

fn reconcile_hook_paths(
    root: &Path,
    selected_app_dir: &Path,
    exe_name: &str,
    desired_state: HookDesiredState<'_>,
) -> Result<HookReconcileReport> {
    let app_dirs = match desired_state {
        HookDesiredState::Enabled { .. } => launchable_app_dirs(root, selected_app_dir, exe_name)?,
        HookDesiredState::Disabled => managed_app_dirs(root, selected_app_dir)?,
    };

    match desired_state {
        HookDesiredState::Enabled {
            proxy_url,
            hook_dll,
        } => reconcile_enabled(app_dirs, proxy_url, hook_dll),
        HookDesiredState::Disabled => reconcile_disabled(app_dirs),
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum ExistingDll {
    Missing,
    Owned,
    LegacyOwned,
    Foreign,
}

#[derive(Debug)]
struct HookTargetPlan {
    app_dir: PathBuf,
    existing: ExistingDll,
}

#[derive(Debug, Clone, Copy)]
struct DisableTargetRequest<'a> {
    app_dir: &'a Path,
    source_bytes: Option<&'a [u8]>,
    cleanup_legacy: bool,
}

fn reconcile_enabled(
    app_dirs: Vec<PathBuf>,
    proxy_url: &str,
    hook_dll: Option<&Path>,
) -> Result<HookReconcileReport> {
    if proxy_url.contains(['\r', '\n']) {
        bail!("proxy URL cannot contain line breaks");
    }

    let source_dll = resolve_hook_dll(hook_dll)?;
    let source_bytes = fs::read(&source_dll)
        .with_context(|| format!("failed to read hook DLL {}", source_dll.display()))?;
    if source_bytes.is_empty() {
        bail!("hook DLL is empty: {}", source_dll.display());
    }
    if !contains_bytes(&source_bytes, HOOK_BINARY_MARKER) {
        bail!(
            "hook DLL is not a discord-proxy hook build: {}",
            source_dll.display()
        );
    }

    let plans = app_dirs
        .into_iter()
        .map(|app_dir| {
            let existing = classify_existing_dll(&app_dir, Some(&source_bytes))?;
            Ok(HookTargetPlan { app_dir, existing })
        })
        .collect::<Result<Vec<_>>>()?;

    let foreign = plans
        .iter()
        .filter(|plan| plan.existing == ExistingDll::Foreign)
        .map(|plan| {
            plan.app_dir
                .join(DEPLOYED_HOOK_DLL_NAME)
                .display()
                .to_string()
        })
        .collect::<Vec<_>>();
    if !foreign.is_empty() {
        bail!(
            "refusing to overwrite foreign version.dll files:\n{}",
            foreign
                .into_iter()
                .map(|path| format!("- {path}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }

    let run_id = new_run_id()?;
    let digest = sha256_hex(&source_bytes);
    let owner = owner_file(&digest);
    let config = hook_config(proxy_url, &run_id);
    let apply_result = (|| -> Result<()> {
        for plan in &plans {
            prepare_enabled_target(plan, &source_bytes, owner.as_bytes())?;
        }
        for plan in &plans {
            write_file_atomically(&plan.app_dir.join(HOOK_CONFIG_NAME), config.as_bytes())
                .with_context(|| {
                    format!("failed to enable hook config in {}", plan.app_dir.display())
                })?;
        }
        Ok(())
    })();

    if let Err(error) = apply_result {
        let rollback = reconcile_disabled_targets(plans.iter().map(|plan| DisableTargetRequest {
            app_dir: &plan.app_dir,
            source_bytes: Some(&source_bytes),
            cleanup_legacy: plan.existing == ExistingDll::LegacyOwned,
        }));
        return Err(match rollback {
            Ok(_) => error.context(
                "hook state was reconciled to Disabled after enabled reconciliation failed",
            ),
            Err(rollback_error) => error.context(format!(
                "enabled reconciliation rollback also failed: {rollback_error:#}"
            )),
        });
    }

    let targets = plans
        .into_iter()
        .map(|plan| HookTargetReport {
            app_dir: plan.app_dir,
            action: if plan.existing == ExistingDll::Missing {
                HookAction::Installed
            } else {
                HookAction::Updated
            },
        })
        .collect();

    Ok(HookReconcileReport {
        source_dll: Some(source_dll),
        run_id: Some(run_id),
        targets,
    })
}

fn reconcile_disabled(app_dirs: Vec<PathBuf>) -> Result<HookReconcileReport> {
    let targets =
        reconcile_disabled_targets(app_dirs.iter().map(|app_dir| DisableTargetRequest {
            app_dir,
            source_bytes: None,
            cleanup_legacy: false,
        }))?;

    Ok(HookReconcileReport {
        source_dll: None,
        run_id: None,
        targets,
    })
}

fn prepare_enabled_target(plan: &HookTargetPlan, source_bytes: &[u8], owner: &[u8]) -> Result<()> {
    remove_stale_status_files(&plan.app_dir)?;
    let config_path = plan.app_dir.join(HOOK_CONFIG_NAME);
    let disabled_config = if plan.existing == ExistingDll::LegacyOwned {
        legacy_disabled_hook_config()
    } else {
        disabled_hook_config()
    };
    write_file_atomically(&config_path, disabled_config.as_bytes()).with_context(|| {
        format!(
            "failed to prepare Disabled hook config in {}",
            plan.app_dir.display()
        )
    })?;

    let target_dll = plan.app_dir.join(DEPLOYED_HOOK_DLL_NAME);
    if fs::read(&target_dll).ok().as_deref() != Some(source_bytes) {
        write_file_atomically(&target_dll, source_bytes).with_context(|| {
            format!(
                "failed to install hook DLL {}; close Discord if the file is locked",
                target_dll.display()
            )
        })?;
    }
    write_file_atomically(&plan.app_dir.join(HOOK_OWNER_NAME), owner).with_context(|| {
        format!(
            "failed to write hook owner marker in {}",
            plan.app_dir.display()
        )
    })?;
    if plan.existing == ExistingDll::LegacyOwned {
        remove_file_if_exists(&plan.app_dir.join(LEGACY_CONFIG_NAME))?;
    }
    Ok(())
}

fn reconcile_disabled_targets<'a>(
    requests: impl IntoIterator<Item = DisableTargetRequest<'a>>,
) -> Result<Vec<HookTargetReport>> {
    let mut targets = Vec::new();
    let mut failures = Vec::new();

    for request in requests {
        match reconcile_disabled_target(request) {
            Ok(action) => targets.push(HookTargetReport {
                app_dir: request.app_dir.to_path_buf(),
                action,
            }),
            Err(error) => failures.push(format!("{}: {error:#}", request.app_dir.display())),
        }
    }

    if !failures.is_empty() {
        bail!(
            "failed to disable hook state in one or more directories: {}",
            failures.join("; ")
        );
    }
    Ok(targets)
}

fn reconcile_disabled_target(request: DisableTargetRequest<'_>) -> Result<HookAction> {
    let existing = classify_existing_dll(request.app_dir, request.source_bytes)?;
    let config_path = request.app_dir.join(HOOK_CONFIG_NAME);
    let owner_path = request.app_dir.join(HOOK_OWNER_NAME);
    let legacy_config_path = request.app_dir.join(LEGACY_CONFIG_NAME);
    let had_sidecars = config_path.exists() || owner_path.exists();
    let pending_legacy_cleanup =
        file_contents_equal(&config_path, legacy_disabled_hook_config().as_bytes())?;
    let cleanup_legacy =
        request.cleanup_legacy || existing == ExistingDll::LegacyOwned || pending_legacy_cleanup;

    match existing {
        ExistingDll::Owned | ExistingDll::LegacyOwned => {
            let disabled_config = if cleanup_legacy {
                legacy_disabled_hook_config()
            } else {
                disabled_hook_config()
            };
            write_file_atomically(&config_path, disabled_config.as_bytes())?;
            remove_file_if_exists(&request.app_dir.join(DEPLOYED_HOOK_DLL_NAME)).with_context(
                || {
                    format!(
                        "failed to remove hook DLL {}; close Discord or pass --kill-existing",
                        request.app_dir.join(DEPLOYED_HOOK_DLL_NAME).display()
                    )
                },
            )?;
            if cleanup_legacy {
                remove_file_if_exists(&legacy_config_path)?;
            }
            remove_file_if_exists(&owner_path)?;
            remove_file_if_exists(&config_path)?;
            Ok(HookAction::Removed)
        }
        ExistingDll::Foreign => {
            remove_file_if_exists(&config_path)?;
            remove_file_if_exists(&owner_path)?;
            Ok(HookAction::ForeignDllPreserved)
        }
        ExistingDll::Missing => {
            if pending_legacy_cleanup {
                remove_file_if_exists(&legacy_config_path)?;
            }
            remove_file_if_exists(&owner_path)?;
            remove_file_if_exists(&config_path)?;
            Ok(if had_sidecars || pending_legacy_cleanup {
                HookAction::Removed
            } else {
                HookAction::Unchanged
            })
        }
    }
}

fn launchable_app_dirs(
    root: &Path,
    selected_app_dir: &Path,
    exe_name: &str,
) -> Result<Vec<PathBuf>> {
    let canonical_root = canonical_install_root(root)?;
    let mut app_dirs = Vec::new();

    for entry in fs::read_dir(root).with_context(|| format!("failed to read {}", root.display()))? {
        let entry =
            entry.with_context(|| format!("failed to inspect an entry in {}", root.display()))?;
        let file_type = entry
            .file_type()
            .with_context(|| format!("failed to inspect {}", entry.path().display()))?;
        if !file_type.is_dir() || !is_versioned_app_dir(&entry.path()) {
            continue;
        }

        let app_dir = entry.path();
        if app_dir.join(exe_name).is_file() {
            ensure_inside_root(&canonical_root, &app_dir)?;
            app_dirs.push(app_dir);
        }
    }

    if selected_app_dir.join(exe_name).is_file()
        && !app_dirs.contains(&selected_app_dir.to_path_buf())
    {
        ensure_inside_root(&canonical_root, selected_app_dir)?;
        app_dirs.push(selected_app_dir.to_path_buf());
    }

    app_dirs.sort();
    app_dirs.dedup();
    if app_dirs.is_empty() {
        bail!(
            "no launchable app directory containing {exe_name} was found under {}",
            root.display()
        );
    }
    Ok(app_dirs)
}

fn managed_app_dirs(root: &Path, selected_app_dir: &Path) -> Result<Vec<PathBuf>> {
    let canonical_root = canonical_install_root(root)?;
    let mut app_dirs = Vec::new();

    for entry in fs::read_dir(root).with_context(|| format!("failed to read {}", root.display()))? {
        let entry =
            entry.with_context(|| format!("failed to inspect an entry in {}", root.display()))?;
        let file_type = entry
            .file_type()
            .with_context(|| format!("failed to inspect {}", entry.path().display()))?;
        if !file_type.is_dir() || !is_versioned_app_dir(&entry.path()) {
            continue;
        }

        let app_dir = entry.path();
        ensure_inside_root(&canonical_root, &app_dir)?;
        app_dirs.push(app_dir);
    }

    if selected_app_dir.is_dir() && !app_dirs.contains(&selected_app_dir.to_path_buf()) {
        let canonical_selected = selected_app_dir
            .canonicalize()
            .with_context(|| format!("failed to canonicalize {}", selected_app_dir.display()))?;
        if canonical_selected == canonical_root || is_versioned_app_dir(selected_app_dir) {
            ensure_inside_root(&canonical_root, selected_app_dir)?;
            app_dirs.push(selected_app_dir.to_path_buf());
        }
    }

    app_dirs.sort();
    app_dirs.dedup();
    if app_dirs.is_empty() {
        bail!(
            "no managed Discord app directory was found under {}",
            root.display()
        );
    }
    Ok(app_dirs)
}

fn is_versioned_app_dir(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let Some(version) = name.strip_prefix("app-") else {
        return false;
    };

    !version.is_empty()
        && version
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

fn ensure_inside_root(canonical_root: &Path, app_dir: &Path) -> Result<()> {
    let canonical_app_dir = app_dir
        .canonicalize()
        .with_context(|| format!("failed to canonicalize {}", app_dir.display()))?;
    if canonical_app_dir == canonical_root || canonical_app_dir.parent() == Some(canonical_root) {
        return Ok(());
    }

    bail!(
        "refusing to manage hook files outside Discord root: {}",
        canonical_app_dir.display()
    )
}

fn classify_existing_dll(app_dir: &Path, source_bytes: Option<&[u8]>) -> Result<ExistingDll> {
    let dll_path = app_dir.join(DEPLOYED_HOOK_DLL_NAME);
    let dll_bytes = match fs::read(&dll_path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(ExistingDll::Missing);
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to read existing DLL {}", dll_path.display()));
        }
    };
    if source_bytes.is_some_and(|source| source == dll_bytes) {
        return Ok(ExistingDll::Owned);
    }
    if owner_matches_dll(&app_dir.join(HOOK_OWNER_NAME), &dll_bytes)? {
        return Ok(ExistingDll::Owned);
    }
    if contains_bytes(&dll_bytes, HOOK_BINARY_MARKER) {
        return Ok(ExistingDll::Owned);
    }
    if looks_like_legacy_hook(&dll_bytes) {
        return Ok(ExistingDll::LegacyOwned);
    }
    Ok(ExistingDll::Foreign)
}

fn owner_matches_dll(owner_path: &Path, dll_bytes: &[u8]) -> Result<bool> {
    let owner = match fs::read_to_string(owner_path) {
        Ok(owner) => owner,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to read {}", owner_path.display()));
        }
    };
    let value = |key: &str| {
        owner.lines().find_map(|line| {
            line.strip_prefix(key)
                .and_then(|value| value.strip_prefix('='))
        })
    };

    Ok(value("Schema") == Some(OWNER_SCHEMA)
        && value("Product") == Some(OWNER_PRODUCT)
        && value("Sha256") == Some(sha256_hex(dll_bytes).as_str()))
}

fn looks_like_legacy_hook(bytes: &[u8]) -> bool {
    let log_marker = "discord-proxy-hook.log";
    let config_marker = ".\\proxy.ini";
    (contains_bytes(bytes, log_marker.as_bytes()) || contains_utf16le(bytes, log_marker))
        && (contains_bytes(bytes, config_marker.as_bytes())
            || contains_utf16le(bytes, config_marker))
}

fn contains_utf16le(haystack: &[u8], needle: &str) -> bool {
    let encoded = needle
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    contains_bytes(haystack, &encoded)
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn hook_config(proxy_url: &str, run_id: &str) -> String {
    format!("[Hook]\nSchema=1\nEnabled=1\nProxy={proxy_url}\nRunId={run_id}\n")
}

fn disabled_hook_config() -> &'static str {
    "[Hook]\nSchema=1\nEnabled=0\n"
}

fn legacy_disabled_hook_config() -> &'static str {
    "[Hook]\nSchema=1\nEnabled=0\nCleanupLegacy=1\n"
}

fn owner_file(digest: &str) -> String {
    format!("[Owner]\nSchema={OWNER_SCHEMA}\nProduct={OWNER_PRODUCT}\nSha256={digest}\n")
}

fn new_run_id() -> Result<String> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?;
    Ok(format!(
        "{}-{}-{}",
        std::process::id(),
        elapsed.as_secs(),
        elapsed.subsec_nanos()
    ))
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn write_file_atomically(target: &Path, contents: &[u8]) -> Result<()> {
    let parent = target
        .parent()
        .with_context(|| format!("{} has no parent directory", target.display()))?;
    let sequence = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temporary = parent.join(format!(
        ".discord-proxy-{}-{sequence}.tmp",
        std::process::id()
    ));

    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
            .with_context(|| format!("failed to create {}", temporary.display()))?;
        file.write_all(contents)
            .with_context(|| format!("failed to write {}", temporary.display()))?;
        file.sync_all()
            .with_context(|| format!("failed to flush {}", temporary.display()))?;
        drop(file);
        replace_file(&temporary, target)
            .with_context(|| format!("failed to replace {}", target.display()))
    })();

    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(windows)]
fn replace_file(source: &Path, target: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };

    let source = source
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let target = target
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let moved = unsafe {
        MoveFileExW(
            source.as_ptr(),
            target.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if moved == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(windows))]
fn replace_file(source: &Path, target: &Path) -> io::Result<()> {
    if target.exists() {
        fs::remove_file(target)?;
    }
    fs::rename(source, target)
}

fn remove_file_if_exists(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("failed to remove {}", path.display())),
    }
}

fn file_contents_equal(path: &Path, expected: &[u8]) -> Result<bool> {
    match fs::read(path) {
        Ok(contents) => Ok(contents == expected),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("failed to read {}", path.display())),
    }
}

pub async fn wait_for_hook_ready(report: &HookReconcileReport) -> Result<HookReadyReport> {
    let run_id = report
        .run_id
        .as_deref()
        .context("enabled hook reconciliation did not produce a run ID")?;
    let mut deadlines = HookHandshakeDeadlines::new(tokio::time::Instant::now());

    loop {
        let mut ready = None;
        for target in &report.targets {
            for status_path in hook_status_paths(&target.app_dir)? {
                let contents = match fs::read_to_string(&status_path) {
                    Ok(contents) => contents,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                    Err(error) => {
                        return Err(error).with_context(|| {
                            format!("failed to read hook status {}", status_path.display())
                        });
                    }
                };
                let status = match parse_hook_status(&contents, run_id) {
                    Ok(Some(status)) => status,
                    Ok(None) => continue,
                    Err(error) => {
                        return Err(error).with_context(|| {
                            format!("invalid hook status {}", status_path.display())
                        });
                    }
                };

                if status.state.eq_ignore_ascii_case("Failed") {
                    if status.error == 0 {
                        bail!(
                            "hook reported Failed without a Windows error in {}",
                            status_path.display()
                        );
                    }
                    bail!(
                        "hook initialization failed in {}: failed mask {:#010x}, Windows error {}",
                        status_path.display(),
                        status.failed,
                        status.error
                    );
                }
                if status.state.eq_ignore_ascii_case("Ready") {
                    validate_ready_status(&status).with_context(|| {
                        format!("invalid Ready hook status in {}", status_path.display())
                    })?;
                    let process_id = status_process_id(&status_path).with_context(|| {
                        format!("invalid hook status filename {}", status_path.display())
                    })?;
                    ready = Some(HookReadyReport {
                        process_id,
                        status_path,
                        applied: status.applied,
                    });
                } else if status.state.eq_ignore_ascii_case("Starting") {
                    validate_starting_status(&status).with_context(|| {
                        format!("invalid Starting hook status in {}", status_path.display())
                    })?;
                    deadlines.observe_starting(tokio::time::Instant::now());
                } else {
                    bail!(
                        "unsupported hook state {} in {}",
                        status.state,
                        status_path.display(),
                    );
                }
            }
        }

        if let Some(ready) = ready {
            return Ok(ready);
        }

        if tokio::time::Instant::now() >= deadlines.current() {
            if deadlines.is_terminal() {
                bail!(
                    "hook did not finish initialization for run {run_id} within {HOOK_TERMINAL_TIMEOUT:?} after Starting"
                );
            }
            bail!("hook did not start for run {run_id} within {HOOK_LOAD_TIMEOUT:?}");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn hook_status_paths(app_dir: &Path) -> Result<Vec<PathBuf>> {
    let mut paths = fs::read_dir(app_dir)
        .with_context(|| format!("failed to read hook status directory {}", app_dir.display()))?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    name.starts_with(HOOK_STATUS_PREFIX) && name.ends_with(HOOK_STATUS_SUFFIX)
                })
        })
        .collect::<Vec<_>>();
    paths.sort();
    Ok(paths)
}

fn remove_stale_status_files(app_dir: &Path) -> Result<()> {
    for path in hook_status_paths(app_dir)? {
        remove_file_if_exists(&path)?;
    }
    Ok(())
}

fn status_process_id(path: &Path) -> Option<u32> {
    path.file_name()?
        .to_str()?
        .strip_prefix(HOOK_STATUS_PREFIX)?
        .strip_suffix(HOOK_STATUS_SUFFIX)?
        .parse()
        .ok()
}

fn parse_hook_status(contents: &str, expected_run_id: &str) -> Result<Option<ParsedHookStatus>> {
    let value = |key: &str| {
        contents.lines().find_map(|line| {
            let (candidate, value) = line.trim().split_once('=')?;
            candidate.eq_ignore_ascii_case(key).then_some(value.trim())
        })
    };

    if value("RunId") != Some(expected_run_id) {
        return Ok(None);
    }
    if value("Schema") != Some("2") {
        bail!("matching hook status has an unsupported schema");
    }

    let role = value("Role")
        .filter(|role| !role.is_empty())
        .context("matching hook status has no Role")?
        .to_string();
    if !role.eq_ignore_ascii_case("UpdaterHost") {
        bail!("matching hook status has unsupported Role {role}");
    }
    let state = value("State")
        .filter(|state| !state.is_empty())
        .context("matching hook status has no State")?
        .to_string();
    let seen = parse_status_number(value("Seen").context("status has no Seen mask")?)?;
    let applied = parse_status_number(value("Applied").context("status has no Applied mask")?)?;
    let failed = parse_status_number(value("Failed").context("status has no Failed mask")?)?;
    let error = parse_status_number(value("Error").context("status has no Error value")?)?;
    Ok(Some(ParsedHookStatus {
        role,
        state,
        seen,
        applied,
        failed,
        error,
    }))
}

fn validate_starting_status(status: &ParsedHookStatus) -> Result<()> {
    if status.seen != 0 || status.applied != 0 || status.failed != 0 || status.error != 0 {
        bail!("Starting hook status contains terminal patch results");
    }
    Ok(())
}

fn validate_ready_status(status: &ParsedHookStatus) -> Result<()> {
    if !status.role.eq_ignore_ascii_case("UpdaterHost") {
        bail!("Ready hook status has unsupported Role {}", status.role);
    }
    if !status.state.eq_ignore_ascii_case("Ready") {
        bail!("expected Ready hook status, got {}", status.state);
    }
    if status.error != 0 {
        bail!("Ready hook status has Windows error {}", status.error);
    }
    if status.failed != 0 {
        bail!("Ready hook status has failed mask {:#010x}", status.failed);
    }
    if status.applied & !status.seen != 0 {
        bail!(
            "Ready hook status applied mask {:#010x} is not contained in seen mask {:#010x}",
            status.applied,
            status.seen
        );
    }
    if status.applied & PATCH_REQUIRED_FIXED != PATCH_REQUIRED_FIXED {
        bail!(
            "Ready hook status is missing a required fixed patch: {:#010x}",
            status.applied
        );
    }
    if status.applied & PATCH_CONNECT_ANY == 0 {
        bail!("Ready hook status has no connect-family patch");
    }
    if status.applied & PATCH_SEND_ANY == 0 {
        bail!("Ready hook status has no send-family patch");
    }
    Ok(())
}

fn parse_status_number(value: &str) -> Result<u32> {
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        return u32::from_str_radix(hex, 16)
            .with_context(|| format!("invalid hexadecimal hook status value {value}"));
    }
    value
        .parse()
        .with_context(|| format!("invalid decimal hook status value {value}"))
}

fn resolve_hook_dll(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        if path.is_file() {
            return Ok(path.to_path_buf());
        }
        bail!("hook DLL does not exist: {}", path.display());
    }

    if running_from_cargo_profile()? {
        try_build_hook_dll().context("failed to refresh the source checkout hook DLL")?;
    }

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
        "bundled hook DLL {BUNDLED_HOOK_DLL_NAME} was not found; reinstall discord-proxy or pass --hook-dll\n{candidates}"
    )
}

fn try_build_hook_dll() -> Result<()> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let profile = env!("DISCORD_PROXY_BUILD_PROFILE");
    let target = env!("DISCORD_PROXY_BUILD_TARGET");
    let target_dir = env!("DISCORD_PROXY_BUILD_TARGET_DIR");
    let mut command = Command::new("cargo");
    command
        .args(["build", "--locked", "--lib", "--target-dir"])
        .arg(target_dir);
    if !target.is_empty() {
        command.args(["--target", target]);
    }
    if profile != "debug" {
        command.args(["--profile", profile]);
    }

    tracing::info!("refreshing {BUNDLED_HOOK_DLL_NAME} from the current source checkout");
    let build_job = BuildJob::new()?;
    let mut child = command
        .current_dir(&manifest_dir)
        .spawn()
        .context("failed to start cargo build --locked --lib")?;
    if let Err(error) = build_job.assign(&child) {
        let diagnostics = stop_build_process(&mut child, &build_job);
        return Err(error.context(format!(
            "Cargo build was stopped after job assignment failed{}",
            build_cleanup_detail(&diagnostics)
        )));
    }
    let started_at = Instant::now();

    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(error) => {
                let diagnostics = stop_build_process(&mut child, &build_job);
                return Err(error).context(format!(
                    "failed to poll cargo build --locked --lib{}",
                    build_cleanup_detail(&diagnostics)
                ));
            }
        }
        if started_at.elapsed() >= HOOK_BUILD_TIMEOUT {
            let diagnostics = stop_build_process(&mut child, &build_job);
            bail!(
                "cargo build --locked --lib timed out after {HOOK_BUILD_TIMEOUT:?}{}",
                build_cleanup_detail(&diagnostics)
            );
        }
        thread::sleep(HOOK_BUILD_POLL_INTERVAL);
    };

    if !status.success() {
        bail!("cargo build --locked --lib exited with {status}");
    }

    Ok(())
}

fn stop_build_process(child: &mut StdChild, build_job: &BuildJob) -> Vec<String> {
    let mut diagnostics = Vec::new();
    if let Err(error) = build_job.terminate() {
        diagnostics.push(error.to_string());
    }
    if let Err(error) = child.kill()
        && error.kind() != io::ErrorKind::InvalidInput
    {
        diagnostics.push(format!("failed to terminate cargo: {error}"));
    }
    if let Err(error) = child.wait() {
        diagnostics.push(format!("failed to reap cargo: {error}"));
    }
    diagnostics
}

fn build_cleanup_detail(diagnostics: &[String]) -> String {
    if diagnostics.is_empty() {
        String::new()
    } else {
        format!("; cleanup diagnostics: {}", diagnostics.join("; "))
    }
}

fn hook_dll_candidates() -> Vec<PathBuf> {
    let mut candidates = Vec::new();

    if let Ok(current_exe) = env::current_exe()
        && let Some(bin_dir) = current_exe.parent()
    {
        candidates.push(bin_dir.join(BUNDLED_HOOK_DLL_NAME));
    }

    candidates
}

fn running_from_cargo_profile() -> Result<bool> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    if !manifest_dir.join("Cargo.toml").is_file() || !manifest_dir.join("src/dllmain.c").is_file() {
        return Ok(false);
    }

    let current_exe = env::current_exe().context("failed to locate the current executable")?;
    let Some(current_dir) = current_exe.parent() else {
        return Ok(false);
    };
    let profile_dir = PathBuf::from(env!("DISCORD_PROXY_BUILD_PROFILE_DIR"));
    let Ok(current_dir) = current_dir.canonicalize() else {
        return Ok(false);
    };
    let Ok(profile_dir) = profile_dir.canonicalize() else {
        return Ok(false);
    };
    Ok(current_dir == profile_dir)
}

#[cfg(test)]
mod tests {
    use super::{
        HOOK_CONFIG_NAME, HOOK_OWNER_NAME, HookAction, HookDesiredState, LEGACY_CONFIG_NAME,
        canonical_install_root, disabled_hook_config, hook_dll_candidates,
        install_launch_mutex_name, parse_hook_status, reconcile_hook_paths,
    };
    use std::fs;
    use tempfile::tempdir;

    const TEST_HOOK_BYTES: &[u8] = b"MZ fixture discord-proxy-hook:binary:v1 payload";

    #[test]
    fn default_candidates_use_only_the_product_specific_dll_name() {
        let candidates = hook_dll_candidates();

        assert_eq!(candidates.len(), 1, "{candidates:?}");
        assert_eq!(
            candidates[0].file_name().and_then(|name| name.to_str()),
            Some(super::BUNDLED_HOOK_DLL_NAME)
        );
    }

    #[test]
    fn launch_mutex_name_is_derived_from_the_canonical_install_root() {
        let temp = tempdir().unwrap();
        let first = temp.path().join("Discord");
        let second = temp.path().join("DiscordCanary");
        fs::create_dir_all(&first).unwrap();
        fs::create_dir_all(&second).unwrap();

        let canonical_first = canonical_install_root(&first).unwrap();
        let canonical_alias = canonical_install_root(&first.join(".")).unwrap();
        let canonical_second = canonical_install_root(&second).unwrap();
        let first_name = install_launch_mutex_name(&canonical_first);

        assert_eq!(first_name, install_launch_mutex_name(&canonical_alias));
        assert_ne!(first_name, install_launch_mutex_name(&canonical_second));
        assert!(
            first_name.starts_with(r"Local\discord-proxy-launch-"),
            "{first_name}"
        );
        assert_eq!(first_name.len(), "Local\\discord-proxy-launch-".len() + 64);
    }

    #[test]
    fn enabling_hook_reconciles_every_launchable_app_directory() {
        let temp = tempdir().unwrap();
        let root = temp.path().join("Discord");
        let first = root.join("app-1.0.1");
        let second = root.join("app-1.0.2");
        let partial = root.join("app-1.0.3");
        for directory in [&first, &second, &partial] {
            fs::create_dir_all(directory).unwrap();
        }
        fs::write(first.join("Discord.exe"), b"fixture").unwrap();
        fs::write(second.join("Discord.exe"), b"fixture").unwrap();
        let source = temp.path().join("version.dll");
        fs::write(&source, TEST_HOOK_BYTES).unwrap();

        let report = reconcile_hook_paths(
            &root,
            &second,
            "Discord.exe",
            HookDesiredState::Enabled {
                proxy_url: "http://127.0.0.1:10809",
                hook_dll: Some(&source),
            },
        )
        .unwrap();

        assert_eq!(report.targets.len(), 2);
        assert!(report.targets.iter().all(|target| {
            matches!(target.action, HookAction::Installed | HookAction::Updated)
        }));
        for directory in [&first, &second] {
            assert_eq!(
                fs::read(directory.join("version.dll")).unwrap(),
                TEST_HOOK_BYTES
            );
            let config = fs::read_to_string(directory.join(HOOK_CONFIG_NAME)).unwrap();
            assert!(config.contains("[Hook]\nSchema=1\nEnabled=1\n"), "{config}");
            assert!(
                config.contains("Proxy=http://127.0.0.1:10809\n"),
                "{config}"
            );
            assert!(config.contains("RunId="), "{config}");
            assert!(directory.join(HOOK_OWNER_NAME).is_file());
        }
        assert!(!partial.join("version.dll").exists());
    }

    #[test]
    fn disabling_hook_removes_owned_and_legacy_installations() {
        let temp = tempdir().unwrap();
        let root = temp.path().join("Discord");
        let current = root.join("app-1.0.2");
        fs::create_dir_all(&current).unwrap();
        fs::write(current.join("Discord.exe"), b"fixture").unwrap();
        let source = temp.path().join("version.dll");
        fs::write(&source, TEST_HOOK_BYTES).unwrap();

        reconcile_hook_paths(
            &root,
            &current,
            "Discord.exe",
            HookDesiredState::Enabled {
                proxy_url: "http://127.0.0.1:10809",
                hook_dll: Some(&source),
            },
        )
        .unwrap();
        let report =
            reconcile_hook_paths(&root, &current, "Discord.exe", HookDesiredState::Disabled)
                .unwrap();

        assert_eq!(report.targets.len(), 1);
        assert_eq!(report.targets[0].action, HookAction::Removed);
        for name in [
            "version.dll",
            HOOK_CONFIG_NAME,
            HOOK_OWNER_NAME,
            LEGACY_CONFIG_NAME,
        ] {
            assert!(!current.join(name).exists(), "{name} was not removed");
        }
    }

    #[test]
    fn disabling_hook_cleans_owned_state_from_partial_app_directories() {
        let temp = tempdir().unwrap();
        let root = temp.path().join("Discord");
        let current = root.join("app-1.0.2");
        let partial = root.join("app-1.0.3");
        fs::create_dir_all(&current).unwrap();
        fs::create_dir_all(&partial).unwrap();
        fs::write(current.join("Discord.exe"), b"fixture").unwrap();
        fs::write(partial.join("version.dll"), TEST_HOOK_BYTES).unwrap();
        fs::write(partial.join(HOOK_CONFIG_NAME), disabled_hook_config()).unwrap();
        fs::write(
            partial.join(HOOK_OWNER_NAME),
            super::owner_file(&super::sha256_hex(TEST_HOOK_BYTES)),
        )
        .unwrap();

        let report =
            reconcile_hook_paths(&root, &current, "Discord.exe", HookDesiredState::Disabled)
                .unwrap();

        assert_eq!(report.targets.len(), 2);
        for name in ["version.dll", HOOK_CONFIG_NAME, HOOK_OWNER_NAME] {
            assert!(!partial.join(name).exists(), "{name} survived cleanup");
        }
    }

    #[cfg(windows)]
    #[test]
    fn disabling_leaves_a_tombstone_when_the_owned_dll_cannot_be_removed() {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};

        let temp = tempdir().unwrap();
        let root = temp.path().join("Discord");
        let current = root.join("app-1.0.2");
        fs::create_dir_all(&current).unwrap();
        fs::write(current.join("Discord.exe"), b"fixture").unwrap();
        let source = temp.path().join("version.dll");
        fs::write(&source, TEST_HOOK_BYTES).unwrap();

        reconcile_hook_paths(
            &root,
            &current,
            "Discord.exe",
            HookDesiredState::Enabled {
                proxy_url: "http://127.0.0.1:10809",
                hook_dll: Some(&source),
            },
        )
        .unwrap();
        let locked_dll = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(current.join("version.dll"))
            .unwrap();

        let error =
            reconcile_hook_paths(&root, &current, "Discord.exe", HookDesiredState::Disabled)
                .unwrap_err();

        assert!(error.to_string().contains("failed to remove hook DLL"));
        assert_eq!(
            fs::read_to_string(current.join(HOOK_CONFIG_NAME)).unwrap(),
            disabled_hook_config()
        );
        assert!(current.join(HOOK_OWNER_NAME).is_file());
        assert!(current.join("version.dll").is_file());

        drop(locked_dll);
        reconcile_hook_paths(&root, &current, "Discord.exe", HookDesiredState::Disabled).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn disabling_preserves_legacy_config_until_the_legacy_dll_is_removed() {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};

        let temp = tempdir().unwrap();
        let root = temp.path().join("Discord");
        let current = root.join("app-1.0.2");
        fs::create_dir_all(&current).unwrap();
        fs::write(current.join("Discord.exe"), b"fixture").unwrap();
        let mut legacy_dll = b"binary discord-proxy-hook.log marker ".to_vec();
        legacy_dll.extend(".\\proxy.ini".encode_utf16().flat_map(u16::to_le_bytes));
        fs::write(current.join("version.dll"), legacy_dll).unwrap();
        fs::write(
            current.join(LEGACY_CONFIG_NAME),
            b"[Config]\nProxy=http://old\n",
        )
        .unwrap();
        let locked_dll = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(current.join("version.dll"))
            .unwrap();

        let error =
            reconcile_hook_paths(&root, &current, "Discord.exe", HookDesiredState::Disabled)
                .unwrap_err();

        assert!(error.to_string().contains("failed to remove hook DLL"));
        assert!(current.join(LEGACY_CONFIG_NAME).is_file());
        drop(locked_dll);
    }

    #[cfg(windows)]
    #[test]
    fn enabling_failure_disables_every_preflighted_target_and_aggregates_rollback_errors() {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};

        let temp = tempdir().unwrap();
        let root = temp.path().join("Discord");
        let first = root.join("app-1.0.1");
        let second = root.join("app-1.0.2");
        let third = root.join("app-1.0.3");
        for directory in [&first, &second, &third] {
            fs::create_dir_all(directory).unwrap();
            fs::write(directory.join("Discord.exe"), b"fixture").unwrap();
        }
        let source = temp.path().join("version.dll");
        let source_bytes = TEST_HOOK_BYTES;
        fs::write(&source, source_bytes).unwrap();

        fs::write(second.join(HOOK_OWNER_NAME), b"blocked-owner").unwrap();
        let locked_second_owner = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(second.join(HOOK_OWNER_NAME))
            .unwrap();

        fs::write(third.join("version.dll"), source_bytes).unwrap();
        fs::write(
            third.join(HOOK_OWNER_NAME),
            super::owner_file(&super::sha256_hex(source_bytes)).as_bytes(),
        )
        .unwrap();
        fs::write(
            third.join(HOOK_CONFIG_NAME),
            super::hook_config("http://old-proxy", "old-run").as_bytes(),
        )
        .unwrap();
        let locked_third_dll = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(third.join("version.dll"))
            .unwrap();

        let error = reconcile_hook_paths(
            &root,
            &second,
            "Discord.exe",
            HookDesiredState::Enabled {
                proxy_url: "http://127.0.0.1:10809",
                hook_dll: Some(&source),
            },
        )
        .unwrap_err();
        let chain = format!("{error:#}");

        assert!(chain.contains(HOOK_OWNER_NAME), "{chain}");
        assert!(chain.contains("rollback"), "{chain}");
        assert!(chain.contains(&third.display().to_string()), "{chain}");
        for name in ["version.dll", HOOK_CONFIG_NAME, HOOK_OWNER_NAME] {
            assert!(
                !first.join(name).exists(),
                "{name} survived in first target"
            );
        }
        assert!(!second.join("version.dll").exists());
        assert_eq!(
            fs::read_to_string(second.join(HOOK_CONFIG_NAME)).unwrap(),
            disabled_hook_config()
        );
        assert!(third.join("version.dll").exists());
        assert_eq!(
            fs::read_to_string(third.join(HOOK_CONFIG_NAME)).unwrap(),
            disabled_hook_config()
        );

        drop(locked_second_owner);
        drop(locked_third_dll);
    }

    #[test]
    fn disabling_recognizes_the_stable_binary_owner_marker_without_a_sidecar() {
        let temp = tempdir().unwrap();
        let root = temp.path().join("Discord");
        let current = root.join("app-1.0.2");
        fs::create_dir_all(&current).unwrap();
        fs::write(current.join("Discord.exe"), b"fixture").unwrap();
        fs::write(
            current.join("version.dll"),
            b"MZ fixture discord-proxy-hook:binary:v1 payload",
        )
        .unwrap();

        let report =
            reconcile_hook_paths(&root, &current, "Discord.exe", HookDesiredState::Disabled)
                .unwrap();

        assert_eq!(report.targets[0].action, HookAction::Removed);
        assert!(!current.join("version.dll").exists());
    }

    #[cfg(windows)]
    #[test]
    fn disabled_legacy_cleanup_retries_proxy_ini_after_the_dll_is_gone() {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};

        let temp = tempdir().unwrap();
        let root = temp.path().join("Discord");
        let current = root.join("app-1.0.2");
        fs::create_dir_all(&current).unwrap();
        fs::write(current.join("Discord.exe"), b"fixture").unwrap();
        let mut legacy_dll = b"binary discord-proxy-hook.log marker ".to_vec();
        legacy_dll.extend(".\\proxy.ini".encode_utf16().flat_map(u16::to_le_bytes));
        fs::write(current.join("version.dll"), legacy_dll).unwrap();
        fs::write(current.join(LEGACY_CONFIG_NAME), b"legacy-owned").unwrap();
        let locked_legacy_config = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(current.join(LEGACY_CONFIG_NAME))
            .unwrap();

        let first_error =
            reconcile_hook_paths(&root, &current, "Discord.exe", HookDesiredState::Disabled)
                .unwrap_err();
        assert!(first_error.to_string().contains(LEGACY_CONFIG_NAME));
        assert!(!current.join("version.dll").exists());
        assert!(current.join(HOOK_CONFIG_NAME).is_file());

        drop(locked_legacy_config);
        reconcile_hook_paths(&root, &current, "Discord.exe", HookDesiredState::Disabled).unwrap();

        assert!(!current.join(LEGACY_CONFIG_NAME).exists());
        assert!(!current.join(HOOK_CONFIG_NAME).exists());
    }

    #[test]
    fn missing_dll_with_non_tombstone_config_does_not_authorize_legacy_cleanup() {
        let temp = tempdir().unwrap();
        let root = temp.path().join("Discord");
        let current = root.join("app-1.0.2");
        fs::create_dir_all(&current).unwrap();
        fs::write(current.join("Discord.exe"), b"fixture").unwrap();
        fs::write(current.join(HOOK_CONFIG_NAME), b"not-a-cleanup-tombstone").unwrap();
        fs::write(current.join(LEGACY_CONFIG_NAME), b"foreign-sidecar").unwrap();

        reconcile_hook_paths(&root, &current, "Discord.exe", HookDesiredState::Disabled).unwrap();

        assert_eq!(
            fs::read(current.join(LEGACY_CONFIG_NAME)).unwrap(),
            b"foreign-sidecar"
        );
    }

    #[test]
    fn enabling_hook_preflights_foreign_dlls_before_writing_any_target() {
        let temp = tempdir().unwrap();
        let root = temp.path().join("Discord");
        let first = root.join("app-1.0.1");
        let second = root.join("app-1.0.2");
        for directory in [&first, &second] {
            fs::create_dir_all(directory).unwrap();
            fs::write(directory.join("Discord.exe"), b"fixture").unwrap();
        }
        fs::write(second.join("version.dll"), b"foreign-version-library").unwrap();
        let source = temp.path().join("version.dll");
        fs::write(&source, TEST_HOOK_BYTES).unwrap();

        let error = reconcile_hook_paths(
            &root,
            &second,
            "Discord.exe",
            HookDesiredState::Enabled {
                proxy_url: "http://127.0.0.1:10809",
                hook_dll: Some(&source),
            },
        )
        .unwrap_err();

        assert!(
            error.to_string().contains("foreign version.dll"),
            "{error:#}"
        );
        assert!(!first.join("version.dll").exists());
        assert_eq!(
            fs::read(second.join("version.dll")).unwrap(),
            b"foreign-version-library"
        );
    }

    #[test]
    fn enabling_rejects_a_non_product_source_before_writing_sidecars() {
        let temp = tempdir().unwrap();
        let root = temp.path().join("Discord");
        let current = root.join("app-1.0.2");
        fs::create_dir_all(&current).unwrap();
        fs::write(current.join("Discord.exe"), b"fixture").unwrap();
        let source = current.join("version.dll");
        fs::write(&source, b"foreign-version-library").unwrap();

        let error = reconcile_hook_paths(
            &root,
            &current,
            "Discord.exe",
            HookDesiredState::Enabled {
                proxy_url: "http://127.0.0.1:10809",
                hook_dll: Some(&source),
            },
        )
        .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("is not a discord-proxy hook build"),
            "{error:#}"
        );
        assert_eq!(fs::read(&source).unwrap(), b"foreign-version-library");
        assert!(!current.join(HOOK_CONFIG_NAME).exists());
        assert!(!current.join(HOOK_OWNER_NAME).exists());
    }

    #[test]
    fn disabling_recognizes_the_pre_owner_marker_hook_signature() {
        let temp = tempdir().unwrap();
        let root = temp.path().join("Discord");
        let current = root.join("app-1.0.2");
        fs::create_dir_all(&current).unwrap();
        fs::write(current.join("Discord.exe"), b"fixture").unwrap();
        let mut legacy_dll = b"binary discord-proxy-hook.log marker ".to_vec();
        legacy_dll.extend(".\\proxy.ini".encode_utf16().flat_map(u16::to_le_bytes));
        fs::write(current.join("version.dll"), legacy_dll).unwrap();
        fs::write(
            current.join(LEGACY_CONFIG_NAME),
            b"[Config]\nProxy=http://old\n",
        )
        .unwrap();

        let report =
            reconcile_hook_paths(&root, &current, "Discord.exe", HookDesiredState::Disabled)
                .unwrap();

        assert_eq!(report.targets[0].action, HookAction::Removed);
        assert!(!current.join("version.dll").exists());
        assert!(!current.join(LEGACY_CONFIG_NAME).exists());
    }

    #[test]
    fn disabling_preserves_a_foreign_version_library() {
        let temp = tempdir().unwrap();
        let root = temp.path().join("Discord");
        let current = root.join("app-1.0.2");
        fs::create_dir_all(&current).unwrap();
        fs::write(current.join("Discord.exe"), b"fixture").unwrap();
        fs::write(current.join("version.dll"), b"foreign-version-library").unwrap();
        fs::write(current.join(HOOK_CONFIG_NAME), b"owned-sidecar").unwrap();
        fs::write(current.join(LEGACY_CONFIG_NAME), b"foreign-sidecar").unwrap();

        let report =
            reconcile_hook_paths(&root, &current, "Discord.exe", HookDesiredState::Disabled)
                .unwrap();

        assert_eq!(report.targets[0].action, HookAction::ForeignDllPreserved);
        assert_eq!(
            fs::read(current.join("version.dll")).unwrap(),
            b"foreign-version-library"
        );
        assert!(!current.join(HOOK_CONFIG_NAME).exists());
        assert_eq!(
            fs::read(current.join(LEGACY_CONFIG_NAME)).unwrap(),
            b"foreign-sidecar"
        );
    }

    #[test]
    fn parses_ready_status_only_for_the_current_run() {
        let ready = parse_hook_status(
            "[Status]\nSchema=2\nRunId=run-42\nRole=UpdaterHost\nState=Ready\nSeen=0x000000fa\nApplied=0x000000fa\nFailed=0x00000000\nError=0\n",
            "run-42",
        )
        .unwrap()
        .unwrap();

        assert_eq!(ready.state, "Ready");
        assert_eq!(ready.role, "UpdaterHost");
        assert_eq!(ready.seen, 0xfa);
        assert_eq!(ready.applied, 0xfa);
        assert_eq!(ready.failed, 0);
        assert!(
            parse_hook_status(
                "[Status]\nSchema=2\nRunId=stale\nRole=UpdaterHost\nState=Ready\nSeen=0xfa\nApplied=0xfa\nFailed=0\nError=0\n",
                "run-42",
            )
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn matching_failed_status_is_not_treated_as_ready() {
        let failed = parse_hook_status(
            "[Status]\nSchema=2\nRunId=run-42\nRole=UpdaterHost\nState=Failed\nSeen=0x80\nApplied=0x00\nFailed=0x80\nError=127\n",
            "run-42",
        )
        .unwrap()
        .unwrap();

        assert_eq!(failed.state, "Failed");
        assert_eq!(failed.failed, 0x80);
        assert_eq!(failed.error, 127);
    }

    #[test]
    fn ready_status_requires_the_complete_updater_host_patch_contract() {
        for applied in [0xea, 0xf2, 0xec, 0xf4, 0xfb] {
            let status = super::ParsedHookStatus {
                role: "UpdaterHost".to_string(),
                state: "Ready".to_string(),
                seen: applied,
                applied,
                failed: 0,
                error: 0,
            };
            super::validate_ready_status(&status).unwrap();
        }

        for applied in [0xca, 0xaa, 0x6a, 0xe8, 0xe2] {
            let status = super::ParsedHookStatus {
                role: "UpdaterHost".to_string(),
                state: "Ready".to_string(),
                seen: applied,
                applied,
                failed: 0,
                error: 0,
            };
            assert!(
                super::validate_ready_status(&status).is_err(),
                "{applied:#x}"
            );
        }

        let mut invalid = super::ParsedHookStatus {
            role: "UpdaterHost".to_string(),
            state: "Ready".to_string(),
            seen: 0xea,
            applied: 0xea,
            failed: 0,
            error: 0,
        };
        invalid.error = 5;
        assert!(super::validate_ready_status(&invalid).is_err());
        invalid.error = 0;
        invalid.failed = 0x20;
        assert!(super::validate_ready_status(&invalid).is_err());
        invalid.failed = 0;
        invalid.seen = 0xe8;
        assert!(super::validate_ready_status(&invalid).is_err());
    }

    #[test]
    fn status_parser_rejects_the_wrong_role_and_old_schema() {
        for contents in [
            "[Status]\nSchema=2\nRunId=run-42\nRole=Auxiliary\nState=Ready\nSeen=0xea\nApplied=0xea\nFailed=0\nError=0\n",
            "[Status]\nSchema=1\nRunId=run-42\nRole=UpdaterHost\nState=Ready\nSeen=0xea\nApplied=0xea\nFailed=0\nError=0\n",
        ] {
            assert!(parse_hook_status(contents, "run-42").is_err());
        }
    }

    #[test]
    fn starting_sets_one_terminal_deadline_without_extending_it() {
        let started_at = tokio::time::Instant::now();
        let mut deadlines = super::HookHandshakeDeadlines::new(started_at);
        assert_eq!(deadlines.current(), started_at + super::HOOK_LOAD_TIMEOUT);

        let first_starting = started_at + std::time::Duration::from_secs(59);
        deadlines.observe_starting(first_starting);
        let terminal_deadline = first_starting + super::HOOK_TERMINAL_TIMEOUT;
        assert_eq!(deadlines.current(), terminal_deadline);

        deadlines.observe_starting(started_at + std::time::Duration::from_secs(65));
        assert_eq!(deadlines.current(), terminal_deadline);
    }

    #[tokio::test]
    async fn a_failed_process_wins_over_an_earlier_ready_process() {
        let temp = tempdir().unwrap();
        let ready_dir = temp.path().join("app-1.0.1");
        let failed_dir = temp.path().join("app-1.0.2");
        fs::create_dir_all(&ready_dir).unwrap();
        fs::create_dir_all(&failed_dir).unwrap();
        fs::write(
            ready_dir.join("discord-proxy-hook.100.status"),
            "[Status]\nSchema=2\nRunId=run-42\nRole=UpdaterHost\nState=Ready\nSeen=0xfb\nApplied=0xfb\nFailed=0\nError=0\n",
        )
        .unwrap();
        fs::write(
            failed_dir.join("discord-proxy-hook.200.status"),
            "[Status]\nSchema=2\nRunId=run-42\nRole=UpdaterHost\nState=Failed\nSeen=0x80\nApplied=0\nFailed=0x80\nError=127\n",
        )
        .unwrap();
        let report = super::HookReconcileReport {
            source_dll: None,
            run_id: Some("run-42".to_string()),
            targets: vec![
                super::HookTargetReport {
                    app_dir: ready_dir,
                    action: HookAction::Updated,
                },
                super::HookTargetReport {
                    app_dir: failed_dir,
                    action: HookAction::Updated,
                },
            ],
        };

        let error = super::wait_for_hook_ready(&report).await.unwrap_err();

        assert!(error.to_string().contains("hook initialization failed"));
    }
}
