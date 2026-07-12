use super::DiscordInstall;
use anyhow::{Context, Result, bail};
use std::{
    ffi::OsString,
    io,
    mem::size_of,
    os::windows::ffi::OsStringExt,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::{Path, PathBuf},
    process, thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_INVALID_PARAMETER, ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE, WAIT_FAILED,
        WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
            TH32CS_SNAPPROCESS,
        },
        Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
            QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
        },
    },
};

const TERMINATION_TIMEOUT: Duration = Duration::from_secs(10);
const RESTART_SETTLE_DELAY: Duration = Duration::from_millis(100);
const REQUIRED_EMPTY_SNAPSHOTS: u8 = 2;

#[derive(Debug, Eq, PartialEq)]
struct ProcessInfo {
    pid: u32,
    exe_name: String,
}

#[derive(Debug)]
struct ProcessScope {
    exe_name: String,
    canonical_root: PathBuf,
}

impl ProcessScope {
    fn for_install(install: &DiscordInstall) -> Result<Self> {
        Ok(Self {
            exe_name: install.exe_name().to_string(),
            canonical_root: install.root().canonicalize().with_context(|| {
                format!(
                    "failed to canonicalize Discord root {}",
                    install.root().display()
                )
            })?,
        })
    }
}

pub fn is_process_running(install: &DiscordInstall) -> Result<bool> {
    let scope = ProcessScope::for_install(install)?;
    Ok(!matching_process_ids(&scope)?.is_empty())
}

pub fn terminate_process(install: &DiscordInstall) -> Result<()> {
    let scope = ProcessScope::for_install(install)?;
    let deadline = Instant::now() + TERMINATION_TIMEOUT;
    let mut empty_snapshots = 0;

    loop {
        let process_ids = matching_process_ids(&scope)?;
        if process_ids.is_empty() {
            empty_snapshots += 1;
            if empty_snapshots >= REQUIRED_EMPTY_SNAPSHOTS {
                return Ok(());
            }
            thread::sleep(RESTART_SETTLE_DELAY);
            continue;
        }

        empty_snapshots = 0;
        if Instant::now() >= deadline {
            let process_list = process_ids
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            bail!(
                "timed out after {TERMINATION_TIMEOUT:?} terminating {}; still running PIDs: {process_list}",
                scope.exe_name
            );
        }
        terminate_process_ids(&scope, &process_ids, deadline)?;
        thread::sleep(RESTART_SETTLE_DELAY);
    }
}

fn matching_process_ids(scope: &ProcessScope) -> Result<Vec<u32>> {
    let mut process_ids = Vec::new();
    for process in snapshot_processes()?
        .into_iter()
        .filter(|process| process.exe_name.eq_ignore_ascii_case(&scope.exe_name))
    {
        let Some(handle) = open_process(process.pid, PROCESS_QUERY_LIMITED_INFORMATION)? else {
            continue;
        };
        if process_handle_matches_scope(&handle, scope).with_context(|| {
            format!(
                "failed to validate {} process {}",
                scope.exe_name, process.pid
            )
        })? {
            process_ids.push(process.pid);
        }
    }
    Ok(process_ids)
}

fn snapshot_processes() -> Result<Vec<ProcessInfo>> {
    let raw_snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if raw_snapshot == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error()).context("failed to snapshot Windows processes");
    }

    // SAFETY: CreateToolhelp32Snapshot returned an owned, valid handle.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(raw_snapshot) };
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };

    if unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut entry) } == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
            return Ok(Vec::new());
        }
        return Err(error).context("failed to read the first Windows process snapshot entry");
    }

    let mut processes = Vec::new();
    loop {
        processes.push(ProcessInfo {
            pid: entry.th32ProcessID,
            exe_name: nul_terminated_utf16(&entry.szExeFile),
        });

        if unsafe { Process32NextW(snapshot.as_raw_handle(), &mut entry) } != 0 {
            continue;
        }

        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
            break;
        }
        return Err(error).context("failed to read the next Windows process snapshot entry");
    }

    Ok(processes)
}

fn open_process(pid: u32, access: u32) -> Result<Option<OwnedHandle>> {
    let raw_handle = unsafe { OpenProcess(access | PROCESS_SYNCHRONIZE, 0, pid) };
    if raw_handle.is_null() {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) {
            return Ok(None);
        }
        return Err(error).with_context(|| format!("failed to open process {pid}"));
    }

    // SAFETY: OpenProcess returned an owned, non-null process handle.
    Ok(Some(unsafe { OwnedHandle::from_raw_handle(raw_handle) }))
}

fn process_handle_matches_scope(handle: &OwnedHandle, scope: &ProcessScope) -> Result<bool> {
    match unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) } {
        WAIT_OBJECT_0 => return Ok(false),
        WAIT_TIMEOUT => {}
        WAIT_FAILED => {
            return Err(io::Error::last_os_error()).context("failed to inspect process status");
        }
        result => bail!("unexpected process status wait result {result:#x}"),
    }

    let mut image_path = vec![0_u16; 32_768];
    let mut image_path_len = image_path.len() as u32;
    if unsafe {
        QueryFullProcessImageNameW(
            handle.as_raw_handle(),
            0,
            image_path.as_mut_ptr(),
            &mut image_path_len,
        )
    } == 0
    {
        return Err(io::Error::last_os_error()).context("failed to query process image path");
    }
    image_path.truncate(image_path_len as usize);
    let image_path = PathBuf::from(OsString::from_wide(&image_path));
    image_belongs_to_root(&image_path, &scope.canonical_root)
}

fn image_belongs_to_root(image_path: &Path, canonical_root: &Path) -> Result<bool> {
    let canonical_image = match image_path.canonicalize() {
        Ok(path) => path,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to canonicalize {}", image_path.display()));
        }
    };
    let Some(image_dir) = canonical_image.parent() else {
        return Ok(false);
    };
    if image_dir == canonical_root {
        return Ok(true);
    }

    Ok(image_dir.parent() == Some(canonical_root) && is_versioned_app_dir(image_dir))
}

fn is_versioned_app_dir(path: &Path) -> bool {
    let Some(version) = path
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix("app-"))
    else {
        return false;
    };
    !version.is_empty()
        && version
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

fn terminate_process_ids(
    scope: &ProcessScope,
    process_ids: &[u32],
    deadline: Instant,
) -> Result<()> {
    let mut handles = Vec::with_capacity(process_ids.len());

    for &pid in process_ids {
        if pid == process::id() {
            bail!(
                "refusing to terminate the current process while matching {}",
                scope.exe_name
            );
        }

        let Some(handle) =
            open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE)?
        else {
            continue;
        };
        if !process_handle_matches_scope(&handle, scope).with_context(|| {
            format!(
                "failed to revalidate {} process {pid} before termination",
                scope.exe_name
            )
        })? {
            continue;
        }
        handles.push((pid, handle));
    }

    for (pid, handle) in &handles {
        if unsafe { TerminateProcess(handle.as_raw_handle(), 1) } != 0 {
            continue;
        }

        let error = io::Error::last_os_error();
        if unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) } != WAIT_OBJECT_0 {
            return Err(error)
                .with_context(|| format!("failed to terminate {} process {pid}", scope.exe_name));
        }
    }

    for (pid, handle) in handles {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            bail!(
                "timed out terminating {}; process {pid} is still running",
                scope.exe_name
            );
        }

        match unsafe { WaitForSingleObject(handle.as_raw_handle(), wait_millis(remaining)) } {
            WAIT_OBJECT_0 => {}
            WAIT_TIMEOUT => {
                bail!(
                    "timed out terminating {}; process {pid} is still running",
                    scope.exe_name
                )
            }
            WAIT_FAILED => {
                return Err(io::Error::last_os_error()).with_context(|| {
                    format!("failed to wait for {} process {pid}", scope.exe_name)
                });
            }
            result => bail!(
                "unexpected wait result {result:#x} while terminating {} process {pid}",
                scope.exe_name
            ),
        }
    }

    Ok(())
}

fn nul_terminated_utf16(value: &[u16]) -> String {
    let len = value
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(value.len());
    String::from_utf16_lossy(&value[..len])
}

fn wait_millis(duration: Duration) -> u32 {
    duration.as_millis().clamp(1, (u32::MAX - 1) as u128) as u32
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn detects_current_process_by_executable_name() {
        let current_exe = std::env::current_exe().unwrap();
        let exe_name = current_exe.file_name().unwrap().to_str().unwrap();
        let scope = ProcessScope {
            exe_name: exe_name.to_string(),
            canonical_root: current_exe.parent().unwrap().canonicalize().unwrap(),
        };

        assert!(!matching_process_ids(&scope).unwrap().is_empty());
    }

    #[test]
    fn process_name_matching_is_exact_and_case_insensitive() {
        let processes = [
            ProcessInfo {
                pid: 1,
                exe_name: "Discord.exe".to_string(),
            },
            ProcessInfo {
                pid: 2,
                exe_name: "Discord.exe.bak".to_string(),
            },
        ];

        let matches = processes
            .iter()
            .filter(|process| process.exe_name.eq_ignore_ascii_case("discord.EXE"))
            .map(|process| process.pid)
            .collect::<Vec<_>>();

        assert_eq!(matches, vec![1]);
    }

    #[test]
    fn image_scope_accepts_only_portable_or_versioned_children() {
        let temp = tempdir().unwrap();
        let root = temp.path().join("Discord");
        let app_dir = root.join("app-1.0.2");
        let unrelated_dir = root.join("staging");
        std::fs::create_dir_all(&app_dir).unwrap();
        std::fs::create_dir_all(&unrelated_dir).unwrap();
        let portable_exe = root.join("Discord.exe");
        let versioned_exe = app_dir.join("Discord.exe");
        let unrelated_exe = unrelated_dir.join("Discord.exe");
        for path in [&portable_exe, &versioned_exe, &unrelated_exe] {
            std::fs::write(path, b"fixture").unwrap();
        }
        let canonical_root = root.canonicalize().unwrap();

        assert!(image_belongs_to_root(&portable_exe, &canonical_root).unwrap());
        assert!(image_belongs_to_root(&versioned_exe, &canonical_root).unwrap());
        assert!(!image_belongs_to_root(&unrelated_exe, &canonical_root).unwrap());
    }

    #[test]
    fn decodes_nul_terminated_process_names() {
        assert_eq!(
            nul_terminated_utf16(&[b'D' as u16, b'i' as u16, 0, 99]),
            "Di"
        );
    }

    #[test]
    fn wait_duration_is_bounded_below_infinite() {
        assert_eq!(wait_millis(Duration::ZERO), 1);
        assert_eq!(wait_millis(Duration::from_millis(25)), 25);
        assert_eq!(wait_millis(Duration::MAX), u32::MAX - 1);
    }
}
