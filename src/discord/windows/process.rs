use anyhow::{Context, Result, bail};
use std::{
    io,
    mem::size_of,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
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
            OpenProcess, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, TerminateProcess,
            WaitForSingleObject,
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

pub fn is_process_running(exe_name: &str) -> Result<bool> {
    Ok(!matching_process_ids(exe_name)?.is_empty())
}

pub fn terminate_process(exe_name: &str) -> Result<()> {
    let deadline = Instant::now() + TERMINATION_TIMEOUT;
    let mut empty_snapshots = 0;

    loop {
        let process_ids = matching_process_ids(exe_name)?;
        if process_ids.is_empty() {
            empty_snapshots += 1;
            if empty_snapshots >= REQUIRED_EMPTY_SNAPSHOTS {
                return Ok(());
            }
            thread::sleep(RESTART_SETTLE_DELAY);
            continue;
        }

        empty_snapshots = 0;
        terminate_process_ids(exe_name, &process_ids, deadline)?;
    }
}

fn matching_process_ids(exe_name: &str) -> Result<Vec<u32>> {
    Ok(snapshot_processes()?
        .into_iter()
        .filter(|process| process.exe_name.eq_ignore_ascii_case(exe_name))
        .map(|process| process.pid)
        .collect())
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

fn terminate_process_ids(exe_name: &str, process_ids: &[u32], deadline: Instant) -> Result<()> {
    let mut handles = Vec::with_capacity(process_ids.len());

    for &pid in process_ids {
        if pid == process::id() {
            bail!("refusing to terminate the current process while matching {exe_name}");
        }

        let raw_handle = unsafe { OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, pid) };
        if raw_handle.is_null() {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) {
                continue;
            }
            return Err(error).with_context(|| format!("failed to open {exe_name} process {pid}"));
        }

        // SAFETY: OpenProcess returned an owned, non-null process handle.
        let handle = unsafe { OwnedHandle::from_raw_handle(raw_handle) };
        handles.push((pid, handle));
    }

    for (pid, handle) in &handles {
        if unsafe { TerminateProcess(handle.as_raw_handle(), 1) } != 0 {
            continue;
        }

        let error = io::Error::last_os_error();
        if unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) } != WAIT_OBJECT_0 {
            return Err(error)
                .with_context(|| format!("failed to terminate {exe_name} process {pid}"));
        }
    }

    for (pid, handle) in handles {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            bail!("timed out terminating {exe_name}; process {pid} is still running");
        }

        match unsafe { WaitForSingleObject(handle.as_raw_handle(), wait_millis(remaining)) } {
            WAIT_OBJECT_0 => {}
            WAIT_TIMEOUT => {
                bail!("timed out terminating {exe_name}; process {pid} is still running")
            }
            WAIT_FAILED => {
                return Err(io::Error::last_os_error())
                    .with_context(|| format!("failed to wait for {exe_name} process {pid}"));
            }
            result => bail!(
                "unexpected wait result {result:#x} while terminating {exe_name} process {pid}"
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

    #[test]
    fn detects_current_process_by_executable_name() {
        let current_exe = std::env::current_exe().unwrap();
        let exe_name = current_exe.file_name().unwrap().to_str().unwrap();

        assert!(is_process_running(exe_name).unwrap());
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
