#![allow(non_snake_case)]
#![allow(clippy::missing_safety_doc)]

use std::{
    ffi::{c_char, c_void},
    ptr,
    sync::{
        Once,
        atomic::{AtomicPtr, Ordering},
    },
};

type Bool = i32;
type Dword = u32;
type Uint = u32;
type Handle = *mut c_void;
type Hmodule = *mut c_void;
type Farproc = *mut c_void;
type Lpcstr = *const c_char;
type Lpcwstr = *const u16;
type Lpstr = *mut c_char;
type Lpwstr = *mut u16;
type Lpvoid = *mut c_void;
type Lpcvoid = *const c_void;
type Lpdword = *mut Dword;
type Puint = *mut Uint;

static INIT_ORIGINAL_VERSION: Once = Once::new();
static ORIGINAL_VERSION: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

unsafe extern "system" {
    fn GetProcAddress(module: Hmodule, proc_name: *const c_char) -> Farproc;
    fn GetSystemDirectoryW(buffer: Lpwstr, size: Uint) -> Uint;
    fn LoadLibraryW(file_name: Lpcwstr) -> Hmodule;
}

#[cfg(windows)]
unsafe extern "C" {
    fn discord_proxy_hook_runtime_anchor();
}

macro_rules! forward_version {
    ($symbol:literal, $ty:ty, $default:expr, ($($arg:expr),* $(,)?)) => {{
        let proc = unsafe { original_symbol(concat!($symbol, "\0").as_bytes()) };
        if proc.is_null() {
            return $default;
        }
        let function: $ty = unsafe { std::mem::transmute(proc) };
        unsafe { function($($arg),*) }
    }};
}

unsafe fn original_symbol(name: &'static [u8]) -> Farproc {
    let module = ensure_original_version_loaded();
    if module.is_null() {
        return ptr::null_mut();
    }

    unsafe { GetProcAddress(module, name.as_ptr().cast()) }
}

fn ensure_original_version_loaded() -> Hmodule {
    #[cfg(windows)]
    unsafe {
        discord_proxy_hook_runtime_anchor();
    }
    INIT_ORIGINAL_VERSION.call_once(|| {
        let module = unsafe { load_original_version() };
        ORIGINAL_VERSION.store(module, Ordering::SeqCst);
    });

    ORIGINAL_VERSION.load(Ordering::SeqCst)
}

unsafe fn load_original_version() -> Hmodule {
    let mut system_dir = [0_u16; 260];
    let len = unsafe { GetSystemDirectoryW(system_dir.as_mut_ptr(), system_dir.len() as Uint) };
    if len == 0 || len as usize >= system_dir.len() {
        return ptr::null_mut();
    }

    let mut path = system_dir[..len as usize].to_vec();
    if !path.ends_with(&['\\' as u16]) {
        path.push('\\' as u16);
    }
    path.extend("version.dll".encode_utf16());
    path.push(0);

    unsafe { LoadLibraryW(path.as_ptr()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetFileVersionInfoA(
    filename: Lpcstr,
    handle: Dword,
    len: Dword,
    data: Lpvoid,
) -> Bool {
    type Function = unsafe extern "system" fn(Lpcstr, Dword, Dword, Lpvoid) -> Bool;
    forward_version!(
        "GetFileVersionInfoA",
        Function,
        0,
        (filename, handle, len, data)
    )
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetFileVersionInfoByHandle(
    flags: Dword,
    file: Handle,
    data: *mut Lpvoid,
    len: Lpdword,
) -> Bool {
    type Function = unsafe extern "system" fn(Dword, Handle, *mut Lpvoid, Lpdword) -> Bool;
    forward_version!(
        "GetFileVersionInfoByHandle",
        Function,
        0,
        (flags, file, data, len)
    )
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetFileVersionInfoExA(
    flags: Dword,
    filename: Lpcstr,
    handle: Dword,
    len: Dword,
    data: Lpvoid,
) -> Bool {
    type Function = unsafe extern "system" fn(Dword, Lpcstr, Dword, Dword, Lpvoid) -> Bool;
    forward_version!(
        "GetFileVersionInfoExA",
        Function,
        0,
        (flags, filename, handle, len, data)
    )
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetFileVersionInfoExW(
    flags: Dword,
    filename: Lpcwstr,
    handle: Dword,
    len: Dword,
    data: Lpvoid,
) -> Bool {
    type Function = unsafe extern "system" fn(Dword, Lpcwstr, Dword, Dword, Lpvoid) -> Bool;
    forward_version!(
        "GetFileVersionInfoExW",
        Function,
        0,
        (flags, filename, handle, len, data)
    )
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetFileVersionInfoSizeA(filename: Lpcstr, handle: Lpdword) -> Dword {
    type Function = unsafe extern "system" fn(Lpcstr, Lpdword) -> Dword;
    forward_version!("GetFileVersionInfoSizeA", Function, 0, (filename, handle))
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetFileVersionInfoSizeExA(
    flags: Dword,
    filename: Lpcstr,
    handle: Lpdword,
) -> Dword {
    type Function = unsafe extern "system" fn(Dword, Lpcstr, Lpdword) -> Dword;
    forward_version!(
        "GetFileVersionInfoSizeExA",
        Function,
        0,
        (flags, filename, handle)
    )
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetFileVersionInfoSizeExW(
    flags: Dword,
    filename: Lpcwstr,
    handle: Lpdword,
) -> Dword {
    type Function = unsafe extern "system" fn(Dword, Lpcwstr, Lpdword) -> Dword;
    forward_version!(
        "GetFileVersionInfoSizeExW",
        Function,
        0,
        (flags, filename, handle)
    )
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetFileVersionInfoSizeW(filename: Lpcwstr, handle: Lpdword) -> Dword {
    type Function = unsafe extern "system" fn(Lpcwstr, Lpdword) -> Dword;
    forward_version!("GetFileVersionInfoSizeW", Function, 0, (filename, handle))
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetFileVersionInfoW(
    filename: Lpcwstr,
    handle: Dword,
    len: Dword,
    data: Lpvoid,
) -> Bool {
    type Function = unsafe extern "system" fn(Lpcwstr, Dword, Dword, Lpvoid) -> Bool;
    forward_version!(
        "GetFileVersionInfoW",
        Function,
        0,
        (filename, handle, len, data)
    )
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn VerFindFileA(
    flags: Dword,
    file_name: Lpcstr,
    win_dir: Lpcstr,
    app_dir: Lpcstr,
    cur_dir: Lpstr,
    cur_dir_len: Puint,
    dest_dir: Lpstr,
    dest_dir_len: Puint,
) -> Dword {
    type Function = unsafe extern "system" fn(
        Dword,
        Lpcstr,
        Lpcstr,
        Lpcstr,
        Lpstr,
        Puint,
        Lpstr,
        Puint,
    ) -> Dword;
    forward_version!(
        "VerFindFileA",
        Function,
        0,
        (
            flags,
            file_name,
            win_dir,
            app_dir,
            cur_dir,
            cur_dir_len,
            dest_dir,
            dest_dir_len
        )
    )
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn VerFindFileW(
    flags: Dword,
    file_name: Lpcwstr,
    win_dir: Lpcwstr,
    app_dir: Lpcwstr,
    cur_dir: Lpwstr,
    cur_dir_len: Puint,
    dest_dir: Lpwstr,
    dest_dir_len: Puint,
) -> Dword {
    type Function = unsafe extern "system" fn(
        Dword,
        Lpcwstr,
        Lpcwstr,
        Lpcwstr,
        Lpwstr,
        Puint,
        Lpwstr,
        Puint,
    ) -> Dword;
    forward_version!(
        "VerFindFileW",
        Function,
        0,
        (
            flags,
            file_name,
            win_dir,
            app_dir,
            cur_dir,
            cur_dir_len,
            dest_dir,
            dest_dir_len
        )
    )
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn VerInstallFileA(
    flags: Dword,
    src_file_name: Lpcstr,
    dest_file_name: Lpcstr,
    src_dir: Lpcstr,
    dest_dir: Lpcstr,
    cur_dir: Lpcstr,
    tmp_file: Lpstr,
    tmp_file_len: Puint,
) -> Dword {
    type Function = unsafe extern "system" fn(
        Dword,
        Lpcstr,
        Lpcstr,
        Lpcstr,
        Lpcstr,
        Lpcstr,
        Lpstr,
        Puint,
    ) -> Dword;
    forward_version!(
        "VerInstallFileA",
        Function,
        0,
        (
            flags,
            src_file_name,
            dest_file_name,
            src_dir,
            dest_dir,
            cur_dir,
            tmp_file,
            tmp_file_len
        )
    )
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn VerInstallFileW(
    flags: Dword,
    src_file_name: Lpcwstr,
    dest_file_name: Lpcwstr,
    src_dir: Lpcwstr,
    dest_dir: Lpcwstr,
    cur_dir: Lpcwstr,
    tmp_file: Lpwstr,
    tmp_file_len: Puint,
) -> Dword {
    type Function = unsafe extern "system" fn(
        Dword,
        Lpcwstr,
        Lpcwstr,
        Lpcwstr,
        Lpcwstr,
        Lpcwstr,
        Lpwstr,
        Puint,
    ) -> Dword;
    forward_version!(
        "VerInstallFileW",
        Function,
        0,
        (
            flags,
            src_file_name,
            dest_file_name,
            src_dir,
            dest_dir,
            cur_dir,
            tmp_file,
            tmp_file_len
        )
    )
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn VerLanguageNameA(lang: Dword, buffer: Lpstr, len: Dword) -> Dword {
    type Function = unsafe extern "system" fn(Dword, Lpstr, Dword) -> Dword;
    forward_version!("VerLanguageNameA", Function, 0, (lang, buffer, len))
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn VerLanguageNameW(lang: Dword, buffer: Lpwstr, len: Dword) -> Dword {
    type Function = unsafe extern "system" fn(Dword, Lpwstr, Dword) -> Dword;
    forward_version!("VerLanguageNameW", Function, 0, (lang, buffer, len))
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn VerQueryValueA(
    block: Lpcvoid,
    sub_block: Lpcstr,
    buffer: *mut Lpvoid,
    len: Puint,
) -> Bool {
    type Function = unsafe extern "system" fn(Lpcvoid, Lpcstr, *mut Lpvoid, Puint) -> Bool;
    forward_version!(
        "VerQueryValueA",
        Function,
        0,
        (block, sub_block, buffer, len)
    )
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn VerQueryValueW(
    block: Lpcvoid,
    sub_block: Lpcwstr,
    buffer: *mut Lpvoid,
    len: Puint,
) -> Bool {
    type Function = unsafe extern "system" fn(Lpcvoid, Lpcwstr, *mut Lpvoid, Puint) -> Bool;
    forward_version!(
        "VerQueryValueW",
        Function,
        0,
        (block, sub_block, buffer, len)
    )
}

#[cfg(all(test, windows))]
mod tests {
    const INSTALL_LAYOUT_INVALID: i32 = 0;
    const INSTALL_LAYOUT_VERSIONED: i32 = 1;
    const INSTALL_LAYOUT_PORTABLE: i32 = 2;
    const CHILD_HINT_UNKNOWN: i32 = 0;
    const CHILD_HINT_DISCORD: i32 = 1;
    const CHILD_HINT_OTHER: i32 = 2;
    const PROCESS_ROLE_UPDATER_HOST: i32 = 1;
    const PROCESS_ROLE_AUXILIARY: i32 = 2;
    const STARTUP_BYPASS: i32 = 0;

    unsafe extern "C" {
        fn discord_proxy_hook_classify_command_line(command_line: *const u16) -> i32;
        fn discord_proxy_hook_prepare_startup(command_line: *const u16, error: *mut u32) -> i32;
        fn discord_proxy_hook_classify_child_hint(
            application_name: *const u16,
            command_line: *const u16,
        ) -> i32;
        fn discord_proxy_hook_resolve_install_root(
            module_dir: *const u16,
            process_path: *const u16,
            install_root: *mut u16,
            install_root_len: usize,
        ) -> i32;
    }

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(Some(0)).collect()
    }

    fn classify(command_line: &str) -> i32 {
        let command_line = wide(command_line);
        unsafe { discord_proxy_hook_classify_command_line(command_line.as_ptr()) }
    }

    fn prepare_startup(command_line: &str) -> (i32, u32) {
        let command_line = wide(command_line);
        let mut error = u32::MAX;
        let state =
            unsafe { discord_proxy_hook_prepare_startup(command_line.as_ptr(), &mut error) };
        (state, error)
    }

    fn classify_child_hint(application_name: Option<&str>, command_line: Option<&str>) -> i32 {
        let application_name = application_name.map(wide);
        let command_line = command_line.map(wide);
        unsafe {
            discord_proxy_hook_classify_child_hint(
                application_name
                    .as_ref()
                    .map_or(std::ptr::null(), |value| value.as_ptr()),
                command_line
                    .as_ref()
                    .map_or(std::ptr::null(), |value| value.as_ptr()),
            )
        }
    }

    fn resolve_install_root(module_dir: &str, process_path: &str) -> (i32, String) {
        let module_dir = wide(module_dir);
        let process_path = wide(process_path);
        let mut install_root = vec![0_u16; 4096];
        let layout = unsafe {
            discord_proxy_hook_resolve_install_root(
                module_dir.as_ptr(),
                process_path.as_ptr(),
                install_root.as_mut_ptr(),
                install_root.len(),
            )
        };
        let len = install_root
            .iter()
            .position(|value| *value == 0)
            .unwrap_or(install_root.len());
        (layout, String::from_utf16(&install_root[..len]).unwrap())
    }

    #[test]
    fn command_line_without_electron_type_is_the_updater_host() {
        assert_eq!(
            classify(r#""C:\Discord\app-1.0.0\Discord.exe" --start-minimized"#),
            PROCESS_ROLE_UPDATER_HOST
        );
    }

    #[test]
    fn electron_auxiliary_command_lines_are_not_updater_hosts() {
        for process_type in ["renderer", "gpu-process", "utility", "crashpad-handler"] {
            let command_line = format!(
                r#""C:\Discord\app-1.0.0\Discord.exe" --type={process_type} --user-data-dir="C:\Discord""#
            );
            assert_eq!(
                classify(&command_line),
                PROCESS_ROLE_AUXILIARY,
                "{process_type} must not run the updater hook watchdog"
            );
        }
    }

    #[test]
    fn electron_auxiliary_processes_bypass_config_dependent_startup() {
        for process_type in ["renderer", "gpu-process", "utility", "crashpad-handler"] {
            let command_line = format!(
                r#""C:\Discord\app-1.0.0\Discord.exe" --type={process_type} --user-data-dir="C:\Discord""#
            );
            assert_eq!(
                prepare_startup(&command_line),
                (STARTUP_BYPASS, 0),
                "{process_type} must stay transparent when its sandbox denies hook config access"
            );
        }
    }

    #[test]
    fn quoted_electron_type_argument_is_still_auxiliary() {
        assert_eq!(
            classify(r#""C:\Discord\Discord.exe" "--type=utility""#),
            PROCESS_ROLE_AUXILIARY
        );
    }

    #[test]
    fn child_hint_distinguishes_discord_helpers_and_unknown_commands() {
        assert_eq!(
            classify_child_hint(Some(r"C:\Discord\app-1.0.0\Discord.exe"), None),
            CHILD_HINT_DISCORD
        );
        assert_eq!(
            classify_child_hint(
                None,
                Some(r#""C:\Discord\app-1.0.0\DiscordCanary.exe" --start-minimized"#)
            ),
            CHILD_HINT_DISCORD
        );
        assert_eq!(
            classify_child_hint(
                Some(r"C:\Windows\System32\reg.exe"),
                Some(r#"reg.exe add HKCU\Software\Discord"#)
            ),
            CHILD_HINT_OTHER
        );
        assert_eq!(classify_child_hint(None, None), CHILD_HINT_UNKNOWN);
        assert_eq!(
            classify_child_hint(None, Some(r"Discord.exe --start-minimized")),
            CHILD_HINT_DISCORD
        );
    }

    #[test]
    fn install_root_supports_versioned_and_portable_layouts() {
        assert_eq!(
            resolve_install_root(r"C:\Discord\app-1.0.0", r"C:\Discord\app-1.0.0\Discord.exe"),
            (INSTALL_LAYOUT_VERSIONED, r"C:\Discord".to_string())
        );
        assert_eq!(
            resolve_install_root(r"C:\PortableDiscord", r"C:\PortableDiscord\Discord.exe"),
            (INSTALL_LAYOUT_PORTABLE, r"C:\PortableDiscord".to_string())
        );
        assert_eq!(
            resolve_install_root(r"C:\Discord\app-1.0.0", r"C:\Elsewhere\Discord.exe").0,
            INSTALL_LAYOUT_INVALID
        );
    }
}
