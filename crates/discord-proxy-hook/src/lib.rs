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
