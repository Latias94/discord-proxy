use std::{env, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=src/dllmain.c");
    emit_build_context();
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc") {
        panic!("discord-proxy-hook supports only the Windows MSVC target");
    }

    cc::Build::new()
        .file("src/dllmain.c")
        .warnings(true)
        .compile("discord_proxy_hook_runtime");
    println!("cargo:rustc-link-lib=ws2_32");
    println!("cargo:rustc-link-lib=shell32");

    let exports = [
        ("GetFileVersionInfoA", 1),
        ("GetFileVersionInfoByHandle", 2),
        ("GetFileVersionInfoExA", 3),
        ("GetFileVersionInfoExW", 4),
        ("GetFileVersionInfoSizeA", 5),
        ("GetFileVersionInfoSizeExA", 6),
        ("GetFileVersionInfoSizeExW", 7),
        ("GetFileVersionInfoSizeW", 8),
        ("GetFileVersionInfoW", 9),
        ("VerFindFileA", 10),
        ("VerFindFileW", 11),
        ("VerInstallFileA", 12),
        ("VerInstallFileW", 13),
        ("VerLanguageNameA", 14),
        ("VerLanguageNameW", 15),
        ("VerQueryValueA", 16),
        ("VerQueryValueW", 17),
    ];

    for (name, ordinal) in exports {
        println!("cargo:rustc-link-arg-cdylib=/EXPORT:{name},@{ordinal}");
    }
    println!("cargo:rustc-link-arg-cdylib=/IGNORE:4197");
}

fn emit_build_context() {
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo always sets OUT_DIR"));
    let build_dir = out_dir
        .ancestors()
        .find(|path| path.file_name().is_some_and(|name| name == "build"))
        .expect("OUT_DIR must be inside Cargo's build directory");
    let profile_dir = build_dir
        .parent()
        .expect("Cargo's build directory must have a profile parent");
    let profile = profile_dir
        .file_name()
        .and_then(|name| name.to_str())
        .expect("Cargo's profile directory name must be UTF-8");
    let profile_parent = profile_dir
        .parent()
        .expect("Cargo's profile directory must have a target directory parent");
    let target = env::var("TARGET").expect("Cargo always sets TARGET");
    let uses_target_subdirectory = profile_parent
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name == target);
    let target_dir = if uses_target_subdirectory {
        profile_parent
            .parent()
            .expect("target-specific builds must have a target directory")
    } else {
        profile_parent
    };

    println!("cargo:rustc-env=DISCORD_PROXY_BUILD_PROFILE={profile}");
    println!(
        "cargo:rustc-env=DISCORD_PROXY_BUILD_PROFILE_DIR={}",
        profile_dir.display()
    );
    println!(
        "cargo:rustc-env=DISCORD_PROXY_BUILD_TARGET={}",
        if uses_target_subdirectory {
            target.as_str()
        } else {
            ""
        }
    );
    println!(
        "cargo:rustc-env=DISCORD_PROXY_BUILD_TARGET_DIR={}",
        target_dir.display()
    );
}
