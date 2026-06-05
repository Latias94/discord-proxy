use std::{env, path::PathBuf, process::Command};

fn main() {
    compile_dllmain();

    if env::var("CARGO_CFG_WINDOWS").is_ok() {
        println!("cargo:rustc-link-lib=ws2_32");
    }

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
        println!("cargo:rustc-link-arg=/EXPORT:{name},@{ordinal}");
    }
}

fn compile_dllmain() {
    if env::var("CARGO_CFG_WINDOWS").is_err() {
        return;
    }

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR is set by Cargo"));
    let object = out_dir.join("dllmain.obj");
    let output_arg = format!("/Fo{}", object.display());
    let status = Command::new("clang-cl")
        .args(["/nologo", "/c", "src/dllmain.c", &output_arg])
        .status()
        .expect("failed to run clang-cl; install LLVM or Visual Studio Build Tools");

    if !status.success() {
        panic!("clang-cl failed to compile src/dllmain.c");
    }

    println!("cargo:rerun-if-changed=src/dllmain.c");
    println!("cargo:rustc-link-arg={}", object.display());
}
