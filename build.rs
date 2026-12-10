use std::{env, path::PathBuf, process::Command};
fn main() {
    println!("cargo:rerun-if-changed=assets/FileLock.ico");
    println!("cargo:rerun-if-changed=assets/FileLock.rc");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") { return; }
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR")).join("FileLock.res");
    let result = Command::new("rc.exe").arg("/nologo").arg("/fo").arg(&out).arg("assets/FileLock.rc").status().expect("Install MSVC + Windows SDK and use x64 Native Tools environment (rc.exe)");
    assert!(result.success(), "Resource compilation failed");
    println!("cargo:rustc-link-arg-bin=FileLock={}", out.display());
    if env::var_os("CARGO_FEATURE_NATIVE_INSTALLER").is_some() {
        println!("cargo:rerun-if-changed=dist/FileLock.exe");
        println!("cargo:rerun-if-changed=installer/native.rc");
        println!("cargo:rerun-if-changed=installer/native.manifest");
        let setup_res = out.with_file_name("FileLockSetup.res");
        let status = Command::new("rc.exe").arg("/nologo").arg("/fo").arg(&setup_res).arg("installer/native.rc").status().expect("Compile setup resources");
        assert!(status.success(), "Setup resource compilation failed");
        println!("cargo:rustc-link-arg-bin=FileLock-Setup={}", setup_res.display());
    }
}
