#![windows_subsystem = "windows"]
//! Self-contained preview installer. Only the Windows inbox PowerShell is used.
use std::{io::Write, os::windows::process::CommandExt, path::PathBuf, process::{Command, Stdio}};
#[cfg(not(online_setup))]
const APP: &[u8] = include_bytes!("../dist/FileLock.exe");
const SCRIPT: &str = include_str!("install.ps1");
fn encoded_command(text: &str) -> String {
    const B64: &[u8;64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut result = String::new();
    for c in bytes.chunks(3) {
        let n = ((c[0] as u32)<<16) | ((c.get(1).copied().unwrap_or(0) as u32)<<8) | c.get(2).copied().unwrap_or(0) as u32;
        for i in 0..4 { result.push(if i>c.len() {'='} else {B64[((n>>(18-6*i))&63) as usize] as char}); }
    }
    result
}
#[link(name="kernel32")]
extern "system" { fn GetSystemDirectoryW(buf:*mut u16,size:u32)->u32; }
#[link(name="user32")]
extern "system" { fn MessageBoxW(hwnd:isize,text:*const u16,caption:*const u16,flags:u32)->i32; }
fn error(message:&str) {
    let text: Vec<u16> = message.encode_utf16().chain(Some(0)).collect();
    let title: Vec<u16> = "FileLock Setup".encode_utf16().chain(Some(0)).collect();
    unsafe {MessageBoxW(0,text.as_ptr(),title.as_ptr(),0x10);}
}
fn run()->Result<(),String> {
    use std::os::windows::ffi::OsStringExt;
    let mut buf=[0u16;32768];
    let n=unsafe{GetSystemDirectoryW(buf.as_mut_ptr(),buf.len() as u32)} as usize;
    if n==0 || n>=buf.len(){return Err("Cannot locate Windows system directory".into());}
    let ps=PathBuf::from(std::ffi::OsString::from_wide(&buf[..n])).join("WindowsPowerShell/v1.0/powershell.exe");
    #[cfg(not(online_setup))]
    let (command, input) = (encoded_command(SCRIPT), APP.to_vec());
    #[cfg(online_setup)]
    let (command, input) = {
        // Only CI-generated, validated tag/hash values are embedded. No credentials.
        let script = format!("$ReleaseTag = '{}'\n$ExpectedHash = '{}'\n{}\n{}", env!("FILELOCK_RELEASE_TAG"), env!("FILELOCK_PAYLOAD_SHA256"), include_str!("online.ps1"), SCRIPT);
        (encoded_command("& ([ScriptBlock]::Create([Console]::In.ReadToEnd()))"), script.into_bytes())
    };
    let mut child=Command::new(ps).args(["-NoLogo","-NoProfile","-NonInteractive","-STA","-EncodedCommand",&command])
        .creation_flags(0x08000000).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().map_err(|e|e.to_string())?;
    let written=child.stdin.take().ok_or("Missing installer pipe")?.write_all(&input);
    let status=child.wait().map_err(|e|e.to_string())?;
    written.map_err(|e|e.to_string())?;
    if !status.success(){return Err("Setup did not complete. See the installer message; no successful installation is confirmed.".into());}
    Ok(())
}
fn main(){if let Err(e)=run(){error(&e);std::process::exit(1);}}
