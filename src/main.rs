#![cfg_attr(windows, windows_subsystem = "windows")]
#[cfg(windows)] mod window;
#[cfg(windows)] mod renderer;
#[cfg(windows)] fn main() { window::run(); }
#[cfg(not(windows))] fn main() { eprintln!("FileLock UI requires Windows. Run cargo test for portable format tests."); }
