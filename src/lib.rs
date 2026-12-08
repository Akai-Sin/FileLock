//! Native streaming core. Backup and restore-copy never delete original data.
pub mod crypto;
pub mod layout;

pub mod archive_path;

#[cfg(windows)] mod win_fs;
#[cfg(windows)] pub mod folder;
#[cfg(windows)] pub mod dpapi;
