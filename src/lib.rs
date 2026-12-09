//! Native streaming core. Backup and restore-copy never delete original data.
pub mod crypto;
pub mod layout;

pub mod archive_path;

#[cfg(windows)] mod win_fs;
#[cfg(windows)] pub mod folder;
#[cfg(windows)] pub mod dpapi;

#[cfg(windows)] pub mod password_store;

#[cfg(windows)] pub mod chrome;

#[cfg(windows)] pub mod archive_guard;

#[cfg(windows)] mod journal;

#[cfg(windows)] mod archive_acl;
#[cfg(windows)] pub fn archive_parent_delete_child(path:&std::path::Path)->std::io::Result<bool>{archive_acl::parent_delete_child(path)}
