//! Port of the legacy `safe_member` validation. This is a lexical guard only.
//! Restore must ALSO reject links, ADS, duplicate names (using Windows name
//! semantics), reparse points, unsafe parent handles, and path races.
use std::io;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Tên tệp không an toàn trong bản mã hóa.")
}

/// Return relative path components; empty is reserved for the TAR root.
/// A future extraction engine must allow the root only for directory entries.
pub fn safe_member(name: &str) -> io::Result<Vec<&str>> {
    if name.is_empty() || name == "." { return Ok(Vec::new()); }
    let mut components = Vec::new();
    for part in name.split('/') {
        if part.is_empty() || part == "." || part == ".."
            || part.ends_with('.') || part.ends_with(' ')
            || part.chars().any(|c| c < '\u{20}' || matches!(c, '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*')) {
            return Err(invalid());
        }
        // Also reject special console aliases and spaces before an extension.
        let stem = part.split('.').next().unwrap_or("").trim_end_matches(' ').to_ascii_uppercase();
        if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
            || ["COM", "LPT"].iter().any(|prefix| stem.strip_prefix(*prefix)
                .is_some_and(|suffix| matches!(suffix, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"))) {
            return Err(invalid());
        }
        components.push(part);
    }
    Ok(components)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn supports_unicode_and_root() {
        assert_eq!(safe_member("日本語/Thư mục/tệp.txt").unwrap(), vec!["日本語", "Thư mục", "tệp.txt"]);
        assert!(safe_member(".").unwrap().is_empty());
        assert!(safe_member("").unwrap().is_empty());
        assert_eq!(safe_member("COM10/data").unwrap(), vec!["COM10", "data"]);
    }
    #[test]
    fn rejects_traversal_ads_absolute_and_ambiguous_paths() {
        for name in ["../a", "a/../b", "/a", "a//b", "a/", "a/./b", "C:/a", "a:b", "a\\b", "a.", "a ", "a\0b", "a\nb", "a?b", "a<b"] {
            assert!(safe_member(name).is_err(), "accepted {name:?}");
        }
    }
    #[test]
    fn rejects_reserved_windows_names() {
        for name in ["NUL", "nul.txt", "a/Con.dat", "prn", "AUX", "COM1", "com9.txt", "COM¹", "lpt².txt", "LPT³", "NUL .txt", "CONIN$", "CONOUT$.txt"] {
            assert!(safe_member(name).is_err(), "accepted {name:?}");
        }
    }
}
