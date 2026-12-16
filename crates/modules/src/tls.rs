//! TLS library detection and helpers shared by the TLS servers modules.

use raudit_core::Ctx;
use std::path::Path;
use std::process;
use std::process::Stdio;

use crate::utils;

/// TLS library a server runs with.
#[derive(Debug, Clone, PartialEq)]
pub enum TlsLibrary {
    OpenSsl(u32, u32),
    LibreSsl(u32, u32),
    BoringSsl,
    AwsLc,
    Unknown(String),
}

impl TlsLibrary {
    /// Whether the library implements the ML-KEM hybrid key exchange groups.
    ///
    /// OpenSSL 3.5, LibreSSL 4.1, BoringSSL and AWS-LC ship X25519MLKEM768.
    pub fn supports_mlkem(&self) -> bool {
        match self {
            TlsLibrary::OpenSsl(major, minor) => (*major, *minor) >= (3, 5),
            TlsLibrary::LibreSsl(major, minor) => (*major, *minor) >= (4, 1),
            TlsLibrary::BoringSsl | TlsLibrary::AwsLc => true,
            TlsLibrary::Unknown(_) => false,
        }
    }

    /// Whether the library offers an ML-KEM hybrid group in its default
    /// group list, used when the server sets no group list.
    ///
    /// Only OpenSSL 3.5+ is known to put X25519MLKEM768 first by default.
    pub fn mlkem_by_default(&self) -> bool {
        matches!(self, TlsLibrary::OpenSsl(major, minor) if (*major, *minor) >= (3, 5))
    }

    pub fn name(&self) -> String {
        match self {
            TlsLibrary::OpenSsl(major, minor) => format!("OpenSSL {}.{}", major, minor),
            TlsLibrary::LibreSsl(major, minor) => format!("LibreSSL {}.{}", major, minor),
            TlsLibrary::BoringSsl => "BoringSSL".to_string(),
            TlsLibrary::AwsLc => "AWS-LC".to_string(),
            TlsLibrary::Unknown(line) => line.clone(),
        }
    }
}

/// Result of the "TLS library supports post-quantum key exchange" checks.
pub fn check_library_pqc(library: &TlsLibrary) -> raudit_core::check::CheckReturn {
    use raudit_core::check::CheckState;
    if library.supports_mlkem() {
        (CheckState::Pass, Some(library.name()))
    } else {
        (
            CheckState::Fail,
            Some(format!(
                "`{}` has no ML-KEM hybrid key exchange support",
                library.name()
            )),
        )
    }
}

/// Parse `major.minor` out of a version string such as `3.5.1`.
pub fn parse_major_minor(version: &str) -> Option<(u32, u32)> {
    let mut parts = version.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts
        .next()?
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .parse()
        .ok()?;
    Some((major, minor))
}

/// Find the first TLS library name followed by its version in `text`, such
/// as `OpenSSL 3.5.1 1 Jul 2025`, the output of `openssl version`.
///
/// `None` when no known library is named, `Unknown` when its version does
/// not parse.
pub fn parse_library(text: &str) -> Option<TlsLibrary> {
    let mut tokens = text.split_whitespace();
    while let Some(token) = tokens.next() {
        let version = tokens.clone().next().unwrap_or_default();
        let versioned = |build: fn(u32, u32) -> TlsLibrary| {
            parse_major_minor(version).map_or_else(
                || TlsLibrary::Unknown(text.trim().to_string()),
                |(major, minor)| build(major, minor),
            )
        };
        match token {
            "OpenSSL" => return Some(versioned(TlsLibrary::OpenSsl)),
            "LibreSSL" => return Some(versioned(TlsLibrary::LibreSsl)),
            "BoringSSL" => return Some(TlsLibrary::BoringSsl),
            "AWS-LC" | "AWS-LC," => return Some(TlsLibrary::AwsLc),
            _ => {}
        }
    }
    None
}

/// Whether an OpenSSL group list holds an ML-KEM hybrid group.
///
/// OpenSSL 3.5 group lists may use the `:`, `/`, `*`, `?` and `-` syntax,
/// a removed (`-`) group does not count.
pub fn curve_list_has_mlkem(value: &str) -> bool {
    value
        .split([':', '/', ' '])
        .map(|group| group.trim())
        .filter(|group| !group.starts_with('-'))
        .map(|group| group.trim_start_matches(['*', '?']))
        .any(|group| group.to_ascii_lowercase().contains("mlkem"))
}

/// Protocols older than TLS 1.2, broken or deprecated (RFC 8996).
pub const WEAK_PROTOCOLS: [&str; 5] = ["SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"];

/// Cipher string keywords selecting broken or unauthenticated TLS 1.2 ciphers.
const WEAK_CIPHER_KEYWORDS: [&str; 13] = [
    "NULL", "eNULL", "aNULL", "EXPORT", "EXP", "RC4", "DES", "3DES", "MD5", "IDEA", "SEED", "LOW",
    "ADH",
];

/// Weak entries enabled by an OpenSSL TLS 1.2 cipher string.
///
/// Entries prefixed with `!` or `-` remove ciphers and are ignored, an entry
/// is weak when one of its `+` separated parts names a weak keyword.
pub fn weak_ciphers(value: &str) -> Vec<String> {
    value
        .split([':', ',', ' '])
        .map(str::trim)
        .filter(|entry| !entry.is_empty() && !entry.starts_with(['!', '-']))
        .map(|entry| entry.trim_start_matches('+'))
        .filter(|entry| {
            entry.split(['+', '-', '_']).any(|part| {
                WEAK_CIPHER_KEYWORDS
                    .iter()
                    .any(|weak| part.eq_ignore_ascii_case(weak))
            })
        })
        .map(str::to_string)
        .collect()
}

/// Shared libraries a binary is linked against, from `ldd`.
fn linked_libraries(ctx: &Ctx, binary: &Path) -> Result<Vec<String>, String> {
    ctx.live()?;
    let output = process::Command::new("ldd")
        .stdin(Stdio::null())
        .arg(binary)
        .output()
        .map_err(|err| format!("failed to run `ldd`: {}", err))?;
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(text
        .lines()
        .filter_map(|line| {
            // `libssl.so.3 => /usr/lib/libssl.so.3 (0x...)`
            line.split_once("=>")
                .and_then(|(_, rest)| rest.split_whitespace().next())
                .map(str::to_string)
        })
        .collect())
}

/// Find the TLS library version string compiled in a library file, such as
/// `OpenSSL 3.5.1 1 Jul 2025`.
fn library_version_in(content: &[u8]) -> Option<TlsLibrary> {
    (0..content.len()).find_map(|start| {
        let rest = &content[start..];
        let name: &[u8] = [b"OpenSSL ".as_slice(), b"LibreSSL ".as_slice()]
            .into_iter()
            .find(|name| rest.starts_with(name))?;
        let len = name.len() + dotted_version_len(&rest[name.len()..])?;
        parse_library(&String::from_utf8_lossy(&rest[..len]))
    })
}

/// Length of the `x.y.z` version (three dot-separated digit runs) that
/// `bytes` starts with.
fn dotted_version_len(bytes: &[u8]) -> Option<usize> {
    let mut len = 0;
    for part in 0..3 {
        if part > 0 {
            (bytes.get(len) == Some(&b'.')).then_some(())?;
            len += 1;
        }
        let digits = bytes[len..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        (digits > 0).then_some(())?;
        len += digits;
    }
    Some(len)
}

/// Get the TLS library a binary from `$PATH` is linked against, its version is read
/// from the version string embedded in libssl or libcrypto.
pub fn linked_tls_library(ctx: &Ctx, name: &str) -> Result<TlsLibrary, String> {
    let binary = utils::which(ctx, name).ok_or_else(|| format!("{} not found", name))?;
    linked_tls_library_of(ctx, &binary)
}

/// Get the TLS library linked by the first existing file of `paths`, a
/// binary out of `$PATH` or a module loaded by the server, such as Apache
/// `mod_ssl.so`.
pub fn linked_tls_library_at(ctx: &Ctx, paths: &[&str]) -> Result<TlsLibrary, String> {
    let binary = paths
        .iter()
        .map(|path| ctx.resolve(path))
        .find(|path| path.is_file())
        .ok_or_else(|| format!("none of {} found", paths.join(", ")))?;
    linked_tls_library_of(ctx, &binary)
}

/// Get the TLS library a binary or shared object is linked against, its
/// version is read from the version string embedded in libssl or libcrypto.
pub fn linked_tls_library_of(ctx: &Ctx, binary: &Path) -> Result<TlsLibrary, String> {
    let name = binary.display();
    let libraries: Vec<String> = linked_libraries(ctx, binary)?
        .into_iter()
        .filter(|path| {
            let name = Path::new(path)
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            name.starts_with("libssl") || name.starts_with("libcrypto")
        })
        .collect();
    if libraries.is_empty() {
        return Ok(TlsLibrary::Unknown(format!(
            "{} is not linked against a TLS library",
            name
        )));
    }
    for path in &libraries {
        if let Ok(content) = ctx.read(path)
            && let Some(library) = library_version_in(&content)
        {
            return Ok(library);
        }
    }
    Ok(TlsLibrary::Unknown(format!(
        "unknown TLS library in: {}",
        libraries.join(", ")
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_weak_protocols_spellings() {
        // MariaDB spells TLS 1.0 `TLSv1.0`, OpenSSL based servers `TLSv1`
        for protocol in ["TLSv1", "TLSv1.0", "TLSv1.1"] {
            assert!(WEAK_PROTOCOLS.contains(&protocol), "{protocol}");
        }
        assert!(!WEAK_PROTOCOLS.contains(&"TLSv1.2"));
    }

    #[test]
    fn test_parse_library() {
        assert_eq!(
            parse_library("OpenSSL 3.5.1 1 Jul 2025 (Library: OpenSSL 3.5.1 1 Jul 2025)"),
            Some(TlsLibrary::OpenSsl(3, 5))
        );
        assert_eq!(
            parse_library("LibreSSL 4.1.0"),
            Some(TlsLibrary::LibreSsl(4, 1))
        );
        assert!(matches!(
            parse_library("OpenSSL x"),
            Some(TlsLibrary::Unknown(_))
        ));
        assert_eq!(parse_library("nothing here"), None);
        assert!(TlsLibrary::OpenSsl(3, 5).supports_mlkem());
        assert!(!TlsLibrary::OpenSsl(3, 4).supports_mlkem());
        assert!(!TlsLibrary::LibreSsl(4, 0).supports_mlkem());
    }

    #[test]
    fn test_curve_list_has_mlkem() {
        assert!(curve_list_has_mlkem("X25519MLKEM768:X25519:prime256v1"));
        assert!(curve_list_has_mlkem("*X25519MLKEM768 / X25519:?secp256r1"));
        assert!(!curve_list_has_mlkem("X25519:prime256v1"));
        assert!(!curve_list_has_mlkem("DEFAULT:-X25519MLKEM768"));
    }

    #[test]
    fn test_weak_ciphers() {
        assert!(weak_ciphers("DEFAULT:!MEDIUM:!aNULL:!RC4").is_empty());
        assert!(
            weak_ciphers("ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305").is_empty()
        );
        assert_eq!(weak_ciphers("HIGH:RC4-SHA"), vec!["RC4-SHA"]);
        assert_eq!(
            weak_ciphers("DES-CBC3-SHA:aNULL"),
            vec!["DES-CBC3-SHA", "aNULL"]
        );
    }

    #[test]
    fn test_library_version_in() {
        assert_eq!(
            library_version_in(b"\0\0junk\0OpenSSL 3.5.1 1 Jul 2025\0"),
            Some(TlsLibrary::OpenSsl(3, 5))
        );
        assert_eq!(library_version_in(b"nothing"), None);
        // a name without a full `x.y.z` version is skipped
        assert_eq!(
            library_version_in(b"OpenSSL 3.0\0LibreSSL 3.9.2\0"),
            Some(TlsLibrary::LibreSsl(3, 9))
        );
    }
}
