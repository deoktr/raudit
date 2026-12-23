//! LUKS and dm-crypt block device encryption.
//!
//! The open dm-crypt devices are found in `/sys/block/dm-*`, the device-mapper
//! `uuid` set by cryptsetup tells their type (`CRYPT-LUKS2-...`,
//! `CRYPT-PLAIN-...`). The LUKS header is read from the device underneath
//! (`slaves/`), both LUKS1 and LUKS2 (binary header followed by the JSON
//! metadata) are parsed, `cryptsetup` is not needed. Reading the header of a
//! block device needs root.

use raudit_core::Ctx;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use raudit_core::check::{self, State};
use raudit_core::log_trace;

use crate::mount::{self, Mount, unescape_octal};

const SYS_BLOCK_PATH: &str = "/sys/block";

const PROC_SWAPS_PATH: &str = "/proc/swaps";

const CRYPTTAB_PATH: &str = "/etc/crypttab";

/// Maximum recursion depth while walking the block device stack, prevents
/// infinite loops on unexpected sysfs layouts.
const MAX_DEVICE_DEPTH: usize = 16;

/// Magic of the LUKS1 and the LUKS2 primary header.
const LUKS_MAGIC: &[u8] = b"LUKS\xba\xbe";

/// Size of the LUKS2 binary header, the JSON area follows it.
const LUKS2_BINARY_HEADER_SIZE: usize = 4096;

/// Upper bound of the LUKS2 header size (binary header and JSON area), the
/// largest size allowed by the specification is 4 MiB.
const LUKS2_MAX_HEADER_SIZE: u64 = 4 * 1024 * 1024;

/// Size of a LUKS1 header with its 8 keyslots.
const LUKS1_HEADER_SIZE: usize = 592;

/// LUKS1 keyslot `active` value of an enabled keyslot.
const LUKS1_KEY_ENABLED: u32 = 0x00AC71F3;

/// Minimum Argon2 memory cost, in KiB: 1 GiB, the cryptsetup default.
pub const ARGON2_MIN_MEMORY_KIB: u64 = 1024 * 1024;

/// Ciphers considered strong for the data and the keyslots, used in XTS
/// mode.
const STRONG_CIPHERS: &[&str] = &["aes", "serpent", "twofish"];

/// Minimum key size, in bytes: XTS splits the key in two, 64 bytes is
/// AES-256.
const MIN_KEY_BYTES: u64 = 64;

/// Mount points expected unencrypted: the bootloader must read them.
const UNENCRYPTED_TARGETS: &[&str] = &["/boot", "/boot/efi", "/efi"];

/// Read-only or image filesystems, not holding data written by the host.
const IMAGE_FS_TYPES: &[&str] = &["squashfs", "iso9660", "udf", "erofs"];

/// Block devices not backed by a persistent disk, or backed by a file whose
/// own filesystem is checked.
const VOLATILE_DEVICE_PREFIXES: &[&str] = &["loop", "zram", "ram", "sr"];

static CRYPT_DEVICES: State<Vec<CryptDevice>> = State::new("dm-crypt devices");

/// Cipher of a LUKS segment or keyslot area, e.g. `aes-xts-plain64`.
pub struct Cipher {
    spec: String,
    /// Key size in bytes, unknown for a LUKS2 header without keyslot.
    key_bytes: Option<u64>,
}

/// A LUKS keyslot.
pub struct Keyslot {
    id: String,
    /// Key derivation function: `pbkdf2`, `argon2i` or `argon2id`.
    kdf: String,
    /// Argon2 memory cost, in KiB.
    memory_kib: Option<u64>,
    /// Cipher of the keyslot area.
    cipher: Cipher,
    /// Keyslot unlocked by a token (TPM2, FIDO2, PKCS#11) with a random
    /// high-entropy secret instead of a passphrase.
    token: bool,
}

/// Metadata of a LUKS header.
pub struct LuksHeader {
    version: u16,
    /// Cipher of the data segments.
    segments: Vec<Cipher>,
    keyslots: Vec<Keyslot>,
    /// `systemd-fido2` tokens.
    fido2_tokens: Vec<Fido2Token>,
}

/// A `systemd-fido2` token of a LUKS2 header.
pub struct Fido2Token {
    id: String,
    /// `fido2-up-required`, `None` when absent: systemd then requires the
    /// user presence, the default of the tokens enrolled before the field
    /// existed.
    up_required: Option<bool>,
}

/// An open dm-crypt device.
pub struct CryptDevice {
    /// Kernel name, e.g. `dm-0`.
    name: String,
    /// Type from the device-mapper uuid: `LUKS1`, `LUKS2`, `PLAIN`...
    kind: String,
    /// Header of a LUKS device, or the reason it could not be read.
    header: Option<Result<LuksHeader, String>>,
    /// Maximum discard size, a non-zero value means discards are passed
    /// down to the disk.
    discard_max_bytes: Option<u64>,
}

impl CryptDevice {
    fn is_luks(&self) -> bool {
        self.kind.starts_with("LUKS")
    }
}

/// Type of a dm-crypt device from the content of its device-mapper `uuid`
/// sysfs file, e.g. `CRYPT-LUKS2-<digest>-<name>` is `LUKS2`. `None` when the
/// device is not a dm-crypt device (LVM, multipath...).
fn dm_crypt_kind(uuid: &str) -> Option<String> {
    let rest = uuid.trim().strip_prefix("CRYPT-")?;
    let kind = rest.split('-').next().unwrap_or_default();
    Some(kind.to_string())
}

/// Type of the dm-crypt device `dev` (`dm-0`).
fn dev_crypt_kind(ctx: &Ctx, dev: &str) -> Option<String> {
    let path = Path::new(SYS_BLOCK_PATH).join(dev).join("dm/uuid");
    let content = ctx.read_to_string(path).ok()?;
    dm_crypt_kind(&content)
}

/// Devices underneath `dev` in the block device stack.
fn slaves(ctx: &Ctx, dev: &str) -> Vec<String> {
    let path = Path::new(SYS_BLOCK_PATH).join(dev).join("slaves");
    let mut names: Vec<String> = ctx
        .read_dir(path)
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|e| e.file_name().to_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

/// Find the dm-crypt device backing `dev`, `dev` included, walking its
/// slaves recursively (e.g. LVM on top of LUKS). `accept` filters on the
/// dm-crypt type.
fn find_crypt_device(
    ctx: &Ctx,
    dev: &str,
    depth: usize,
    accept: fn(&str) -> bool,
) -> Option<String> {
    if depth > MAX_DEVICE_DEPTH {
        return None;
    }

    if let Some(kind) = dev_crypt_kind(ctx, dev) {
        log_trace!("device {} is dm-crypt {}", dev, kind);
        if accept(&kind) {
            return Some(dev.to_string());
        }
    }

    slaves(ctx, dev)
        .iter()
        .find_map(|slave| find_crypt_device(ctx, slave, depth + 1, accept))
}

fn is_luks_kind(kind: &str) -> bool {
    kind.starts_with("LUKS")
}

fn is_any_kind(_kind: &str) -> bool {
    true
}

/// Resolve a device path to its `/sys/block` name, following symlinks like
/// `/dev/mapper/foo` to `/dev/dm-0`.
fn resolve_device_name(ctx: &Ctx, source: &str) -> Option<String> {
    let path = ctx.canonicalize(source).ok()?;
    path.file_name()?.to_str().map(|name| name.to_string())
}

/// Read a big-endian `u16` at `offset`.
fn be_u16(data: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([data[offset], data[offset + 1]])
}

/// Read a big-endian `u32` at `offset`.
fn be_u32(data: &[u8], offset: usize) -> u32 {
    let mut bytes = [0u8; 4];
    bytes.copy_from_slice(&data[offset..offset + 4]);
    u32::from_be_bytes(bytes)
}

/// Read a big-endian `u64` at `offset`.
fn be_u64(data: &[u8], offset: usize) -> u64 {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&data[offset..offset + 8]);
    u64::from_be_bytes(bytes)
}

/// Read a NUL padded string field of `len` bytes at `offset`.
fn c_string(data: &[u8], offset: usize, len: usize) -> String {
    let field = &data[offset..offset + len];
    let end = field.iter().position(|&b| b == 0).unwrap_or(len);
    String::from_utf8_lossy(&field[..end]).into_owned()
}

/// Parse a LUKS1 header: the cipher and the active keyslots, all using
/// PBKDF2.
fn parse_luks1(data: &[u8]) -> Result<LuksHeader, String> {
    if data.len() < LUKS1_HEADER_SIZE {
        return Err("truncated LUKS1 header".to_string());
    }

    let cipher_name = c_string(data, 8, 32);
    let cipher_mode = c_string(data, 40, 32);
    let key_bytes = be_u32(data, 108) as u64;
    let spec = format!("{}-{}", cipher_name, cipher_mode);

    let keyslots = (0..8)
        .filter(|i| be_u32(data, 208 + i * 48) == LUKS1_KEY_ENABLED)
        .map(|i| Keyslot {
            id: i.to_string(),
            kdf: "pbkdf2".to_string(),
            memory_kib: None,
            cipher: Cipher {
                spec: spec.clone(),
                key_bytes: Some(key_bytes),
            },
            token: false,
        })
        .collect();

    Ok(LuksHeader {
        version: 1,
        segments: vec![Cipher {
            spec,
            key_bytes: Some(key_bytes),
        }],
        keyslots,
        fido2_tokens: Vec::new(),
    })
}

/// Parse the JSON metadata of a LUKS2 header.
fn parse_luks2_json(json: &str) -> Result<LuksHeader, String> {
    let metadata: serde_json::Value =
        serde_json::from_str(json).map_err(|err| format!("invalid LUKS2 metadata: {}", err))?;

    // Keyslots referenced by a token are unlocked with a random secret.
    let token_keyslots: Vec<String> = metadata["tokens"]
        .as_object()
        .map(|tokens| {
            tokens
                .values()
                .filter_map(|token| token["keyslots"].as_array())
                .flatten()
                .filter_map(|id| id.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let mut keyslots: Vec<Keyslot> = metadata["keyslots"]
        .as_object()
        .map(|keyslots| {
            keyslots
                .iter()
                // `reencrypt` keyslots hold no key.
                .filter(|(_, keyslot)| keyslot["type"].as_str() == Some("luks2"))
                .map(|(id, keyslot)| Keyslot {
                    id: id.clone(),
                    kdf: keyslot["kdf"]["type"]
                        .as_str()
                        .unwrap_or("unknown")
                        .to_string(),
                    memory_kib: keyslot["kdf"]["memory"].as_u64(),
                    cipher: Cipher {
                        spec: keyslot["area"]["encryption"]
                            .as_str()
                            .unwrap_or("unknown")
                            .to_string(),
                        key_bytes: keyslot["area"]["key_size"].as_u64(),
                    },
                    token: token_keyslots.contains(id),
                })
                .collect()
        })
        .unwrap_or_default();
    keyslots.sort_by_key(|k| k.id.parse::<u32>().unwrap_or(u32::MAX));

    // The volume key size is only stored in the keyslots.
    let volume_key_bytes = metadata["keyslots"].as_object().and_then(|keyslots| {
        keyslots
            .values()
            .filter(|keyslot| keyslot["type"].as_str() == Some("luks2"))
            .find_map(|keyslot| keyslot["key_size"].as_u64())
    });

    let segments = metadata["segments"]
        .as_object()
        .map(|segments| {
            segments
                .values()
                .filter(|segment| segment["type"].as_str() == Some("crypt"))
                .filter_map(|segment| segment["encryption"].as_str())
                .map(|spec| Cipher {
                    spec: spec.to_string(),
                    key_bytes: volume_key_bytes,
                })
                .collect()
        })
        .unwrap_or_default();

    let mut fido2_tokens: Vec<Fido2Token> = metadata["tokens"]
        .as_object()
        .map(|tokens| {
            tokens
                .iter()
                .filter(|(_, token)| token["type"].as_str() == Some("systemd-fido2"))
                .map(|(id, token)| Fido2Token {
                    id: id.clone(),
                    up_required: token["fido2-up-required"].as_bool(),
                })
                .collect()
        })
        .unwrap_or_default();
    fido2_tokens.sort_by_key(|t| t.id.parse::<u32>().unwrap_or(u32::MAX));

    Ok(LuksHeader {
        version: 2,
        segments,
        keyslots,
        fido2_tokens,
    })
}

/// Parse a LUKS header read from the start of a device: the 4 KiB binary
/// header for LUKS2, followed by the rest of the header given by `rest`.
fn parse_luks_header(
    start: &[u8],
    rest: impl FnOnce(u64) -> Result<Vec<u8>, String>,
) -> Result<LuksHeader, String> {
    if start.len() < 8 || &start[..6] != LUKS_MAGIC {
        return Err("no LUKS header (detached header?)".to_string());
    }

    match be_u16(start, 6) {
        1 => parse_luks1(start),
        2 => {
            if start.len() < LUKS2_BINARY_HEADER_SIZE {
                return Err("truncated LUKS2 header".to_string());
            }
            let hdr_size = be_u64(start, 8);
            if hdr_size <= LUKS2_BINARY_HEADER_SIZE as u64 || hdr_size > LUKS2_MAX_HEADER_SIZE {
                return Err(format!("invalid LUKS2 header size {}", hdr_size));
            }
            let json = rest(hdr_size - LUKS2_BINARY_HEADER_SIZE as u64)?;
            let end = json.iter().position(|&b| b == 0).unwrap_or(json.len());
            parse_luks2_json(&String::from_utf8_lossy(&json[..end]))
        }
        version => Err(format!("unsupported LUKS version {}", version)),
    }
}

/// Read and parse the LUKS header at the start of the block device `dev`.
fn read_luks_header(ctx: &Ctx, dev: &str) -> Result<LuksHeader, String> {
    let path = Path::new("/dev").join(dev);
    let mut file = ctx
        .open(&path)
        .map_err(|err| format!("failed to open `{}`: {}", path.display(), err))?;

    let mut start = Vec::with_capacity(LUKS2_BINARY_HEADER_SIZE);
    (&mut file)
        .take(LUKS2_BINARY_HEADER_SIZE as u64)
        .read_to_end(&mut start)
        .map_err(|err| format!("failed to read `{}`: {}", path.display(), err))?;

    parse_luks_header(&start, |len| {
        let mut json = Vec::with_capacity(len as usize);
        (&mut file)
            .take(len)
            .read_to_end(&mut json)
            .map_err(|err| format!("failed to read `{}`: {}", path.display(), err))?;
        Ok(json)
    })
    .map_err(|err| format!("`{}`: {}", path.display(), err))
}

/// Kernel name and dm-crypt type of the open dm-crypt devices, sorted by
/// name.
fn list_crypt_devices(ctx: &Ctx) -> Result<Vec<(String, String)>, String> {
    let entries = ctx
        .read_dir(SYS_BLOCK_PATH)
        .map_err(|err| format!("failed to read `{}`: {}", SYS_BLOCK_PATH, err))?;

    let mut devices: Vec<(String, String)> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_str()?.to_string();
            let kind = dev_crypt_kind(ctx, &name)?;
            Some((name, kind))
        })
        .collect();
    devices.sort();
    Ok(devices)
}

/// Collect the open dm-crypt devices.
fn get_crypt_devices(ctx: &Ctx) -> Result<Vec<CryptDevice>, String> {
    Ok(list_crypt_devices(ctx)?
        .into_iter()
        .map(|(name, kind)| {
            let header = is_luks_kind(&kind).then(|| match slaves(ctx, &name).first() {
                Some(backing) => read_luks_header(ctx, backing),
                None => Err("no backing device".to_string()),
            });

            let discard_max_bytes = ctx
                .read_to_string(
                    Path::new(SYS_BLOCK_PATH)
                        .join(&name)
                        .join("queue/discard_max_bytes"),
                )
                .ok()
                .and_then(|value| value.trim().parse().ok());

            CryptDevice {
                name,
                kind,
                header,
                discard_max_bytes,
            }
        })
        .collect())
}

/// Init the open dm-crypt devices and their LUKS headers.
pub fn init_crypt_devices(ctx: &Ctx) {
    CRYPT_DEVICES.init(ctx, || get_crypt_devices(ctx));
}

/// Skip when no LUKS device is open.
pub fn skip_no_luks(ctx: &Ctx) -> bool {
    list_crypt_devices(ctx)
        .map(|devices| !devices.iter().any(|(_, kind)| is_luks_kind(kind)))
        .unwrap_or(true)
}

/// Skip when no dm-crypt device is open.
pub fn skip_no_crypt(ctx: &Ctx) -> bool {
    list_crypt_devices(ctx)
        .map(|devices| devices.is_empty())
        .unwrap_or(true)
}

/// Skip when there is no `/etc/crypttab`.
pub fn skip_no_crypttab(ctx: &Ctx) -> bool {
    ctx.metadata(CRYPTTAB_PATH).is_err()
}

/// Ensure the block device backing a mount target is encrypted with LUKS.
pub fn check_luks_mount(ctx: &Ctx, target: &str) -> check::CheckReturn {
    mount::with_mounts(ctx, |mounts| {
        let source = match mounts.iter().find(|mount| mount.target == target) {
            Some(mount) => &mount.source,
            None => {
                return (
                    check::CheckState::Warning,
                    Some(format!("`{}` is not a mount point", target)),
                );
            }
        };

        let dev = match resolve_device_name(ctx, source) {
            Some(dev) => dev,
            None => {
                return (
                    check::CheckState::Warning,
                    Some(format!("failed to resolve device `{}`", source)),
                );
            }
        };

        match find_crypt_device(ctx, &dev, 0, is_luks_kind) {
            Some(luks) => (
                check::CheckState::Pass,
                Some(format!("`{}` encrypted by `/dev/{}`", source, luks)),
            ),
            None => (
                check::CheckState::Fail,
                Some(format!("`{}` is not encrypted", source)),
            ),
        }
    })
}

/// Collect the failures and the unresolved items of a check over several
/// items: fail when any item fails, warn when some could not be checked.
fn failures_or_warnings(failures: Vec<String>, warnings: Vec<String>) -> check::CheckReturn {
    if !failures.is_empty() {
        (check::CheckState::Fail, Some(failures.join(", ")))
    } else if !warnings.is_empty() {
        (check::CheckState::Warning, Some(warnings.join(", ")))
    } else {
        (check::CheckState::Pass, None)
    }
}

/// Results of a check over several items: failures, items that could not be
/// checked, and details shown when the check passes.
#[derive(Default)]
struct Findings {
    failures: Vec<String>,
    warnings: Vec<String>,
    details: Vec<String>,
}

impl Findings {
    /// Fail when any item fails, warn when some could not be checked, pass
    /// with the details otherwise.
    fn result(self) -> check::CheckReturn {
        if !self.failures.is_empty() || !self.warnings.is_empty() {
            return failures_or_warnings(self.failures, self.warnings);
        }
        let details = (!self.details.is_empty()).then(|| self.details.join(", "));
        (check::CheckState::Pass, details)
    }
}

/// Describe the dm-crypt device `dev`, e.g. `/dev/dm-0 (LUKS2)`.
fn describe_crypt_device(ctx: &Ctx, dev: &str) -> String {
    match dev_crypt_kind(ctx, dev) {
        Some(kind) => format!("`/dev/{}` ({})", dev, kind),
        None => format!("`/dev/{}`", dev),
    }
}

/// Ensure every filesystem on a disk is encrypted with LUKS, except the boot
/// partitions.
pub fn check_luks_all_mounts(ctx: &Ctx) -> check::CheckReturn {
    mount::with_mounts(ctx, |mounts| {
        let mut failures = Vec::new();
        let mut warnings = Vec::new();

        for mount in mounts {
            if !mount.source.starts_with("/dev/")
                || UNENCRYPTED_TARGETS.contains(&mount.target.as_str())
                || IMAGE_FS_TYPES.contains(&mount.fs_type.as_str())
            {
                continue;
            }

            let Some(dev) = resolve_device_name(ctx, &mount.source) else {
                warnings.push(format!("failed to resolve device `{}`", mount.source));
                continue;
            };

            if VOLATILE_DEVICE_PREFIXES
                .iter()
                .any(|prefix| dev.starts_with(prefix))
            {
                continue;
            }

            if find_crypt_device(ctx, &dev, 0, is_luks_kind).is_none() {
                failures.push(format!(
                    "`{}` on `{}` is not encrypted",
                    mount.target, mount.source
                ));
            }
        }

        failures_or_warnings(failures, warnings)
    })
}

/// A swap area from `/proc/swaps`.
struct Swap {
    path: String,
    is_file: bool,
}

/// Parse the content of `/proc/swaps`, the first line is a header.
fn parse_swaps(content: &str) -> Vec<Swap> {
    content
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let path = unescape_octal(fields.next()?);
            let is_file = fields.next()? == "file";
            Some(Swap { path, is_file })
        })
        .collect()
}

/// Mount holding `path`: the one with the longest matching target.
fn mount_of<'a>(mounts: &'a [Mount], path: &str) -> Option<&'a Mount> {
    mounts
        .iter()
        .filter(|mount| {
            mount.target == "/"
                || path == mount.target
                || path
                    .strip_prefix(&mount.target)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
        // `max_by_key` keeps the last of equal targets, the last mount on a
        // target hides the previous ones.
        .max_by_key(|mount| mount.target.len())
}

/// Ensure every swap area is encrypted: on a dm-crypt device (LUKS or plain
/// with a random key), on zram, or a swap file on an encrypted filesystem.
pub fn check_swap_encrypted(ctx: &Ctx) -> check::CheckReturn {
    let content = match ctx.read_to_string(PROC_SWAPS_PATH) {
        Ok(content) => content,
        Err(err) => {
            return (
                check::CheckState::Warning,
                Some(format!("failed to read `{}`: {}", PROC_SWAPS_PATH, err)),
            );
        }
    };
    let swaps = parse_swaps(&content);

    mount::with_mounts(ctx, |mounts| {
        let mut findings = Findings::default();

        if swaps.is_empty() {
            findings.details.push("no swap".to_string());
        }

        for swap in &swaps {
            // A swap file is described by the filesystem holding it.
            let (device, label) = if swap.is_file {
                match mount_of(mounts, &swap.path) {
                    Some(mount) => (
                        mount.source.clone(),
                        format!("`{}` on `{}`", swap.path, mount.source),
                    ),
                    None => {
                        findings
                            .warnings
                            .push(format!("no filesystem found for `{}`", swap.path));
                        continue;
                    }
                }
            } else {
                (swap.path.clone(), format!("`{}`", swap.path))
            };

            let Some(dev) = resolve_device_name(ctx, &device) else {
                findings
                    .warnings
                    .push(format!("failed to resolve device `{}`", device));
                continue;
            };

            if dev.starts_with("zram") {
                findings.details.push(format!("{} is zram", label));
                continue;
            }

            match find_crypt_device(ctx, &dev, 0, is_any_kind) {
                Some(crypt) => findings.details.push(format!(
                    "{} encrypted by {}",
                    label,
                    describe_crypt_device(ctx, &crypt)
                )),
                None => findings
                    .failures
                    .push(format!("{} is not encrypted", label)),
            }
        }

        findings.result()
    })
}

/// Run `check` on every open LUKS device, collecting the failures.
fn check_luks_devices<F>(ctx: &Ctx, check: F) -> check::CheckReturn
where
    F: Fn(&CryptDevice, &mut Findings),
{
    CRYPT_DEVICES.with(ctx, |devices| {
        let mut findings = Findings::default();

        let luks: Vec<&CryptDevice> = devices.iter().filter(|d| d.is_luks()).collect();
        if luks.is_empty() {
            return (
                check::CheckState::Warning,
                Some("no LUKS device found".to_string()),
            );
        }

        for device in luks {
            check(device, &mut findings);
        }

        findings.result()
    })
}

/// Run `check` on the header of every open LUKS device.
fn check_luks_headers<F>(ctx: &Ctx, check: F) -> check::CheckReturn
where
    F: Fn(&str, &LuksHeader, &mut Findings),
{
    check_luks_devices(ctx, |device, findings| match &device.header {
        Some(Ok(header)) => check(&device.name, header, findings),
        Some(Err(err)) => findings.warnings.push(format!("{}: {}", device.name, err)),
        None => {}
    })
}

/// Ensure every LUKS device uses the LUKS2 format.
pub fn check_luks2(ctx: &Ctx) -> check::CheckReturn {
    check_luks_devices(ctx, |device, findings| {
        if device.kind != "LUKS2" {
            findings
                .failures
                .push(format!("{} is {}", device.name, device.kind));
        }
    })
}

/// Ensure the keyslots unlocked by a passphrase use Argon2id.
pub fn check_argon2id(ctx: &Ctx) -> check::CheckReturn {
    check_luks_headers(ctx, |name, header, findings| {
        for keyslot in header.keyslots.iter().filter(|k| !k.token) {
            if keyslot.kdf != "argon2id" {
                findings.failures.push(format!(
                    "{} LUKS{} keyslot {} uses {}",
                    name, header.version, keyslot.id, keyslot.kdf
                ));
            }
        }
    })
}

/// Ensure the Argon2 keyslots unlocked by a passphrase use at least
/// [`ARGON2_MIN_MEMORY_KIB`] of memory.
pub fn check_argon2_memory(ctx: &Ctx) -> check::CheckReturn {
    check_luks_headers(ctx, |name, header, findings| {
        for keyslot in header.keyslots.iter().filter(|k| !k.token) {
            let Some(memory) = keyslot.memory_kib else {
                continue;
            };
            if !keyslot.kdf.starts_with("argon2") {
                continue;
            }

            let description = format!(
                "{} keyslot {} {} {} MiB",
                name,
                keyslot.id,
                keyslot.kdf,
                memory / 1024
            );
            if memory < ARGON2_MIN_MEMORY_KIB {
                findings.failures.push(description);
            } else {
                findings.details.push(description);
            }
        }
    })
}

/// Split a dm-crypt cipher specification into its algorithm and its mode,
/// e.g. `aes-xts-plain64` or the kernel crypto API form
/// `capi:xts(aes)-plain64` give `aes` and `xts-plain64`.
fn split_cipher(spec: &str) -> (String, String) {
    if let Some(capi) = spec.strip_prefix("capi:")
        && let Some((mode, rest)) = capi.split_once('(')
        && let Some((algo, iv)) = rest.split_once(')')
    {
        let iv = iv.strip_prefix('-').unwrap_or(iv);
        return (algo.to_string(), format!("{}-{}", mode, iv));
    }

    match spec.split_once('-') {
        Some((algo, mode)) => (algo.to_string(), mode.to_string()),
        None => (spec.to_string(), String::new()),
    }
}

/// Describe a cipher with its key size, e.g. `aes-xts-plain64 512-bit`.
fn describe_cipher(cipher: &Cipher) -> String {
    match cipher.key_bytes {
        Some(bytes) => format!("{} {}-bit", cipher.spec, bytes * 8),
        None => cipher.spec.clone(),
    }
}

/// Check if a cipher is strong: AES, Serpent or Twofish in XTS mode with a
/// 512-bit key (256-bit cipher key).
fn is_strong_cipher(cipher: &Cipher) -> bool {
    let (algo, mode) = split_cipher(&cipher.spec);
    STRONG_CIPHERS.contains(&algo.as_str())
        && mode == "xts-plain64"
        && cipher.key_bytes.is_some_and(|bytes| bytes >= MIN_KEY_BYTES)
}

/// Ensure the data segments and the keyslots use a strong cipher.
pub fn check_strong_cipher(ctx: &Ctx) -> check::CheckReturn {
    check_luks_headers(ctx, |name, header, findings| {
        let mut push = |cipher: &Cipher, what: String| {
            let description = format!("{} {} {}", name, what, describe_cipher(cipher));
            if is_strong_cipher(cipher) {
                findings.details.push(description);
            } else {
                findings.failures.push(description);
            }
        };

        for segment in &header.segments {
            push(segment, "data".to_string());
        }

        // LUKS1 keyslots use the cipher of the data.
        if header.version == 1 {
            return;
        }

        // Group the keyslots sharing a cipher, they usually all do.
        let mut groups: Vec<(&Cipher, Vec<&str>)> = Vec::new();
        for keyslot in &header.keyslots {
            match groups.iter_mut().find(|(cipher, _)| {
                cipher.spec == keyslot.cipher.spec && cipher.key_bytes == keyslot.cipher.key_bytes
            }) {
                Some((_, ids)) => ids.push(&keyslot.id),
                None => groups.push((&keyslot.cipher, vec![&keyslot.id])),
            }
        }
        for (cipher, ids) in groups {
            let what = if ids.len() == 1 {
                format!("keyslot {}", ids[0])
            } else {
                format!("keyslots {}", ids.join("/"))
            };
            push(cipher, what);
        }
    })
}

/// Ensure no dm-crypt device passes discards (TRIM) down to the disk.
pub fn check_no_discard(ctx: &Ctx) -> check::CheckReturn {
    CRYPT_DEVICES.with(ctx, |devices| {
        let failures: Vec<String> = devices
            .iter()
            .filter(|device| device.discard_max_bytes.is_some_and(|max| max > 0))
            .map(|device| format!("{} allows discards", device.name))
            .collect();
        failures_or_warnings(failures, Vec::new())
    })
}

/// Key file of a `/etc/crypttab` line, `None` when the volume is unlocked
/// with a passphrase, a random key or a key on another device.
fn crypttab_key_file(line: &str) -> Option<String> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }

    let key = line.split_whitespace().nth(2)?;
    if key == "none" || key == "-" || key.starts_with("/dev/") || key.contains(':') {
        return None;
    }
    key.starts_with('/').then(|| key.to_string())
}

/// Ensure the key files of `/etc/crypttab` are not accessible by the group or
/// other users.
pub fn check_crypttab_key_files(ctx: &Ctx) -> check::CheckReturn {
    let content = match ctx.read_to_string(CRYPTTAB_PATH) {
        Ok(content) => content,
        Err(err) => {
            return (
                check::CheckState::Warning,
                Some(format!("failed to read `{}`: {}", CRYPTTAB_PATH, err)),
            );
        }
    };

    let mut findings = Findings::default();

    let keys: Vec<String> = content.lines().filter_map(crypttab_key_file).collect();
    if keys.is_empty() {
        findings
            .details
            .push(format!("no key file in `{}`", CRYPTTAB_PATH));
    }

    for key in keys {
        match ctx.metadata(&key) {
            Ok(meta) => {
                let description = format!("`{}` has mode {:o}", key, meta.mode() & 0o7777);
                if meta.mode() & 0o077 != 0 {
                    findings.failures.push(description);
                } else {
                    findings.details.push(description);
                }
            }
            Err(err) => findings.warnings.push(format!("`{}`: {}", key, err)),
        }
    }

    findings.result()
}

/// Ensure the `systemd-fido2` tokens of the LUKS devices require the user
/// presence (a touch of the key) to unlock.
pub fn check_fido2_user_presence(ctx: &Ctx) -> check::CheckReturn {
    check_luks_headers(ctx, |name, header, findings| {
        for token in &header.fido2_tokens {
            let description = format!("{} FIDO2 token {}", name, token.id);
            if token.up_required == Some(false) {
                findings
                    .failures
                    .push(format!("{} without user presence", description));
            } else {
                findings.details.push(description);
            }
        }
    })
}

/// Whether a systemd boolean is false.
fn is_false(value: &str) -> bool {
    matches!(
        value.to_lowercase().as_str(),
        "0" | "no" | "false" | "off" | "n" | "f"
    )
}

/// Name of a `/etc/crypttab` volume whose options disable the FIDO2 user
/// presence with `fido2-up=no`.
fn crypttab_fido2_no_up(line: &str) -> Option<String> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let mut fields = line.split_whitespace();
    let name = fields.next()?;
    let options = fields.nth(2)?;
    options
        .split(',')
        .filter_map(|opt| opt.split_once('='))
        .any(|(key, value)| key == "fido2-up" && is_false(value))
        .then(|| name.to_string())
}

/// Ensure no `/etc/crypttab` volume disables the FIDO2 user presence.
pub fn check_crypttab_fido2_up(ctx: &Ctx) -> check::CheckReturn {
    let content = match ctx.read_to_string(CRYPTTAB_PATH) {
        Ok(content) => content,
        Err(err) => {
            return (
                check::CheckState::Warning,
                Some(format!("failed to read `{}`: {}", CRYPTTAB_PATH, err)),
            );
        }
    };
    let volumes: Vec<String> = content.lines().filter_map(crypttab_fido2_no_up).collect();
    if volumes.is_empty() {
        (check::CheckState::Pass, None)
    } else {
        (
            check::CheckState::Fail,
            Some(format!("`fido2-up=no` on `{}`", volumes.join("`, `"))),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn luks2_binary_header(hdr_size: u64) -> Vec<u8> {
        let mut data = vec![0u8; LUKS2_BINARY_HEADER_SIZE];
        data[..6].copy_from_slice(LUKS_MAGIC);
        data[6..8].copy_from_slice(&2u16.to_be_bytes());
        data[8..16].copy_from_slice(&hdr_size.to_be_bytes());
        data
    }

    #[test]
    fn test_dm_crypt_kind() {
        assert_eq!(
            dm_crypt_kind("CRYPT-LUKS2-3f1e2d4c5b6a47889900aabbccddeeff-root\n"),
            Some("LUKS2".to_string())
        );
        assert_eq!(dm_crypt_kind("CRYPT-PLAIN-swap"), Some("PLAIN".to_string()));
        assert_eq!(dm_crypt_kind("LVM-abcdef"), None);
    }

    #[test]
    fn test_parse_luks2() {
        let json = r#"{
            "keyslots": {
                "0": {"type": "luks2", "key_size": 64,
                      "area": {"encryption": "aes-xts-plain64", "key_size": 64},
                      "kdf": {"type": "argon2id", "time": 4, "memory": 1048576, "cpus": 4}},
                "1": {"type": "luks2", "key_size": 64,
                      "area": {"encryption": "aes-xts-plain64", "key_size": 64},
                      "kdf": {"type": "pbkdf2", "hash": "sha512", "iterations": 1000}},
                "2": {"type": "reencrypt", "key_size": 1,
                      "area": {"type": "none"}, "kdf": {"type": "none"}}
            },
            "tokens": {"0": {"type": "systemd-tpm2", "keyslots": ["1"]},
                       "1": {"type": "systemd-fido2", "keyslots": [], "fido2-up-required": false},
                       "2": {"type": "systemd-fido2", "keyslots": []}},
            "segments": {"0": {"type": "crypt", "encryption": "aes-xts-plain64"}},
            "digests": {},
            "config": {}
        }"#;
        let hdr_size = 16384u64;
        let start = luks2_binary_header(hdr_size);
        let header = parse_luks_header(&start, |len| {
            assert_eq!(len, hdr_size - LUKS2_BINARY_HEADER_SIZE as u64);
            let mut area = json.as_bytes().to_vec();
            area.resize(len as usize, 0);
            Ok(area)
        })
        .unwrap();

        assert_eq!(header.version, 2);
        assert_eq!(header.keyslots.len(), 2);
        assert_eq!(header.keyslots[0].kdf, "argon2id");
        assert_eq!(header.keyslots[0].memory_kib, Some(1048576));
        assert!(!header.keyslots[0].token);
        assert_eq!(header.keyslots[1].kdf, "pbkdf2");
        assert!(header.keyslots[1].token);
        assert_eq!(header.fido2_tokens.len(), 2);
        assert_eq!(header.fido2_tokens[0].up_required, Some(false));
        assert_eq!(header.fido2_tokens[1].up_required, None);
        assert_eq!(header.segments.len(), 1);
        assert_eq!(header.segments[0].key_bytes, Some(64));
        assert!(is_strong_cipher(&header.segments[0]));
    }

    #[test]
    fn test_parse_luks1() {
        let mut data = vec![0u8; LUKS1_HEADER_SIZE];
        data[..6].copy_from_slice(LUKS_MAGIC);
        data[6..8].copy_from_slice(&1u16.to_be_bytes());
        data[8..11].copy_from_slice(b"aes");
        data[40..56].copy_from_slice(b"cbc-essiv:sha256");
        data[108..112].copy_from_slice(&32u32.to_be_bytes());
        data[208..212].copy_from_slice(&LUKS1_KEY_ENABLED.to_be_bytes());
        data[208 + 48..212 + 48].copy_from_slice(&0x0000DEADu32.to_be_bytes());

        let header = parse_luks_header(&data, |_| unreachable!()).unwrap();
        assert_eq!(header.version, 1);
        assert_eq!(header.keyslots.len(), 1);
        assert_eq!(header.keyslots[0].kdf, "pbkdf2");
        assert_eq!(header.segments[0].spec, "aes-cbc-essiv:sha256");
        assert!(!is_strong_cipher(&header.segments[0]));
        assert_eq!(
            describe_cipher(&header.segments[0]),
            "aes-cbc-essiv:sha256 256-bit"
        );
    }

    #[test]
    fn test_parse_luks_header_errors() {
        assert!(parse_luks_header(&[0u8; 4096], |_| unreachable!()).is_err());
        let start = luks2_binary_header(LUKS2_MAX_HEADER_SIZE + 1);
        assert!(parse_luks_header(&start, |_| unreachable!()).is_err());
    }

    #[test]
    fn test_split_cipher() {
        assert_eq!(
            split_cipher("aes-xts-plain64"),
            ("aes".to_string(), "xts-plain64".to_string())
        );
        assert_eq!(
            split_cipher("capi:xts(aes)-plain64"),
            ("aes".to_string(), "xts-plain64".to_string())
        );
        assert_eq!(
            split_cipher("cipher_null-ecb"),
            ("cipher_null".to_string(), "ecb".to_string())
        );
    }

    #[test]
    fn test_is_strong_cipher() {
        let cipher = |spec: &str, key_bytes| Cipher {
            spec: spec.to_string(),
            key_bytes: Some(key_bytes),
        };
        assert!(is_strong_cipher(&cipher("serpent-xts-plain64", 64)));
        assert!(!is_strong_cipher(&cipher("aes-xts-plain64", 32)));
        assert!(!is_strong_cipher(&cipher("aes-xts-plain", 64)));
        assert!(!is_strong_cipher(&cipher("cipher_null-ecb", 0)));
    }

    #[test]
    fn test_parse_swaps() {
        let swaps = parse_swaps(
            "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority
/dev/dm-2                               partition\t4194300\t\t0\t\t-2
/swap\\040file                           file\t\t1048572\t\t0\t\t-3
",
        );
        assert_eq!(swaps.len(), 2);
        assert_eq!(swaps[0].path, "/dev/dm-2");
        assert!(!swaps[0].is_file);
        assert_eq!(swaps[1].path, "/swap file");
        assert!(swaps[1].is_file);
    }

    #[test]
    fn test_crypttab_fido2_no_up() {
        assert_eq!(
            crypttab_fido2_no_up("root UUID=abc - fido2-device=auto,fido2-up=no"),
            Some("root".to_string())
        );
        assert_eq!(
            crypttab_fido2_no_up("root UUID=abc - fido2-device=auto,fido2-up=yes"),
            None
        );
        assert_eq!(
            crypttab_fido2_no_up("root UUID=abc - fido2-device=auto"),
            None
        );
        assert_eq!(crypttab_fido2_no_up("# root UUID=abc - fido2-up=0"), None);
    }

    #[test]
    fn test_crypttab_key_file() {
        assert_eq!(crypttab_key_file("# comment"), None);
        assert_eq!(crypttab_key_file("root UUID=abc none luks"), None);
        assert_eq!(crypttab_key_file("home UUID=abc"), None);
        assert_eq!(crypttab_key_file("swap /dev/sda3 /dev/urandom swap"), None);
        assert_eq!(
            crypttab_key_file("data UUID=abc /etc/keys/data.key luks"),
            Some("/etc/keys/data.key".to_string())
        );
        assert_eq!(
            crypttab_key_file("data UUID=abc /data.key:UUID=def luks"),
            None
        );
    }
}
