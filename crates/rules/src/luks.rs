//! LUKS disk encryption.
//!
//! Checks that the root filesystem, the other disk filesystems and the swap
//! are encrypted, and that the open LUKS devices use LUKS2, Argon2id and a
//! strong cipher.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::{luks, mount};

const CRYPTSETUP_FAQ: &str =
    "https://gitlab.com/cryptsetup/cryptsetup/-/wikis/FrequentlyAskedQuestions";

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "LUK_001",
        "`/` partition is encrypted with LUKS",
        Severity::Critical,
        vec!["luks", "fs", "encryption", "server", "workstation"],
        |ctx| luks::check_luks_mount(ctx, "/"),
        vec![mount::init_mounts],
    )
    .with_description("LUKS full disk encryption protects data at rest against physical access, theft, or improper disposal of storage media. Without it, an attacker with physical access to the disk can read sensitive data directly, bypassing all filesystem permissions and access controls. This is acceptable to leave unencrypted under specific context, for example a VM running on an hypervisor with an encrypted host disk is not an issue, an host with no sensitive data, or a diskless setup.")
    .with_fix("Re-encrypting an existing partition usually requires a backup and a reinstall, follow your distribution documentation to setup LUKS.")
    .with_link(CRYPTSETUP_FAQ)
    .register(r);

    check::Check::new(
        "LUK_002",
        "Swap is encrypted",
        Severity::High,
        vec!["luks", "fs", "encryption", "server", "workstation"],
        luks::check_swap_encrypted,
        vec![mount::init_mounts],
    )
    .with_description("Memory pages written to swap can hold passwords, keys and other secrets, and they stay on the disk after shutdown. A swap partition must be on a dm-crypt device (LUKS, or plain dm-crypt with a random key at each boot), a swap file on an encrypted filesystem. Swap on zram stays in memory and passes. A host without swap passes.")
    .with_fix("Put the swap on a LUKS volume (e.g. a logical volume of an encrypted LVM), or set it up with a random key in `/etc/crypttab`: `swap /dev/disk/by-partuuid/<id> /dev/urandom swap,cipher=aes-xts-plain64,size=512`, and use `/dev/mapper/swap` in `/etc/fstab`.")
    .with_link("https://wiki.archlinux.org/title/Dm-crypt/Swap_encryption")
    .register(r);

    check::Check::new(
        "LUK_003",
        "Every disk filesystem is encrypted with LUKS",
        Severity::High,
        vec!["luks", "fs", "encryption", "server", "workstation"],
        luks::check_luks_all_mounts,
        vec![mount::init_mounts],
    )
    .with_description("Encrypting `/` alone leaves the data of the other disk filesystems (`/home`, `/var`, a data disk) readable with physical access. Every filesystem mounted from a block device must be on LUKS, except `/boot`, `/boot/efi` and `/efi` read by the bootloader. Image filesystems (`squashfs`, `iso9660`, `udf`, `erofs`) and loop, zram, ram and optical devices are ignored.")
    .with_fix("Move the data to a LUKS volume: create it with `cryptsetup luksFormat`, add it to `/etc/crypttab`, copy the data and update `/etc/fstab`.")
    .with_link(CRYPTSETUP_FAQ)
    .register(r);

    check::Check::new(
        "LUK_004",
        "LUKS devices use the LUKS2 format",
        Severity::Medium,
        vec!["luks", "encryption", "server", "workstation"],
        luks::check_luks2,
        vec![luks::init_crypt_devices],
    )
    .skip_when(luks::skip_no_luks)
    .with_description("LUKS1 only supports PBKDF2 to derive the keyslot keys, which is cheap to brute force on GPUs. LUKS2 supports the memory-hard Argon2id, a checksummed and redundant header, and tokens (TPM2, FIDO2).")
    .with_fix("Back up the header with `cryptsetup luksHeaderBackup`, then convert the device offline with `cryptsetup convert --type luks2 <device>`. A GRUB reading an encrypted `/boot` may not support LUKS2 with Argon2id.")
    .with_link("https://gitlab.com/cryptsetup/LUKS2-docs")
    .register(r);

    check::Check::new(
        "LUK_005",
        "LUKS keyslots use Argon2id",
        Severity::Medium,
        vec!["luks", "encryption", "server", "workstation"],
        luks::check_argon2id,
        vec![luks::init_crypt_devices],
    )
    .skip_when(luks::skip_no_luks)
    .with_description("The keyslot KDF is what slows down a brute force of the passphrase on a stolen disk. PBKDF2 needs almost no memory and runs fast on GPUs and ASICs, Argon2i is weaker than Argon2id against side channel and tradeoff attacks. Keyslots unlocked by a token (TPM2, FIDO2, PKCS#11) use a random high-entropy secret and are ignored. Reading the LUKS header needs root.")
    .with_fix("Convert each keyslot with `cryptsetup luksConvertKey --pbkdf argon2id <device>`, after converting LUKS1 devices to LUKS2.")
    .with_link(CRYPTSETUP_FAQ)
    .register(r);

    check::Check::new(
        "LUK_006",
        "LUKS Argon2 memory cost is at least 1 GiB",
        Severity::Low,
        vec!["luks", "encryption", "server", "workstation"],
        luks::check_argon2_memory,
        vec![luks::init_crypt_devices],
    )
    .skip_when(luks::skip_no_luks)
    .with_description("The memory cost of Argon2 sets the memory needed by each guess of a brute force. cryptsetup uses up to 1 GiB, lowered by its benchmark on slow or small hosts, the keyslot then keeps the low value after a hardware upgrade. Keyslots unlocked by a token are ignored. Reading the LUKS header needs root.")
    .with_fix("Convert each keyslot with `cryptsetup luksConvertKey --pbkdf argon2id --pbkdf-memory 1048576 <device>`.")
    .with_link(CRYPTSETUP_FAQ)
    .register(r);

    check::Check::new(
        "LUK_007",
        "LUKS devices use a strong cipher",
        Severity::High,
        vec!["luks", "encryption", "server", "workstation"],
        luks::check_strong_cipher,
        vec![luks::init_crypt_devices],
    )
    .skip_when(luks::skip_no_luks)
    .with_description("The data and the keyslots must be encrypted with AES, Serpent or Twofish in `xts-plain64` mode with a 512-bit key (two 256-bit keys). CBC with ESSIV leaks information on the plaintext and is malleable, `xts-plain` wraps its IV after 2 TiB, a 256-bit XTS key is only AES-128, and `cipher_null` does not encrypt. Reading the LUKS header needs root.")
    .with_fix("Re-encrypt the device online with `cryptsetup reencrypt --cipher aes-xts-plain64 --key-size 512 <device>` (back up first), keyslots are converted with `cryptsetup luksConvertKey`.")
    .with_link(CRYPTSETUP_FAQ)
    .register(r);

    check::Check::new(
        "LUK_008",
        "dm-crypt devices do not allow discards",
        Severity::Low,
        vec!["luks", "encryption", "workstation"],
        luks::check_no_discard,
        vec![luks::init_crypt_devices],
    )
    .skip_when(luks::skip_no_crypt)
    .with_description("Passing discards (TRIM) through dm-crypt reveals which blocks are unused, and so the filesystem type and its usage patterns, to someone with access to the disk. It is a tradeoff with SSD performance and wear, often accepted on workstations. A device whose disk does not support discards passes.")
    .with_fix("Remove the `discard` option from `/etc/crypttab`, the `rd.luks.options=discard` kernel parameter, and the `allow-discards` flag with `cryptsetup refresh --persistent <name>` (without `--allow-discards`).")
    .with_link("https://wiki.archlinux.org/title/Dm-crypt/Specialties#Discard/TRIM_support_for_solid_state_drives_(SSD)")
    .register(r);

    check::Check::new(
        "LUK_009",
        "`/etc/crypttab` key files are only accessible by their owner",
        Severity::High,
        vec!["luks", "encryption", "fs", "server", "workstation"],
        luks::check_crypttab_key_files,
        vec![],
    )
    .skip_when(luks::skip_no_crypttab)
    .with_description("A key file listed in `/etc/crypttab` unlocks its volume without a passphrase, any user who can read it can decrypt the disk. Key files must not be readable nor writable by the group or other users.")
    .with_fix("Run `chown root:root <key file>` and `chmod 0400 <key file>` on each key file of `/etc/crypttab`.")
    .register(r);

    check::Check::new(
        "LUK_010",
        "LUKS FIDO2 tokens require the user presence (touch)",
        Severity::Medium,
        vec!["luks", "encryption", "fido2", "workstation"],
        luks::check_fido2_user_presence,
        vec![luks::init_crypt_devices],
    )
    .skip_when(luks::skip_no_luks)
    .with_description("A `systemd-fido2` token unlocks a LUKS2 volume with a FIDO2 security key, e.g. a YubiKey. Enrolled with `--fido2-with-user-presence=no`, the volume is unlocked as soon as the key is plugged in, without a touch, so a thief who takes the laptop with its key plugged in unlocks the disk. Tokens without the `fido2-up-required` field, enrolled before it existed, require the touch. Devices without FIDO2 token pass. Reading the LUKS header needs root.")
    .with_fix("Enroll the key again with the touch required, then remove the old token: `systemd-cryptenroll --fido2-device=auto --fido2-with-user-presence=yes <device>` and `cryptsetup token remove --token-id <id> <device>` (and `cryptsetup luksKillSlot` on its keyslot).")
    .with_link("https://www.freedesktop.org/software/systemd/man/latest/systemd-cryptenroll.html")
    .register(r);

    check::Check::new(
        "LUK_011",
        "`/etc/crypttab` does not disable the FIDO2 user presence",
        Severity::Medium,
        vec!["luks", "encryption", "fido2", "workstation"],
        luks::check_crypttab_fido2_up,
        vec![],
    )
    .skip_when(luks::skip_no_crypttab)
    .with_description("The `fido2-up=no` option of `/etc/crypttab` unlocks a volume with a FIDO2 security key, e.g. a YubiKey, without a touch, when its parameters are given manually instead of read from a LUKS2 token. The volume is then unlocked as soon as the key is plugged in.")
    .with_fix("Remove `fido2-up=no` from the options of the reported volumes in `/etc/crypttab`, then rebuild the initramfs when the volume is unlocked at boot.")
    .with_link("https://www.freedesktop.org/software/systemd/man/latest/crypttab.html")
    .register(r);
}
