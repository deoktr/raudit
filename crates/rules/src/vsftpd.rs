//! vsftpd server.
//!
//! Checks the vsftpd FTP server: FTPS settings, login restrictions, banner,
//! logging and configuration file.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::vsftpd;

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "VSF_001",
        "vsftpd TLS is enabled",
        Severity::High,
        vec!["vsftpd", "ftp", "server", "tls"],
        vsftpd::check_ssl_enable,
        vec![vsftpd::init_vsftpd_config],
    )
    .skip_when(vsftpd::skip_no_vsftpd)
    .with_description("FTP sends the credentials and the files in plaintext. vsftpd only offers FTPS (explicit TLS with `AUTH TLS`) when `ssl_enable=YES` is set, the default is NO.")
    .with_fix("Set `ssl_enable=YES` with `rsa_cert_file` and `rsa_private_key_file`.")
    .with_link("https://security.appspot.com/vsftpd/vsftpd_conf.html")
    .register(r);

    check::Check::new(
        "VSF_002",
        "vsftpd requires TLS for local users",
        Severity::High,
        vec!["vsftpd", "ftp", "server", "tls"],
        vsftpd::check_ssl_forced,
        vec![vsftpd::init_vsftpd_config],
    )
    .skip_when(vsftpd::skip_no_vsftpd)
    .with_description("With TLS enabled, `force_local_logins_ssl` and `force_local_data_ssl` (YES by default) refuse local users logging in or transferring data without TLS. Set to NO, clients can send the password and the files in plaintext.")
    .with_fix("Remove `force_local_logins_ssl=NO` and `force_local_data_ssl=NO`, or set them to YES.")
    .register(r);

    check::Check::new(
        "VSF_003",
        "vsftpd TLS protocols older than TLS 1.2 are disabled",
        Severity::High,
        vec!["vsftpd", "ftp", "server", "tls"],
        vsftpd::check_ssl_protocols,
        vec![vsftpd::init_vsftpd_config],
    )
    .skip_when(vsftpd::skip_no_vsftpd)
    .with_description("TLS 1.0 and TLS 1.1 are deprecated (RFC 8996), SSLv2 and SSLv3 are broken. vsftpd 3.0.5 disables them by default, `ssl_sslv2`, `ssl_sslv3`, `ssl_tlsv1` and, on RHEL builds, `ssl_tlsv1_1` must not be set to YES.")
    .with_fix("Set `ssl_sslv2=NO`, `ssl_sslv3=NO` and `ssl_tlsv1=NO` (and `ssl_tlsv1_1=NO` on RHEL, other builds reject this option).")
    .with_link("https://datatracker.ietf.org/doc/html/rfc8996")
    .register(r);

    check::Check::new(
        "VSF_004",
        "vsftpd TLS cipher list has no weak cipher",
        Severity::Medium,
        vec!["vsftpd", "ftp", "server", "tls"],
        vsftpd::check_ssl_ciphers,
        vec![vsftpd::init_vsftpd_config],
    )
    .skip_when(vsftpd::skip_no_vsftpd)
    .with_description("The `ssl_ciphers` default is `DES-CBC3-SHA`, a single 3DES cipher vulnerable to Sweet32, that modern TLS libraries refuse. Explicitly enabled weak ciphers (RC4, DES, 3DES, NULL, EXPORT, anonymous) can be broken or remove authentication.")
    .with_fix("Set `ssl_ciphers=HIGH:!aNULL:!MD5:!RC4:!3DES`.")
    .register(r);

    check::Check::new(
        "VSF_005",
        "vsftpd anonymous login is disabled",
        Severity::Medium,
        vec!["vsftpd", "ftp", "server"],
        vsftpd::check_no_anonymous,
        vec![vsftpd::init_vsftpd_config],
    )
    .skip_when(vsftpd::skip_no_vsftpd)
    .with_description("`anonymous_enable=YES` lets anyone log in as `anonymous` or `ftp` without a password, to read and possibly write files.")
    .with_fix("Set `anonymous_enable=NO` (the default), unless a public download server is intended.")
    .register(r);

    check::Check::new(
        "VSF_006",
        "vsftpd anonymous users cannot write",
        Severity::High,
        vec!["vsftpd", "ftp", "server"],
        vsftpd::check_no_anonymous_write,
        vec![vsftpd::init_vsftpd_config],
    )
    .skip_when(vsftpd::skip_no_vsftpd)
    .with_description("With anonymous login and `write_enable=YES`, `anon_upload_enable`, `anon_mkdir_write_enable` or `anon_other_write_enable` let anyone upload, create or delete files, a common way to host illegal content or fill the disk.")
    .with_fix("Set `anon_upload_enable=NO`, `anon_mkdir_write_enable=NO` and `anon_other_write_enable=NO`.")
    .register(r);

    check::Check::new(
        "VSF_007",
        "vsftpd root login is denied",
        Severity::High,
        vec!["vsftpd", "ftp", "server"],
        vsftpd::check_root_login,
        vec![vsftpd::init_vsftpd_config],
    )
    .skip_when(vsftpd::skip_no_vsftpd)
    .with_description("With `local_enable=YES`, `root` can log in over FTP unless it is denied, exposing its password to guessing and, without TLS, to the network. vsftpd denies it with `userlist_enable=YES` and `root` in `userlist_file` (`userlist_deny=YES`), or through a `pam_listfile` line of its PAM service (`/etc/ftpusers` on Debian, `/etc/vsftpd/ftpusers` on RHEL).")
    .with_fix("Add `root` to the `pam_listfile` deny file of `/etc/pam.d/vsftpd`, or set `userlist_enable=YES` with `root` in `/etc/vsftpd.user_list`.")
    .register(r);

    check::Check::new(
        "VSF_008",
        "vsftpd local users are jailed in their home directory",
        Severity::Medium,
        vec!["vsftpd", "ftp", "server"],
        vsftpd::check_chroot_local_user,
        vec![vsftpd::init_vsftpd_config],
    )
    .skip_when(vsftpd::skip_no_vsftpd)
    .with_description("Without `chroot_local_user=YES`, logged in local users can browse the whole filesystem readable by them (`/etc`, other users' homes).")
    .with_fix("Set `chroot_local_user=YES` (with `allow_writeable_chroot=YES` or a non-writable home).")
    .register(r);

    check::Check::new(
        "VSF_009",
        "vsftpd banner does not show the version",
        Severity::Low,
        vec!["vsftpd", "ftp", "server"],
        vsftpd::check_banner,
        vec![vsftpd::init_vsftpd_config],
    )
    .skip_when(vsftpd::skip_no_vsftpd)
    .with_description("The default banner announces `(vsFTPd x.y.z)`, letting an attacker match the version to known vulnerabilities without logging in.")
    .with_fix("Set `ftpd_banner=FTP server`, or `banner_file` to a custom message.")
    .register(r);

    check::Check::new(
        "VSF_010",
        "vsftpd transfers are logged",
        Severity::Low,
        vec!["vsftpd", "ftp", "server", "log"],
        vsftpd::check_xferlog,
        vec![vsftpd::init_vsftpd_config],
    )
    .skip_when(vsftpd::skip_no_vsftpd)
    .with_description("Without `xferlog_enable=YES` (NO by default, enabled by the sample configuration), uploads and downloads are not logged, leaving no trail of the files read or changed.")
    .with_fix("Set `xferlog_enable=YES`.")
    .register(r);

    check::Check::new(
        "VSF_011",
        "vsftpd connection origin checks are enabled",
        Severity::Medium,
        vec!["vsftpd", "ftp", "server"],
        vsftpd::check_no_promiscuous,
        vec![vsftpd::init_vsftpd_config],
    )
    .skip_when(vsftpd::skip_no_vsftpd)
    .with_description("`pasv_promiscuous=YES` disables the check that the passive data connection comes from the control connection address, letting another host hijack the transfer. `port_promiscuous=YES` allows `PORT` to any address, enabling FTP bounce attacks.")
    .with_fix("Set `pasv_promiscuous=NO` and `port_promiscuous=NO` (the defaults).")
    .register(r);

    check::Check::new(
        "VSF_012",
        "vsftpd uploaded files are not writable by others",
        Severity::Low,
        vec!["vsftpd", "ftp", "server"],
        vsftpd::check_local_umask,
        vec![vsftpd::init_vsftpd_config],
    )
    .skip_when(vsftpd::skip_no_vsftpd)
    .with_description("`local_umask` sets the permissions of the files created by local users, a umask without the `022` bits makes uploaded files writable by group or others. The default is `077`.")
    .with_fix("Set `local_umask=022` or stricter (`027`, `077`).")
    .register(r);

    check::Check::new(
        "VSF_013",
        "vsftpd configuration file permissions",
        Severity::Medium,
        vec!["vsftpd", "ftp", "server"],
        vsftpd::check_config_permissions,
        vec![vsftpd::init_vsftpd_config],
    )
    .skip_when(vsftpd::skip_no_vsftpd)
    .with_description("Anyone able to write the configuration of a server that starts as root can enable anonymous write access or disable TLS.")
    .with_fix("`chown root:root` the configuration file and `chmod go-w` it.")
    .register(r);

    check::Check::new(
        "VSF_014",
        "vsftpd TLS 1.3 is enabled",
        Severity::Medium,
        vec!["vsftpd", "ftp", "server", "tls", "pqc"],
        vsftpd::check_tls13_enabled,
        vec![vsftpd::init_vsftpd_config],
    )
    .skip_when(vsftpd::skip_no_vsftpd)
    .with_description("The hybrid post-quantum key exchange groups are only defined for TLS 1.3, a server restricted to older protocols can never negotiate them. RHEL builds add `ssl_tlsv1_3` (YES by default) which must not be set to NO, other builds always enable TLS 1.3 with OpenSSL 1.1.1 or later.")
    .with_fix("Remove `ssl_tlsv1_3=NO`, or set it to YES.")
    .register(r);

    check::Check::new(
        "VSF_015",
        "vsftpd TLS key exchange offers a post-quantum hybrid group",
        Severity::Medium,
        vec!["vsftpd", "ftp", "server", "tls", "pqc"],
        vsftpd::check_tls_library_pqc,
        vec![vsftpd::init_vsftpd_tls_library],
    )
    .skip_when(vsftpd::skip_no_vsftpd)
    .with_description("Post-quantum key exchange protects the recorded transfers against decryption by a future quantum computer (harvest now, decrypt later). vsftpd has no option to set the key exchange groups, it uses the defaults of the TLS library it is linked against, which only offer an ML-KEM hybrid group (`X25519MLKEM768`) with OpenSSL 3.5+.")
    .with_fix("Upgrade vsftpd and OpenSSL to a release shipping OpenSSL 3.5 or later.")
    .with_link("https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/")
    .register(r);
}
