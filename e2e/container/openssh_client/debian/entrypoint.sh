#!/bin/sh
# OpenSSH client profiles, shared by the alpine and ubuntu contexts.
#
# - hardened: /etc/ssh/ssh_config passes SSC_001..SSC_005, in their default
#   and `pqc` variants when the client supports the algorithms (the key
#   exchange is pinned to post-quantum hybrids when `ssh -Q kex` offers them).
# - weak: legacy algorithms and no HashKnownHosts, every SSC_00x fails.
# - user: weak system configuration, `alice` fixes it in ~/.ssh/config (an
#   `Include`d file for the algorithms), `bob` has no ~/.ssh/config and
#   inherits the weak system one; run with `--user alice,bob`.
set -eu

profile="${1:-hardened}"

weak_config() {
    cat <<'CONF_EOF'
Host *
    HashKnownHosts no
    HostKeyAlgorithms +ssh-rsa,ssh-rsa-cert-v01@openssh.com
    KexAlgorithms +diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1
    MACs +hmac-sha1,hmac-sha1-etm@openssh.com
    Ciphers +aes128-cbc,aes256-cbc
CONF_EOF
}

hardened_config() {
    if ssh -Q kex | grep -qx mlkem768x25519-sha256; then
        kex="mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com"
    else
        kex="sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org"
    fi
    if ssh -Q HostKeyAlgorithms | grep -qx ssh-mldsa44-ed25519; then
        hostkey="ssh-mldsa44-ed25519-cert-v01@openssh.com,ssh-mldsa44-ed25519"
    else
        hostkey="ssh-ed25519-cert-v01@openssh.com,ssh-ed25519,rsa-sha2-512,rsa-sha2-256"
    fi
    cat <<CONF_EOF
Host *
    HashKnownHosts yes
    HostKeyAlgorithms ${hostkey}
    KexAlgorithms ${kex}
    MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
    Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com
CONF_EOF
}

add_user() {
    if command -v useradd >/dev/null 2>&1; then
        useradd -m -s /bin/sh "$1"
    else
        adduser -D -s /bin/sh "$1"
    fi
}

# the stock ssh_config.d drop-ins are removed, the profile is the whole config
rm -rf /etc/ssh/ssh_config.d

case "${profile}" in
hardened)
    hardened_config >/etc/ssh/ssh_config
    ;;
weak)
    weak_config >/etc/ssh/ssh_config
    ;;
user)
    weak_config >/etc/ssh/ssh_config
    add_user alice
    add_user bob
    mkdir -p /home/alice/.ssh/config.d
    printf 'HashKnownHosts yes\nInclude ~/.ssh/config.d/*.conf\n' >/home/alice/.ssh/config
    hardened_config | grep -v HashKnownHosts >/home/alice/.ssh/config.d/crypto.conf
    chown -R alice:alice /home/alice/.ssh
    chmod 700 /home/alice/.ssh
    chmod 600 /home/alice/.ssh/config /home/alice/.ssh/config.d/crypto.conf
    ;;
*)
    echo "unknown profile: ${profile}" >&2
    exit 1
    ;;
esac
chmod 644 /etc/ssh/ssh_config

# fail early on a configuration the client rejects
ssh -G localhost >/dev/null
if [ "${profile}" = "user" ]; then
    su alice -c 'ssh -G localhost' >/dev/null
fi

touch /run/app-ready
exec sleep infinity
