[private]
default:
    @just --choose

ci: test lint check_lint audit

test:
    cargo test --workspace

fmt:
    cargo fmt
    rumdl fmt .

lint:
    cargo clippy --workspace

audit:
    cargo audit

# lint the checks: unique IDs, description and fix present
check_lint:
    cargo xtask check-lint

# same as check_lint, and also test that every link answers
check_links:
    cargo xtask check-lint --links

# regenerate the bulk `--root` fixtures (modprobe, kconfig, sysctl) from the rules
gen_root_fixtures:
    python3 crates/modules/tests/fixtures/generate_root.py

# generate the rules documentation
docs:
    cargo xtask gen-docs docs/rules

# static musl binary uploaded by the VM and container tests
e2e_build: e2e_build_musl

e2e_install_deps:
    sudo apt-get install -y qemu-system-x86 qemu-utils cloud-image-utils genisoimage sshpass

e2e_hardened: e2e_build
    python3 e2e/qemu_test.py hardened --log-level info

e2e_insecure: e2e_build
    python3 e2e/qemu_test.py insecure --log-level info

e2e_all: e2e_build
    python3 e2e/qemu_test.py all --log-level info

e2e_update: e2e_build
    python3 e2e/qemu_test.py all --update-baselines --log-level info

e2e_build_musl:
    #!/usr/bin/env bash
    set -eu
    case "$(uname -m)" in
        x86_64) target="x86_64-unknown-linux-musl" ;;
        aarch64) target="aarch64-unknown-linux-musl" ;;
        *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
    esac
    if command -v rustup >/dev/null 2>&1; then
        rustup target add "${target}"
    fi
    cargo build --release --package raudit-cli --target "${target}"

e2e_container_hardened: e2e_build_musl
    python3 e2e/container_test.py openssh hardened --log-level info

e2e_container_weak: e2e_build_musl
    python3 e2e/container_test.py openssh weak --log-level info

e2e_container_alpine: e2e_build_musl
    python3 e2e/container_test.py all all --distro alpine --log-level info

e2e_container_ubuntu: e2e_build_musl
    python3 e2e/container_test.py all all --distro ubuntu --log-level info

e2e_container_debian: e2e_build_musl
    python3 e2e/container_test.py all all --distro debian --log-level info

e2e_container_almalinux: e2e_build_musl
    python3 e2e/container_test.py all all --distro almalinux --log-level info

e2e_container_all: e2e_build_musl
    python3 e2e/container_test.py all all --log-level info

e2e_container_update: e2e_build_musl
    python3 e2e/container_test.py all all --update-baselines --log-level info
