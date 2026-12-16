# Developer guide

Technical documentation for contributors: how rAudit is organized, how a check
runs, and how to add, test and document new checks.

For usage, see the [README](../README.md). For the generated list of checks, see
[`docs/rules`](rules/).

## Workspace layout

rAudit is a Cargo workspace (edition 2024, toolchain pinned in
`rust-toolchain.toml`):

| Crate            | Path             | Role                                                                      |
| ---------------- | ---------------- | ------------------------------------------------------------------------- |
| `raudit`         | `crates/raudit`  | Public library API (`Audit`, `Report`, `Finding`). The only semver crate. |
| `raudit-cli`     | `crates/cli`     | The `raudit` binary: argument parsing, text output, colors.               |
| `raudit-core`    | `crates/core`    | Check engine, run context, state store, OCSF and HTML reporting.          |
| `raudit-modules` | `crates/modules` | Host data collection and parsing, one module per subsystem.               |
| `raudit-rules`   | `crates/rules`   | The checks themselves: IDs, titles, severities, tags, texts.              |
| `xtask`          | `xtask`          | Dev tasks (`cargo xtask gen-docs`, `check-lint`). Never shipped.          |

Rules:

- `cli` depends on `raudit` only. It must not reach into the internal crates.
- `raudit-core`, `raudit-modules` and `raudit-rules` have no stability promise;
  anything a library user needs must be re-exported or wrapped by `raudit`.
- Dependencies are kept minimal (`log`, `serde`, `serde_json`, `libc`,
  `flate2`). The release build must stay statically linkable for
  `*-unknown-linux-musl`. Think twice before adding a crate.
- Library code never prints to stdout/stderr: messages go through the `log`
  facade (`log_debug!`, `log_error!` in `raudit-core`). Only `cli` prints.

## Core concepts

### `Check` (`crates/core/src/check/types.rs`)

A check is a plain data structure holding:

- `id`: stable identifier `AAA_999` (3 uppercase letters, `_`, 3 digits). Never
  renumber or reuse an ID, users filter and baseline on them.
- `title`, `description`, `fix`, `links`: human texts, Markdown allowed.
- `severity`: `Informational` → `Critical`.
- `tags`: used by `--tags` selectors (subsystem, `server`, `workstation`,
  `paranoid`, frameworks...).
- `check: fn(&Ctx) -> CheckReturn`: the verification, returns
  `(CheckState, Option<String>)`.
- `dependencies: Vec<fn(&Ctx)>`: functions collecting host state before the
  check runs.
- `skip_if: Vec<fn(&Ctx) -> bool>`: the check does not apply (software not
  installed...) and is dropped from the output.
- `variant`: optional, see [Variants](#variants).

`CheckState`:

| State     | Meaning                                                                  |
| --------- | ------------------------------------------------------------------------ |
| `Pass`    | Requirement met.                                                         |
| `Fail`    | Requirement not met; `message` should carry the value found.             |
| `Warning` | The check could not be evaluated (permission denied, missing binary...). |
| `Unknown` | Not run yet.                                                             |

Use `Warning` for "cannot tell", never `Fail`. A failed read is not a finding.

### `Ctx` (`crates/core/src/context.rs`)

One context per audit run. It holds the alternate root (`--root`), the selected
users (`--user`), the keys wanted from large sources, and the state store. Runs
are independent: a `Ctx` is created by `Audit::run` and dropped at the end,
nothing is global.

**Every filesystem access must go through `Ctx`** (`ctx.read_to_string`,
`ctx.metadata`, `ctx.read_dir`, `ctx.open`...) or `path.rooted(ctx)`. This is
what makes `--root` work: `/etc/ssh/sshd_config` is transparently read from
`<root>/etc/ssh/sshd_config`. Paths returned by `ctx.read_dir` are already
expressed relative to the audited system.

Commands (`sshd -T`, `systemctl`, `/proc` live data...) only make sense on the
running host. Guard them with `ctx.live()?` (returns an error message usable as
a warning) or `ctx.is_live()`.

### `State<T>` (`crates/core/src/check/state.rs`)

Host data parsed once and read by many checks. A `State` is only a key declared
as a `static`; the value lives in the `Ctx` of the run:

```rust
static CHRONY_CONFIG: State<Config> = State::new("chrony configuration");

// dependency: collect once per run
pub fn init_chrony_config(ctx: &Ctx) {
    CHRONY_CONFIG.init(ctx, || read_config(ctx)); // Result<Config, impl Display>
}

// check: read it
pub fn check_sources(ctx: &Ctx) -> CheckReturn {
    CHRONY_CONFIG.with(ctx, |config| {
        result(config.has_source(), || "no source directive".to_string())
    })
}
```

`State::with` turns the three failure modes into warnings automatically:
collection failed (the error is reported), or the dependency was never declared
on the check (reported as an internal error, a bug to fix).

### `Registry` (`crates/core/src/check/registry.rs`)

Holds the checks of one run. `raudit_rules::registry()` registers every category
listed in `raudit_rules::CATEGORIES`. Then, in `AuditBuilder::build`:

1. `resolve_variants`: keep one check per ID.
2. Filters: tags, ID prefixes, exclusions, severity.

And in `Audit::run`:

3. `remove_skipped`: evaluate `skip_if` rules (unless `--no-skip`).
4. `run`: execute.

`Registry::want(key)` declares a key a check reads from a very large source
(kernel `CONFIG_*` options, sysctl): parsers consult `ctx.wanted()` to keep only
those keys. Empty means "keep everything".

### Execution model

`Registry::run` executes checks in parallel on scoped threads
(`check/parallel.rs`, no external runtime). Each dependency runs exactly once:
the first task needing it runs it, others wait on its `OnceLock`. A check starts
as soon as its own dependencies are ready, so a slow dependency only delays the
checks that use it. Results keep registration order.

Consequences for module code:

- Check, dependency and skip functions must be `fn` items (no captures) and
  thread safe. Store data in `State`, never in a mutable `static`.
- A dependency must be idempotent and cheap to call twice (`State::init` is
  already a no-op after the first call).

### Reporting

`Report` (core) is converted to `raudit::Report`, which renders OCSF Compliance
Finding JSON (`core/src/ocsf.rs`) or a self-contained HTML page
(`core/src/html.rs`). The text output lives in `cli` (`output.rs`, `text.rs`).

## Adding checks

### 1. Collect the data (module)

In `crates/modules/src/<subsystem>.rs` (register it in `modules/src/lib.rs`):

- Parse the configuration the way the software does: include files, drop-in
  directories and precedence order (first vs last occurrence wins), defaults
  when a directive is absent, case sensitivity.
- Expose an `init_*` dependency filling a `State`, `check_*` functions, and a
  `skip_*` function when the software may be absent.
- Reuse helpers from `modules/src/utils.rs`: `pass_or_fail`, `glob`,
  `expand_include`, `first_existing`, `file_failure` (owner/mode checks),
  `which`, `read_systemd_conf`, `service_enabled`...
- Put a meaningful `message` on failures: the offending value and the file it
  comes from.
- Unit test parsers in the module (`#[cfg(test)] mod tests`).

### 2. Declare the checks (rules)

In `crates/rules/src/<subsystem>.rs`, with a
`pub fn add_checks(r: &mut Registry)`, then add the module and its entry in
`CATEGORIES` (`rules/src/lib.rs`):

```rust
check::Check::new(
    "CHR_001",                               // unique, never reused
    "chrony has a time source",              // states the expected secure state
    Severity::Medium,
    vec!["chrony", "ntp", "time"],
    chrony::check_sources,
    vec![chrony::init_chrony_config],        // every State the check reads
)
.skip_when(chrony::skip_no_chrony)
.with_description("Why it matters ...")
.with_fix("How to fix it ...")
.with_link("https://...")
.register(r);
```

Conventions:

- The title states the desired secure state ("X is disabled"), not the problem.
- One ID prefix per subsystem; pick the next free number.
- `description` and `fix` are mandatory (enforced by `check-lint`). Exemptions
  go in `xtask/check-lint-exempt.txt` and must be justified.
- Tag with the subsystem name and with `server` / `workstation` when the check
  targets one profile only; `paranoid` for strict hardening that breaks common
  setups.
- `core::check::require_all([step1, step2, ...])` chains requirements and
  returns the first non-pass step.

### Variants

Several checks may share an ID with different `.variant("name")` when they are
alternative policies for the same requirement. The first registered one is the
default; users pick another with `--variant name`. Variants are resolved before
tag filtering. List them with `raudit::available_variants()`.

## Testing

```bash
just test          # cargo test --workspace
just lint          # cargo clippy --workspace
just check_lint    # cargo xtask check-lint: IDs, description, fix
just check_links   # same, plus every link must answer
just ci            # test + lint + check_lint + cargo audit
```

### Unit tests

Next to the code, in each crate. Parsers should be tested on real-world
configuration snippets, including comments, includes and odd spacing.

### `--root` fixture tests

`crates/cli/tests/root_cli.rs` runs the real binary with `--root` against
fixture trees in `crates/modules/tests/fixtures/root/<name>/`:

- The tree mimics a filesystem (`etc/`, `proc/sys/`, `usr/bin/`...).
- `expected` lists one `<CHECK_ID> <State>` per line; only those checks run and
  each must end in that state.
- `symlinks` (`<link> <target>` per line) and `modes` (`<path> <octal>` per
  line) recreate what git cannot store; the fixture is copied to
  `CARGO_TARGET_TMPDIR` first.
- Usual fixture sets: `<subsystem>-hardened` (all pass), `<subsystem>-weak` (all
  fail), `<subsystem>-missing` (absent config).
- Bulk fixtures for modprobe, kconfig and sysctl are generated from the rules:
  `just gen_root_fixtures`.

Every new check should be covered by at least one passing and one failing
fixture. Checks that need the live host (commands) will report `Warning` under
`--root`; assert that.

Other CLI tests: `output_cli.rs` (formats), `variant_cli.rs` (variants). The
library API is tested in `crates/raudit/tests/library.rs`.

### End-to-end tests

`e2e/` runs the static musl binary inside containers (Alpine, Ubuntu, Debian,
AlmaLinux) and QEMU VMs (hardened and insecure), comparing JSON output with
baselines. See [`e2e/README.md`](../e2e/README.md).

```bash
just e2e_container_all     # all apps, all distros
just e2e_all               # QEMU VMs
just e2e_container_update  # review and update baselines
```

Bugs surfaced by e2e runs are tracked in `e2e/findings*.md`; fixed entries are
removed, not marked fixed.

## Documentation

`docs/rules/*.md` is generated from the registered checks. After adding,
removing or changing a check, regenerate and commit it with the change:

```bash
just docs   # cargo xtask gen-docs docs/rules
```

Format Rust and Markdown with `just fmt` (`cargo fmt` + `rumdl fmt`).

## Public API (`raudit` crate)

`crates/raudit/src/lib.rs` wraps the internals behind `Audit::builder()`,
`Report`, `Finding`, `Severity`, `Status`, `TagSelector` and the `available_*()`
vocabulary functions. Changes there follow semver:

- Public enums and structs are `#[non_exhaustive]`; keep new ones that way.
- Don't expose `raudit-core` types directly; wrap them.
- Update `crates/raudit/examples/embed.rs` and `tests/library.rs` with API
  changes, and `CHANGELOG.md`.

## Before committing

1. `just fmt`
2. `just ci`
3. `just docs` if checks changed
4. Add or update root fixtures for new or changed checks.
