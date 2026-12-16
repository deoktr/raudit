/// Extended help printed by `--help` after the list of options.
pub const LONG_HELP: &str = r#"Selection:

  By default every check runs. Each selection flag narrows that set down, and
  the flags combine with AND: a check has to satisfy --tags, --filters and
  --severity at the same time, and match neither --tags-exclude nor
  --filters-exclude. Inside a single flag the values are alternatives, except
  for the tag groups described below.

  Checks that cannot apply to the host are skipped and hidden from the report,
  use --no-skip to keep them.

  Every selection flag prints the vocabulary it accepts when given no value:

    raudit --tags              list all tags
    raudit --filters           list all ID prefixes
    raudit --severity-exact    list all severity levels
    raudit --variant           list all variants

Tags:

  A tag is a free-form label attached to a check, and a check usually carries
  several. They describe the role it targets (server, workstation), its cost
  and applicability (slow, conditional), the subsystem it inspects (sysctl,
  kernel, kconfig, modprobe, sshd, apt, pam, sudo, mount, docker, ...), the
  source (CIS, STIG, KSPP, mozilla, tails).

  Tags are selected with a comma separates list. A '+' joins the tags of a
  group that all have to be present, so it is an intersection. Groups are
  alternatives of each other:

    --tags sysctl,workstation       every sysctl OR every workstation check
    --tags sysctl+workstation       sysctl checks that also target workstations
    --tags sysctl+workstation,apt   that intersection, plus every apt check

  --tags-exclude takes the same grammar, and drops a check only when the whole
  group matches:

    --tags-exclude slow             drop every slow check
    --tags-exclude slow+server      drop the slow checks targeting servers

Variants:

  Some checks have mutually exclusive alternatives sharing the same ID, for
  example SSH_038 pins KexAlgorithms either to a modern set (default) or to
  post-quantum algorithms only. Exactly one variant per ID is ever run: the
  default one, unless --variant selects another. A variant name applies to
  every check offering it, and is resolved before any other selection flag:

    --variant pqc                   post-quantum only crypto checks

Filters:

  A filter matches the check ID by prefix, so it selects either a family of
  rules or one exact rule. Matching is a plain string prefix, so the shorter
  the value the more it selects:

    --filters APT                   every apt rule
    --filters SYK,SYN               kernel and network sysctls
    --filters SYK_00                SYK_001 up to SYK_009
    --filters USR_001               one exact rule

  --filters-exclude take the same grammar, and drops checks on match

Severity:

  Five ascending levels, matched case-insensitively: informational, low,
  medium, high, critical. --severity is a floor and keeps everything above it,
  --severity-exact is a closed set, and the two cannot be combined:

    --severity high                 high and critical
    --severity-exact medium,high    exactly those two

Exit codes:

  0  the audit ran, whatever the results of the checks
  1  runtime error (cannot write the report, invalid input report...)
  2  invalid arguments
  3  --fail-on LEVEL is set and a check of LEVEL or above failed

  --fail-on uses the same levels as --severity, and is evaluated after the
  report is written, so the report is always complete:

    raudit --format json --fail-on high > report.json || alert

Environment:

  Every flag has an env var counterpart accepting the same values:

    TAGS=sysctl+workstation SEVERITY=high raudit

Users:

  Some tools are also configured from the user's home, the OpenSSH client reads
  ~/.ssh/config (and the files it includes) before /etc/ssh/ssh_config, and the
  first value obtained wins. The effective configuration of each audited user
  is checked, so a weak system default fixed in the user configuration passes.
  A user without ~/.ssh/config uses the system-wide one. The audited users are,
  in order of precedence:

    --user alice,bob                these users, requires root for other users
    sudo raudit                     the user who ran sudo ($SUDO_USER)
    raudit                          the current user, when not root

  Running as root without sudo and without --user audits the system-wide
  configuration only.

Output:

  --format selects the report format: text (default, human readable), json
  (OCSF Compliance Finding) or html (self-contained report). The report goes to
  stdout, use --output to write it to a file instead. A text report written to a
  file has no colors.

  --convert reads one or more OCSF JSON reports, each from a different host, and
  combines them into a single HTML report. Use - as a file name to read a report
  from stdin. The HTML report embeds all of its styles and scripts, so it works
  offline, with no network access.

    raudit --format html -o report.html
    raudit --format json > host1.json
    raudit --convert host1.json host2.json -o report.html
    raudit --convert - < host1.json > report.html

"#;
