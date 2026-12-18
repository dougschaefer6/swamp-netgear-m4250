# @dougschaefer/netgear-m4250

This model manages a **NETGEAR M4250 (AV Line)** managed switch from swamp over
its **SSH CLI**. I built it for AV-over-IP racks where the M4250 carries
video-over-IP endpoints and you need to read VLAN / port / PoE / IGMP-snooping
state and drive multicast configuration.

The M4250's interactive shell drops the leading characters of a command if a
script is dumped to it, so this model uses **prompt-paced I/O**: it reads to the
`(model)>`/`#` prompt, sends one line, reads to the next, and answers the
`--More--` pager with a space. It shells out to the system `ssh` client (no
bundled JS SSH library) and hands the password to `ssh` via a private askpass
helper, never on the command line.

> All six methods are implemented. Reads (`getRunningConfig`, `runCommands`) are the
> verification surface; the config methods (`applyIgmpQuerier`,
> `applyMulticastContainment`, `setInterfaceMode`) default to `dryRun`, so they
> render the exact CLI without connecting, and only apply + `write memory` when
> you pass `dryRun:false`.

## How a live push is checked and saved

With `dryRun:false` the model first checks that `enable` reached the
privileged (`#`) prompt, then sends the config lines one at a time and reads
each line's output before sending the next. FASTPATH prints nothing for an
accepted configuration line, so detection fails closed: **any** output from a
config-mode line other than its echo and the next prompt counts as a rejection
(for example `% Invalid input detected at '^' marker.`, `Value is out of
range.`, or an informational `%` note). The only exception is an asynchronous
syslog message of severity 4 to 7 (`<13> …`; the severity is PRI & 7).
Severity 0 to 3 (for example `<11> … Failed to apply ACL …`) is a rejection,
and so is a syslog line with a CLI rejection glued onto its end (`… Link Up:
0/2% Invalid input …`). A rejection glued onto a syslog line in some other
form, without a recognisable `%` marker, cannot be told apart from the syslog
text. The `exit` exchanges that leave config mode are
checked the same way, and after the last one the model listens briefly for
late output (an error printed after the final prompt) before it saves. On the
first rejection the model stops sending, leaves config mode, does **not** run
`write memory`, stores a `pushResult` with `saved: false`, `failedLines` (the
rejected line and the switch's message, redacted) and a `failureReason`, and
fails the method.

The output is read the way a terminal shows it: ANSI escape codes are removed,
and a bare carriage return is a line break, so an error that is overwritten by
the prompt is still seen. The switch's prompt host is learned from the login
prompt, and only the last line of an exchange, matching
`(<host>) #`/`>`/`(<host>) (<Mode>)#` exactly, is taken as the prompt; output
that merely ends in `#` or `>` (such as `Value out of range (1-4093)>`) is a
rejection, not a prompt. The lines the switch
accepted before the rejection stay in the running-config until a reload (or
until you revert them by hand); startup-config is unchanged.

When every line is accepted the model runs `write memory`, answers its
confirmation, and reports `saved: true` only if the switch prints its save
confirmation (`Configuration Saved!` or `... created successfully`) and nothing
in that exchange mentions an error or failure (so `Configuration Saved!`
followed by `Errors occurred …` is not a save). Without that confirmation the
push is stored with `saved: false` and the method fails. A pushResult with
`saved: false` and a `failureReason` is also stored when the session cannot
connect, times out or is aborted. The session's overall time budget is at
least the sum of the per-prompt read budgets (`commandTimeoutMs` per exchange,
including the save), so a slow `write memory` is not cut off part-way.

Arguments that reach the CLI are validated before anything is sent: `port`
must look like `0/1` or `1/0/24`, `aclName` must start with a letter and use
only letters, digits, `_` or `-` (31 characters at most), the querier
`address` must be an IPv4 address, and no argument (including `runCommands`
commands) may contain a line break, which would inject an extra CLI line.
`runCommands` records a command the switch rejected in that command's `error`
field and logs it at info level with a `WARNING:` prefix.
`getRunningConfig` and `runCommands` redact secrets from what they store by
default (`redactSecrets: false` keeps output verbatim): on any line with a
secret keyword (`community`, `password`, `passwd`, `secret`, `key`,
`encrypted`, `snmptrap`, `auth-…`/`priv-…` SNMPv3 options and the like),
everything after the first keyword is replaced with `<redacted>`, so forms such
as `tacacs-server key encrypted <key>` and `snmp-server community rw <name>`
are covered.

## Validation status and release check

The transcript parsers (prompt detection, echo matching, the fail-closed
output rules and the save confirmation) are validated against synthetic
transcripts: scripted sessions that reproduce clean runs and dozens of
rejection, truncation, lookalike and leak cases, kept as regression
tests. They have not been re-run against real hardware since these rules were
tightened. The release check is a lab push to a real M4250 with
`dryRun:false` that includes one deliberately rejected line: the push must
fail with `saved: false` and the rejected line in `failedLines`, and a clean
push must save.

The rules fail closed, so some harmless output also blocks a save. Known
over-strict cases, each of which stores `saved: false` rather than saving:

- an echo that arrives late (after the prompt) or is reprinted;
- a hostname containing parentheses, or one the switch truncates differently
  in config-mode prompts;
- very long lines that the CLI wraps;
- a duplicate prompt within one exchange;
- any output, other than severity 4-7 syslog, arriving within 300 ms after
  the last config exchange or after the save.

## Install

The model installs from the swamp registry.

```bash
swamp extension pull @dougschaefer/netgear-m4250
```

## Prerequisites on the switch

The switch needs two settings in place before the model can log in, and the
host-key behaviour that follows from the first one deserves a careful read
before you point the model at a production rack.

1. Enable **SSH** and generate the **RSA** host key. Firmware before 13.0.6.8
   may also want a DSA host key present before the SSH server starts; from
   13.0.6.8 NETGEAR removed DSA keys from SSH (KB 000070943), so the switch
   presents RSA only. This model never offers `ssh-dss`; `legacyAlgorithms`
   adds only `ssh-rsa` and a SHA-1 key exchange for older images. Host-key
   checking is off (see below), so the new host key set after an upgrade does
   not break the connection.
2. Set the SSH line's login authentication list to the **local** list so the
   local admin account is honored.

Host-key verification is off unless you set the optional `hostKey` global
argument. These switches are commonly re-imaged, so there is often no stable
`known_hosts` entry; without `hostKey`, ssh accepts whatever key the address
presents, so anyone who can intercept the management path can impersonate the
switch and capture the login password (a man-in-the-middle). Without
`hostKey`, only run this model against switches reachable over a trusted
management network. With `hostKey` set (`<key-type> <base64>`, for example
from `ssh-keyscan`), ssh runs with `StrictHostKeyChecking=yes` against a
per-session `known_hosts` holding exactly that key (`[host]:port` on a
non-default port; IPv6 hosts may be written bracketed), and a mismatch fails
the connection with a "host key verification failed" reason.

## Setup

Store the password in a vault (never inline):

```bash
swamp vault put <vault> <switch>-admin
```

Create an instance:

```bash
swamp model create @dougschaefer/netgear-m4250 example-switch \
  --global-arg host=192.0.2.10 \
  --global-arg username=admin \
  --global-arg 'password=${{ vault.get(<vault>, <switch>-admin) }}'
```

## Methods

The six methods split into three reads, which are the verification surface,
and three config methods that render CLI by default and only push and save with
`dryRun:false`.

| Method                       | Status | Description                                                                                   |
| ---------------------------- | ------ | --------------------------------------------------------------------------------------------- |
| `getRunningConfig`           | ready  | `show version` + `show running-config`; facts + config file (redacted).                       |
| `checkFirmware`              | ready  | Read-only: `show version` compared to qualified and latest builds you pass in (none are built in). |
| `runCommands`                | ready  | Run arbitrary `show`/EXEC commands; capture output (verification).                            |
| `applyIgmpQuerier`           | ready  | Enable an IGMP-snooping querier on a VLAN (global mode + `vlan database`). `dryRun` default.   |
| `applyMulticastContainment`  | ready  | Bind a multicast-deny IP ACL to a port: permit control (`224.0.0.0/24`) + unicast, deny the rest of `224.0.0.0/4`. `dryRun` default. |
| `setInterfaceMode`           | ready  | Force or restore (`auto`) an access port's speed/duplex. `dryRun` default.                     |

## Run

These examples run against the `example-switch` instance from the setup
section, starting with reads and ending with one live push, which is the only
command here that changes the switch.

```bash
swamp model method run example-switch getRunningConfig --json
swamp model method run example-switch runCommands --input '{"commands":["show vlan","show igmpsnooping"]}' --json
# Firmware advisory against baselines you supply (read-only):
swamp model method run example-switch checkFirmware --input '{"qualifiedVersions":["13.0.5.10"],"latestVersion":"13.0.7.6","baselineSource":"AV vendor qualification page + NETGEAR release notes, read 2026-12-14"}' --json
# Render the config without touching the switch (dryRun is the default):
swamp model method run example-switch applyIgmpQuerier --input '{"vlanId":1}' --json
swamp model method run example-switch applyMulticastContainment --input '{"port":"0/1"}' --json
# Apply for real (and save to startup):
swamp model method run example-switch applyMulticastContainment --input '{"port":"0/1","dryRun":false}' --json
```

## License

MIT. See [LICENSE.txt](LICENSE.txt).
