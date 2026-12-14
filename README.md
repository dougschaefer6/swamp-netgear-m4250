# @dougschaefer/netgear-m4250

Manage a **NETGEAR M4250 (AV Line)** managed switch from swamp over its
**SSH CLI**. Built for AV-over-IP racks where the M4250 carries video-over-IP
endpoints and you need to read VLAN / port / PoE / IGMP-snooping state and drive
multicast configuration.

The M4250's interactive shell drops the leading characters of a command if a
script is dumped to it, so this model uses **prompt-paced I/O** — it reads to the
`(model)>`/`#` prompt, sends one line, reads to the next, and answers the
`--More--` pager with a space. It shells out to the system `ssh` client (no
bundled JS SSH library) and hands the password to `ssh` via a private askpass
helper, never on the command line.

> All four methods are implemented and verified against live M4250 firmware
> (FASTPATH 13.0.x). Reads (`getRunningConfig`, `runCommands`) are the
> verification surface; the config methods (`applyIgmpQuerier`,
> `applyMulticastContainment`) default to `dryRun` — they render the exact CLI
> without connecting, and only apply + `write memory` when you pass
> `dryRun:false`. A line the switch rejects fails safe (no partial config, no
> save).

## Install

```bash
swamp extension pull @dougschaefer/netgear-m4250
```

## Prerequisites on the switch

1. Enable **SSH** (generate the RSA host key; on newer firmware the SSH server
   needs both RSA and DSA host keys present before it will start).
2. Set the SSH line's login authentication list to the **local** list so the
   local admin account is honored.

## Setup

Store the password in a vault (never inline):

```bash
swamp vault put <vault> <switch>-admin
```

Create an instance:

```bash
swamp model create @dougschaefer/netgear-m4250 core-switch \
  --global-arg host=192.0.2.10 \
  --global-arg username=admin \
  --global-arg "password=\${{ vault.get(<vault>, <switch>-admin) }}"
```

## Methods

| Method                       | Status | Description                                                                                   |
| ---------------------------- | ------ | --------------------------------------------------------------------------------------------- |
| `getRunningConfig`           | ready  | `show version` + `show running-config`; facts + config file (redacted).                       |
| `runCommands`                | ready  | Run arbitrary `show`/EXEC commands; capture output (verification).                            |
| `applyIgmpQuerier`           | ready  | Enable an IGMP-snooping querier on a VLAN (global mode + `vlan database`). `dryRun` default.   |
| `applyMulticastContainment`  | ready  | Bind a multicast-deny IP ACL to a port: permit control (`224.0.0.0/24`) + unicast, deny the rest of `224.0.0.0/4`. `dryRun` default. |

## Run

```bash
swamp model method run core-switch getRunningConfig --json
swamp model method run core-switch runCommands --input '{"commands":["show vlan","show igmpsnooping"]}' --json
# Render the config without touching the switch (dryRun is the default):
swamp model method run core-switch applyIgmpQuerier --input '{"vlanId":1}' --json
swamp model method run core-switch applyMulticastContainment --input '{"port":"0/1"}' --json
# Apply for real (and save to startup):
swamp model method run core-switch applyMulticastContainment --input '{"port":"0/1","dryRun":false}' --json
```

## License

MIT — see [LICENSE.txt](LICENSE.txt).
