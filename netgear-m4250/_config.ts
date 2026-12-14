/**
 * Pure helpers for the `@dougschaefer/netgear-m4250` model: parse
 * `show version` facts and redact secrets from a captured running-config.
 * No I/O — kept separate from the SSH transport so the model entrypoint
 * stays small and deno-doc fast-check passes.
 */

/** Device facts parsed from `show version`. */
export interface NetgearFacts {
  model: string;
  softwareVersion: string;
  bootVersion: string;
  serial: string;
}

/** Value after a dotted-leader label, e.g. "Machine Model......... X" → "X". */
function leader(text: string, label: string): string {
  const re = new RegExp(label + "\\.*\\s*(.+)");
  return text.match(re)?.[1]?.trim() ?? "";
}

/** Parse `show version` output into device facts (best-effort; blanks if absent). */
export function parseShowVersion(text: string): NetgearFacts {
  return {
    model: leader(text, "Machine Model"),
    softwareVersion: leader(text, "Software Version"),
    bootVersion: leader(text, "Bootcode Version"),
    serial: leader(text, "Serial Number"),
  };
}

/**
 * A keyword after which the rest of the line is secret. FASTPATH puts options
 * between a keyword and its secret (`tacacs-server key encrypted <KEY>`,
 * `snmp-server community rw <name>`, `snmp-server user u g auth-sha256 <pw>
 * priv-aes128 <pw>`, `ip ospf authentication simple <key>`), so everything
 * after the first keyword is redacted.
 * `snmptrap <community> <ip>` carries its community as the first argument.
 */
const SECRET_KEYWORD_RE =
  /\b(authentication\s+(?:simple|encrypt)|community|password|passwd|secret|passphrase|key|encrypted|snmptrap|md5|sha\d*|auth-[a-z0-9-]+|priv-[a-z0-9-]+)\b\s+\S.*$/i;

/**
 * Redact a single config (or output) line: on any line containing a secret
 * keyword, everything after the first such keyword becomes `<redacted>`.
 */
export function redactLine(line: string): string {
  const m = SECRET_KEYWORD_RE.exec(line);
  if (!m) return line;
  return line.slice(0, m.index) + m[1] + " <redacted>";
}

/** Redact secrets from a full captured running-config. */
export function redactConfig(config: string): string {
  return config.split("\n").map(redactLine).join("\n");
}

/**
 * CLI lines to enable an IGMP-snooping querier on a VLAN (optionally with an
 * explicit source address). On a flat L2 the querier anchors snooping so
 * multicast is pruned to subscribed ports rather than flooded.
 *
 * FASTPATH splits this across two CLI modes: the global querier admin mode
 * (and source address) live in Global Config, while the per-VLAN querier
 * lives in `vlan database` mode. `set igmp querier <vlanId>` is rejected in
 * Global Config (`% Invalid input`), so the caller must run each block in its
 * own mode.
 */
export function igmpQuerierLines(
  opts: { vlanId: number; address?: string },
): { configLines: string[]; vlanDatabaseLines: string[] } {
  const configLines = ["set igmp querier"];
  if (opts.address) {
    configLines.push(`set igmp querier address ${opts.address}`);
  }
  return {
    configLines,
    vlanDatabaseLines: [`set igmp querier ${opts.vlanId}`],
  };
}

/**
 * Lines for a named IP ACL that permits the link-local control block
 * 224.0.0.0/24 (IGMP, mDNS, routing protocols), denies every other address in
 * 224.0.0.0/4 (all other multicast, which is where the AV streams live, not
 * only the administratively-scoped 239.0.0.0/8), and permits everything else
 * (unicast), then bind it to a port in a direction. Use this on the port facing the AV switch to keep AV
 * multicast off the rest of the network.
 */
export function multicastContainmentAclLines(
  opts: { name: string; port: string; direction: "in" | "out" },
): string[] {
  return [
    `ip access-list ${opts.name}`,
    "permit ip any 224.0.0.0 0.0.0.255",
    "deny ip any 224.0.0.0 15.255.255.255",
    "permit ip any any",
    "exit",
    `interface ${opts.port}`,
    `ip access-group ${opts.name} ${opts.direction} 1`,
    "exit",
  ];
}

/** Forced speed/duplex settings for an access port, or `auto` to restore
 * autonegotiation. */
export type InterfaceMode =
  | "auto"
  | "10-half"
  | "10-full"
  | "100-half"
  | "100-full"
  | "1000-full";

/**
 * Lines to force (or restore) an access port's speed/duplex. FASTPATH sets
 * the interface "Physical Mode" with `speed`: `speed auto` restores
 * autonegotiation, while `speed <n> <full|half>-duplex` pins it. Pinning
 * disables autoneg, so the link partner must match the setting or the link
 * can fall back to a duplex mismatch.
 */
export function interfaceModeLines(
  opts: { port: string; mode: InterfaceMode },
): string[] {
  let setting: string;
  if (opts.mode === "auto") {
    setting = "auto";
  } else {
    const [speed, duplex] = opts.mode.split("-");
    setting = `${speed} ${duplex}-duplex`;
  }
  return [`interface ${opts.port}`, `speed ${setting}`, "exit"];
}

/** Dotted firmware version, e.g. `13.0.5.10`, as numeric parts; null if unparseable. */
export function parseFirmwareVersion(v: string): number[] | null {
  const m = v.trim().match(/^v?(\d+(?:\.\d+)+)/i);
  return m ? m[1].split(".").map(Number) : null;
}

/**
 * Compare two dotted firmware versions numerically (`13.0.5.10` > `13.0.5.9`).
 * Missing trailing parts count as 0.
 *
 * @returns Negative when a < b, 0 when equal, positive when a > b; null if
 *   either version cannot be parsed.
 */
export function compareFirmware(a: string, b: string): number | null {
  const pa = parseFirmwareVersion(a);
  const pb = parseFirmwareVersion(b);
  if (!pa || !pb) return null;
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d !== 0) return d;
  }
  return 0;
}

/** First firmware release whose SSH server no longer offers DSA host keys (NETGEAR KB 000070943). */
export const DSA_REMOVED_FROM = "13.0.6.8";

/** Firmware advisory produced by {@link assessFirmware}. */
export interface FirmwareAssessment {
  running: string;
  qualifiedVersions: string[];
  latestVersion: string | null;
  /** True/false against `qualifiedVersions`; null when no baseline was supplied or the running version is unknown. */
  isQualified: boolean | null;
  /** True when `latestVersion` is newer than the running build; null when unknown. */
  updateAvailable: boolean | null;
  status: "qualified" | "not-qualified" | "no-baseline" | "unknown";
  notes: string[];
}

/**
 * Compare a running firmware build to operator-supplied baselines. Nothing is
 * hard-coded about which builds are qualified: the qualified list (for example
 * the builds an AV platform vendor has certified) and the latest known build
 * come from the caller, so baselines change without a code change.
 *
 * @param running Software version parsed from `show version`.
 * @param qualifiedVersions Builds the operator treats as approved.
 * @param latestVersion Newest build the operator knows of, if any.
 */
export function assessFirmware(
  running: string,
  qualifiedVersions: string[],
  latestVersion?: string,
): FirmwareAssessment {
  const notes: string[] = [];
  const known = parseFirmwareVersion(running) !== null;
  const isQualified = !known || qualifiedVersions.length === 0
    ? null
    : qualifiedVersions.some((q) => compareFirmware(running, q) === 0);
  const cmpLatest = latestVersion
    ? compareFirmware(running, latestVersion)
    : null;
  const updateAvailable = cmpLatest === null ? null : cmpLatest < 0;
  if (known && (compareFirmware(running, DSA_REMOVED_FROM) ?? -1) >= 0) {
    notes.push(
      `Firmware ${DSA_REMOVED_FROM} and later removed DSA SSH host keys; the switch presents RSA only.`,
    );
  }
  if (cmpLatest !== null && cmpLatest > 0) {
    notes.push(
      `Running ${running} is newer than the supplied latestVersion ${latestVersion}; the baseline may be stale.`,
    );
  }
  return {
    running,
    qualifiedVersions,
    latestVersion: latestVersion ?? null,
    isQualified,
    updateAvailable,
    status: !known
      ? "unknown"
      : isQualified === null
      ? "no-baseline"
      : isQualified
      ? "qualified"
      : "not-qualified",
    notes,
  };
}
