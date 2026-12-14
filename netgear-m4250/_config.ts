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

/** Lines whose trailing value is a secret and should be redacted. */
const SECRET_LINE_RE =
  /\b(community|password|secret|passphrase|md5|sha\d*|encrypted|key)\b/i;

/** Redact the secret value from a single config line, preserving the directive. */
export function redactLine(line: string): string {
  if (!SECRET_LINE_RE.test(line)) return line;
  // Replace quoted or trailing tokens with a marker, keep the keyword context.
  return line
    .replace(/"[^"]*"/g, '"<redacted>"')
    .replace(
      /(\b(?:community|password|secret|passphrase|key)\b\s+)(\S+)/gi,
      "$1<redacted>",
    );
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
 * Lines for a named IP ACL that drops the administratively-scoped
 * multicast range (the AV streams) while permitting the link-local control
 * range (IGMP, mDNS) and all unicast, then bind it to a port in a
 * direction. Use this on the port facing the AV switch to keep AV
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
