import { z } from "npm:zod@4.3.6";
import {
  bareHost,
  findNetgearError,
  type NetgearM4250GlobalArgs,
  NetgearM4250GlobalArgsSchema,
  runNetgearSession,
} from "./_cli.ts";
import {
  assessFirmware,
  igmpQuerierLines,
  type InterfaceMode,
  interfaceModeLines,
  multicastContainmentAclLines,
  parseShowVersion,
  redactConfig,
  redactLine,
} from "./_config.ts";

/** Free text with no line breaks or control characters (a newline would inject a CLI line). */
const OneLine = z.string().regex(/^\P{Cc}*$/u, {
  message: "must be a single line with no control characters",
});
/** Interface `slot/port` or `unit/slot/port`, e.g. 0/1 or 1/0/24. */
const PortId = z.string().regex(/^\d{1,2}(?:\/\d{1,3}){1,2}$/, {
  message: "must be an interface like 0/1 or 1/0/24",
});
/** FASTPATH named ACL: starts with a letter, 1-31 letters, digits, '_' or '-'. */
const AclName = z.string().regex(/^[A-Za-z][A-Za-z0-9_-]{0,30}$/, {
  message:
    "must start with a letter and use only letters, digits, '_' or '-' (max 31)",
});
/** Dotted-quad IPv4 address. */
const Ipv4 = z.string().regex(
  /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/,
  { message: "must be an IPv4 address" },
);

/**
 * `@dougschaefer/netgear-m4250` model — manage a NETGEAR M4250 (AV Line)
 * managed switch over its SSH CLI. The driver is prompt-paced (the M4250
 * mangles a dumped script), shells out to system `ssh`, and resolves the
 * login password from a vault via `globalArguments`.
 *
 * `getRunningConfig` captures `show running-config` (secrets redacted by
 * default) plus parsed model/firmware facts. `runCommands` runs arbitrary
 * `show`/EXEC commands and captures their output — the verification
 * surface for VLANs, port/PoE state, the MAC table, LLDP neighbors, and
 * IGMP-snooping status. `applyIgmpQuerier` enables an IGMP-snooping
 * querier on a VLAN; `applyMulticastContainment` binds an IP ACL to a port
 * that permits link-local control (224.0.0.0/24) and unicast and denies the
 * rest of 224.0.0.0/4 (the AV streams). Mutating methods default to
 * `dryRun` (render the exact CLI without connecting); pass `dryRun:false`
 * to apply. A live push checks each line as it is sent, stops at the first
 * rejection, and runs `write memory` only when every line was accepted; it is
 * reported `saved` only when the switch confirms the save. `checkFirmware` is a read-only advisory that compares
 * the running build to qualified/latest builds supplied as arguments.
 */
export const model = {
  type: "@dougschaefer/netgear-m4250",
  version: "2026.12.14.1",
  globalArguments: NetgearM4250GlobalArgsSchema,
  upgrades: [
    {
      toVersion: "2026.12.14.1",
      description:
        "Add checkFirmware; clearer SSH host-key errors. Behaviour changes: a live push now stops at the first rejected line, skips write memory, and stores a pushResult with saved:false and failedLines; " +
        "saved:true requires the switch's save confirmation; host/username may not contain whitespace or start with '-'; " +
        "method arguments are validated (port, aclName, IPv4 address, no line breaks in free text); port must be 1-65535. " +
        "Any output from a config-mode line other than its echo and prompt is a rejection. " +
        "runCommands now redacts secrets from stored output by default (pass redactSecrets=false for verbatim output) and records rejected commands in an error field. " +
        "New optional hostKey enables strict host-key checking. Prompts are matched as whole lines for the host learned at login. " +
        "Syslog of severity 0-3 during a push is a rejection.",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
  ],
  resources: {
    status: {
      description: "Parsed device facts: model, firmware, bootcode, serial",
      schema: z.object({
        host: z.string(),
        model: z.string(),
        softwareVersion: z.string(),
        bootVersion: z.string(),
        serial: z.string(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "7d" as const,
      garbageCollection: 5,
    },
    firmwareCheck: {
      description:
        "Running firmware compared to operator-supplied qualified and latest builds",
      schema: z.object({
        host: z.string(),
        model: z.string(),
        running: z.string(),
        qualifiedVersions: z.array(z.string()),
        latestVersion: z.string().nullable(),
        baselineSource: z.string().nullable(),
        isQualified: z.boolean().nullable(),
        updateAvailable: z.boolean().nullable(),
        status: z.enum([
          "qualified",
          "not-qualified",
          "no-baseline",
          "unknown",
        ]),
        notes: z.array(z.string()),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "30d" as const,
      garbageCollection: 20,
    },
    commandResult: {
      description: "Captured output of ad-hoc show/EXEC commands",
      schema: z.object({
        host: z.string(),
        commands: z.array(z.object({
          command: z.string(),
          output: z.string(),
          error: z.string().optional().describe(
            "The switch's rejection of this command, when it rejected it",
          ),
        })),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "7d" as const,
      garbageCollection: 5,
    },
    pushResult: {
      description:
        "Result of a configuration push: the applied CLI lines and whether it saved",
      schema: z.object({
        host: z.string(),
        method: z.string(),
        appliedLines: z.array(z.string()),
        saved: z.boolean(),
        dryRun: z.boolean(),
        failedLines: z.array(z.object({
          line: z.string(),
          error: z.string(),
        })).optional().describe(
          "The line the switch rejected (the push stops there); present only on a failed push, which is never saved",
        ),
        failureReason: z.string().optional().describe(
          "Why a live push was not saved; absent on success and on dry runs",
        ),
        deviceOutput: z.string(),
        appliedAt: z.iso.datetime(),
      }),
      lifetime: "30d" as const,
      garbageCollection: 10,
    },
  },
  files: {
    runningConfig: {
      description:
        "Captured running-config (secrets redacted unless redactSecrets=false)",
      contentType: "text/plain",
      lifetime: "7d" as const,
      garbageCollection: 5,
    },
  },
  methods: {
    getRunningConfig: {
      description:
        "Capture 'show version' and 'show running-config'; store the config file and parsed device facts. Read-only.",
      arguments: z.object({
        redactSecrets: z.boolean().default(true).describe(
          "Strip community strings and password lines before storing the config file.",
        ),
      }),
      execute: async (
        args: { redactSecrets: boolean },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const g = context.globalArgs;
        context.logger.info("Capturing running-config from {host}", {
          host: g.host,
        });
        const result = await runNetgearSession(g, {
          execCommands: ["show version", "show running-config"],
        });
        const version = pick(result.execOutputs, "show version");
        const config = pick(result.execOutputs, "show running-config");
        const facts = parseShowVersion(version);

        const cfgWriter = context.createFileWriter(
          "runningConfig",
          `${g.host}-running`,
        );
        const cfgHandle = await cfgWriter.writeText(
          args.redactSecrets ? redactConfig(config) : config,
        );
        const statusHandle = await context.writeResource(
          "status",
          `${g.host}-status`,
          {
            host: g.host,
            model: facts.model,
            softwareVersion: facts.softwareVersion,
            bootVersion: facts.bootVersion,
            serial: facts.serial,
            capturedAt: new Date().toISOString(),
          },
        );
        context.logger.info("Captured {model} running {version} from {host}", {
          model: facts.model || "unknown",
          version: facts.softwareVersion || "unknown",
          host: g.host,
        });
        return { dataHandles: [cfgHandle, statusHandle] };
      },
    },

    checkFirmware: {
      description:
        "Read-only firmware advisory: run 'show version' and compare the running build to qualified builds and a latest build that you supply as arguments (no baselines are built in). Never changes the switch.",
      arguments: z.object({
        qualifiedVersions: z.array(OneLine).default([]).describe(
          "Builds you treat as approved, e.g. the versions your AV platform vendor has qualified. Empty means no qualification check.",
        ),
        latestVersion: OneLine.optional().describe(
          "Newest build you know of from the vendor's release notes, to flag available updates",
        ),
        baselineSource: OneLine.optional().describe(
          "Where the baselines came from (e.g. a vendor page and the date you read it), stored with the result",
        ),
      }),
      execute: async (
        args: {
          qualifiedVersions: string[];
          latestVersion?: string;
          baselineSource?: string;
        },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const g = context.globalArgs;
        context.logger.info("Checking firmware on {host}", { host: g.host });
        const result = await runNetgearSession(g, {
          execCommands: ["show version"],
        });
        const facts = parseShowVersion(
          pick(result.execOutputs, "show version"),
        );
        const a = assessFirmware(
          facts.softwareVersion,
          args.qualifiedVersions,
          args.latestVersion,
        );
        const handle = await context.writeResource(
          "firmwareCheck",
          `${g.host}-firmware`,
          {
            host: g.host,
            model: facts.model,
            ...a,
            baselineSource: args.baselineSource ?? null,
            capturedAt: new Date().toISOString(),
          },
        );
        context.logger.info(
          "{host} runs {version}: {status}, update available: {update}",
          {
            host: g.host,
            version: a.running || "unknown",
            status: a.status,
            update: a.updateAvailable === null ? "unknown" : a.updateAvailable,
          },
        );
        return { dataHandles: [handle] };
      },
    },

    runCommands: {
      description:
        "Run arbitrary show/EXEC commands and capture their output. Use for verification, e.g. 'show vlan', 'show mac-addr-table', 'show lldp remote-device all', 'show igmpsnooping'.",
      arguments: z.object({
        commands: z.array(OneLine.min(1)).min(1).describe(
          "show/EXEC commands to run (privileged mode)",
        ),
        redactSecrets: z.boolean().default(true).describe(
          "Redact community strings, passwords and keys from the stored output (default true; e.g. for 'show running-config'). Set false to store it verbatim.",
        ),
      }),
      execute: async (
        args: { commands: string[]; redactSecrets: boolean },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const g = context.globalArgs;
        context.logger.info("Running {count} command(s) on {host}", {
          count: args.commands.length,
          host: g.host,
        });
        const result = await runNetgearSession(g, {
          execCommands: args.commands,
        });
        const red = (t: string) => args.redactSecrets ? redactConfig(t) : t;
        const commands = result.execOutputs.map((e) => {
          const err = findNetgearError(e.output);
          return {
            command: e.command,
            output: red(e.output),
            ...(err ? { error: red(err) } : {}),
          };
        });
        for (const c of commands) {
          if (c.error) {
            // Info level so it shows in the run log; the WARNING prefix marks it.
            context.logger.info(
              "WARNING: the switch rejected '{command}': {err}",
              { command: c.command, err: c.error },
            );
          }
        }
        const handle = await context.writeResource(
          "commandResult",
          `${g.host}-cmds`,
          {
            host: g.host,
            commands,
            capturedAt: new Date().toISOString(),
          },
        );
        context.logger.info(
          "Captured output for {count} command(s) on {host} (redacted={redacted})",
          {
            count: result.execOutputs.length,
            host: g.host,
            redacted: args.redactSecrets,
          },
        );
        return { dataHandles: [handle] };
      },
    },

    applyIgmpQuerier: {
      description:
        "Enable an IGMP-snooping querier on a VLAN (optionally with a source address) so multicast is pruned to subscribed ports instead of flooded. Defaults to dryRun — pass dryRun=false to apply and save.",
      arguments: z.object({
        vlanId: z.number().int().min(1).max(4094).default(1).describe(
          "VLAN to run the querier on",
        ),
        address: Ipv4.optional().describe(
          "Optional IGMP querier source IP address",
        ),
        dryRun: z.boolean().default(true).describe(
          "Render the CLI lines without connecting (default true)",
        ),
      }),
      execute: async (
        args: { vlanId: number; address?: string; dryRun: boolean },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const { configLines, vlanDatabaseLines } = igmpQuerierLines({
          vlanId: args.vlanId,
          address: args.address,
        });
        return await applyConfig(
          context,
          "applyIgmpQuerier",
          { configLines, vlanDatabaseLines },
          args.dryRun,
        );
      },
    },

    applyMulticastContainment: {
      description:
        "Bind a multicast-containment IP ACL to a port: permit link-local control (224.0.0.0/24) and unicast, deny the rest of 224.0.0.0/4 (the AV streams). Apply on the port facing the AV switch. Defaults to dryRun — pass dryRun=false to apply and save.",
      arguments: z.object({
        port: PortId.describe(
          "Interface to bind the ACL to, e.g. 0/1",
        ),
        aclName: AclName.default("av-mcast-deny").describe("ACL name"),
        direction: z.enum(["in", "out"]).default("in").describe(
          "ACL direction on the port",
        ),
        dryRun: z.boolean().default(true).describe(
          "Render the CLI lines without connecting (default true)",
        ),
      }),
      execute: async (
        args: {
          port: string;
          aclName: string;
          direction: "in" | "out";
          dryRun: boolean;
        },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const lines = multicastContainmentAclLines({
          name: args.aclName,
          port: args.port,
          direction: args.direction,
        });
        return await applyConfig(
          context,
          "applyMulticastContainment",
          { configLines: lines },
          args.dryRun,
        );
      },
    },

    setInterfaceMode: {
      description:
        "Force (or restore) an access port's speed/duplex. 'auto' restores autonegotiation; the pinned modes (e.g. 100-full) disable autoneg, so the link partner must match or the link can drop to a duplex mismatch. Defaults to dryRun — pass dryRun=false to apply and save.",
      arguments: z.object({
        port: PortId.describe("Interface to set, e.g. 0/24"),
        mode: z.enum([
          "auto",
          "10-half",
          "10-full",
          "100-half",
          "100-full",
          "1000-full",
        ]).describe(
          "Forced speed/duplex, or 'auto' to restore autonegotiation",
        ),
        dryRun: z.boolean().default(true).describe(
          "Render the CLI lines without connecting (default true)",
        ),
      }),
      execute: async (
        args: { port: string; mode: InterfaceMode; dryRun: boolean },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const lines = interfaceModeLines({ port: args.port, mode: args.mode });
        return await applyConfig(
          context,
          "setInterfaceMode",
          { configLines: lines },
          args.dryRun,
        );
      },
    },
  },
  checks: {
    "switch-reachable": {
      description: "TCP-probe the switch SSH port before connecting.",
      labels: ["live"],
      appliesTo: [
        "getRunningConfig",
        "runCommands",
        "checkFirmware",
        "applyIgmpQuerier",
        "applyMulticastContainment",
        "setInterfaceMode",
      ],
      execute: async (context: CheckContext): Promise<CheckResult> => {
        const { host, port, commandTimeoutMs } = context.globalArgs;
        const timeoutMs = Math.max(3000, Math.min(commandTimeoutMs, 10000));
        try {
          await probeTcp(bareHost(host), port, timeoutMs);
          return { pass: true };
        } catch (e) {
          return {
            pass: false,
            errors: [
              `${host}:${port} not reachable over TCP (${
                e instanceof Error ? e.message : String(e)
              }). Enable SSH on the switch, or skip with --skip-check-label live.`,
            ],
          };
        }
      },
    },
  },
};

/** Minimal shape of the method execution context used here. */
interface MethodContext {
  globalArgs: NetgearM4250GlobalArgs;
  logger: {
    info: (msg: string, props?: Record<string, unknown>) => void;
    warning: (msg: string, props?: Record<string, unknown>) => void;
  };
  writeResource: (
    spec: string,
    instance: string,
    data: Record<string, unknown>,
  ) => Promise<DataHandle>;
  createFileWriter: (
    spec: string,
    instance: string,
  ) => { writeText: (t: string) => Promise<DataHandle> };
}
interface DataHandle {
  name: string;
  specName: string;
}
interface CheckContext {
  globalArgs: NetgearM4250GlobalArgs;
}
interface CheckResult {
  pass: boolean;
  errors?: string[];
}

function pick(
  execOutputs: { command: string; output: string }[],
  cmd: string,
): string {
  return execOutputs.find((e) => e.command === cmd)?.output ?? "";
}

function tail(s: string, n: number): string {
  return s.length <= n ? s : s.slice(s.length - n);
}

/**
 * Shared config-push path. A dry run stores the rendered lines without
 * connecting. A live run sends the lines one at a time, checking each line's
 * output before the next; on the first rejection it stops, skips `write
 * memory`, stores a pushResult with saved:false and the failed line
 * (redacted), and throws. Otherwise it saves and reports saved:true only when
 * the switch confirms the save.
 */
async function applyConfig(
  context: MethodContext,
  method: string,
  plan: { configLines?: string[]; vlanDatabaseLines?: string[] },
  dryRun: boolean,
): Promise<{ dataHandles: DataHandle[] }> {
  const g = context.globalArgs;
  const lines = [
    ...(plan.configLines ?? []),
    ...(plan.vlanDatabaseLines ?? []),
  ];
  context.logger.info("{method} on {host} ({count} lines, dryRun={dryRun})", {
    method,
    host: g.host,
    count: lines.length,
    dryRun,
  });
  if (dryRun) {
    const handle = await context.writeResource(
      "pushResult",
      `${g.host}-${method}`,
      {
        host: g.host,
        method,
        appliedLines: lines,
        saved: false,
        dryRun: true,
        deviceOutput: "(dry run — not connected)",
        appliedAt: new Date().toISOString(),
      },
    );
    return { dataHandles: [handle] };
  }
  let result: Awaited<ReturnType<typeof runNetgearSession>>;
  try {
    result = await runNetgearSession(g, {
      configLines: plan.configLines,
      vlanDatabaseLines: plan.vlanDatabaseLines,
      save: true,
    });
  } catch (e) {
    // Connect failure, timeout or abort: nothing confirms what reached the
    // switch, and nothing was saved. Record that before failing.
    const reason =
      `the SSH session failed before the push could be confirmed (${
        sessionErrorText(e)
      }); write memory was NOT confirmed`;
    await context.writeResource("pushResult", `${g.host}-${method}`, {
      host: g.host,
      method,
      appliedLines: lines,
      saved: false,
      dryRun: false,
      failureReason: reason,
      deviceOutput: "(no session output)",
      appliedAt: new Date().toISOString(),
    });
    throw new Error(`${method} on ${g.host} failed: ${reason}`);
  }
  const deviceOutput = tail(redactConfig(result.transcript), 2000);
  if (result.failedLines.length > 0 || !result.saved) {
    const failedLines = result.failedLines.map((f) => ({
      line: redactLine(f.line),
      error: redactLine(f.error),
    }));
    const reason = failedLines.length > 0
      ? `the switch rejected ${
        failedLines.map((f) => `'${f.line}': ${f.error}`).join("; ")
      }; no further lines were sent and write memory was NOT run, so the lines accepted before it are in running-config only (a reload discards them)`
      : `every line was accepted but write memory was not confirmed as a clean save (it must print "Configuration Saved!" and nothing that reports an error; its output: ${
        tail(redactConfig(result.saveOutput).trim(), 300) || "no output"
      }); running-config changed, startup-config may not have`;
    await context.writeResource(
      "pushResult",
      `${g.host}-${method}`,
      {
        host: g.host,
        method,
        appliedLines: lines,
        saved: false,
        dryRun: false,
        ...(failedLines.length > 0 ? { failedLines } : {}),
        failureReason: reason,
        deviceOutput,
        appliedAt: new Date().toISOString(),
      },
    );
    throw new Error(`${method} on ${g.host} failed: ${reason}`);
  }
  const handle = await context.writeResource(
    "pushResult",
    `${g.host}-${method}`,
    {
      host: g.host,
      method,
      appliedLines: lines,
      saved: true,
      dryRun: false,
      deviceOutput,
      appliedAt: new Date().toISOString(),
    },
  );
  context.logger.info("Applied {method} to {host} (saved=true)", {
    method,
    host: g.host,
  });
  return { dataHandles: [handle] };
}

/**
 * Text of a session error for failureReason. The driver's own messages carry
 * the ssh diagnosis (host key verification failed, connection refused, …)
 * and no device output, so they are kept as they are; anything else is
 * passed through redactConfig. Classification happens before redaction, so
 * redaction can never hide the diagnosis.
 */
export function sessionErrorText(e: unknown): string {
  const msg = e instanceof Error ? e.message : String(e);
  return /^SSH (?:to|session to) \S+/.test(msg) ? msg : redactConfig(msg);
}

/** Open a TCP connection within `timeoutMs`, closing it immediately. */
function probeTcp(
  hostname: string,
  port: number,
  timeoutMs: number,
): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    let done = false;
    const timer = setTimeout(() => {
      if (done) return;
      done = true;
      reject(new Error(`timed out after ${timeoutMs} ms`));
    }, timeoutMs);
    Deno.connect({ hostname, port }).then(
      (conn) => {
        clearTimeout(timer);
        conn.close();
        if (!done) {
          done = true;
          resolve();
        }
      },
      (err) => {
        clearTimeout(timer);
        if (done) return;
        done = true;
        reject(err instanceof Error ? err : new Error(String(err)));
      },
    );
  });
}
