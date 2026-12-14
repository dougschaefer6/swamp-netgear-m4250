import { z } from "npm:zod@4.3.6";
import {
  findNetgearError,
  type NetgearM4250GlobalArgs,
  NetgearM4250GlobalArgsSchema,
  runNetgearSession,
} from "./_cli.ts";
import {
  igmpQuerierLines,
  type InterfaceMode,
  interfaceModeLines,
  multicastContainmentAclLines,
  parseShowVersion,
  redactConfig,
} from "./_config.ts";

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
 * that drops administratively-scoped multicast (AV streams) while leaving
 * link-local control and unicast intact. Mutating methods default to
 * `dryRun` (render the exact CLI without connecting); pass `dryRun:false`
 * to apply and save.
 */
export const model = {
  type: "@dougschaefer/netgear-m4250",
  version: "2026.06.29.1",
  globalArguments: NetgearM4250GlobalArgsSchema,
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
    commandResult: {
      description: "Captured output of ad-hoc show/EXEC commands",
      schema: z.object({
        host: z.string(),
        commands: z.array(z.object({
          command: z.string(),
          output: z.string(),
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

    runCommands: {
      description:
        "Run arbitrary show/EXEC commands and capture their output. Use for verification, e.g. 'show vlan', 'show mac-addr-table', 'show lldp remote-device all', 'show igmpsnooping'.",
      arguments: z.object({
        commands: z.array(z.string()).min(1).describe(
          "show/EXEC commands to run (privileged mode)",
        ),
      }),
      execute: async (
        args: { commands: string[] },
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
        const firstErr = result.execOutputs
          .map((e) => findNetgearError(e.output))
          .find((e) => e !== null);
        if (firstErr) {
          context.logger.warning(
            "A command was rejected by the switch: {err}",
            { err: firstErr },
          );
        }
        const handle = await context.writeResource(
          "commandResult",
          `${g.host}-cmds`,
          {
            host: g.host,
            commands: result.execOutputs,
            capturedAt: new Date().toISOString(),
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
        address: z.string().optional().describe(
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
        port: z.string().describe(
          "Interface to bind the ACL to, e.g. 0/1",
        ),
        aclName: z.string().default("av-mcast-deny").describe("ACL name"),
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
        port: z.string().describe("Interface to set, e.g. 0/24"),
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
        "applyIgmpQuerier",
        "applyMulticastContainment",
        "setInterfaceMode",
      ],
      execute: async (context: CheckContext): Promise<CheckResult> => {
        const { host, port, commandTimeoutMs } = context.globalArgs;
        const timeoutMs = Math.max(3000, Math.min(commandTimeoutMs, 10000));
        try {
          await probeTcp(host, port, timeoutMs);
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

/** Shared config-push path: render lines on dryRun, else apply over SSH and save. */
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
  const result = await runNetgearSession(g, {
    configLines: plan.configLines,
    vlanDatabaseLines: plan.vlanDatabaseLines,
    save: true,
  });
  const err = findNetgearError(result.transcript);
  if (err) throw new Error(`${method} failed: ${err}`);
  const handle = await context.writeResource(
    "pushResult",
    `${g.host}-${method}`,
    {
      host: g.host,
      method,
      appliedLines: lines,
      saved: true,
      dryRun: false,
      deviceOutput: tail(result.transcript, 2000),
      appliedAt: new Date().toISOString(),
    },
  );
  context.logger.info("Applied {method} to {host} (saved=true)", {
    method,
    host: g.host,
  });
  return { dataHandles: [handle] };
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
