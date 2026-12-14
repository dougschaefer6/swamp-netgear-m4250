import { z } from "npm:zod@4.3.6";

/**
 * Shared schema and SSH session driver for the
 * `@dougschaefer/netgear-m4250` model.
 *
 * NETGEAR M4250 (AV Line) switches run a Broadcom-derived managed CLI
 * reached over an interactive SSH shell — there is no usable SSH "exec"
 * channel. Unlike a Cisco IOS VTY, this CLI drops the leading characters
 * of a command if the whole script is dumped to stdin before the login
 * prompt is ready, so the driver is **prompt-paced**: it reads until the
 * `(model)>`/`#` prompt, sends one line, reads to the next prompt, and so
 * on, answering the `--More--` pager with a space. Output paging is
 * handled this way rather than by relying on a terminal-length command.
 *
 * The transport shells out to the system `ssh` client rather than
 * bundling a JS SSH library — swamp bundles extensions with `deno
 * bundle`, which statically resolves the optional native `.node` addons
 * inside `ssh2`/`cpu-features` and fails. Shelling out keeps the bundle
 * clean and depends only on stock OpenSSH (>= 8.4 for SSH_ASKPASS_REQUIRE).
 * The login password is handed to `ssh` through a 0600 askpass helper,
 * never on the command line.
 *
 * Connection facts live in `globalArguments` so one model definition is
 * one switch and the password resolves from a vault, e.g.:
 *   password: ${{ vault.get(<vault>, <switch>-admin) }}
 *
 * Some M4250 images present an RSA host key / older algorithms a modern
 * client may not offer by default — `legacyAlgorithms` appends them.
 */
export const NetgearM4250GlobalArgsSchema = z.object({
  host: z.string().describe("Management IP or hostname of the switch"),
  port: z.number().int().default(22).describe("SSH port"),
  username: z.string().default("admin").describe(
    "SSH username (a privileged local account)",
  ),
  password: z.string().meta({ sensitive: true }).describe(
    "SSH password. Use: ${{ vault.get(<vault>, <switch>-admin) }}",
  ),
  legacyAlgorithms: z.boolean().default(false).describe(
    "Append legacy SSH kex/cipher/host-key algorithms for older M4250 firmware/host keys.",
  ),
  commandTimeoutMs: z.number().int().default(25000).describe(
    "Per-prompt read budget in milliseconds; also the SSH connect timeout (rounded up to seconds).",
  ),
});

export type NetgearM4250GlobalArgs = z.infer<
  typeof NetgearM4250GlobalArgsSchema
>;

/** A unit of work for one SSH session. */
export interface NetgearPlan {
  /** `show`/EXEC commands run in privileged mode and captured. */
  execCommands?: string[];
  /** Lines run inside `configure` … `exit` (Global Config mode). */
  configLines?: string[];
  /**
   * Lines run inside `vlan database` … `exit`. FASTPATH puts the per-VLAN
   * IGMP-snooping querier here (`set igmp querier <vlanId>`), a different mode
   * than Global Config — so it can't be folded into `configLines`.
   */
  vlanDatabaseLines?: string[];
  /** Run `write memory` after applying config/vlan-database lines. */
  save?: boolean;
}

/** Captured output of a single EXEC command. */
export interface ExecOutput {
  command: string;
  output: string;
}

/** Result of a single SSH session. */
export interface NetgearResult {
  /** Full session transcript (echoes, output, prompts). */
  transcript: string;
  /** Per-command output for the EXEC commands in the plan. */
  execOutputs: ExecOutput[];
}

/** Matches the CLI prompt at the tail of the buffer: `(M4250-…)>` or `#`. */
const PROMPT_RE = /\([^)\n]+\)\s*[>#]\s*$/;
/** The output pager prompt; answered with a space. */
const MORE_RE = /--More--[^\n]*|\(q\)uit[^\n]*/;
/** CLI rejection lines (e.g. "% Invalid input detected at '^' marker."). */
const NETGEAR_ERROR_RE =
  /(invalid input|incomplete command|ambiguous|unrecognized|command not found|does not exist|is not valid|failed to|error:|not a valid)/i;

/** Append legacy SSH algorithms to the offer for older M4250 host keys/ciphers. */
function legacyAlgoFlags(): string[] {
  return [
    "-o",
    "HostKeyAlgorithms=+ssh-rsa",
    "-o",
    "PubkeyAcceptedAlgorithms=+ssh-rsa",
    "-o",
    "KexAlgorithms=+diffie-hellman-group14-sha1",
  ];
}

/** Return the first CLI rejection line in `output`, or null. */
export function findNetgearError(output: string): string | null {
  for (const raw of output.split(/\r?\n/)) {
    const line = raw.trim();
    if (line.startsWith("%") && NETGEAR_ERROR_RE.test(line)) return line;
    if (/^% Invalid input detected/i.test(line)) return line;
  }
  return null;
}

/** Map common ssh stderr signatures to a clear cause, or null if none seen. */
function classifySshError(stderr: string): string | null {
  if (/permission denied/i.test(stderr)) {
    return "authentication failed (permission denied)";
  }
  if (/connection refused/i.test(stderr)) return "connection refused";
  if (/connection timed out|operation timed out/i.test(stderr)) {
    return "connection timed out";
  }
  if (/no matching (key exchange|host key|cipher|mac)/i.test(stderr)) {
    return `algorithm negotiation failed (${stderr.split("\n")[0]})`;
  }
  if (/could not resolve hostname/i.test(stderr)) {
    return "host could not be resolved";
  }
  return null;
}

/** Strip the leading echoed command and the trailing prompt line from a captured slice. */
function cleanOutput(raw: string, command: string): string {
  let text = raw.replace(/\r/g, "");
  // drop the echoed command (possibly the first non-empty line)
  const lines = text.split("\n");
  while (lines.length && lines[0].trim() === "") lines.shift();
  if (lines.length && lines[0].trim() === command.trim()) lines.shift();
  // drop a trailing prompt line
  while (lines.length && PROMPT_RE.test(lines[lines.length - 1] + "")) {
    lines.pop();
  }
  text = lines.join("\n").trim();
  return text;
}

/**
 * Open one SSH session and run a plan with prompt-paced I/O: enter
 * privileged mode, run captured `show`/EXEC commands, then optionally a
 * `configure` block (optionally saved with `write memory`). Throws on
 * connect/auth failure or session timeout. Returns the transcript and
 * per-command EXEC output; callers inspect output with
 * {@link findNetgearError}. Transient connect/session failures are retried
 * with backoff (the prompt-paced login can intermittently fail on busy or
 * older switches); authentication failures are never retried. Mutating plans
 * (config / vlan-database lines) are NOT retried — re-sending config lines
 * could duplicate rules — so they run exactly once and surface any error.
 */
export async function runNetgearSession(
  args: NetgearM4250GlobalArgs,
  plan: NetgearPlan,
): Promise<NetgearResult> {
  const isMutating = (plan.configLines?.length ?? 0) > 0 ||
    (plan.vlanDatabaseLines?.length ?? 0) > 0;
  const maxAttempts = isMutating ? 1 : 3;
  let lastErr: Error | undefined;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      return await runNetgearSessionOnce(args, plan);
    } catch (e) {
      const err = e instanceof Error ? e : new Error(String(e));
      lastErr = err;
      // An auth failure won't fix itself on retry — surface it immediately.
      if (/authentication failed|permission denied/i.test(err.message)) {
        throw err;
      }
      if (attempt < maxAttempts) {
        await new Promise((r) => setTimeout(r, 2000 * attempt));
      }
    }
  }
  throw lastErr ??
    new Error(`SSH session to ${args.host} failed after retries`);
}

/** A single SSH session attempt; wrapped by {@link runNetgearSession} for retry. */
async function runNetgearSessionOnce(
  args: NetgearM4250GlobalArgs,
  plan: NetgearPlan,
): Promise<NetgearResult> {
  const tmp = await Deno.makeTempDir({ prefix: "ngsw-ssh-" });
  const pwFile = `${tmp}/pw`;
  const askpass = `${tmp}/askpass.sh`;
  const connectSecs = Math.max(5, Math.ceil(args.commandTimeoutMs / 1000));
  const ac = new AbortController();
  // Overall budget: connect + per-line allowance, floor 45s.
  const lineCount = (plan.execCommands?.length ?? 0) +
    (plan.configLines?.length ?? 0) +
    (plan.vlanDatabaseLines?.length ?? 0) + 6;
  const overallMs = Math.max(45000, connectSecs * 1000 + lineCount * 3000);
  const killer = setTimeout(() => ac.abort(), overallMs);

  try {
    await Deno.writeTextFile(pwFile, args.password);
    await Deno.chmod(pwFile, 0o600);
    await Deno.writeTextFile(askpass, `#!/bin/sh\ncat ${pwFile}\n`);
    await Deno.chmod(askpass, 0o700);

    const sshArgs = [
      "-tt",
      "-p",
      String(args.port),
      // Host-key verification is intentionally disabled: these switches are
      // managed over a trusted L2 management network and are commonly
      // re-imaged (post-bootstrap), so there is no stable known_hosts entry to
      // pin. This trades MITM protection for operability — only run this model
      // against switches reachable over a trusted management path.
      "-o",
      "StrictHostKeyChecking=no",
      "-o",
      "UserKnownHostsFile=/dev/null",
      "-o",
      "GlobalKnownHostsFile=/dev/null",
      "-o",
      "LogLevel=ERROR",
      "-o",
      `ConnectTimeout=${connectSecs}`,
      "-o",
      "PubkeyAuthentication=no",
      "-o",
      "PreferredAuthentications=password,keyboard-interactive",
      "-o",
      "NumberOfPasswordPrompts=1",
    ];
    if (args.legacyAlgorithms) sshArgs.push(...legacyAlgoFlags());
    sshArgs.push(`${args.username}@${args.host}`);

    const child = new Deno.Command("ssh", {
      args: sshArgs,
      env: {
        SSH_ASKPASS: askpass,
        SSH_ASKPASS_REQUIRE: "force",
        DISPLAY: ":0",
      },
      stdin: "piped",
      stdout: "piped",
      stderr: "piped",
      signal: ac.signal,
    }).spawn();

    const writer = child.stdin.getWriter();
    const reader = child.stdout.getReader();
    const enc = new TextEncoder();
    const dec = new TextDecoder();
    let buf = "";
    let transcript = "";
    let streamClosed = false;
    let reachedAllPrompts = true;

    // Single background reader: the only consumer of stdout. It appends to
    // buf/transcript so readToPrompt can poll without a second concurrent
    // read() on the locked reader (which would throw). Ends at stream EOF —
    // a clean `exit` logout, or the overall-timeout abort killing ssh.
    const pump = (async () => {
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          const chunk = dec.decode(value);
          buf += chunk;
          transcript += chunk;
        }
      } catch {
        // reader cancelled or stream errored (e.g. the process was aborted)
      }
      streamClosed = true;
    })();

    // Write to stdin, swallowing a write to a closed pipe (a logout/disconnect)
    // instead of throwing an uncaught BrokenPipe. Returns false when the
    // session is gone so callers can stop sending.
    const writeRaw = async (s: string): Promise<boolean> => {
      try {
        await writer.write(enc.encode(s));
        return true;
      } catch {
        return false;
      }
    };
    const sendLine = (line: string): Promise<boolean> => writeRaw(line + "\n");

    /**
     * Wait for the CLI prompt, answering the `--More--` pager. Polls the
     * background buffer with a per-call deadline so a line that never returns
     * to a known prompt (unsupported command, dropped session) can't hang the
     * whole session. Returns true only when a prompt is present; on
     * timeout/stream-close it records the miss (unless `tolerant`) and returns
     * false.
     */
    const readToPrompt = async (tolerant = false): Promise<boolean> => {
      const deadline = Date.now() + args.commandTimeoutMs;
      while (Date.now() < deadline) {
        const more = buf.match(MORE_RE);
        if (more) {
          buf = buf.replace(MORE_RE, "");
          await writeRaw(" ");
        }
        if (PROMPT_RE.test(buf)) return true;
        if (streamClosed) break;
        await new Promise((r) => setTimeout(r, 40));
      }
      if (PROMPT_RE.test(buf)) return true;
      if (!tolerant) reachedAllPrompts = false;
      return false;
    };

    try {
      // Reach the initial prompt (askpass supplies the password out-of-band).
      await readToPrompt();
      // Privileged mode (M4250 'enable' needs no password by default).
      buf = "";
      await sendLine("enable");
      await readToPrompt();

      const execOutputs: ExecOutput[] = [];
      for (const cmd of plan.execCommands ?? []) {
        buf = "";
        await sendLine(cmd);
        await readToPrompt();
        execOutputs.push({ command: cmd, output: cleanOutput(buf, cmd) });
      }

      const hasConfig = (plan.configLines?.length ?? 0) > 0;
      const hasVlanDb = (plan.vlanDatabaseLines?.length ?? 0) > 0;

      // Run a block of lines inside an enter/`exit` mode wrapper.
      const runBlock = async (enter: string, lines: string[]) => {
        buf = "";
        await sendLine(enter);
        await readToPrompt();
        for (const line of lines) {
          buf = "";
          await sendLine(line);
          await readToPrompt();
          transcript += "\n";
        }
        buf = "";
        await sendLine("exit");
        await readToPrompt();
      };

      if (hasConfig) await runBlock("configure", plan.configLines!);
      if (hasVlanDb) await runBlock("vlan database", plan.vlanDatabaseLines!);

      if (plan.save && (hasConfig || hasVlanDb)) {
        buf = "";
        await sendLine("write memory");
        // 'write memory' may ask to confirm — answer y if prompted. Tolerant
        // reads here: a save-confirm prompt isn't a CLI prompt, so a miss
        // mustn't mark the whole session as having dropped.
        for (let i = 0; i < 3; i++) {
          if (await readToPrompt(true)) break;
          if (/\(y\/n\)|confirm|\[y\/n\]/i.test(buf)) {
            await sendLine("y");
          }
        }
      }

      await sendLine("exit");
      await writer.close().catch(() => {});

      // The background pump owns the reader; wait for it to drain to EOF.
      await pump;
      // Collect stderr separately for error classification.
      let stderr = "";
      const errReader = child.stderr.getReader();
      while (true) {
        const { value, done } = await errReader.read();
        if (done) break;
        stderr += dec.decode(value);
      }
      await child.status;
      stderr = stderr.trim();

      if (transcript.trim() === "") {
        const why = classifySshError(stderr) ?? stderr ?? "no output";
        throw new Error(`SSH to ${args.host} produced no session: ${why}`);
      }
      const authErr = classifySshError(stderr);
      if (authErr) throw new Error(`SSH to ${args.host} failed: ${authErr}`);

      if (!reachedAllPrompts) {
        throw new Error(
          `SSH to ${args.host}: a command never returned to a prompt ` +
            `(unsupported command or dropped session). Last output: ` +
            transcript.replace(/\r/g, "").slice(-200).trim(),
        );
      }

      return { transcript: transcript.replace(/\r/g, ""), execOutputs };
    } catch (e) {
      if (ac.signal.aborted) {
        throw new Error(
          `SSH session to ${args.host} exceeded ${overallMs} ms and was aborted`,
        );
      }
      throw e instanceof Error ? e : new Error(String(e));
    }
  } finally {
    clearTimeout(killer);
    await Deno.remove(tmp, { recursive: true }).catch(() => {});
  }
}
