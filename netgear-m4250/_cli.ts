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
/**
 * SSH destination parts, joined as `user@host` into one ssh argument. ASCII
 * only, no whitespace, no `@`, and no leading `-` (which ssh would read as an
 * option, e.g. `-oProxyCommand=…`). Hosts are a DNS name, IPv4, or IPv6
 * (optionally bracketed, with a `%zone`); usernames allow `.`, `_`, `-` and
 * a `\` domain separator.
 */
const SshHost = z.string().regex(/^[A-Za-z0-9_.:[\]%][A-Za-z0-9_.:[\]%-]*$/, {
  message:
    "must be a hostname or IP address (ASCII, no spaces, not starting with '-')",
});
const SshUser = z.string().regex(/^[A-Za-z0-9_.\\][A-Za-z0-9_.\\-]*$/, {
  message:
    "must be ASCII letters, digits, '.', '_', '-' or '\\', not starting with '-'",
});

export const NetgearM4250GlobalArgsSchema = z.object({
  host: SshHost.describe("Management IP or hostname of the switch"),
  port: z.number().int().min(1).max(65535).default(22).describe("SSH port"),
  username: SshUser.default("admin").describe(
    "SSH username (a privileged local account)",
  ),
  password: z.string().meta({ sensitive: true }).describe(
    "SSH password. Use: ${{ vault.get(<vault>, <switch>-admin) }}",
  ),
  hostKey: z.string().regex(
    /^(?:ssh-[a-z0-9-]+|ecdsa-sha2-[a-z0-9-]+|sk-[a-z0-9@.-]+) [A-Za-z0-9+/]+={0,3}$/,
    { message: "must be '<key-type> <base64>' as in a known_hosts line" },
  ).optional().describe(
    "Optional public host key of the switch ('<key-type> <base64>', the known_hosts fields after the host name, e.g. from 'ssh-keyscan'). When set, strict host-key checking is enforced against exactly this key; when unset, host-key checking is off.",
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
  /**
   * Run `write memory` after applying config/vlan-database lines. Skipped when
   * any line is rejected or does not return to a prompt.
   */
  save?: boolean;
}

/** A configuration line the switch rejected, with the rejection it printed. */
export interface ConfigLineError {
  /** The line as sent (including the mode-entry lines `configure` / `vlan database`). */
  line: string;
  /** The rejection, e.g. "% Invalid input detected at '^' marker.". */
  error: string;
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
  /**
   * The first config/vlan-database line the switch rejected (or that never
   * returned to a prompt). The session stops sending lines at that point, so
   * this holds at most one entry; empty when every line was accepted.
   */
  failedLines: ConfigLineError[];
  /**
   * True only when `write memory` ran and the switch printed a positive save
   * confirmation ("Configuration Saved!" or "... created successfully") with
   * no rejection line.
   */
  saved: boolean;
  /** Output of the `write memory` exchange; empty when no save was attempted. */
  saveOutput: string;
}

/**
 * A FASTPATH prompt, anchored to a whole line: `(<host>) >`, `(<host>) #` or
 * `(<host>) (<Mode>)#`. Only the LAST line of the buffer can be the prompt,
 * and once the login prompt has been read its host part must match exactly,
 * so output such as `Value out of range (1-4093)>` is never taken for one.
 */
const PROMPT_LINE_RE = /^\(([^()]+)\) ?(?:\(([^()]+)\))? ?([>#])\s*$/;
/** The output pager prompt; answered with a space. */
const MORE_RE = /--More--[^\r\n]*|\(q\)uit[^\r\n]*/;
/** ANSI/VT100 escape sequences (colour, erase-line, cursor movement). */
const ESC = String.fromCharCode(27);
const ANSI_RE = new RegExp(
  `${ESC}\\[[0-9;?]*[ -/]*[@-~]|${ESC}[@-Z\\\\-_]`,
  "g",
);

/**
 * Split device output into lines the way a terminal shows them: ANSI escape
 * codes are removed first, and a bare CR is a line break (not deleted), so an
 * error followed by `\r` and the prompt stays its own line.
 */
export function deviceLines(text: string): string[] {
  return text.replace(ANSI_RE, "").split(/\r\n|\r|\n/);
}

/** A parsed prompt line. */
export interface PromptInfo {
  host: string;
  /** The config sub-mode, e.g. `Config` or `Interface 0/1`; null at EXEC. */
  mode: string | null;
  char: ">" | "#";
}

/**
 * Parse one line as a prompt. With `host` set (learned from the login
 * prompt) only a prompt for exactly that host matches.
 */
export function parsePrompt(
  line: string,
  host: string | null,
): PromptInfo | null {
  const m = PROMPT_LINE_RE.exec(line);
  if (!m) return null;
  if (host !== null && m[1] !== host) return null;
  return { host: m[1], mode: m[2] ?? null, char: m[3] as ">" | "#" };
}

/** The prompt on the last line of `buf`, or null. */
export function tailPrompt(
  buf: string,
  host: string | null,
): PromptInfo | null {
  const lines = deviceLines(buf);
  return parsePrompt(lines[lines.length - 1], host);
}
/**
 * Unprefixed FASTPATH rejection lines, e.g. "Error! ...", "Failed to ...",
 * "An invalid interface has been used for this function.".
 */
const NETGEAR_ERROR_RE =
  /^(errors?\b|fail(?:ed|ure)?\b|invalid\b|an invalid\b|cannot\b|unable to\b|not a valid\b|incomplete command|ambiguous command|unrecognized command|command not found)/i;
/** A syslog line as FASTPATH prints it: `<PRI> Dec 14 10:00:00 TRAPMGR …`. */
const SYSLOG_PRI_RE = /^<(\d{1,3})>/;
/** A CLI rejection glued onto the end of another line (no line break). */
const GLUED_REJECTION_RE =
  /%\s*(?:Invalid input|Incomplete command|Ambiguous command|Error\b|Fail)/i;

/**
 * Whether a line is an asynchronous syslog message that may interleave with
 * any exchange and still count as accepted output: only severities 4-7
 * (warning, notice, informational, debug; PRI & 7). Severity 0-3 (emergency
 * to error, e.g. `<11> … Failed to apply ACL …`) is a rejection, and so is a
 * syslog line with a CLI rejection glued onto its end.
 */
export function isBenignSyslog(line: string): boolean {
  const m = SYSLOG_PRI_RE.exec(line);
  if (!m) return false;
  if ((Number(m[1]) & 7) < 4) return false;
  return !GLUED_REJECTION_RE.test(line);
}
/** Any word in a save exchange that means it did not fully succeed. */
const SAVE_FAIL_RE =
  /\b(errors?|fail(?:ed|ure|s)?|invalid|unable|cannot|aborted)\b/i;
/** How long to listen for late output after the last config exchange. */
const SETTLE_MS = 300;
/** The `write memory` confirmation question. */
const SAVE_CONFIRM_RE = /\(y\/n\)|\[y\/n\]|confirm/i;
/** Positive save confirmation printed by FASTPATH after `write memory`. */
const SAVE_OK_RE =
  /^(?:Configuration Saved!?|Config file '[^']*' created successfully ?\.?)$/i;

/**
 * Append legacy SSH algorithms to the offer for older M4250 host keys/ciphers.
 * Deliberately never offers `ssh-dss`: DSA host keys are obsolete and firmware
 * 13.0.6.8 removed them from the switch's SSH server.
 */
export function legacyAlgoFlags(): string[] {
  return [
    "-o",
    "HostKeyAlgorithms=+ssh-rsa",
    "-o",
    "PubkeyAcceptedAlgorithms=+ssh-rsa",
    "-o",
    "KexAlgorithms=+diffie-hellman-group14-sha1",
  ];
}

/**
 * Return the first CLI rejection line in `output`, or null. Fails closed:
 * every `%`-prefixed line is a rejection (FASTPATH prints parser errors as
 * `% Invalid input detected at '^' marker.`, `% Incomplete command`, …), as
 * are unprefixed lines that open with an error word (`Error!`, `Failed to`,
 * `An invalid interface …`).
 */
export function findNetgearError(output: string): string | null {
  for (const raw of deviceLines(output)) {
    const line = raw.trim();
    if (line.startsWith("%")) return line;
    if (NETGEAR_ERROR_RE.test(line)) return line;
  }
  return null;
}

/**
 * Whether a `write memory` exchange ended in a confirmed save: the switch
 * printed "Configuration Saved!" (or "... created successfully") and no
 * rejection line.
 */
export function isSaveConfirmed(saveOutput: string): boolean {
  const lines = deviceLines(saveOutput).map((l) => l.trim());
  return lines.some((l) => SAVE_OK_RE.test(l)) &&
    findNetgearError(saveOutput) === null &&
    !lines.some((l) => SAVE_FAIL_RE.test(l));
}

/**
 * The first line of a config-mode exchange's output (echo and prompt already
 * stripped) that is not on the allowlist, or null. Fails closed: FASTPATH
 * prints nothing for an accepted configuration line, so any other output, an
 * informational `%` note included, counts as a rejection.
 */
export function findConfigOutput(output: string): string | null {
  const unexpected = deviceLines(output).map((l) => l.trim()).filter((l) =>
    l !== "" && !isBenignSyslog(l)
  );
  if (unexpected.length === 0) return null;
  // Report the message, not the bare `^` position marker above it.
  const text = unexpected.filter((l) => !/^\^+$/.test(l));
  return (text.length > 0 ? text : unexpected).join(" / ");
}

/** Map common ssh stderr signatures to a clear cause, or null if none seen. */
export function classifySshError(stderr: string): string | null {
  if (/permission denied/i.test(stderr)) {
    return "authentication failed (permission denied)";
  }
  if (/connection refused/i.test(stderr)) return "connection refused";
  if (/connection timed out|operation timed out/i.test(stderr)) {
    return "connection timed out";
  }
  if (/no matching host key type/i.test(stderr)) {
    // Firmware 13.0.6.8+ dropped DSA host keys; older images may offer only
    // ssh-rsa, which modern OpenSSH no longer offers by default.
    return `no common host key type (${
      stderr.split("\n")[0]
    }). If the switch offers only ssh-rsa, set legacyAlgorithms=true; if it offers no key, generate the RSA host key on the switch (DSA keys are not used from firmware 13.0.6.8).`;
  }
  if (/no matching (key exchange|cipher|mac)/i.test(stderr)) {
    return `algorithm negotiation failed (${stderr.split("\n")[0]})`;
  }
  if (
    /host key verification failed|remote host identification has changed/i.test(
      stderr,
    )
  ) {
    return "host key verification failed (the switch presented a different host key, e.g. after a firmware upgrade or re-image; check it and update hostKey)";
  }
  if (/could not resolve hostname/i.test(stderr)) {
    return "host could not be resolved";
  }
  return null;
}

/** The host without IPv6 brackets: `[2001:db8::1]` → `2001:db8::1`. */
export function bareHost(host: string): string {
  return host.replace(/^\[(.*)\]$/, "$1");
}

/**
 * The host field of a known_hosts line: the bare host on port 22, otherwise
 * `[host]:port` (IPv6 included, without doubled brackets).
 */
export function knownHostsName(host: string, port: number): string {
  const h = bareHost(host);
  return port === 22 ? h : `[${h}]:${port}`;
}

/** Quote a path for a POSIX shell script. */
function shellQuote(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

/**
 * The output of one exchange: drop leading blank lines, the echo (a first
 * line exactly equal to the command), and the prompt (only the LAST line, and
 * only if it is a prompt for `host`). Everything else is kept.
 */
export function cleanOutput(
  raw: string,
  command: string | null,
  host: string | null,
): string {
  const lines = deviceLines(raw);
  while (lines.length && lines[0].trim() === "") lines.shift();
  if (
    command !== null && lines.length && lines[0].trim() === command.trim()
  ) {
    lines.shift();
  }
  if (lines.length && parsePrompt(lines[lines.length - 1], host)) lines.pop();
  return lines.join("\n").trim();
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
  // Overall budget: never shorter than the per-prompt read budgets the plan
  // can use, so a slow `write memory` is not killed mid-save. Reads: initial
  // prompt + enable, one per EXEC command, per block the mode entry, each line
  // and up to three exits, and up to three for the save exchange.
  const blockReads = (n: number) => (n > 0 ? n + 4 : 0);
  const reads = 2 + (plan.execCommands?.length ?? 0) +
    blockReads(plan.configLines?.length ?? 0) +
    blockReads(plan.vlanDatabaseLines?.length ?? 0) +
    (plan.save ? 3 : 0);
  const overallMs = Math.max(
    45000,
    connectSecs * 1000 + reads * args.commandTimeoutMs + SETTLE_MS + 10000,
  );
  const killer = setTimeout(() => ac.abort(), overallMs);

  try {
    await Deno.writeTextFile(pwFile, args.password);
    await Deno.chmod(pwFile, 0o600);
    await Deno.writeTextFile(
      askpass,
      `#!/bin/sh\ncat ${shellQuote(pwFile)}\n`,
    );
    await Deno.chmod(askpass, 0o700);

    // Host-key policy. With `hostKey` set, ssh checks the switch strictly
    // against exactly that key. Without it, checking is off: these switches
    // are commonly re-imaged, so there is no stable known_hosts entry, which
    // trades man-in-the-middle protection for operability. Only run without a
    // hostKey against switches reachable over a trusted management path.
    const dest = bareHost(args.host);
    const hostKeyOpts: string[] = [];
    if (args.hostKey) {
      const knownHosts = `${tmp}/known_hosts`;
      await Deno.writeTextFile(
        knownHosts,
        `${knownHostsName(args.host, args.port)} ${args.hostKey}\n`,
      );
      hostKeyOpts.push(
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        `UserKnownHostsFile=${knownHosts}`,
      );
    } else {
      hostKeyOpts.push(
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
      );
    }
    const sshArgs = [
      "-tt",
      "-p",
      String(args.port),
      ...hostKeyOpts,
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
    sshArgs.push(`${args.username}@${dest}`);

    // The system ssh client is the transport by design (see README); every
    // argument is built above from validated global arguments.
    // swamp-quality-ignore deno-command: spawns ssh to drive the M4250 CLI, which is the only management interface this extension wraps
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
    /** The switch's prompt host, learned from the login prompt. */
    let host: string | null = null;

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
    const readToPrompt = async (
      tolerant = false,
      stopRe?: RegExp,
    ): Promise<boolean> => {
      const deadline = Date.now() + args.commandTimeoutMs;
      while (Date.now() < deadline) {
        const more = buf.match(MORE_RE);
        if (more) {
          buf = buf.replace(MORE_RE, "");
          await writeRaw(" ");
        }
        if (tailPrompt(buf, host)) return true;
        // A non-prompt question (e.g. the save confirmation) the caller answers.
        if (stopRe && stopRe.test(buf)) return false;
        if (streamClosed) break;
        await new Promise((r) => setTimeout(r, 40));
      }
      if (tailPrompt(buf, host)) return true;
      if (!tolerant) reachedAllPrompts = false;
      return false;
    };

    try {
      // Reach the initial prompt (askpass supplies the password out-of-band).
      await readToPrompt();
      host = tailPrompt(buf, null)?.host ?? null;
      // Privileged mode (M4250 'enable' needs no password by default).
      buf = "";
      await sendLine("enable");
      await readToPrompt();
      const isMutatingPlan = (plan.configLines?.length ?? 0) > 0 ||
        (plan.vlanDatabaseLines?.length ?? 0) > 0;
      const enableErr = findConfigOutput(cleanOutput(buf, "enable", host)) ??
        (tailPrompt(buf, host)?.char === "#"
          ? null
          : "privileged EXEC prompt (#) not reached");

      const execOutputs: ExecOutput[] = [];
      for (const cmd of plan.execCommands ?? []) {
        buf = "";
        await sendLine(cmd);
        await readToPrompt();
        execOutputs.push({ command: cmd, output: cleanOutput(buf, cmd, host) });
      }

      const hasConfig = (plan.configLines?.length ?? 0) > 0;
      const hasVlanDb = (plan.vlanDatabaseLines?.length ?? 0) > 0;
      const failedLines: ConfigLineError[] = [];
      // Never configure from user EXEC: a rejected `enable` stops the push.
      if (isMutatingPlan && reachedAllPrompts && enableErr) {
        failedLines.push({ line: "enable", error: enableErr });
      }

      /**
       * Send one config-mode line and check its own output before anything
       * else is sent. Returns false (and records the line) when the switch
       * rejected it or never returned to a prompt.
       */
      const sendChecked = async (line: string): Promise<boolean> => {
        buf = "";
        await sendLine(line);
        // Tolerant: a missed prompt is recorded against the line instead of
        // failing the whole session, so the caller can store saved:false.
        const prompted = await readToPrompt(true);
        transcript += "\n";
        const err = findConfigOutput(cleanOutput(buf, line, host));
        if (err) {
          failedLines.push({ line, error: err });
          return false;
        }
        if (!prompted) {
          failedLines.push({
            line,
            error:
              "no prompt returned after this line (session dropped or the command hung)",
          });
          return false;
        }
        return true;
      };

      // Run a block of lines inside an enter/`exit` mode wrapper, stopping at
      // the first rejected line. Always tries to leave the mode afterwards.
      const runBlock = async (
        enter: string,
        lines: string[],
      ): Promise<boolean> => {
        let ok = await sendChecked(enter);
        if (ok) {
          for (const line of lines) {
            if (!(await sendChecked(line))) {
              ok = false;
              break;
            }
          }
        }
        // Leave every nested mode (interface / ACL / config) back to EXEC.
        // `end` is not used: FASTPATH has no `end` in every mode.
        // The exits are checked too: an error printed after the last line's
        // prompt lands in the next exchange.
        for (let i = 0; i < 3; i++) {
          if (!tailPrompt(buf, host)?.mode) break;
          buf = "";
          await sendLine("exit");
          await readToPrompt(true);
          const err = findConfigOutput(cleanOutput(buf, "exit", host));
          if (err && ok) {
            failedLines.push({ line: `exit (leaving ${enter})`, error: err });
            ok = false;
          }
        }
        return ok;
      };

      // Never send configuration into a session that already lost its prompt.
      let configOk = reachedAllPrompts && failedLines.length === 0;
      if (configOk && hasConfig) {
        configOk = await runBlock("configure", plan.configLines!);
      }
      if (configOk && hasVlanDb) {
        configOk = await runBlock("vlan database", plan.vlanDatabaseLines!);
      }

      // Listen briefly for late output (an error printed after the final
      // prompt) before deciding to save.
      if (configOk && (hasConfig || hasVlanDb)) {
        buf = "";
        await new Promise((r) => setTimeout(r, SETTLE_MS));
        const late = findConfigOutput(cleanOutput(buf, null, host));
        if (late) {
          failedLines.push({ line: "(after configuration)", error: late });
          configOk = false;
        }
      }

      let saveOutput = "";
      let saved = false;
      if (plan.save && configOk && (hasConfig || hasVlanDb)) {
        buf = "";
        await sendLine("write memory");
        // 'write memory' asks to confirm — answer y once if prompted. Tolerant
        // reads: the confirmation is not a CLI prompt, so a miss must not mark
        // the whole session as dropped.
        let answered = false;
        for (let i = 0; i < 3; i++) {
          if (
            await readToPrompt(true, answered ? undefined : SAVE_CONFIRM_RE)
          ) {
            break;
          }
          if (!answered && SAVE_CONFIRM_RE.test(buf)) {
            answered = true;
            await sendLine("y");
          }
        }
        saveOutput = deviceLines(buf).join("\n");
        saved = isSaveConfirmed(saveOutput);
        if (saved) {
          // Anything printed shortly after the save (a late write error)
          // means the save cannot be trusted.
          buf = "";
          await new Promise((r) => setTimeout(r, SETTLE_MS));
          const late = findConfigOutput(cleanOutput(buf, null, host));
          if (late) {
            saved = false;
            saveOutput += "\n" + late;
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

      if (!reachedAllPrompts && failedLines.length === 0) {
        // No device output in the message: it can carry config secrets.
        throw new Error(
          `SSH to ${args.host}: a command never returned to a prompt ` +
            `(unsupported command or dropped session)`,
        );
      }

      return {
        transcript: deviceLines(transcript).join("\n"),
        execOutputs,
        failedLines,
        saved,
        saveOutput,
      };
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
