import {
  assert,
  assertEquals,
  assertRejects,
  assertStringIncludes,
} from "jsr:@std/assert@1.0.13";
import { stub } from "jsr:@std/testing@1.0.16/mock";
import {
  assessFirmware,
  compareFirmware,
  igmpQuerierLines,
  interfaceModeLines,
  multicastContainmentAclLines,
  parseShowVersion,
  redactConfig,
  redactLine,
} from "./_config.ts";
import {
  classifySshError,
  deviceLines,
  findNetgearError,
  isBenignSyslog,
  isSaveConfirmed,
  legacyAlgoFlags,
  NetgearM4250GlobalArgsSchema,
  type NetgearPlan,
  parsePrompt,
  runNetgearSession,
} from "./_cli.ts";
import { model } from "./switch.ts";

Deno.test("compareFirmware orders builds numerically", () => {
  assert((compareFirmware("13.0.5.10", "13.0.5.9") ?? 0) > 0);
  assert((compareFirmware("13.0.6.8", "13.0.7.6") ?? 0) < 0);
  assertEquals(compareFirmware("13.0.5.10", "13.0.5.10"), 0);
  assertEquals(compareFirmware("garbage", "13.0.5.10"), null);
});

Deno.test("assessFirmware with supplied baselines", () => {
  const a = assessFirmware("13.0.6.8", ["13.0.5.10"], "13.0.7.6");
  assertEquals(a.status, "not-qualified");
  assertEquals(a.isQualified, false);
  assertEquals(a.updateAvailable, true);
  assert(a.notes.some((n) => n.includes("DSA")));

  const q = assessFirmware("13.0.5.10", ["13.0.5.10"], "13.0.5.10");
  assertEquals(q.status, "qualified");
  assertEquals(q.updateAvailable, false);
  assertEquals(q.notes, []);
});

Deno.test("assessFirmware without baselines and with unknown running build", () => {
  const n = assessFirmware("13.0.5.10", []);
  assertEquals(n.status, "no-baseline");
  assertEquals(n.isQualified, null);
  assertEquals(n.updateAvailable, null);
  assertEquals(assessFirmware("", ["13.0.5.10"]).status, "unknown");
  const stale = assessFirmware("13.0.7.6", [], "13.0.6.8");
  assert(stale.notes.some((x) => x.includes("stale")));
});

Deno.test("checkFirmware has no built-in qualified list", () => {
  const args = model.methods.checkFirmware.arguments.parse({});
  assertEquals(args.qualifiedVersions, []);
  assertEquals(args.latestVersion, undefined);
});

Deno.test("parseShowVersion reads the software version", () => {
  const f = parseShowVersion(
    "Machine Model.................... M4250-26G4F-PoE+\nSoftware Version................. 13.0.5.10\n",
  );
  assertEquals(f.softwareVersion, "13.0.5.10");
});

Deno.test("legacy algorithms never offer ssh-dss", () => {
  assert(!legacyAlgoFlags().join(" ").includes("dss"));
});

Deno.test("classifySshError explains host key problems", () => {
  assert(
    classifySshError(
      "Unable to negotiate with 192.0.2.10 port 22: no matching host key type found. Their offer: ssh-dss",
    )?.includes("RSA host key"),
  );
  assert(
    classifySshError("Host key verification failed.")?.includes("host key"),
  );
  assert(
    classifySshError(
      "no matching cipher found",
    )?.startsWith("algorithm negotiation failed"),
  );
});

// ---------------------------------------------------------------------------
// Line generators, redaction, error detection
// ---------------------------------------------------------------------------

Deno.test("multicastContainmentAclLines permits 224.0.0.0/24, denies the rest of 224/4, binds the port", () => {
  assertEquals(
    multicastContainmentAclLines({
      name: "av-mcast-deny",
      port: "0/1",
      direction: "in",
    }),
    [
      "ip access-list av-mcast-deny",
      "permit ip any 224.0.0.0 0.0.0.255",
      "deny ip any 224.0.0.0 15.255.255.255",
      "permit ip any any",
      "exit",
      "interface 0/1",
      "ip access-group av-mcast-deny in 1",
      "exit",
    ],
  );
});

Deno.test("igmpQuerierLines splits global and vlan-database lines", () => {
  assertEquals(igmpQuerierLines({ vlanId: 20 }), {
    configLines: ["set igmp querier"],
    vlanDatabaseLines: ["set igmp querier 20"],
  });
  assertEquals(
    igmpQuerierLines({ vlanId: 1, address: "192.0.2.1" }).configLines,
    ["set igmp querier", "set igmp querier address 192.0.2.1"],
  );
});

Deno.test("interfaceModeLines pins or restores speed/duplex", () => {
  assertEquals(interfaceModeLines({ port: "0/24", mode: "100-full" }), [
    "interface 0/24",
    "speed 100 full-duplex",
    "exit",
  ]);
  assertEquals(
    interfaceModeLines({ port: "0/24", mode: "auto" })[1],
    "speed auto",
  );
});

Deno.test("redactLine hides the snmptrap community and keyword secrets", () => {
  assertEquals(
    redactLine("snmptrap TrapComm 192.0.2.50 snmpversion snmpv2"),
    "snmptrap <redacted>",
  );
  assertEquals(
    redactLine('snmptrap "Trap Comm" 192.0.2.50'),
    "snmptrap <redacted>",
  );
  assertEquals(
    redactLine('snmp-server community "RoComm"'),
    "snmp-server community <redacted>",
  );
  assert(!redactLine("users passwd admin encrypted abc123").includes("abc123"));
  assertEquals(redactLine("vlan 20"), "vlan 20");
  const cfg = redactConfig(
    "hostname example\nsnmptrap TrapComm 192.0.2.50 snmpversion snmpv2\n",
  );
  assert(!cfg.includes("TrapComm"));
  assert(cfg.includes("hostname example"));
});

Deno.test("findNetgearError fails closed on % lines and error words", () => {
  assert(findNetgearError("% Invalid input detected at '^' marker.") !== null);
  assert(findNetgearError("% Incomplete command") !== null);
  assert(findNetgearError("%Some new rejection form") !== null);
  assert(
    findNetgearError(
      "An invalid interface has been used for this function.",
    ) !==
      null,
  );
  assert(findNetgearError("Error! Failed to add rule.") !== null);
  assertEquals(findNetgearError("VLAN ID: 1\nVLAN Name: default"), null);
  assert(
    isSaveConfirmed(
      "Config file 'startup-config' created successfully .\nConfiguration Saved!",
    ),
  );
  assert(!isSaveConfirmed("Are you sure you want to save? (y/n) y\n"));
  assert(!isSaveConfirmed("Configuration Saved!\n% Error writing flash"));
});

Deno.test("method arguments reject newlines and malformed port/ACL/address", () => {
  const acl = model.methods.applyMulticastContainment.arguments;
  assert(acl.safeParse({ port: "0/1" }).success);
  assert(acl.safeParse({ port: "1/0/24" }).success);
  assert(!acl.safeParse({ port: "0/1\nwrite memory" }).success);
  assert(!acl.safeParse({ port: "all" }).success);
  assert(!acl.safeParse({ port: "0/1", aclName: "bad name" }).success);
  assert(!acl.safeParse({ port: "0/1", aclName: "x\nreload" }).success);
  assert(!acl.safeParse({ port: "0/1", aclName: "1startsdigit" }).success);
  const q = model.methods.applyIgmpQuerier.arguments;
  assert(q.safeParse({ address: "192.0.2.1" }).success);
  assert(!q.safeParse({ address: "192.0.2.1\nreload" }).success);
  assert(!q.safeParse({ address: "999.0.0.1" }).success);
  assert(
    !model.methods.setInterfaceMode.arguments.safeParse({
      port: "0/1 ",
      mode: "auto",
    }).success,
  );
  const rc = model.methods.runCommands.arguments;
  assert(rc.safeParse({ commands: ["show vlan"] }).success);
  assert(!rc.safeParse({ commands: ["show vlan\nconfigure"] }).success);
  assert(
    !model.methods.checkFirmware.arguments.safeParse({ baselineSource: "a\nb" })
      .success,
  );
  const g = { host: "192.0.2.10", password: "x" };
  assert(NetgearM4250GlobalArgsSchema.safeParse(g).success);
  assert(
    !NetgearM4250GlobalArgsSchema.safeParse({ ...g, host: "-oProxyCommand=x" })
      .success,
  );
  assert(
    !NetgearM4250GlobalArgsSchema.safeParse({ ...g, username: "a b" }).success,
  );
});

Deno.test("mutating methods default to dryRun and never connect", async () => {
  for (
    const [name, input] of [
      ["applyIgmpQuerier", {}],
      ["applyMulticastContainment", { port: "0/1" }],
      ["setInterfaceMode", { port: "0/1", mode: "auto" }],
    ] as const
  ) {
    // deno-lint-ignore no-explicit-any
    const m = (model.methods as any)[name];
    assertEquals(m.arguments.parse(input).dryRun, true);
  }
  const { ctx, writes } = pushContext();
  const fake = await withFakeSwitch({}, async () => {
    await model.methods.applyMulticastContainment.execute(
      model.methods.applyMulticastContainment.arguments.parse({ port: "0/1" }),
      ctx,
    );
  });
  assertEquals(fake.sessions, 0);
  assertEquals(writes[0].dryRun, true);
  assertEquals(writes[0].saved, false);
  assertEquals(
    (writes[0].appliedLines as string[])[0],
    "ip access-list av-mcast-deny",
  );
});

// ---------------------------------------------------------------------------
// Live push against a fake prompt-paced FASTPATH CLI. Deno.Command is stubbed
// so `ssh` never runs; the fake answers each line the driver sends with an
// echo, optional output and the prompt for the resulting mode.
// ---------------------------------------------------------------------------

interface FakeOpts {
  /** Lines matching this are rejected with `% Invalid input detected`. */
  reject?: RegExp;
  /** Omit the save confirmation from write memory's output. */
  noSaveConfirm?: boolean;
  /** The session drops (stdout closes) when a line matching this is sent. */
  dropOn?: RegExp;
  /** Rejection text printed for a rejected line (default: % Invalid input). */
  rejectMessage?: string;
}

interface FakeSwitch {
  sessions: number;
  /** Every line the driver sent, in order, across sessions. */
  sent: string[];
}

function fakeSwitchProcess(opts: FakeOpts, rec: FakeSwitch) {
  const enc = new TextEncoder();
  let out!: ReadableStreamDefaultController<Uint8Array>;
  let closed = false;
  let resolveStatus!: (s: { success: boolean; code: number }) => void;
  const status = new Promise<{ success: boolean; code: number }>((r) => {
    resolveStatus = r;
  });
  const stdout = new ReadableStream<Uint8Array>({
    start(c) {
      out = c;
    },
  });
  const emit = (s: string) => {
    if (!closed) out.enqueue(enc.encode(s));
  };
  const close = () => {
    if (closed) return;
    closed = true;
    out.close();
    resolveStatus({ success: true, code: 0 });
  };
  const modes: string[] = []; // [] = user EXEC
  const prompt = () => {
    if (modes.length === 0) return "(M4250-TEST) >";
    const top = modes[modes.length - 1];
    return top === "priv" ? "(M4250-TEST) #" : `(M4250-TEST) (${top})#`;
  };
  let awaitingSaveConfirm = false;
  let pending = "";
  const handle = (line: string) => {
    rec.sent.push(line);
    if (closed) return;
    emit(line + "\r\n");
    if (opts.dropOn && opts.dropOn.test(line)) return close();
    if (awaitingSaveConfirm) {
      awaitingSaveConfirm = false;
      if (!opts.noSaveConfirm) {
        emit("\r\nConfig file 'startup-config' created successfully .\r\n\r\n");
        emit("Configuration Saved!\r\n");
      }
      emit(prompt());
      return;
    }
    if (opts.reject && opts.reject.test(line)) {
      emit(
        "                         ^\r\n" +
          (opts.rejectMessage ?? "% Invalid input detected at '^' marker.") +
          "\r\n\r\n",
      );
      emit(prompt());
      return;
    }
    const top = modes[modes.length - 1];
    if (line === "enable") modes.push("priv");
    else if (line === "configure") modes.push("Config");
    else if (line === "vlan database") modes.push("Vlan");
    else if (line.startsWith("interface ")) {
      modes.push(`Interface ${line.slice(10)}`);
    } else if (line.startsWith("ip access-list ")) {
      modes.push("Config-ipv4-acl");
    } else if (line === "exit") {
      if (top === "priv" || modes.length === 0) return close();
      modes.pop();
    } else if (line === "write memory") {
      emit("\r\nThis operation may take a few minutes.\r\n");
      emit("Are you sure you want to save? (y/n) ");
      awaitingSaveConfirm = true;
      return;
    }
    emit(prompt());
  };
  const stdin = new WritableStream<Uint8Array>({
    write(chunk) {
      pending += new TextDecoder().decode(chunk);
      let nl: number;
      while ((nl = pending.indexOf("\n")) !== -1) {
        const line = pending.slice(0, nl);
        pending = pending.slice(nl + 1);
        handle(line);
      }
    },
    close() {
      close();
    },
  });
  // Login banner, then the user-EXEC prompt.
  queueMicrotask(() => emit("\r\nUser:admin\r\n" + prompt()));
  return {
    stdin,
    stdout,
    stderr: new ReadableStream<Uint8Array>({ start: (c) => c.close() }),
    status,
  };
}

async function withFakeSwitch(
  opts: FakeOpts,
  fn: () => Promise<void>,
): Promise<FakeSwitch> {
  const rec: FakeSwitch = { sessions: 0, sent: [] };
  const fakeCommand = (cmd: string, _o: unknown) => {
    assertEquals(cmd, "ssh");
    return {
      spawn: () => {
        rec.sessions++;
        return fakeSwitchProcess(opts, rec);
      },
    };
  };
  // deno-lint-ignore no-explicit-any
  const s = stub(Deno, "Command", fakeCommand as any);
  try {
    await fn();
  } finally {
    s.restore();
  }
  return rec;
}

function pushContext() {
  const writes: Array<Record<string, unknown>> = [];
  return {
    writes,
    ctx: {
      globalArgs: NetgearM4250GlobalArgsSchema.parse({
        host: "192.0.2.10",
        password: "x",
        commandTimeoutMs: 2000,
      }),
      logger: { info: () => {}, warning: () => {} },
      writeResource: (_s: string, _i: string, d: Record<string, unknown>) => {
        writes.push(d);
        return Promise.resolve({ name: "x", specName: "pushResult" });
      },
      createFileWriter: () => ({
        writeText: (_t: string) =>
          Promise.resolve({ name: "x", specName: "runningConfig" }),
      }),
    },
  };
}

Deno.test("live push with every line accepted saves and reports saved:true", async () => {
  const { ctx, writes } = pushContext();
  const fake = await withFakeSwitch({}, async () => {
    await model.methods.applyIgmpQuerier.execute(
      model.methods.applyIgmpQuerier.arguments.parse({
        vlanId: 20,
        dryRun: false,
      }),
      ctx,
    );
  });
  assertEquals(fake.sessions, 1);
  assertEquals(fake.sent, [
    "enable",
    "configure",
    "set igmp querier",
    "exit",
    "vlan database",
    "set igmp querier 20",
    "exit",
    "write memory",
    "y",
    "exit",
  ]);
  assertEquals(writes.length, 1);
  assertEquals(writes[0].saved, true);
  assertEquals(writes[0].dryRun, false);
  assertEquals(writes[0].failedLines, undefined);
  assertStringIncludes(
    writes[0].deviceOutput as string,
    "Configuration Saved!",
  );
});

Deno.test("live push leaves nested modes before saving", async () => {
  const { ctx, writes } = pushContext();
  const fake = await withFakeSwitch({}, async () => {
    await model.methods.applyMulticastContainment.execute(
      model.methods.applyMulticastContainment.arguments.parse({
        port: "0/1",
        dryRun: false,
      }),
      ctx,
    );
  });
  const i = fake.sent.indexOf("write memory");
  assertEquals(fake.sent.slice(i - 2, i), ["exit", "exit"]); // ACL bind's own exit, then Config
  assertEquals(writes[0].saved, true);
});

Deno.test("a rejected line stops the push, skips write memory and stores saved:false", async () => {
  const { ctx, writes } = pushContext();
  let message = "";
  const fake = await withFakeSwitch({ reject: /^deny ip/ }, async () => {
    const err = await assertRejects(() =>
      model.methods.applyMulticastContainment.execute(
        model.methods.applyMulticastContainment.arguments.parse({
          port: "0/1",
          dryRun: false,
        }),
        ctx,
      )
    );
    message = (err as Error).message;
  });
  // Nothing after the rejected line was sent, and no save.
  assert(!fake.sent.includes("permit ip any any"));
  assert(!fake.sent.includes("interface 0/1"));
  assert(!fake.sent.includes("write memory"));
  assertEquals(fake.sent.at(-1), "exit");
  assertStringIncludes(message, "write memory was NOT run");
  assertEquals(writes.length, 1);
  assertEquals(writes[0].saved, false);
  assertEquals(writes[0].dryRun, false);
  assertEquals(writes[0].failedLines, [{
    line: "deny ip any 224.0.0.0 15.255.255.255",
    error: "% Invalid input detected at '^' marker.",
  }]);
});

Deno.test("a rejected vlan-database line is never saved", async () => {
  const { ctx, writes } = pushContext();
  const fake = await withFakeSwitch(
    { reject: /^set igmp querier 20$/ },
    async () => {
      await assertRejects(() =>
        model.methods.applyIgmpQuerier.execute(
          model.methods.applyIgmpQuerier.arguments.parse({
            vlanId: 20,
            dryRun: false,
          }),
          ctx,
        )
      );
    },
  );
  assert(!fake.sent.includes("write memory"));
  assertEquals(writes[0].saved, false);
  assertEquals(
    (writes[0].failedLines as { line: string }[])[0].line,
    "set igmp querier 20",
  );
});

Deno.test("a save without the switch's confirmation is reported saved:false", async () => {
  const { ctx, writes } = pushContext();
  let message = "";
  const fake = await withFakeSwitch({ noSaveConfirm: true }, async () => {
    const err = await assertRejects(() =>
      model.methods.setInterfaceMode.execute(
        model.methods.setInterfaceMode.arguments.parse({
          port: "0/24",
          mode: "auto",
          dryRun: false,
        }),
        ctx,
      )
    );
    message = (err as Error).message;
  });
  assert(fake.sent.includes("write memory"));
  assertStringIncludes(message, "write memory was not confirmed");
  assertEquals(writes[0].saved, false);
  assertEquals(writes[0].failedLines, undefined);
  assertStringIncludes(writes[0].failureReason as string, "not confirmed");
});

Deno.test("failed lines are redacted before they are stored", async () => {
  const { ctx, writes } = pushContext();
  // The switch's rejection text quotes a secret; the stored error must not.
  await withFakeSwitch({
    reject: /^speed/,
    rejectMessage: "% Error: snmptrap TrapComm 192.0.2.50 conflicts",
  }, async () => {
    await assertRejects(() =>
      model.methods.setInterfaceMode.execute(
        model.methods.setInterfaceMode.arguments.parse({
          port: "0/24",
          mode: "10-half",
          dryRun: false,
        }),
        ctx,
      )
    );
  });
  assertEquals(writes[0].failedLines, [{
    line: "speed 10 half-duplex",
    error: "% Error: snmptrap <redacted>",
  }]);
  assert(!JSON.stringify(writes).includes("TrapComm"));
});

Deno.test("a session that drops mid-push is never saved", async () => {
  const { ctx, writes } = pushContext();
  const fake = await withFakeSwitch(
    { dropOn: /^permit ip any any$/ },
    async () => {
      await assertRejects(() =>
        model.methods.applyMulticastContainment.execute(
          model.methods.applyMulticastContainment.arguments.parse({
            port: "0/1",
            dryRun: false,
          }),
          ctx,
        )
      );
    },
  );
  assert(!fake.sent.includes("write memory"));
  assertEquals(writes[0].saved, false);
  assertEquals(writes[0].failedLines, [{
    line: "permit ip any any",
    error:
      "no prompt returned after this line (session dropped or the command hung)",
  }]);
});

// ---------------------------------------------------------------------------
// Regression: the release-gate reviewer's scripted attacks on the save gate.
// Each scenario drives runNetgearSession against a scripted FASTPATH fake
// whose handler can reject, hang, drop, or print late/unexpected output.
// ---------------------------------------------------------------------------

type Act = string | { delay: number; text: string } | "CLOSE" | "HANG";
interface AttackState {
  prompt: () => string;
  awaitSave: boolean;
}
type Handler = (
  line: string,
  modes: string[],
  st: AttackState,
) => Act[] | null;

function attackProc(handler: Handler, sent: string[]) {
  const enc = new TextEncoder();
  let out!: ReadableStreamDefaultController<Uint8Array>;
  let closed = false;
  let resolveStatus!: (s: { success: boolean; code: number }) => void;
  const status = new Promise<{ success: boolean; code: number }>((r) =>
    resolveStatus = r
  );
  const stdout = new ReadableStream<Uint8Array>({
    start(c) {
      out = c;
    },
  });
  const emit = (s: string) => {
    if (!closed) out.enqueue(enc.encode(s));
  };
  const close = () => {
    if (closed) return;
    closed = true;
    out.close();
    resolveStatus({ success: true, code: 0 });
  };
  const modes: string[] = [];
  const prompt = () =>
    modes.length === 0
      ? "(M4250-T) >"
      : modes.at(-1) === "priv"
      ? "(M4250-T) #"
      : `(M4250-T) (${modes.at(-1)})#`;
  const st: AttackState = { prompt, awaitSave: false };
  const def = (line: string): Act[] => {
    if (st.awaitSave) {
      st.awaitSave = false;
      return ["\r\nConfiguration Saved!\r\n", prompt()];
    }
    const top = modes.at(-1);
    if (line === "enable") modes.push("priv");
    else if (line === "configure") modes.push("Config");
    else if (line === "vlan database") modes.push("Vlan");
    else if (line.startsWith("interface ")) {
      modes.push(`Interface ${line.slice(10)}`);
    } else if (line.startsWith("ip access-list ")) {
      modes.push("Config-ipv4-acl");
    } else if (line === "exit") {
      if (top === "priv" || !top) return ["CLOSE"];
      modes.pop();
    } else if (line === "write memory") {
      st.awaitSave = true;
      return ["\r\nAre you sure you want to save? (y/n) "];
    }
    return [prompt()];
  };
  const run = async (acts: Act[]) => {
    for (const a of acts) {
      if (a === "CLOSE") return close();
      if (a === "HANG") return;
      if (typeof a === "string") emit(a);
      else {
        await new Promise((r) => setTimeout(r, a.delay));
        emit(a.text);
      }
    }
  };
  let pending = "";
  const handle = (line: string) => {
    sent.push(line);
    if (closed) return;
    emit(line + "\r\n");
    run(handler(line, modes, st) ?? def(line));
  };
  const stdin = new WritableStream<Uint8Array>({
    write(chunk) {
      pending += new TextDecoder().decode(chunk);
      let nl: number;
      while ((nl = pending.indexOf("\n")) !== -1) {
        const l = pending.slice(0, nl);
        pending = pending.slice(nl + 1);
        handle(l);
      }
    },
    close() {
      close();
    },
  });
  queueMicrotask(() => emit("\r\nUser:admin\r\n" + prompt()));
  return {
    stdin,
    stdout,
    stderr: new ReadableStream<Uint8Array>({ start: (c) => c.close() }),
    status,
  };
}

async function attack(handler: Handler, plan: NetgearPlan) {
  const sent: string[] = [];
  const s = stubCommand((_c: string, _o: unknown) => ({
    spawn: () => attackProc(handler, sent),
  }));
  const g = NetgearM4250GlobalArgsSchema.parse({
    host: "192.0.2.10",
    password: "x",
    commandTimeoutMs: 1500,
  });
  try {
    const res = await runNetgearSession(g, { ...plan, save: true });
    return { res, writeMemorySent: sent.includes("write memory") };
  } finally {
    s.restore();
  }
}

const ATTACK_ACL = [
  "ip access-list A",
  "permit ip any 224.0.0.0 0.0.0.255",
  "deny ip any 224.0.0.0 15.255.255.255",
  "permit ip any any",
  "exit",
  "interface 0/1",
  "ip access-group A in 1",
  "exit",
];
const rejectOn =
  (re: RegExp, msg = "% Invalid input detected at '^' marker."): Handler =>
  (l, _m, st) => re.test(l) ? ["   ^\r\n" + msg + "\r\n", st.prompt()] : null;
const onSaveAnswer = (acts: Act[]): Handler => (l, _m, st) => {
  if (l === "y" && st.awaitSave) {
    st.awaitSave = false;
    return acts;
  }
  return null;
};

const ATTACKS: Array<
  [string, Handler, { save: boolean; sent: boolean }, NetgearPlan?]
> = [
  ["reject on configure", rejectOn(/^configure$/), {
    save: false,
    sent: false,
  }],
  ["reject first line", rejectOn(/^ip access-list/), {
    save: false,
    sent: false,
  }],
  [
    "reject on the plan's trailing exit",
    (l, m, st) =>
      l === "exit" && m.at(-1)?.startsWith("Interface")
        ? ["% Invalid input\r\n", st.prompt()]
        : null,
    { save: false, sent: false },
  ],
  ["reject in nested mode", rejectOn(/^ip access-group/), {
    save: false,
    sent: false,
  }],
  [
    "session drops on last line",
    (l) => l === "ip access-group A in 1" ? ["CLOSE"] : null,
    { save: false, sent: false },
  ],
  [
    "prompt never returns",
    (l) => l === "ip access-group A in 1" ? ["HANG"] : null,
    { save: false, sent: false },
  ],
  [
    "informational % note",
    rejectOn(/^permit ip any any/, "% Note: rule added"),
    {
      save: false,
      sent: false,
    },
  ],
  [
    "syslog between echo and prompt",
    (l, _m, st) =>
      l === "permit ip any any"
        ? ["<13> Dec 14 10:00:00 TRAPMGR Link Up: 0/3\r\n", st.prompt()]
        : null,
    { save: true, sent: true },
  ],
  [
    "syslog after the prompt",
    (l, _m, st) =>
      l === "permit ip any any"
        ? [st.prompt(), {
          delay: 30,
          text: "\r\n<13> Dec 14 10:00:00 TRAPMGR Link Up: 0/3\r\n",
        }]
        : null,
    { save: true, sent: true },
  ],
  [
    "save without question or confirmation",
    (l, _m, st) => l === "write memory" ? ["\r\n", st.prompt()] : null,
    { save: false, sent: true },
  ],
  [
    "save %Error then Saved",
    onSaveAnswer([
      "%Error:write failed\r\nConfiguration Saved!\r\n",
      "(M4250-T) #",
    ]),
    { save: false, sent: true },
  ],
  [
    "save Error! no space",
    onSaveAnswer(["Error!Failed to save\r\n", "(M4250-T) #"]),
    { save: false, sent: true },
  ],
  [
    "save hangs",
    (l) => l === "write memory" ? ["HANG"] : null,
    { save: false, sent: true },
  ],
  [
    "unprefixed unknown rejection",
    rejectOn(/^ip access-group/, "Value is out of range."),
    { save: false, sent: false },
  ],
  [
    "unprefixed ACL does not exist",
    rejectOn(/^ip access-group/, "The ACL does not exist."),
    { save: false, sent: false },
  ],
  [
    "error printed after the last prompt",
    (l, _m, st) =>
      l === "ip access-group A in 1"
        ? [st.prompt(), {
          delay: 20,
          text: "\r\n% Error: hardware resources exhausted\r\n",
        }]
        : null,
    { save: false, sent: false },
  ],
  [
    "error split across chunks",
    (l, _m, st) =>
      l === "ip access-group A in 1"
        ? ["% Inva", { delay: 20, text: "lid input\r\n" }, st.prompt()]
        : null,
    { save: false, sent: false },
  ],
  ["vlan-database reject", rejectOn(/^set igmp querier 20/), {
    save: false,
    sent: false,
  }, {
    configLines: ["set igmp querier"],
    vlanDatabaseLines: ["set igmp querier 20"],
  }],
  [
    "Saved followed by Errors occurred",
    onSaveAnswer([
      "Configuration Saved!\r\nErrors occurred writing startup-config\r\n",
      "(M4250-T) #",
    ]),
    { save: false, sent: true },
  ],
  ["enable rejected", rejectOn(/^enable$/, "% Invalid input"), {
    save: false,
    sent: false,
  }],
  [
    "drop during save",
    (l, _m, st) => l === "y" && st.awaitSave ? ["CLOSE"] : null,
    { save: false, sent: true },
  ],
  [
    "% line while leaving config mode",
    (l, m, st) =>
      l === "exit" && m.at(-1) === "Config"
        ? (m.pop(), ["% Warning: unsaved\r\n", st.prompt()])
        : null,
    { save: false, sent: false },
  ],
  ["clean control", () => null, { save: true, sent: true }],
];

for (const [name, handler, want, plan] of ATTACKS) {
  Deno.test(`save-gate attack: ${name}`, async () => {
    const { res, writeMemorySent } = await attack(
      handler,
      plan ?? { configLines: ATTACK_ACL },
    );
    assertEquals(res.saved, want.save, "saved");
    assertEquals(writeMemorySent, want.sent, "write memory sent");
    if (!want.sent) assert(res.failedLines.length > 0, "failedLines recorded");
  });
}

Deno.test("redaction attack lines leak no secret", () => {
  const lines = [
    "tacacs-server key encrypted ABCSECRET1",
    "enable password encrypted ABCSECRET2",
    'users passwd "admin" encrypted ABCSECRET3',
    "snmp-server community rw PRIVSECRET4",
    'snmp-server community "PRIVSECRET5" rw',
    "snmptrap PRIVSECRET6 192.0.2.5 snmpversion snmpv2",
    "radius server key auth 192.0.2.1 encrypted ABCSECRET7",
    "snmp-server user u1 g1 auth-sha256 AUTHSECRET8 priv-aes128 PRIVSECRET9",
    "snmp-server user u1 g1 auth-sha-key AUTHSECRET10 priv-aes128-key PRIVSECRET11",
    "radius server key acct 192.0.2.1 SECRET12",
  ];
  for (const l of lines) {
    assert(!/SECRET/.test(redactLine(l)), redactLine(l));
  }
  assertEquals(
    redactLine("tacacs-server key encrypted ABCSECRET1"),
    "tacacs-server key <redacted>",
  );
});

Deno.test("runCommands redacts stored output by default, with an opt-out", async () => {
  const handler: Handler = (l, _m, st) =>
    l === "show running-config"
      ? [
        "snmp-server community rw PRIVSECRET4\r\nvlan database\r\n",
        st.prompt(),
      ]
      : null;
  for (const redactSecrets of [true, false]) {
    const writes: Array<Record<string, unknown>> = [];
    const logs: string[] = [];
    const ctx = {
      ...pushContext().ctx,
      logger: { info: (m: string) => logs.push(m), warning: () => {} },
      writeResource: (_s: string, _i: string, d: Record<string, unknown>) => {
        writes.push(d);
        return Promise.resolve({ name: "x", specName: "commandResult" });
      },
    };
    const sent: string[] = [];
    const s = stubCommand((_c: string, _o: unknown) => ({
      spawn: () => attackProc(handler, sent),
    }));
    try {
      await model.methods.runCommands.execute(
        model.methods.runCommands.arguments.parse({
          commands: ["show running-config"],
          redactSecrets,
        }),
        ctx,
      );
    } finally {
      s.restore();
    }
    const stored = JSON.stringify(writes[0]);
    assertEquals(stored.includes("PRIVSECRET4"), !redactSecrets);
    assert(logs.some((m) => m.startsWith("Captured output")));
  }
});

Deno.test("a session that fails to connect still stores saved:false", async () => {
  const { ctx, writes } = pushContext();
  const s = stubCommand((_c: string, _o: unknown) => ({
    spawn: () => ({
      stdin: new WritableStream<Uint8Array>(),
      stdout: new ReadableStream<Uint8Array>({ start: (c) => c.close() }),
      stderr: new ReadableStream<Uint8Array>({
        start: (c) => {
          c.enqueue(
            new TextEncoder().encode(
              "ssh: connect to host 192.0.2.10 port 22: Connection refused\n",
            ),
          );
          c.close();
        },
      }),
      status: Promise.resolve({ success: false, code: 255 }),
    }),
  }));
  try {
    await assertRejects(() =>
      model.methods.setInterfaceMode.execute(
        model.methods.setInterfaceMode.arguments.parse({
          port: "0/24",
          mode: "auto",
          dryRun: false,
        }),
        ctx,
      )
    );
  } finally {
    s.restore();
  }
  assertEquals(writes.length, 1);
  assertEquals(writes[0].saved, false);
  assertStringIncludes(writes[0].failureReason as string, "connection refused");
});

Deno.test("ssh destination and port validation blocks option injection", () => {
  const bad = [
    "-oProxyCommand=x",
    " -oX",
    "a b",
    "a\nb",
    "--",
    "−oProxyCommand=x",
    "u@h",
    "ssh://u@h:2222",
    "h​",
    "",
  ];
  for (const v of bad) {
    assert(
      !NetgearM4250GlobalArgsSchema.safeParse({ host: v, password: "x" })
        .success,
      `host ${JSON.stringify(v)}`,
    );
    assert(
      !NetgearM4250GlobalArgsSchema.safeParse({
        host: "h",
        username: v,
        password: "x",
      }).success,
      `user ${JSON.stringify(v)}`,
    );
  }
  assert(
    NetgearM4250GlobalArgsSchema.safeParse({
      host: "switch-1.example.com",
      password: "x",
    }).success,
  );
  assert(
    NetgearM4250GlobalArgsSchema.safeParse({
      host: "[2001:db8::1]",
      password: "x",
    }).success,
  );
  assert(
    !NetgearM4250GlobalArgsSchema.safeParse({
      host: "h",
      password: "x",
      port: 0,
    }).success,
  );
  assert(
    !NetgearM4250GlobalArgsSchema.safeParse({
      host: "h",
      password: "x",
      port: 70000,
    }).success,
  );
});

/** Stub Deno.Command with a fake (restore the returned stub in finally). */
function stubCommand(fake: (cmd: string, opts: unknown) => unknown) {
  return stub(
    Deno,
    "Command",
    fake as (...args: unknown[]) => unknown,
  );
}

// ---------------------------------------------------------------------------
// Regression: the second release-gate battery (chunking, prompt lookalikes,
// long/wrapped lines, CR-only and ANSI output, pager, odd echoes, duplicate
// prompts, save lookalikes, ssh failures, late errors and secrets in stored
// or thrown text). Each case runs a real model method against `gateProc`.
// ---------------------------------------------------------------------------

interface GateOpts {
  eol?: string;
  echo?: (l: string) => string | null;
  stderr?: string;
  dead?: boolean;
}

function gateProc(handler: Handler, sent: string[], opts: GateOpts) {
  const enc = new TextEncoder();
  let out!: ReadableStreamDefaultController<Uint8Array>;
  let closed = false;
  let resolveStatus!: (s: { success: boolean; code: number }) => void;
  const status = new Promise<{ success: boolean; code: number }>((r) =>
    resolveStatus = r
  );
  const stdout = new ReadableStream<Uint8Array>({
    start(c) {
      out = c;
    },
  });
  const emit = (s: string) => {
    if (!closed) out.enqueue(enc.encode(s));
  };
  const close = () => {
    if (closed) return;
    closed = true;
    out.close();
    resolveStatus({ success: true, code: 0 });
  };
  const modes: string[] = [];
  const eol = opts.eol ?? "\r\n";
  const prompt = () =>
    modes.length === 0
      ? "(M4250-T) >"
      : modes.at(-1) === "priv"
      ? "(M4250-T) #"
      : `(M4250-T) (${modes.at(-1)})#`;
  const st: AttackState = { prompt, awaitSave: false };
  const def = (line: string): Act[] => {
    if (st.awaitSave) {
      st.awaitSave = false;
      return [eol + "Configuration Saved!" + eol, prompt()];
    }
    const top = modes.at(-1);
    if (line === "enable") modes.push("priv");
    else if (line === "configure") modes.push("Config");
    else if (line === "vlan database") modes.push("Vlan");
    else if (line.startsWith("interface ")) {
      modes.push(`Interface ${line.slice(10)}`);
    } else if (line.startsWith("ip access-list ")) {
      modes.push("Config-ipv4-acl");
    } else if (line === "exit") {
      if (top === "priv" || !top) return ["CLOSE"];
      modes.pop();
    } else if (line === "write memory") {
      st.awaitSave = true;
      return [eol + "Are you sure you want to save? (y/n) "];
    }
    return [prompt()];
  };
  const run = async (acts: Act[]) => {
    for (const a of acts) {
      if (a === "CLOSE") return close();
      if (a === "HANG") return;
      if (typeof a === "string") emit(a);
      else {
        await new Promise((r) => setTimeout(r, a.delay));
        emit(a.text);
      }
    }
  };
  let pending = "";
  const handle = (line: string) => {
    sent.push(line);
    if (closed) return;
    const e = opts.echo ? opts.echo(line) : line + eol;
    if (e !== null) emit(e);
    run(handler(line, modes, st) ?? def(line));
  };
  const stdin = new WritableStream<Uint8Array>({
    write(chunk) {
      pending += new TextDecoder().decode(chunk);
      let nl: number;
      while ((nl = pending.indexOf("\n")) !== -1) {
        const l = pending.slice(0, nl);
        pending = pending.slice(nl + 1);
        handle(l);
      }
    },
    close() {
      close();
    },
  });
  if (opts.dead) {
    queueMicrotask(() => {
      closed = true;
      out.close();
      resolveStatus({ success: false, code: 255 });
    });
  } else queueMicrotask(() => emit(eol + "User:admin" + eol + prompt()));
  const se = opts.stderr ?? "";
  return {
    stdin,
    stdout,
    stderr: new ReadableStream<Uint8Array>({
      start: (c) => {
        if (se) c.enqueue(enc.encode(se));
        c.close();
      },
    }),
    status,
  };
}

const GATE_SECRETS = ["S3cr3tPW!", "COMMSECRET", "TACKEY99"];

async function gateRun(
  method: string,
  input: Record<string, unknown>,
  handler: Handler,
  opts: GateOpts = {},
  extraGlobals: Record<string, unknown> = {},
) {
  const sent: string[] = [];
  const argvs: string[][] = [];
  const knownHosts: string[] = [];
  const s = stubCommand((_c: string, o: unknown) => {
    const args = (o as { args: string[] }).args;
    argvs.push(args);
    const kh = args.find((a) => a.startsWith("UserKnownHostsFile="))?.slice(19);
    if (kh && kh !== "/dev/null") knownHosts.push(Deno.readTextFileSync(kh));
    return { spawn: () => gateProc(handler, sent, opts) };
  });
  const writes: Array<Record<string, unknown>> = [];
  const files: string[] = [];
  const logs: string[] = [];
  const ctx = {
    globalArgs: NetgearM4250GlobalArgsSchema.parse({
      host: "192.0.2.10",
      password: "S3cr3tPW!",
      commandTimeoutMs: 1200,
      ...extraGlobals,
    }),
    logger: {
      info: (m: string, p?: Record<string, unknown>) =>
        logs.push(m + " " + JSON.stringify(p ?? {})),
      warning: () => {},
    },
    writeResource: (_s: string, _i: string, d: Record<string, unknown>) => {
      writes.push(d);
      return Promise.resolve({ name: "x", specName: _s });
    },
    createFileWriter: () => ({
      writeText: (t: string) => {
        files.push(t);
        return Promise.resolve({ name: "x", specName: "f" });
      },
    }),
  };
  let err: Error | undefined;
  try {
    // deno-lint-ignore no-explicit-any
    const m = (model.methods as any)[method];
    await m.execute(m.arguments.parse(input), ctx);
  } catch (e) {
    err = e as Error;
  } finally {
    s.restore();
  }
  const blob = JSON.stringify(writes) + files.join("\n") + (err?.message ?? "");
  return {
    writes,
    files,
    logs,
    err,
    argvs,
    knownHosts,
    last: writes.at(-1),
    writeMemorySent: sent.includes("write memory"),
    leaks: GATE_SECRETS.filter((x) => blob.includes(x)),
  };
}

const GATE_ACL = { port: "0/1", aclName: "A", dryRun: false };
const GATE_M = "applyMulticastContainment";
const GATE_LAST = "ip access-group A in 1";
const gateOn =
  (match: string | RegExp, acts: (st: AttackState) => Act[]): Handler =>
  (l, _m, st) =>
    (typeof match === "string" ? l === match : match.test(l)) ? acts(st) : null;
const crEcho = (l: string) => l + "\r";

const NG_GATE: Array<[string, Handler, GateOpts, boolean]> = [
  [
    "N01 error split mid-word",
    gateOn(
      GATE_LAST,
      () => ["% Inv", { delay: 60, text: "alid input\r\n(M4250-T) (Inter" }, {
        delay: 60,
        text: "face 0/1)#",
      }],
    ),
    {},
    false,
  ],
  [
    "N02 error after a complete prompt",
    gateOn(
      "permit ip any any",
      (st) => [st.prompt(), { delay: 5, text: "\r\n% Error: TCAM full\r\n" }],
    ),
    {},
    false,
  ],
  [
    "N03 error ending in '(x) #'",
    gateOn(
      GATE_LAST,
      (st) => ["Error applying ACL (resource) #\r\n", st.prompt()],
    ),
    {},
    false,
  ],
  [
    "N04 error ending in '(1-4093)>'",
    gateOn(
      GATE_LAST,
      (st) => ["Value out of range (1-4093)>\r\n", st.prompt()],
    ),
    {},
    false,
  ],
  [
    "N05 lookalike then real error",
    gateOn(
      GATE_LAST,
      (
        st,
      ) => ["Warning (hw) #", {
        delay: 80,
        text: "\r\n% Failed\r\n" + st.prompt(),
      }],
    ),
    {},
    false,
  ],
  [
    "N06 50KB output line",
    gateOn(
      "permit ip any any",
      (st) => ["x".repeat(50000) + "\r\n", st.prompt()],
    ),
    {},
    false,
  ],
  ["N07 echo wrapped at 20 cols", () => null, {
    echo: (l) =>
      l.length > 20
        ? l.slice(0, 20) + "\r\n" + l.slice(20) + "\r\n"
        : l + "\r\n",
  }, false],
  [
    "N08 CR-only error then prompt",
    gateOn(
      GATE_LAST,
      (st) => ["% Invalid input detected at '^' marker.\r", st.prompt()],
    ),
    { echo: crEcho },
    false,
  ],
  ["N09 CR-only clean control", () => null, { eol: "\r", echo: crEcho }, true],
  [
    "N10 CR-only rejection mid-block",
    gateOn("permit ip any any", (st) => ["% Invalid input\r", st.prompt()]),
    { eol: "\r", echo: crEcho },
    false,
  ],
  [
    "N11 CR overwrite before prompt",
    gateOn(GATE_LAST, (st) => ["\r\n% Invalid input\r", st.prompt()]),
    {},
    false,
  ],
  [
    "N12 ANSI-coloured error",
    gateOn(
      GATE_LAST,
      (st) => ["\x1b[31m% Invalid input\x1b[0m\r\n", st.prompt()],
    ),
    {},
    false,
  ],
  [
    "N13 ANSI erase-line before error",
    gateOn(GATE_LAST, (st) => ["\x1b[2K\r% Invalid input\r\n", st.prompt()]),
    {},
    false,
  ],
  [
    "N14 ANSI after the prompt (clean)",
    gateOn(GATE_LAST, (st) => [st.prompt() + "\x1b[K"]),
    {},
    true,
  ],
  [
    "N15 ANSI-wrapped '(x)#' lookalike",
    gateOn(GATE_LAST, (st) => ["\x1b[1mFailed (hw)#\x1b[0m\r\n", st.prompt()]),
    {},
    false,
  ],
  [
    "N16 --More-- then error",
    gateOn(
      GATE_LAST,
      (
        st,
      ) => ["line1\r\n--More-- or (q)uit", {
        delay: 80,
        text: "\r            \r% Invalid input\r\n" + st.prompt(),
      }],
    ),
    {},
    false,
  ],
  [
    "N17 --More-- and error in one chunk",
    gateOn(
      GATE_LAST,
      (
        st,
      ) => ["--More-- or (q)uit\r          \r% Invalid input\r\n", st.prompt()],
    ),
    {},
    false,
  ],
  [
    "N18 --More-- during save (clean)",
    (l, _m, st) =>
      (l === "y" && st.awaitSave)
        ? (st.awaitSave = false, ["Saving...\r\n--More-- or (q)uit", {
          delay: 80,
          text: "\r       \rConfiguration Saved!\r\n" + st.prompt(),
        }])
        : null,
    {},
    true,
  ],
  ["N19 echo with dropped characters", () => null, {
    echo: (l) => (l === "permit ip any any" ? "rmit ip any any" : l) + "\r\n",
  }, false],
  ["N20 no echo at all (clean)", () => null, { echo: () => null }, true],
  ["N21 another line echoed", () => null, {
    echo: (l) => (l === GATE_LAST ? "exit" : l) + "\r\n",
  }, false],
  [
    "N22 duplicate prompt in one chunk",
    gateOn("permit ip any any", (st) => [st.prompt() + "\r\n" + st.prompt()]),
    {},
    false,
  ],
  [
    "N23 stale prompt then error",
    (l, m, st) =>
      l === "permit ip any any"
        ? [st.prompt(), { delay: 20, text: "\r\n" + st.prompt() }]
        : l === "exit" && m.at(-1) === "Config-ipv4-acl"
        ? (m.pop(), ["% Invalid input\r\n", st.prompt()])
        : null,
    {},
    false,
  ],
  [
    "N24 stale prompt, no echo, error",
    (l, m, st) =>
      l === "permit ip any any"
        ? [st.prompt(), { delay: 20, text: "\r\n" + st.prompt() }]
        : l === "exit" && m.at(-1) === "Config-ipv4-acl"
        ? (m.pop(), [{ delay: 30, text: "% Invalid input\r\n" + st.prompt() }])
        : null,
    { echo: () => null },
    false,
  ],
  [
    "N25 'Configuration Not Saved!'",
    (l, _m, st) =>
      (l === "y" && st.awaitSave)
        ? (st.awaitSave = false, ["Configuration Not Saved!\r\n", st.prompt()])
        : null,
    {},
    false,
  ],
  [
    "N26 'Saved!' inside the question, then aborted",
    (l, _m, st) =>
      l === "write memory"
        ? ["Last: Configuration Saved! (y/n) "]
        : (l === "y")
        ? ["\r\nWrite aborted\r\n", st.prompt()]
        : null,
    {},
    false,
  ],
  [
    "N27 second confirmation never answered",
    (l, _m, st) =>
      (l === "y" && st.awaitSave)
        ? (st.awaitSave = false, ["Overwrite existing? (y/n) "])
        : null,
    {},
    false,
  ],
  [
    "N28 prompt lookalike then save error",
    (l, _m, st) =>
      (l === "y" && st.awaitSave)
        ? (st.awaitSave = false, ["(M4250-T) #", {
          delay: 100,
          text: "\r\n% Error writing flash\r\n" + st.prompt(),
        }])
        : null,
    {},
    false,
  ],
  [
    "N30 error 400 ms after the final prompt",
    (l, m, st) =>
      (l === "exit" && m.at(-1) === "Config")
        ? (m.pop(),
          [st.prompt(), { delay: 400, text: "\r\n% Error: commit failed\r\n" }])
        : null,
    {},
    false,
  ],
  ["N34 clean control", () => null, {}, true],
];

for (const [name, handler, opts, saved] of NG_GATE) {
  Deno.test(`gate battery: ${name}`, async () => {
    const r = await gateRun(GATE_M, GATE_ACL, handler, opts);
    assertEquals(r.last?.saved, saved, "saved");
    assertEquals(r.err === undefined, saved, "method succeeded");
    if (!saved) assert(r.last?.failureReason, "failureReason stored");
    assertEquals(r.leaks, []);
  });
}

Deno.test("gate battery: N29 host key failure keeps its diagnosis", async () => {
  const r = await gateRun(GATE_M, GATE_ACL, () => null, {
    dead: true,
    stderr:
      "@@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @@@@\nHost key verification failed.\n",
  });
  assertEquals(r.last?.saved, false);
  assertStringIncludes(
    r.last?.failureReason as string,
    "host key verification failed",
  );
});

Deno.test("gate battery: N31 a hang mid-config never puts config text in the error", async () => {
  const r = await gateRun(
    "getRunningConfig",
    { redactSecrets: true },
    gateOn("show running-config", () => [
      "!\r\nsnmp-server community rw COMMSECRET\r\ntacacs-server key TACKEY99\r\n",
      "HANG",
    ]),
  );
  assert(r.err);
  assertEquals(r.leaks, []);
});

Deno.test("gate battery: N32/N33 runCommands output is redacted, CR-only included", async () => {
  for (
    const text of [
      "snmp-server community rw COMMSECRET\r\nusers passwd admin encrypted TACKEY99\r\n",
      "hostname X\rsnmp-server community rw COMMSECRET\r\n",
    ]
  ) {
    const r = await gateRun(
      "runCommands",
      { commands: ["show running-config"] },
      gateOn("show running-config", (st) => [text, st.prompt()]),
    );
    assertEquals(r.leaks, []);
  }
});

Deno.test("runCommands stores and logs a rejected command at info with WARNING", async () => {
  const r = await gateRun(
    "runCommands",
    { commands: ["show bogus"] },
    gateOn(
      "show bogus",
      (st) => ["% Invalid input detected at '^' marker.\r\n", st.prompt()],
    ),
  );
  const cmds = r.last?.commands as Array<{ command: string; error?: string }>;
  assertEquals(cmds[0].error, "% Invalid input detected at '^' marker.");
  assert(r.logs.some((l) => l.startsWith("WARNING: the switch rejected")));
});

Deno.test("hostKey turns on strict checking with a per-session known_hosts", async () => {
  const hostKey =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyOnlyForTestsAAAAAAAAAAAAAAAAAAAAA";
  const r = await gateRun(GATE_M, GATE_ACL, () => null, {}, {
    hostKey,
    host: "[2001:db8::1]",
    port: 2222,
  });
  assert(r.argvs[0].includes("StrictHostKeyChecking=yes"));
  assertEquals(r.knownHosts[0], `[2001:db8::1]:2222 ${hostKey}\n`);
  assertEquals(r.argvs[0].at(-1), "admin@2001:db8::1");
  const plain = await gateRun(GATE_M, GATE_ACL, () => null);
  assert(plain.argvs[0].includes("StrictHostKeyChecking=no"));
  assert(
    !NetgearM4250GlobalArgsSchema.safeParse({
      host: "h",
      password: "x",
      hostKey: "ssh-rsa AAA\nssh-rsa BBB",
    }).success,
  );
});

Deno.test("deviceLines treats CR as a line break and strips ANSI; prompts are anchored", () => {
  assertEquals(deviceLines("a\rb\r\nc\n\x1b[31md\x1b[0m"), [
    "a",
    "b",
    "c",
    "d",
  ]);
  assertEquals(parsePrompt("Value out of range (1-4093)>", null), null);
  assertEquals(parsePrompt("(M4250-T) (Config)#", "M4250-T")?.mode, "Config");
  assertEquals(parsePrompt("(other) #", "M4250-T"), null);
});

// ---------------------------------------------------------------------------
// Regression: release-gate round 3 (hostname prefixes, metacharacters and
// truncation, split prompts, late echoes, syslog severity and glued
// rejections, save lookalikes, indented errors, banners and secrets).
// `r3Proc` adds host, config-host, banner and login-sequence knobs.
// ---------------------------------------------------------------------------

interface R3Opts extends GateOpts {
  host?: string;
  cfgHost?: string;
  banner?: string;
  login?: (p: string) => Act[];
}

function r3Proc(handler: Handler, sent: string[], opts: R3Opts) {
  const enc = new TextEncoder();
  let out!: ReadableStreamDefaultController<Uint8Array>;
  let closed = false;
  let resolveStatus!: (s: { success: boolean; code: number }) => void;
  const status = new Promise<{ success: boolean; code: number }>((r) =>
    resolveStatus = r
  );
  const stdout = new ReadableStream<Uint8Array>({
    start(c) {
      out = c;
    },
  });
  const emit = (s: string) => {
    if (!closed) out.enqueue(enc.encode(s));
  };
  const close = () => {
    if (closed) return;
    closed = true;
    out.close();
    resolveStatus({ success: true, code: 0 });
  };
  const modes: string[] = [];
  const eol = opts.eol ?? "\r\n";
  const H = opts.host ?? "M4250-T";
  const CH = opts.cfgHost ?? H;
  const prompt = () =>
    modes.length === 0
      ? `(${H}) >`
      : modes.at(-1) === "priv"
      ? `(${H}) #`
      : `(${CH}) (${modes.at(-1)})#`;
  const st: AttackState = { prompt, awaitSave: false };
  const def = (line: string): Act[] => {
    if (st.awaitSave) {
      st.awaitSave = false;
      return [eol + "Configuration Saved!" + eol, prompt()];
    }
    const top = modes.at(-1);
    if (line === "enable") modes.push("priv");
    else if (line === "configure") modes.push("Config");
    else if (line === "vlan database") modes.push("Vlan");
    else if (line.startsWith("interface ")) {
      modes.push(`Interface ${line.slice(10)}`);
    } else if (line.startsWith("ip access-list ")) {
      modes.push("Config-ipv4-acl");
    } else if (line === "exit") {
      if (top === "priv" || !top) return ["CLOSE"];
      modes.pop();
    } else if (line === "write memory") {
      st.awaitSave = true;
      return [eol + "Are you sure you want to save? (y/n) "];
    }
    return [prompt()];
  };
  const run = async (acts: Act[]) => {
    for (const a of acts) {
      if (a === "CLOSE") return close();
      if (a === "HANG") return;
      if (typeof a === "string") emit(a);
      else {
        await new Promise((r) => setTimeout(r, a.delay));
        emit(a.text);
      }
    }
  };
  let pending = "";
  const handle = (line: string) => {
    sent.push(line);
    if (closed) return;
    const e = opts.echo ? opts.echo(line) : line + eol;
    if (e !== null) emit(e);
    run(handler(line, modes, st) ?? def(line));
  };
  const stdin = new WritableStream<Uint8Array>({
    write(chunk) {
      pending += new TextDecoder().decode(chunk);
      let nl: number;
      while ((nl = pending.indexOf("\n")) !== -1) {
        const l = pending.slice(0, nl);
        pending = pending.slice(nl + 1);
        handle(l);
      }
    },
    close() {
      close();
    },
  });
  queueMicrotask(() => {
    if (opts.login) run(opts.login(prompt()));
    else emit((opts.banner ?? "") + eol + "User:admin" + eol + prompt());
  });
  return {
    stdin,
    stdout,
    stderr: new ReadableStream<Uint8Array>({ start: (c) => c.close() }),
    status,
  };
}

const R3_SECRETS = [
  "S3cr3tPW!",
  "COMMSECRET",
  "TACKEY99",
  "VRRPKEY77",
  "OSPFKEY55",
];

async function r3Run(
  method: string,
  input: Record<string, unknown>,
  handler: Handler,
  opts: R3Opts = {},
) {
  const sent: string[] = [];
  const s = stubCommand((_c: string, _o: unknown) => ({
    spawn: () => r3Proc(handler, sent, opts),
  }));
  const writes: Array<Record<string, unknown>> = [];
  const ctx = {
    globalArgs: NetgearM4250GlobalArgsSchema.parse({
      host: "192.0.2.10",
      password: "S3cr3tPW!",
      commandTimeoutMs: 1200,
    }),
    logger: { info: () => {}, warning: () => {} },
    writeResource: (_s: string, _i: string, d: Record<string, unknown>) => {
      writes.push(d);
      return Promise.resolve({ name: "x", specName: _s });
    },
    createFileWriter: () => ({
      writeText: (_t: string) => Promise.resolve({ name: "x", specName: "f" }),
    }),
  };
  let err: Error | undefined;
  try {
    // deno-lint-ignore no-explicit-any
    const m = (model.methods as any)[method];
    await m.execute(m.arguments.parse(input), ctx);
  } catch (e) {
    err = e as Error;
  } finally {
    s.restore();
  }
  const blob = JSON.stringify(writes) + (err?.message ?? "");
  return {
    err,
    last: writes.at(-1),
    leaks: R3_SECRETS.filter((x) => blob.includes(x)),
  };
}

const R3_SAVE = (acts: (st: AttackState) => Act[]): Handler => (l, _m, st) =>
  (l === "y" && st.awaitSave) ? (st.awaitSave = false, acts(st)) : null;
const R3_META_HOST = "AV.*+?[x]$^|\\";

const NG_R3: Array<
  [string, string, Record<string, unknown>, Handler, R3Opts, boolean]
> = [
  [
    "R01 prefix-extended host prompt before an error",
    GATE_M,
    GATE_ACL,
    gateOn(
      GATE_LAST,
      (
        st,
      ) => ["(SW10) (Interface 0/1)#", {
        delay: 60,
        text: "\r\n% Invalid input\r\n" + st.prompt(),
      }],
    ),
    { host: "SW1" },
    false,
  ],
  [
    "R02 prefix host prompt before an error",
    GATE_M,
    GATE_ACL,
    gateOn(
      GATE_LAST,
      (
        st,
      ) => ["(SW1) (Interface 0/1)#", {
        delay: 60,
        text: "\r\n% Invalid input\r\n" + st.prompt(),
      }],
    ),
    { host: "SW10" },
    false,
  ],
  ["R03 regex-metacharacter hostname (clean)", GATE_M, GATE_ACL, () => null, {
    host: R3_META_HOST,
  }, true],
  [
    "R04 regex-metacharacter hostname + rejection",
    GATE_M,
    GATE_ACL,
    gateOn(GATE_LAST, (st) => ["% Invalid input\r\n", st.prompt()]),
    { host: R3_META_HOST },
    false,
  ],
  ["R05 parenthesised hostname (over-strict)", GATE_M, GATE_ACL, () => null, {
    host: "AV(rack1)",
  }, false],
  [
    "R06 truncated config-mode hostname (over-strict)",
    GATE_M,
    GATE_ACL,
    () => null,
    {
      host: "AV-Rack-01-Distribution-Switch-East",
      cfgHost: "AV-Rack-01-Distribu",
    },
    false,
  ],
  [
    "R07 prompt split mid-host after an error",
    GATE_M,
    GATE_ACL,
    gateOn(
      GATE_LAST,
      () => ["% Invalid input\r\n(M42", {
        delay: 70,
        text: "50-T) (Interface 0/1)",
      }, { delay: 70, text: "#" }],
    ),
    {},
    false,
  ],
  [
    "R08 prompt split across reads (clean)",
    GATE_M,
    GATE_ACL,
    gateOn(
      GATE_LAST,
      () => ["(M4250-T) ", { delay: 70, text: "(Interface 0/1)#" }],
    ),
    {},
    true,
  ],
  [
    "R09 EXEC prompt fragment then an error",
    GATE_M,
    GATE_ACL,
    gateOn(
      GATE_LAST,
      (
        st,
      ) => ["(M4250-T) #", {
        delay: 100,
        text: "\r\n% Error: hardware resource\r\n" + st.prompt(),
      }],
    ),
    {},
    false,
  ],
  [
    "R10 echo after the error output",
    GATE_M,
    GATE_ACL,
    gateOn(
      GATE_LAST,
      (st) => ["% Invalid input\r\n" + GATE_LAST + "\r\n", st.prompt()],
    ),
    { echo: (l) => l === GATE_LAST ? null : l + "\r\n" },
    false,
  ],
  [
    "R11 late echo after the prompt (over-strict)",
    GATE_M,
    GATE_ACL,
    gateOn(
      "permit ip any any",
      (st) => [st.prompt(), { delay: 30, text: "permit ip any any\r\n" }],
    ),
    { echo: (l) => l === "permit ip any any" ? null : l + "\r\n" },
    false,
  ],
  [
    "R12 syslog with a prompt-like string after an error",
    GATE_M,
    GATE_ACL,
    gateOn(
      GATE_LAST,
      (
        st,
      ) => [
        "% Invalid input\r\n<13> Dec 14 10:00:00 TRAPMGR[1]: user at (M4250-T) (Interface 0/1)#\r\n",
        st.prompt(),
      ],
    ),
    {},
    false,
  ],
  [
    "R13 syslog + CR + fake prompt, then an error",
    GATE_M,
    GATE_ACL,
    gateOn(
      GATE_LAST,
      (
        st,
      ) => ["<13> Dec 14 TRAPMGR: link up\r" + st.prompt(), {
        delay: 120,
        text: "\r\n% Invalid input\r\n" + st.prompt(),
      }],
    ),
    {},
    false,
  ],
  [
    "R14 rejection glued to a syslog line",
    GATE_M,
    GATE_ACL,
    gateOn(
      GATE_LAST,
      (
        st,
      ) => [
        "<13> Dec 14 10:00:00 TRAPMGR: Link Up: 0/2% Invalid input detected at '^' marker.\r\n",
        st.prompt(),
      ],
    ),
    {},
    false,
  ],
  [
    "R15 severity-3 syslog (<11>) reporting a failure",
    GATE_M,
    GATE_ACL,
    gateOn(
      GATE_LAST,
      (
        st,
      ) => [
        "<11> Dec 14 10:00:00 ACL[1]: Failed to apply ACL A to interface 0/1: hardware resources exhausted\r\n",
        st.prompt(),
      ],
    ),
    {},
    false,
  ],
  [
    "R16 'Configuration Saved!' only inside syslog",
    GATE_M,
    GATE_ACL,
    R3_SAVE((
      st,
    ) => ["\r\n<13> Dec 14 CLI: Configuration Saved!\r\n", st.prompt()]),
    {},
    false,
  ],
  // A severity-6 (informational) syslog about an unrelated login after a
  // confirmed save is not a save failure: this one saves.
  [
    "R17 confirmed save then an informational syslog",
    GATE_M,
    GATE_ACL,
    R3_SAVE((
      st,
    ) => ["\r\nConfiguration Saved!\r\n", st.prompt(), {
      delay: 50,
      text: "\r\n<14> Dec 14 TRAPMGR: login failed for user guest\r\n",
    }]),
    {},
    true,
  ],
  [
    "R18 IOS-style [OK] instead of the confirmation",
    GATE_M,
    GATE_ACL,
    R3_SAVE((st) => ["\r\n[OK]\r\n", st.prompt()]),
    {},
    false,
  ],
  [
    "R19 indented % error",
    GATE_M,
    GATE_ACL,
    gateOn(
      GATE_LAST,
      (st) => ["   % Invalid input detected at '^' marker.\r\n", st.prompt()],
    ),
    {},
    false,
  ],
  [
    "R20 tab-indented error after a syslog line",
    GATE_M,
    GATE_ACL,
    gateOn(
      GATE_LAST,
      (
        st,
      ) => [
        "<13> Dec 14 TRAPMGR: notice\r\n\t% Failed to bind ACL\r\n",
        st.prompt(),
      ],
    ),
    {},
    false,
  ],
  ["R21 Unicode + ANSI banner (clean)", GATE_M, GATE_ACL, () => null, {
    banner:
      "\x1b[1;31m⚠ Authorized use only — équipe AV ☃\x1b[0m\r\n\x1b[2J\x1b[H",
  }, true],
  ["R22 prompt-shaped banner line", GATE_M, GATE_ACL, () => null, {
    login: (
      p,
    ) => ["\r\n(Authorized users only) #", {
      delay: 80,
      text: "\r\nUser:admin\r\n" + p,
    }],
  }, false],
  ["R23 banner repeats the real prompt (clean)", GATE_M, GATE_ACL, () => null, {
    login: (p) => ["\r\n" + p + "\r\nlegal notice\r\n", { delay: 80, text: p }],
  }, true],
  [
    "R25 rejection carrying a community on a continuation line",
    GATE_M,
    GATE_ACL,
    gateOn(
      GATE_LAST,
      (
        st,
      ) => [
        "% Error\r\n  snmp-server community rw COMMSECRET\r\n",
        st.prompt(),
      ],
    ),
    {},
    false,
  ],
  [
    "R27 enable rejected with an indented message",
    GATE_M,
    GATE_ACL,
    (l) => l === "enable" ? ["  % Access denied\r\n(M4250-T) >"] : null,
    {},
    false,
  ],
  [
    "R28 vlan-database error after a CR overwrite",
    "applyIgmpQuerier",
    { vlanId: 10, dryRun: false },
    gateOn("set igmp querier 10", (st) => ["\r% Invalid VLAN\r", st.prompt()]),
    {},
    false,
  ],
  [
    "R29 clean control (two blocks)",
    "applyIgmpQuerier",
    { vlanId: 10, dryRun: false },
    () => null,
    {},
    true,
  ],
];

for (const [name, method, input, handler, opts, saved] of NG_R3) {
  Deno.test(`gate round 3: ${name}`, async () => {
    const r = await r3Run(method, input, handler, opts);
    assertEquals(r.last?.saved, saved, "saved");
    assertEquals(r.err === undefined, saved, "method succeeded");
    assertEquals(r.leaks, []);
  });
}

Deno.test("gate round 3: R24/R26 plaintext routing keys redacted, hang carries no text", async () => {
  const keys = await r3Run(
    "runCommands",
    { commands: ["show running-config"] },
    gateOn("show running-config", (st) => [
      "ip ospf authentication simple OSPFKEY55\r\nip vrrp 1 authentication simple VRRPKEY77\r\nip ospf authentication encrypt 1 OSPFKEY55\r\n",
      st.prompt(),
    ]),
  );
  assertEquals(keys.leaks, []);
  const hang = await r3Run(
    "runCommands",
    { commands: ["show running-config"] },
    gateOn("show running-config", () => [
      "snmp-server community rw COMMSECRET\r\n",
      "HANG",
    ]),
  );
  assert(hang.err);
  assertEquals(hang.leaks, []);
});

Deno.test("isBenignSyslog accepts only severity 4-7 with nothing glued on", () => {
  assert(isBenignSyslog("<13> Dec 14 TRAPMGR: Link Up: 0/2"));
  assert(isBenignSyslog("<14> Dec 14 TRAPMGR: login failed for user guest"));
  assert(!isBenignSyslog("<11> Dec 14 ACL[1]: Failed to apply ACL"));
  assert(!isBenignSyslog("<8> Dec 14 kernel: panic"));
  assert(!isBenignSyslog("<13> Dec 14 TRAPMGR: Link Up: 0/2% Invalid input"));
  assert(!isBenignSyslog("not syslog"));
});
