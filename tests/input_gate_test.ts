import type { ControlMessage } from '../src/shared/framing.ts';
import type { CommandEvent, ShellDialect, SupportLevel } from '../src/shared/ipc.ts';
import { Classifier } from '../src/worker/classifier.ts';
import { type GateOptions, InputGate } from '../src/worker/input_gate.ts';
import { Redactor } from '../src/worker/redaction.ts';
import { loadRules } from '../src/worker/rules.ts';
import { assert, assertEquals } from './assert.ts';

function harness(dialect: ShellDialect, level: SupportLevel, options: GateOptions = {}) {
  const rules = loadRules(dialect);
  const redactor = new Redactor(rules.redact);
  const sent: string[] = [];
  const controls: ControlMessage[] = [];
  const events: CommandEvent[] = [];
  const markers: string[] = [];
  const gate = new InputGate(
    new Classifier(rules),
    level,
    {
      toDevice: (d) => sent.push(d),
      control: (m) => controls.push(m),
      event: (e) => events.push(e),
      marker: (m) => markers.push(m),
      redactLine: (l) => redactor.redactText(l),
    },
    1,
    options,
  );
  return { gate, sent, controls, events, markers, device: () => sent.join('') };
}

Deno.test('gate: read commands run at once', () => {
  const h = harness('routeros', 'n1');
  h.gate.input('/interface print\r');
  assertEquals(h.device(), '/interface print\r');
  assertEquals(h.events.map((e) => [e.class, e.verdict]), [['read', 'allowed']]);
  h.gate.close();
});

Deno.test('gate: a write waits for confirmation of the reconstructed line', () => {
  const h = harness('routeros', 'n2');
  h.gate.input('/system identity set name=X\r');
  assertEquals(h.device(), '/system identity set name=X');
  const verdict = h.controls.find((c) => c.type === 'verdict') as Extract<
    ControlMessage,
    { type: 'verdict' }
  >;
  assertEquals([verdict.class, verdict.requires, verdict.line], [
    'write_low',
    'confirm',
    '/system identity set name=X',
  ]);
  // Input typed while waiting is queued, not sent.
  h.gate.input('/interface print\r');
  assertEquals(h.device(), '/system identity set name=X');
  h.gate.decide({ type: 'confirm', id: 'wrong-id' });
  assertEquals(h.device(), '/system identity set name=X');
  h.gate.decide({ type: 'confirm', id: verdict.id });
  assertEquals(h.device(), '/system identity set name=X\r/interface print\r');
  assertEquals(h.events.map((e) => e.verdict), ['confirmed', 'allowed']);
  h.gate.close();
});

Deno.test('gate: denial clears the device line with the dialect cancel key', () => {
  const h = harness('linux', 'n3');
  h.gate.input('reboot\r');
  const verdict = h.controls.find((c) => c.type === 'verdict') as Extract<
    ControlMessage,
    { type: 'verdict' }
  >;
  h.gate.decide({ type: 'deny', id: verdict.id });
  assertEquals(h.device(), 'reboot\u0015');
  assertEquals(h.events[0].verdict, 'denied');
  h.gate.close();
});

Deno.test('gate: destructive needs two confirmations at N3 and is blocked below', () => {
  const n3 = harness('routeros', 'n3');
  n3.gate.input('/system reset-configuration\r');
  const first = n3.controls.find((c) => c.type === 'verdict') as Extract<
    ControlMessage,
    { type: 'verdict' }
  >;
  assertEquals([first.requires, first.step], ['double_confirm', 1]);
  n3.gate.decide({ type: 'confirm', id: first.id, step: 2 }); // wrong step
  n3.gate.decide({ type: 'confirm', id: first.id, step: 1 });
  assert(!n3.device().endsWith('\r'));
  n3.gate.decide({ type: 'confirm', id: first.id, step: 2 });
  assert(n3.device().endsWith('\r'));
  n3.gate.close();

  const n2 = harness('routeros', 'n2');
  n2.gate.input('/system reset-configuration\r');
  assertEquals(n2.controls.find((c) => c.type === 'blocked')?.type, 'blocked');
  assertEquals(n2.device(), '/system reset-configuration\u0003');
  n2.gate.close();
});

Deno.test('gate: secret_read is always blocked, also at N3', () => {
  const h = harness('linux', 'n3');
  h.gate.input('cat /etc/shadow\r');
  const blocked = h.controls.find((c) => c.type === 'blocked') as Extract<
    ControlMessage,
    { type: 'blocked' }
  >;
  assertEquals(blocked.class, 'secret_read');
  assert(!h.device().includes('\r'));
  h.gate.close();
});

Deno.test('gate: arrows, Tab and history taint the line (unknown -> write_risky, fail-closed)', () => {
  for (const keys of ['\x1b[A', '\t', '\x12', '\x1bOD']) {
    const h = harness('linux', 'n2');
    h.gate.input('ls' + keys + '\r');
    const blocked = h.controls.find((c) => c.type === 'blocked') as Extract<
      ControlMessage,
      { type: 'blocked' }
    >;
    assertEquals([blocked?.class, blocked?.unknown], ['write_risky', true], JSON.stringify(keys));
    h.gate.close();
  }
  const n3 = harness('linux', 'n3');
  // Without a trusted echo, arrows still taint; the cursor model inserts at the cursor, so the
  // line is 'rm -rf /ls' and keeps its stricter class.
  n3.gate.input('ls\x1b[D\x1b[Drm -rf /\r');
  const verdict = n3.controls.find((c) => c.type === 'verdict') as Extract<
    ControlMessage,
    { type: 'verdict' }
  >;
  assertEquals([verdict.line, verdict.class, verdict.unknown], ['rm -rf /ls', 'destructive', true]);
  n3.gate.close();
});

Deno.test('gate: RouterOS "?" help is untrackable; Ctrl+C resets the line', () => {
  const h = harness('routeros', 'n1');
  h.gate.input('/interface ?');
  h.gate.input('\x03');
  h.gate.input('/interface print\r');
  assertEquals(h.events.map((e) => e.verdict), ['allowed']);
  h.gate.close();
});

Deno.test('gate: backspace edits the shadow buffer; split escape sequences are reassembled', () => {
  const h = harness('linux', 'n1');
  h.gate.input('rebooX\x7fx\x7f\x7f\x7f\x7f\x7f\x7fls\r');
  assertEquals(h.events[0].class, 'read');
  h.gate.input('ls\x1b');
  h.gate.input('[A\r');
  assertEquals(h.events[1].unknown, true);
  h.gate.close();
});

Deno.test('gate: a pasted block runs line by line, each classified', () => {
  const h = harness('linux', 'n2');
  h.gate.input('\x1b[200~uptime\rreboot\rdf -h\r\x1b[201~');
  assertEquals(h.events.map((e) => [e.class, e.verdict]), [['read', 'allowed'], [
    'write_risky',
    'blocked',
  ], ['read', 'allowed']]);
  assertEquals(h.device(), 'uptime\rreboot\u0015df -h\r');
  h.gate.close();
});

Deno.test('gate: verdicts expire and deny', async () => {
  const h = harness('linux', 'n3');
  h.gate.input('reboot\r');
  await new Promise((r) => setTimeout(r, 1100));
  assertEquals(h.events[0].verdict, 'expired');
  assertEquals(h.device(), 'reboot\u0015');
  h.gate.close();
});

Deno.test('gate: Ctrl+C while a verdict is open cancels it', () => {
  const h = harness('linux', 'n3');
  h.gate.input('reboot\r');
  h.gate.input('\x03');
  assertEquals(h.events[0].verdict, 'denied');
  h.gate.close();
});

Deno.test('gate: command events and markers carry the redacted line', () => {
  const h = harness('routeros', 'n2');
  h.gate.input('/user set admin password=Hunter2x\r');
  const blocked = h.controls.find((c) => c.type === 'blocked') as Extract<
    ControlMessage,
    { type: 'blocked' }
  >;
  assert(!blocked.line.includes('Hunter2x'));
  assert(!h.events[0].line.includes('Hunter2x'));
  assert(!h.markers[0].includes('Hunter2x'));
  h.gate.close();
});

Deno.test('gate: inside a full-screen program only an empty Enter passes unclassified', () => {
  const h = harness('linux', 'n1');
  h.gate.input('less /var/log/syslog\r');
  h.gate.observeOutput('\x1b[?1049h');
  h.gate.input('q');
  h.gate.observeOutput('\x1b[?1049l');
  h.gate.input('ls\r');
  assertEquals(h.events.map((e) => [e.line, e.verdict]), [['less /var/log/syslog', 'allowed'], [
    'ls',
    'allowed',
  ]]);
  h.gate.observeOutput('\x1b[?1049h');
  h.gate.input('\r');
  h.gate.input('!rm -rf /\r');
  assertEquals(h.events[2].verdict, 'blocked');
  h.gate.close();
});

Deno.test('gate: terminal reports the device asked for pass without tainting the line', () => {
  const h = harness('routeros', 'n1');
  // RouterOS login: cursor position queries (one split across two output chunks) and DECID.
  h.gate.observeOutput('\r\x1b[9999B\x1bZ  \x1b[6n');
  h.gate.observeOutput('\x1b[H\x1b[9999C\x1b[');
  h.gate.observeOutput('6n');
  h.gate.input('\x1b[?1;2c');
  h.gate.input('\x1b[24;80R\x1b[1;80R');
  h.gate.input('/interface print\r');
  assertEquals(h.device(), '\x1b[?1;2c\x1b[24;80R\x1b[1;80R/interface print\r');
  assertEquals(h.events.map((e) => [e.class, e.verdict]), [['read', 'allowed']]);
  h.gate.close();
});

Deno.test('gate: an unrequested or extra terminal report still taints the line', () => {
  const h = harness('routeros', 'n2');
  h.gate.input('\x1b[24;80R/interface print\r');
  // One query allows one report: the second one taints.
  h.gate.observeOutput('\x1b[6n');
  h.gate.input('\x1b[24;80R\x1b[24;80R/interface print\r');
  assertEquals(h.events.map((e) => [e.class, e.verdict]), [
    ['write_risky', 'blocked'],
    ['write_risky', 'blocked'],
  ]);
  h.gate.close();
});

Deno.test('second wave console N1 never submits clock mutations or configuration/environment dumps', () => {
  for (
    const [dialect, line, expected] of [
      ['fortios', 'execute date 2026-01-01', 'write_risky'],
      ['fortios', 'execute time 00:00:00', 'write_risky'],
      ['bsd', 'ps e', 'secret_read'],
      ['bsd', 'ps auxe', 'secret_read'],
      ['bsd', 'ps -ef', 'secret_read'],
      ['ios', 'show derived-config', 'secret_read'],
    ] as const
  ) {
    const h = harness(dialect, 'n1');
    h.gate.input(line + '\r');
    assertEquals(h.events[0].class, expected);
    assertEquals(h.events[0].verdict, 'blocked');
    assert(!h.device().includes('\r'));
    h.gate.close();
  }
  for (
    const [dialect, line] of [
      ['fortios', 'execute date'],
      ['fortios', 'execute time'],
      ['junos', 'set cli screen-length 0'],
      ['junos', 'set cli screen-width 0'],
    ] as const
  ) {
    const h = harness(dialect, 'n1');
    h.gate.input(line + '\r');
    assertEquals(h.events[0].verdict, 'allowed');
    h.gate.close();
  }
});

Deno.test('gate: windows Ctrl+U clears the buffered line exactly like the device does', () => {
  const h = harness('windows', 'n3');
  h.gate.input('hostname\x15shutdown /r\r');
  const verdict = h.controls.find((c) => c.type === 'verdict') as Extract<
    ControlMessage,
    { type: 'verdict' }
  >;
  // The verdict shows what cmd.exe will run (the device also drops `hostname` on Ctrl+U).
  assertEquals([verdict.line, verdict.class, verdict.requires], [
    'shutdown /r',
    'destructive',
    'double_confirm',
  ]);
  h.gate.close();
});

Deno.test('gate: windows chained or path-qualified lines are never read or one-step writes', () => {
  for (
    const [line, cls] of [
      ['hostname & reg save HKLM\\SAM c:\\s', 'secret_read'],
      ['@shutdown /r', 'destructive'],
      ['C:\\Windows\\System32\\shutdown.exe /r', 'destructive'],
      ['more C:\\x\\id_rsa', 'secret_read'],
    ]
  ) {
    const h = harness('windows', 'n3');
    h.gate.input(line + '\r');
    const verdict = h.controls.find((c) => c.type === 'verdict') as
      | Extract<ControlMessage, { type: 'verdict' }>
      | undefined;
    assertEquals(verdict?.class ?? h.events[0]?.class, cls, line);
    // Nothing reaches the device before the (double) confirmation; a secret read is blocked.
    assert(!h.device().includes('\r'), line);
    h.gate.close();
  }
});

function echoHarness(level: SupportLevel = 'n3') {
  let time = 0, counter = 0;
  const tasks = new Map<number, { at: number; fn: () => void }>();
  const h = harness('routeros', level, {
    now: () => time,
    schedule: (fn, ms) => {
      const id = ++counter;
      tasks.set(id, { at: time + ms, fn });
      return id;
    },
    cancel: (id) => {
      tasks.delete(id);
    },
  });
  const advance = (ms: number) => {
    const end = time + ms;
    while (true) {
      const next = [...tasks.entries()].sort((a, b) => a[1].at - b[1].at)[0];
      if (!next || next[1].at > end) break;
      time = next[1].at;
      tasks.delete(next[0]);
      next[1].fn();
    }
    time = end;
  };
  const prompt = '[mns-support@CCS.EXAMPLE] > ';
  h.gate.observeOutput(prompt);
  return {
    ...h,
    advance,
    draw: (line: string, prefix = prompt) => h.gate.observeOutput('\r\x1b[2K' + prefix + line),
  };
}

Deno.test('echo: RouterOS Tab completion runs the drawn read after settling', () => {
  const h = echoHarness('n1');
  h.gate.input('/pp\t');
  h.draw('/ppp/');
  h.gate.input('act\t');
  h.draw('/ppp/active/');
  h.gate.input('pri\t');
  h.draw('/ppp/active/print ');
  h.gate.input('\r');
  assert(!h.device().includes('\r'));
  h.advance(149);
  assertEquals(h.events.length, 0);
  h.advance(1);
  assertEquals(h.controls, []);
  assertEquals(h.events.map((e) => [e.line, e.class, e.unknown, e.verdict]), [[
    '/ppp/active/print',
    'read',
    false,
    'allowed',
  ]]);
  assert(h.device().endsWith('\r'));
  h.gate.close();
});

Deno.test('echo: tainted writes show echo and typed, queue survives settling and verdict', () => {
  const h = echoHarness();
  const typed = '/ip/addradd address=192.0.2.1/24 interface=ether1';
  const echo = '/ip/address/add address=192.0.2.1/24 interface=ether1';
  h.gate.input('/ip/addr\tadd address=192.0.2.1/24 interface=ether1');
  h.draw(echo);
  h.gate.input('\rnext');
  h.advance(150);
  const verdict = h.controls.find((c) => c.type === 'verdict');
  assert(verdict?.type === 'verdict');
  assertEquals([verdict.line, verdict.typed, verdict.unknown], [echo, typed, false]);
  assert(!h.device().includes('\r'));
  h.gate.decide({ type: 'confirm', id: verdict.id });
  assert(h.device().endsWith('\rnext'));
  h.gate.close();
});

Deno.test('echo: forged identity, faint suggestions, scroll markers, missing or empty prompt fail closed', () => {
  for (
    const [prefix, echo] of [
      ['[forged@OTHER] > ', '/interface print'],
      ['[mns-support@CCS.EXAMPLE] > ', '\x1b[2m/interface print'],
      ['[mns-support@CCS.EXAMPLE] > ', '$/interface print'],
      ['[mns-support@CCS.EXAMPLE] > ', '</interface print'],
      ['no prompt ', '/interface print'],
      ['[mns-support@CCS.EXAMPLE] > ', ''],
    ]
  ) {
    const h = echoHarness('n1');
    h.gate.input('/int\t');
    h.draw(echo, prefix);
    h.gate.input('\r');
    h.advance(150);
    assertEquals(h.events.map((e) => [e.line, e.class, e.rule]), [[
      '/int',
      'write_risky',
      'tainted-input',
    ]]);
    assert(!h.device().includes('\r'));
    h.gate.close();
  }
});

Deno.test('echo: untainted mismatch is risky and keeps stricter classes', () => {
  for (
    const [echo, cls] of [['/interface print', 'write_risky'], [
      '/system reset-configuration',
      'destructive',
    ], [
      '/export show-sensitive',
      'secret_read',
    ], ['/system ssh 192.0.2.1', 'pivot']]
  ) {
    const h = echoHarness('n1');
    h.gate.input('/system resource print');
    h.draw(echo);
    h.gate.input('\r');
    h.advance(150);
    assertEquals(h.events.map((e) => [e.line, e.class, e.unknown, e.rule]), [[
      echo,
      cls,
      true,
      'echo-mismatch',
    ]]);
    const blocked = h.controls.find((c) => c.type === 'blocked');
    assert(blocked?.type === 'blocked');
    assertEquals(blocked.typed, '/system resource print');
    h.gate.close();
  }
});

Deno.test('echo: tracked arrows edit at cursor without taint', () => {
  const h = echoHarness('n1');
  h.gate.input('/interface prnt\x1b[D\x1b[Di');
  h.draw('/interface print');
  assertEquals([h.gate.line, h.gate.tainted], ['/interface print', false]);
  h.gate.input('\r');
  // Cursor-model edits wait for the device echo to confirm them.
  assertEquals(h.events, []);
  h.advance(150);
  assertEquals([h.events[0].line, h.events[0].verdict], ['/interface print', 'allowed']);
  h.gate.close();
});

Deno.test('echo: cursor-model edits without a trusted echo taint the line', () => {
  const h = echoHarness('n1');
  h.gate.input('/interface prnt\x1b[D\x1b[Di');
  h.draw('/interface prnti');
  h.gate.input('\r');
  h.advance(150);
  assertEquals([h.events[0]?.rule, h.events[0]?.unknown], ['echo-mismatch', true]);
  h.gate.close();
});

Deno.test('echo: Ctrl+C cancels held Enter and queued input', () => {
  const h = echoHarness();
  h.gate.input('/int\t\rdiscard');
  h.gate.input('\x03fresh');
  h.advance(2000);
  assertEquals(h.controls, []);
  assertEquals(h.events, []);
  assertEquals(h.gate.line, 'fresh');
  assert(h.device().endsWith('\x03fresh'));
  assert(!h.device().includes('\r'));
  h.gate.close();
});

Deno.test('echo: output resets quiet period but settling has a 1000 ms cap', () => {
  const h = echoHarness('n1');
  h.gate.input('/int\t');
  h.draw('/interface print');
  h.gate.input('\r');
  for (let i = 0; i < 9; i++) {
    h.advance(100);
    h.draw('/interface print');
  }
  assertEquals(h.events.length, 0);
  h.advance(100);
  assertEquals(h.events[0].verdict, 'allowed');
  h.gate.close();
});

Deno.test('gate: cursor editing handles Home End Delete and control keys', () => {
  const h = harness('linux', 'n1');
  h.gate.input('abXY\x1b[1~\x1bOC\x1b[3~');
  assertEquals(h.gate.line, 'aXY');
  h.gate.input('\x1b[4~\x1bOD\x7f');
  assertEquals(h.gate.line, 'aY');
  h.gate.input('\x01z\x05 foo bar \x17');
  assertEquals(h.gate.line, 'zaY foo ');
  h.gate.input('\x1bOH\x1b[C\x0b');
  assertEquals(h.gate.line, 'z');
  h.gate.input('\x1bOF!\x1b[H\x1b[F');
  assertEquals([h.gate.line, h.gate.tainted], ['z!', false]);
  h.gate.close();
});

Deno.test('echo: prompt identities and RouterOS path are extracted without consuming commands', () => {
  for (
    const [dialect, prompt, id] of [
      ['routeros', '[mns-support@CCS.EXAMPLE] /ppp<SAFE>> ', 'mns-support@CCS.EXAMPLE'],
      ['vrp', '<switch> ', 'switch'],
      ['linux', 'root@host:~# ', 'root@host'],
      ['proxmox', '[root@host ~]# ', 'root@host'],
      ['bsd', 'root@host:~ # ', 'root@host'],
      ['ios', 'switch(config-if)# ', 'switch'],
      ['junos', 'root@host> ', 'root@host'],
      ['fortios', 'fortigate (root) # ', 'fortigate'],
      ['dmos', 'switch(config)# ', 'switch'],
      ['vsol', 'olt# ', 'olt'],
    ] as const
  ) {
    const match = loadRules(dialect).echoPrompt?.exec(prompt + 'command');
    assertEquals([match?.[0], match?.groups?.id], [prompt, id], dialect);
    if (dialect === 'routeros') assertEquals(match?.groups?.path, '/ppp');
  }
  assertEquals(loadRules('windows').echoPrompt, undefined);
  assertEquals(loadRules('other').echoPrompt, undefined);
});

Deno.test('echo: selected menu classification is committed and unknown echo remains unknown', () => {
  const h = echoHarness('n1');
  h.gate.input('/int\t');
  h.draw('/interface');
  h.gate.input('\r');
  h.advance(150);
  h.gate.observeOutput('\r\n[mns-support@CCS.EXAMPLE] /interface> ');
  h.gate.input('pri\t');
  h.draw('print', '[mns-support@CCS.EXAMPLE] /interface> ');
  h.gate.input('\r');
  h.advance(150);
  assertEquals(h.events.map((e) => [e.class, e.verdict]), [['read', 'allowed'], [
    'read',
    'allowed',
  ]]);
  h.gate.input('foo\t');
  h.draw('/unrecognized argument=value');
  h.gate.input('\r');
  h.advance(150);
  assertEquals([h.events[2].class, h.events[2].unknown, h.events[2].rule], [
    'write_risky',
    true,
    null,
  ]);
  h.gate.close();
});

Deno.test('echo: alternate screen and unlearned identity retain synchronous fallback', () => {
  const h = echoHarness('n1');
  h.gate.observeOutput('\x1b[?1049h');
  h.gate.input('\r');
  assertEquals(h.events, []);
  h.gate.input('/int\t\r');
  assertEquals(h.events[0].rule, 'tainted-input');
  h.gate.observeOutput('\x1b[?1049l');
  h.gate.close();
  const bare = harness('routeros', 'n1');
  bare.gate.input('/int\t\r');
  assertEquals(bare.events[0].rule, 'tainted-input');
  bare.gate.close();
});

Deno.test('echo: shown and typed secret values are redacted; close cancels settling', () => {
  const h = echoHarness();
  h.gate.input('/user se\t password=example-secret');
  h.draw('/user set admin password=example-secret');
  h.gate.input('\r');
  h.advance(150);
  const verdict = h.controls.find((c) => c.type === 'verdict');
  assert(verdict?.type === 'verdict');
  assert(!verdict.line.includes('example-secret'));
  assert(!verdict.typed?.includes('example-secret'));
  h.gate.close();
  const waiting = echoHarness();
  waiting.gate.input('/int\t\r');
  waiting.gate.close();
  waiting.advance(2000);
  assertEquals(waiting.events, []);
});
