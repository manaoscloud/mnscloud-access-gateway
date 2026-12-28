// Exec-mode policy on top of the console classifier. The console has a human in front of every
// line; the AI copilot does not, so a read must be provably harmless and a change must not be able
// to switch off its own rollback. All checks are deterministic string rules (fail closed).

import type { ShellDialect } from '../shared/ipc.ts';

const normalize = (command: string) => command.trim().replace(/\s+/g, ' ');

// --- reads ---------------------------------------------------------------------------------------

const ROS_VERB_END = /^\/(?:[a-z0-9-]+ )*(print|export|monitor|get|ping|traceroute)(?: [^;]*)?$/;
const ROS_SCRIPT_READ = /^:(?:put|len|typeof|tostr|tonum|toip|toarray|pick|time|resolve)\b/;
const ROS_DURATION = /^(?:[1-9]\d*)(?:s)?$/;

function durationOf(text: string): number | null {
  const match = /(?:^| )duration=(\d+s?)(?: |$)/.exec(text);
  return match ? Number(match[1].replace(/s$/, '')) : null;
}

function hasRepeatedParameter(tokens: string[], names: readonly string[]): boolean {
  const counts = new Map<string, number>();
  for (const token of tokens) {
    const name = token === 'once' ? 'once' : token.split('=', 1)[0];
    if (!names.includes(name)) continue;
    counts.set(name, (counts.get(name) ?? 0) + 1);
  }
  return [...counts.values()].some((count) => count > 1);
}

function hasRepeatedKeyValueParameter(tokens: string[]): boolean {
  const counts = new Map<string, number>();
  for (const token of tokens) {
    const match = /^([A-Za-z0-9_.-]+)=/.exec(token);
    if (!match) continue;
    counts.set(match[1], (counts.get(match[1]) ?? 0) + 1);
  }
  return [...counts.values()].some((count) => count > 1);
}

/** A bounded RouterOS diagnostic command and its maximum duration, if it declares one. */
export function rosCommandDuration(command: string): number | null {
  const text = normalize(command);
  if (/^\/interface monitor-traffic [^ ]+(?: |$)/.test(text)) return durationOf(text);
  if (/^\/tool (?:torch|profile)(?: |$)/.test(text)) return durationOf(text);
  return null;
}

function boundedDiagnosticProblem(text: string): string | null {
  const monitor = /^\/interface monitor-traffic ([^ ]+)(?: (.*))?$/.exec(text);
  if (monitor) {
    const args = monitor[2] ?? '';
    const tokens = args ? args.split(' ') : [];
    if (
      !tokens.length || !tokens.every((token) =>
        token === 'once' || /^duration=\S+$/.test(token)
      ) || hasRepeatedParameter(tokens, ['once', 'duration']) ||
      hasRepeatedKeyValueParameter(tokens) ||
      !tokens.some((token) => token === 'once' || token.startsWith('duration='))
    ) {
      return 'monitor-traffic without once/duration (use once or duration≤30s)';
    }
    const durationMatch = /(?:^| )duration=(\S+)(?: |$)/.exec(text);
    const duration = durationOf(text);
    if (
      durationMatch && (!ROS_DURATION.test(durationMatch[1]) || duration === null || duration > 30)
    ) {
      return 'monitor-traffic duration exceeds 30s';
    }
    return null;
  }
  const torch = /^\/tool torch(?: (.*))?$/.exec(text);
  if (torch) {
    const args = torch[1] ?? '';
    const tokens = args ? args.split(' ') : [];
    if (
      !tokens.some((token) => /^interface=[A-Za-z0-9._:/-]+$/.test(token)) ||
      !tokens.some((token) => /^duration=\S+$/.test(token)) ||
      hasRepeatedParameter(tokens, ['interface', 'duration']) ||
      hasRepeatedKeyValueParameter(tokens) ||
      !tokens.every((token) =>
        /^interface=[A-Za-z0-9._:/-]+$/.test(token) || /^duration=\S+$/.test(token)
      )
    ) {
      return 'torch requires interface= and duration≤15s';
    }
    const durationMatch = /(?:^| )duration=(\S+)(?: |$)/.exec(text);
    const duration = durationOf(text);
    if (
      !durationMatch || !ROS_DURATION.test(durationMatch[1]) || duration === null || duration > 15
    ) {
      return 'torch requires duration≤15s';
    }
    return null;
  }
  const profile = /^\/tool profile(?: (.*))?$/.exec(text);
  if (profile) {
    const tokens = profile[1] ? profile[1].split(' ') : [];
    const durationMatch = /(?:^| )duration=(\S+)(?: |$)/.exec(text);
    const duration = durationOf(text);
    if (
      !durationMatch || tokens.length !== 1 || hasRepeatedParameter(tokens, ['duration']) ||
      hasRepeatedKeyValueParameter(tokens) ||
      !ROS_DURATION.test(durationMatch[1]) ||
      duration === null || duration > 10
    ) {
      return 'profile requires duration≤10s';
    }
  }
  return null;
}

/** RouterOS exec read: full read verbs only, no navigation, no nested commands, no chaining. */
export function rosReadProblem(command: string, rule: string | null): string | null {
  const text = normalize(command);
  if (rule === 'ros-navigation') return 'navigation command';
  if (/[[;{}$]/.test(text)) return 'nested or chained command';
  if (/^\/(?:interface monitor-traffic|tool (?:torch|profile))(?: |$)/.test(text)) {
    const diagnosticProblem = boundedDiagnosticProblem(text);
    if (diagnosticProblem) return diagnosticProblem;
    if (/\b(?:follow|interval=|file=)/.test(text)) return 'writes a file or never ends';
    return null;
  }
  if (ROS_SCRIPT_READ.test(text)) return null;
  const m = ROS_VERB_END.exec(text);
  if (!m) return 'not a full read verb';
  const verb = m[1];
  if (/\b(?:file=|follow(?:-only)?\b|interval=|as-value\b.*file)/.test(text)) {
    return 'writes a file or never ends';
  }
  if (verb === 'monitor' && !/(?:^| )(?:once|duration=\S+)(?: |$)/.test(text)) {
    return 'monitor without once/duration';
  }
  if (verb === 'ping' && !/(?:^| )count=\d+/.test(text)) return 'ping without count';
  return null;
}

const SECRET_PATH =
  /(?:^|[/\s'"=])(?:g?shadow-?|id_\w+|ssh_host_\w+_key|[^\s/'"]*\.key|private[^\s/'"]*)(?=$|[\s/'"])/;
const FLAG_BLOCKS: Record<string, RegExp> = {
  sort: /^(?:-[A-Za-z]*o|--output)/,
  tree: /^-[A-Za-z]*o/,
  xxd: /^(?:-[A-Za-z]*r|--revert)/,
  sar: /^-[A-Za-z]*o/,
  dmesg: /^(?:-[A-Za-z]*[cC]|--clear|--read-clear)/,
  ss: /^(?:-[A-Za-z]*K|--kill)/,
  man: /^(?:-P|-H|--pager|--html)/,
  yq: /^(?:-[A-Za-z]*i|--inplace)/,
  arping: /^-[A-Za-z]*[UA]/,
  ping: /^-[A-Za-z]*f/,
};
const CTL_PROGRAMS = new Set(['localectl', 'loginctl', 'resolvectl', 'timedatectl', 'hostnamectl']);

/** Linux/Proxmox exec read: no expansion, no secret paths, no flags that write or act. */
export function linuxReadProblem(command: string): string | null {
  if (/[*?[\]{}~]/.test(command)) return 'glob or expansion character';
  if (SECRET_PATH.test(command)) return 'secret path';
  for (const segment of command.split(/\|\||&&|[|;&\n]/)) {
    const words = segment.trim().split(/\s+/).filter(Boolean);
    while (words[0] === 'sudo' || words[0] === 'env' || words[0] === 'command') words.shift();
    const program = (words[0] ?? '').replace(/^.*\//, '');
    if (program === 'cd') return 'cd';
    const args = words.slice(1);
    const flag = FLAG_BLOCKS[program];
    if (flag && args.some((a) => flag.test(a))) return `${program} flag`;
    if (program === 'uniq' && args.filter((a) => !a.startsWith('-')).length >= 2) {
      return 'uniq output file';
    }
    if (CTL_PROGRAMS.has(program)) {
      const verb = args.find((a) => !a.startsWith('-'));
      if (verb && !/^(?:status|list.*|show.*)$/.test(verb)) return `${program} ${verb}`;
    }
  }
  return null;
}

/** VRP exec read: display, ping and tracert only; no redirection. */
export function vrpReadProblem(command: string): string | null {
  const text = normalize(command);
  if (!/^(?:dis(?:p|pl|pla|play)?|ping|tracert)\b/i.test(text)) return 'not a display command';
  if (/>|\bredirect\b|\btee\b/i.test(text)) return 'redirection';
  return null;
}

// --- second wave: exact reads (no generic show/get allowlist) ------------------------------------

const JUNOS_IF = '(?:[a-z]{2,3}-\\d{1,2}/\\d{1,2}/\\d{1,3}|ae\\d{1,3})';
const IOS_IF = '[A-Za-z]{2,}[0-9]+(?:/[0-9]+){0,3}(?:\\.[0-9]+)?';
const BSD_IF = '[a-z]{2,}[0-9]{1,3}(?:\\.[0-9]{1,4})?';

/**
 * The only commands an AI read may run on these dialects. Each entry is matched against the exact
 * command text: one space between words, no abbreviation, no inline help, no pipe, no redirection
 * and no composition (the expressions cannot match any of those characters). A secret-bearing
 * command (running/startup configuration, `show configuration`, `show full-configuration`) is
 * deliberately not here.
 */
const EXACT_READS: Partial<Record<ShellDialect, RegExp[]>> = {
  ios: [
    /^show (?:version|clock|inventory|reload|ip route|ip arp|mac address-table|vlan brief)$/,
    /^show (?:ip interface brief|interfaces|interfaces status|cdp neighbors|lldp neighbors)$/,
    /^show (?:processes cpu|memory statistics|environment all|ntp status|ip ospf neighbor)$/,
    /^show ip bgp summary$/,
    new RegExp(`^show interfaces ${IOS_IF}$`),
  ],
  junos: [
    /^show (?:version|system (?:uptime|information|alarms|storage|commit)|chassis (?:alarms|hardware|environment))$/,
    /^show (?:interfaces (?:terse|brief|descriptions)|route summary|arp no-resolve|bgp summary)$/,
    /^show (?:ospf neighbor|lldp neighbors|vlans|ethernet-switching table)$/,
  ],
  fortios: [
    /^get (?:system (?:status|performance status|interface physical|arp|ha status)|hardware status)$/,
    /^get router info routing-table all$/,
  ],
  bsd: [
    /^(?:uname -a|uname -srm|uptime|hostname|date|ifconfig -a|netstat -rn|netstat -i|df -h)$/,
    /^(?:sysctl (?:hw\.model|hw\.ncpu|hw\.physmem|kern\.version|kern\.boottime)|freebsd-version|swapinfo -h)$/,
    /^pfctl -s (?:info|rules|nat|Interfaces)$/,
    new RegExp(`^ifconfig ${BSD_IF}$`),
    /^ping -c [1-9] (?:\d{1,3}\.){3}\d{1,3}$/,
  ],
  vsol: [/^show (?:version|clock|system)$/],
  dmos: [/^show (?:system|alarm|inventory)$/],
  windows: [/^(?:ver|hostname|systeminfo|ipconfig \/all|route print)$/],
};

/** Reads on the second-wave dialects: an exact match or a refusal. */
export function exactReadProblem(dialect: ShellDialect, command: string): string | null {
  const list = EXACT_READS[dialect];
  if (!list) return 'dialect not supported';
  // Anything but printable ASCII (control characters, Tab, newline, `?`) is refused before matching.
  if (!/^[\x20-\x7e]{1,200}$/.test(command) || command.includes('?')) return 'unsafe character';
  return list.some((re) => re.test(command)) ? null : 'not an allowed read command';
}

export function readProblem(
  dialect: ShellDialect,
  command: string,
  rule: string | null,
): string | null {
  if (dialect === 'routeros') return rosReadProblem(command, rule);
  if (dialect === 'linux' || dialect === 'proxmox') return linuxReadProblem(command);
  if (dialect === 'vrp') return vrpReadProblem(command);
  return exactReadProblem(dialect, command);
}

// --- second wave: the limited configuration grammar of automatic changes -------------------------

const TEXT = '[A-Za-z0-9 ._:/,-]{1,64}';
const IP4 = '(?:\\d{1,3}\\.){3}\\d{1,3}';
const VLAN = '(?:[1-9]\\d{0,2}|[1-3]\\d{3}|40[0-8]\\d|409[0-4])';

/**
 * What an automatic change may type in configuration mode. A flat grammar: it has no `exit`,
 * `end`, `do`, `reload`, `write`, `copy`, `commit`, `rollback`, `request`, `run`, `load`, `edit`,
 * no user, key, AAA, SNMP, line or service statement, so no step can save, commit, cancel the
 * rollback, reboot, run a shell or change who may log in.
 */
const CHANGE_GRAMMAR: Partial<Record<ShellDialect, RegExp[]>> = {
  ios: [
    new RegExp(`^interface ${IOS_IF}$`),
    new RegExp(`^description ${TEXT}$`),
    /^(?:no )?shutdown$/,
    /^switchport mode (?:access|trunk)$/,
    new RegExp(`^switchport access vlan ${VLAN}$`),
    new RegExp(`^switchport trunk allowed vlan (?:(?:add|remove) )?${VLAN}(?:[,-]${VLAN})*$`),
    new RegExp(`^ip address ${IP4} ${IP4}$`),
    new RegExp(`^vlan ${VLAN}$`),
    /^name [A-Za-z0-9_-]{1,32}$/,
  ],
  junos: [
    // nosemgrep: javascript.lang.correctness.missing-template-string-indicator -- {n,m} are regex quantifiers
    new RegExp(`^set interfaces ${JUNOS_IF} description (?:"${TEXT}"|[A-Za-z0-9._:/-]{1,64})$`),
    new RegExp(`^(?:set|delete) interfaces ${JUNOS_IF} disable$`),
    // nosemgrep: javascript.lang.correctness.missing-template-string-indicator -- {n,m} are regex quantifiers
    new RegExp(`^set vlans [A-Za-z0-9_-]{1,32} vlan-id ${VLAN}$`),
    // nosemgrep: javascript.lang.correctness.missing-template-string-indicator -- {n,m} are regex quantifiers
    new RegExp(`^set interfaces ${JUNOS_IF} unit \\d{1,4} family inet address ${IP4}/\\d{1,2}$`),
  ],
};

/** Null when the line is inside the change grammar of the dialect (or the dialect has none yet). */
export function changeGrammarProblem(dialect: ShellDialect, command: string): string | null {
  if (dialect !== 'ios' && dialect !== 'junos') return null;
  if (!/^[\x20-\x7e]{1,200}$/.test(command) || command.includes('?')) return 'unsafe character';
  return CHANGE_GRAMMAR[dialect]!.some((re) => re.test(command))
    ? null
    : 'not in the change grammar';
}

// --- changes: no command may disarm its own rollback --------------------------------------------

/** True when an AI step or rollback command could switch off or outlive the vendor rollback. */
export function disarmsRollback(dialect: ShellDialect, command: string, rule: string | null) {
  const text = normalize(command);
  if (dialect === 'vrp') {
    return /^(?:sa|sav|save|undo\s+sch\w*|sch\w*|schedule|startup|commit|reboot|quit)\b/i.test(
      text,
    );
  }
  if (dialect === 'ios') {
    return /^(?:reload|write|wr|copy|end|exit|do|archive|configure|conf|enable|username|no (?:reload|archive))\b/i
      .test(text);
  }
  if (dialect === 'junos') {
    return /^(?:commit|rollback|request|run|load|exit|quit|top|up|edit|save|delete system|set system)\b/i
      .test(text);
  }
  if (dialect === 'routeros') {
    if (rule === 'ros-script-exec') return true;
    // Only absolute commands: a relative one depends on a menu the policy cannot see.
    if (!text.startsWith('/') && !text.startsWith(':')) return true;
    const spaced = text.replace(/\//g, ' ').replace(/\s+/g, ' ').trim().toLowerCase();
    if (/:execute/i.test(text) || /(?:^| )(?:import|quit)(?: |$)/.test(spaced)) return true;
    // RouterOS accepts any unambiguous prefix of a word (`/sys sched`, `/system script ru`).
    const [a = '', b = '', c = ''] = spaced.split(' ');
    const abbr = (word: string, full: string) => word.length >= 2 && full.startsWith(word);
    if (abbr(a, 'system')) {
      if (abbr(b, 'scheduler') || abbr(b, 'reboot') || abbr(b, 'shutdown')) return true;
      if (abbr(b, 'script') && (c === '' || abbr(c, 'run'))) return true;
    }
    return abbr(a, 'tool') && abbr(b, 'netwatch');
  }
  if (/mns-rb-/.test(text)) return true;
  if (/\bsystemctl\b.*\b(?:stop|disable|mask|kill)\b.*(?:\.timer\b|timers\.target)/.test(text)) {
    return true;
  }
  if (/\b(?:systemd-run|at|batch|nohup|setsid|disown|crontab)\b/.test(text)) return true;
  if (/&\s*$/.test(text)) return true;
  return /\b(?:reboot|shutdown|poweroff|halt)\b/.test(text);
}

/** Time left before the rollback timer must not be relied on any more (30 s safety margin). */
export function deadlineExceeded(
  armedAt: number,
  now: number,
  rollbackSeconds: number,
  marginMs = 30000,
): boolean {
  return now - armedAt >= rollbackSeconds * 1000 - marginMs;
}
