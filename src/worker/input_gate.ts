// Manual-mode input gate. Keystrokes reach the device immediately (the device echoes them), but
// Enter is held until the shadow line buffer is classified:
//   - read runs at once;
//   - writes wait for the operator to confirm the reconstructed line in the App ("4:" frame);
//   - destructive needs two confirmations; secret_read and what the level forbids are blocked
//     and the device line is cleared with the dialect's cancel key.
// Input the buffer cannot follow (Tab, history, other escapes, dialect help keys) taints
// the line. A trusted device echo can recover it; otherwise it fails closed.

import type { CommandClass, ConfirmMessage, ControlMessage } from '../shared/framing.ts';
import type { CommandEvent, SupportLevel } from '../shared/ipc.ts';
import type { Classifier } from './classifier.ts';
import { blockHint, decide } from './policy.ts';
import { Screen } from './screen.ts';

const MAX_LINE = 4096;
const MAX_QUEUE = 64 * 1024;
const PASTE_START = '\x1b[200~';
const PASTE_END = '\x1b[201~';
// Terminal reports: the browser terminal (xterm.js) answers device queries through the keystroke
// channel. A report passes without tainting the line only when the device asked for it in its
// output (RouterOS asks the cursor position several times at login); any other one still taints.
// Patterns match what follows ESC (no control characters in the expressions).
const ESC = '\x1b';
const QUERIES: [RegExp, 'cpr' | 'da' | 'dsr'][] = [
  [/^\[\??6n/, 'cpr'],
  [/^(?:Z|\[[0>]?c)/, 'da'],
  [/^\[5n/, 'dsr'],
];
const REPORTS: [RegExp, 'cpr' | 'da' | 'dsr'][] = [
  [/^\[\??\d{1,4};\d{1,4}R$/, 'cpr'],
  [/^\[[?>][\d;]{0,32}c$/, 'da'],
  [/^\[0n$/, 'dsr'],
];
const MAX_OPEN_QUERIES = 16;

export interface GateSinks {
  toDevice(data: string): void;
  control(message: ControlMessage): void;
  event(event: CommandEvent): void;
  marker(label: string): void;
  redactLine(line: string): string;
}

export interface GateOptions {
  screen?: Screen;
  now?: () => number;
  schedule?: (fn: () => void, ms: number) => number;
  cancel?: (handle: number) => void;
}

interface Pending {
  typed?: string;
  id: string;
  line: string;
  class: CommandClass;
  unknown: boolean;
  rule: string | null;
  steps: 1 | 2;
  step: 1 | 2;
  timer: number;
  menu: string;
}

export class InputGate {
  #buffer = '';
  #cursor = 0;
  #screen: Screen;
  #now: () => number;
  #schedule: (fn: () => void, ms: number) => number;
  #cancel: (handle: number) => void;
  #identity: string | null = null;
  #settling: { started: number; timer: number } | null = null;
  #tainted = false;
  // Keys the cursor model followed (arrows, Home/End, Delete, Ctrl+A/E/K/W, mid-line edits). They
  // count as clean only when a trusted device echo confirms the result; otherwise they taint.
  #edited = false;
  #escape = '';
  #lastWasCr = false;
  #pending: Pending | null = null;
  #queue = '';
  #alternateScreen = false;
  #queries = { cpr: 0, da: 0, dsr: 0 };
  #outputTail = '';
  #counter = 0;

  constructor(
    private readonly classifier: Classifier,
    private readonly level: SupportLevel,
    private readonly sinks: GateSinks,
    private readonly verdictTimeoutSeconds = 120,
    options: GateOptions = {},
  ) {
    this.#now = options.now ?? Date.now;
    this.#schedule = options.schedule ?? ((fn, ms) => setTimeout(fn, ms) as unknown as number);
    this.#cancel = options.cancel ?? clearTimeout;
    this.#screen = options.screen ?? new Screen(80, 24, this.#now);
  }

  resize(cols: number, rows: number) {
    this.#screen.resize(cols, rows);
  }

  #echo() {
    const logical = this.#screen.logicalLine(this.#screen.cursor.row);
    const match = this.classifier.rules.echoPrompt?.exec(logical.text);
    if (!match || match.index !== 0) return null;
    return {
      line: logical.text.slice(match[0].length),
      id: match.groups?.id,
      faint: logical.faint,
    };
  }

  /** Counts device queries (a query split across two chunks is joined by the kept tail). */
  #countQueries(data: string) {
    const text = this.#outputTail + data;
    for (const part of text.split(ESC).slice(1)) {
      const kind = QUERIES.find(([pattern]) => pattern.test(part))?.[1];
      if (kind) this.#queries[kind] = Math.min(MAX_OPEN_QUERIES, this.#queries[kind] + 1);
    }
    // Keep only an unfinished escape at the end, never a query already counted.
    const last = text.lastIndexOf(ESC);
    this.#outputTail = last >= 0 && text.length - last < 4 && !/[A-Za-z]/.test(text.slice(last + 1))
      ? text.slice(last)
      : '';
  }

  /** True when the sequence is a terminal report the device asked for (consumes one query). */
  #takeReport(sequence: string): boolean {
    if (!sequence.startsWith(ESC)) return false;
    const kind = REPORTS.find(([pattern]) => pattern.test(sequence.slice(1)))?.[1];
    if (!kind || this.#queries[kind] === 0) return false;
    this.#queries[kind]--;
    return true;
  }

  get line() {
    return this.#buffer;
  }

  get tainted() {
    return this.#tainted;
  }

  get pending() {
    return this.#pending ? { id: this.#pending.id, step: this.#pending.step } : null;
  }

  /** Device output hook: full-screen programs change how Enter is read. */
  observeOutput(data: string) {
    this.#countQueries(data);
    this.#screen.feed(data);
    if (
      !this.#identity && !this.#buffer && !this.#tainted && !this.#pending && !this.#settling &&
      !this.#screen.alternateScreen
    ) {
      this.#identity = this.#echo()?.id ?? null;
    }
    const next = this.#screen.alternateScreen;
    if (this.#alternateScreen && !next) {
      // Keys typed inside the program are not part of the next shell line.
      this.#buffer = '';
      this.#cursor = 0;
      this.#tainted = false;
      this.#edited = false;
    }
    this.#alternateScreen = next;
  }

  input(data: string) {
    data = this.#escape + data;
    this.#escape = '';
    let i = 0;
    while (i < data.length) {
      if (this.#pending || this.#settling) {
        // While a verdict is open only Ctrl+C passes (it cancels the held line).
        const rest = data.slice(i);
        const cancel = rest.indexOf('\x03');
        if (cancel >= 0) {
          this.#queue = '';
          if (this.#settling) {
            this.#cancel(this.#settling.timer);
            this.#settling = null;
            this.#buffer = '';
            this.#cursor = 0;
            this.#tainted = false;
            this.#edited = false;
          } else this.#resolve('denied');
          this.sinks.toDevice('\x03');
          i += cancel + 1;
          continue;
        }
        if (this.#queue.length + rest.length <= MAX_QUEUE) this.#queue += rest;
        return;
      }
      const ch = data[i];
      if (ch === '\x1b') {
        const sequence = readEscape(data, i);
        if (sequence === null) {
          // Incomplete sequence at the end of the chunk: wait for the rest.
          this.#escape = data.slice(i);
          return;
        }
        i += sequence.length;
        if (sequence === PASTE_START || sequence === PASTE_END) continue; // pasted lines run one by one
        if (this.#takeReport(sequence)) {
          this.sinks.toDevice(sequence);
          continue;
        }
        if (!this.#edit(sequence)) this.#tainted = true;
        this.sinks.toDevice(sequence);
        continue;
      }
      i++;
      if (ch === '\n' && this.#lastWasCr) {
        this.#lastWasCr = false;
        continue;
      }
      this.#lastWasCr = ch === '\r';
      if (ch === '\r' || ch === '\n') {
        this.#enter();
        continue;
      }
      this.#track(ch);
      this.sinks.toDevice(ch);
    }
  }

  #edit(key: string): boolean {
    if (this.classifier.rules.untrackable.includes(key)) return false;
    const atEnd = this.#cursor === this.#buffer.length;
    const handled = this.#applyEdit(key);
    if (handled && !((key === '\x7f' || key === '\x08') && atEnd)) this.#edited = true;
    return handled;
  }

  #applyEdit(key: string): boolean {
    const move = key.startsWith(ESC) ? /^\[(\d*)([CD])$/.exec(key.slice(1)) : null;
    if (move) {
      const n = Number(move[1]) || 1;
      this.#cursor = Math.max(
        0,
        Math.min(this.#buffer.length, this.#cursor + (move[2] === 'C' ? n : -n)),
      );
    } else if (key === '\x1bOC') this.#cursor = Math.min(this.#buffer.length, this.#cursor + 1);
    else if (key === '\x1bOD') this.#cursor = Math.max(0, this.#cursor - 1);
    else if (['\x01', '\x1b[H', '\x1b[1~', '\x1bOH'].includes(key)) this.#cursor = 0;
    else if (['\x05', '\x1b[F', '\x1b[4~', '\x1bOF'].includes(key)) {
      this.#cursor = this.#buffer.length;
    } else if (key === '\x1b[3~') {
      this.#buffer = this.#buffer.slice(0, this.#cursor) + this.#buffer.slice(this.#cursor + 1);
    } else if (key === '\x0b') this.#buffer = this.#buffer.slice(0, this.#cursor);
    else if (key === '\x17') {
      const before = this.#buffer.slice(0, this.#cursor).replace(/\S*\s*$/, '');
      this.#buffer = before + this.#buffer.slice(this.#cursor);
      this.#cursor = before.length;
    } else if (key === '\x7f' || key === '\x08') {
      if (this.#cursor > 0) {
        this.#buffer = this.#buffer.slice(0, this.#cursor - 1) + this.#buffer.slice(this.#cursor);
        this.#cursor--;
      }
    } else return false;
    return true;
  }

  #track(ch: string) {
    const code = ch.codePointAt(0) ?? 0;
    if (this.classifier.rules.clearKeys.includes(ch)) {
      this.#buffer = '';
      this.#cursor = 0;
      this.#tainted = false;
      this.#edited = false;
      return;
    }
    if (this.#edit(ch)) return;
    if (this.classifier.rules.untrackable.includes(ch)) {
      this.#tainted = true;
      return;
    }
    if (ch === '\x0c' || ch === '\x04' || ch === '\x1a') return;
    if (code < 0x20 || (code >= 0x80 && code < 0xa0) || this.#buffer.length >= MAX_LINE) {
      this.#tainted = true;
      return;
    }
    this.#buffer = this.#buffer.slice(0, this.#cursor) + ch + this.#buffer.slice(this.#cursor);
    this.#cursor += ch.length;
  }

  #enter() {
    if (this.classifier.rules.echoPrompt && this.#identity && !this.#alternateScreen) {
      const echo = this.#echo();
      if (
        this.#tainted || this.#edited || !echo || echo.id !== this.#identity || echo.faint ||
        echo.line !== this.#buffer
      ) {
        this.#settling = { started: this.#now(), timer: 0 };
        this.#settle();
        return;
      }
    }
    this.#submit(this.#buffer, this.#tainted || this.#edited);
  }

  #settle = () => {
    const state = this.#settling;
    if (!state) return;
    const quiet = this.#now() - this.#screen.lastOutputAt;
    const elapsed = this.#now() - state.started;
    if (quiet < 150 && elapsed < 1000) {
      state.timer = this.#schedule(this.#settle, Math.min(150 - quiet, 1000 - elapsed));
      return;
    }
    this.#settling = null;
    const echo = this.#echo();
    const trusted = !this.#alternateScreen && echo && echo.id === this.#identity && !echo.faint &&
      !/^[<$]/.test(echo.line) && (echo.line !== '' || this.#buffer === '');
    if (trusted) {
      const differs = echo.line !== this.#buffer;
      this.#submit(
        echo.line,
        !this.#tainted && differs,
        differs ? this.#buffer : undefined,
        'echo-mismatch',
      );
    } else this.#submit(this.#buffer, this.#tainted || this.#edited);
    const queued = this.#queue;
    this.#queue = '';
    if (queued) this.input(queued);
  };

  #submit(line: string, tainted: boolean, typed?: string, mismatchRule = 'tainted-input') {
    this.#buffer = '';
    this.#cursor = 0;
    this.#tainted = false;
    this.#edited = false;
    if (this.#alternateScreen && !line && !tainted) {
      this.sinks.toDevice('\r');
      return;
    }
    const classification = this.classifier.classify(line);
    const unknown = tainted || classification.unknown;
    const commandClass: CommandClass = tainted && classification.class !== 'secret_read' &&
        classification.class !== 'destructive' && classification.class !== 'pivot'
      ? 'write_risky'
      : classification.class;
    const rule = tainted ? mismatchRule : classification.rule;
    const shownTyped = typed === undefined ? undefined : this.sinks.redactLine(typed);
    const shown = this.sinks.redactLine(line);
    const decision = decide(this.level, commandClass);
    const id = `v${++this.#counter}-${crypto.randomUUID().slice(0, 8)}`;
    if (decision === 'allow') {
      this.classifier.commit(classification);
      this.#emitEvent(shown, commandClass, unknown, 'allowed', rule);
      this.sinks.toDevice('\r');
      return;
    }
    if (decision === 'block') {
      this.sinks.toDevice(this.classifier.rules.cancelLine);
      this.#emitEvent(shown, commandClass, unknown, 'blocked', rule);
      this.sinks.control({
        type: 'blocked',
        id,
        line: shown,
        ...(shownTyped === undefined ? {} : { typed: shownTyped }),
        class: commandClass,
        unknown,
        hint: classification.hint ?? blockHint(this.level, commandClass, unknown),
      });
      return;
    }
    const steps = decision === 'double_confirm' ? 2 : 1;
    this.#pending = {
      ...(shownTyped === undefined ? {} : { typed: shownTyped }),
      id,
      line: shown,
      class: commandClass,
      unknown,
      rule,
      steps,
      step: 1,
      menu: classification.menu,
      timer: this.#schedule(() => this.#resolve('expired'), this.verdictTimeoutSeconds * 1000),
    };
    this.#sendVerdict();
  }

  #sendVerdict() {
    const pending = this.#pending!;
    this.sinks.control({
      type: 'verdict',
      id: pending.id,
      line: pending.line,
      ...(pending.typed === undefined ? {} : { typed: pending.typed }),
      class: pending.class,
      unknown: pending.unknown,
      requires: pending.steps === 2 ? 'double_confirm' : 'confirm',
      step: pending.step,
      expiresInSeconds: this.verdictTimeoutSeconds,
    });
  }

  /** "4:" frame from the App. A confirmation must name the open verdict and its current step. */
  decide(message: ConfirmMessage) {
    const pending = this.#pending;
    if (!pending || message.id !== pending.id) return;
    if (message.type === 'deny') {
      this.#resolve('denied');
      return;
    }
    if ((message.step ?? 1) !== pending.step) return;
    if (pending.step < pending.steps) {
      pending.step = 2;
      this.#sendVerdict();
      return;
    }
    this.#resolve('confirmed');
  }

  #resolve(decision: 'confirmed' | 'denied' | 'expired') {
    const pending = this.#pending;
    if (!pending) return;
    this.#cancel(pending.timer);
    this.#pending = null;
    this.sinks.control({ type: 'resolved', id: pending.id, decision });
    this.#emitEvent(pending.line, pending.class, pending.unknown, decision, pending.rule);
    if (decision === 'confirmed') {
      this.classifier.commit({ menu: pending.menu });
      this.sinks.toDevice('\r');
    } else {
      this.sinks.toDevice(this.classifier.rules.cancelLine);
    }
    const queued = this.#queue;
    this.#queue = '';
    if (queued) this.input(queued);
  }

  #emitEvent(
    line: string,
    commandClass: CommandClass,
    unknown: boolean,
    verdict: CommandEvent['verdict'],
    rule: string | null,
  ) {
    this.sinks.event({
      type: 'command',
      line,
      class: commandClass,
      unknown,
      verdict,
      level: this.level,
      rule,
    });
    this.sinks.marker(
      `${verdict} ${commandClass}${unknown ? ' unknown' : ''}: ${line}`.slice(0, 300),
    );
  }

  close() {
    if (this.#pending) this.#cancel(this.#pending.timer);
    if (this.#settling) this.#cancel(this.#settling.timer);
    this.#settling = null;
    this.#queue = '';
    this.#pending = null;
  }
}

/** Length-delimited escape sequence starting at `start`, or null when it is incomplete. */
export function readEscape(data: string, start: number): string | null {
  const next = data[start + 1];
  if (next === undefined) return null;
  if (next === '[' || next === 'O') {
    let j = start + 2;
    while (j < data.length && j - start < 32) {
      const code = data.charCodeAt(j);
      if (next === 'O' || (code >= 0x40 && code <= 0x7e)) return data.slice(start, j + 1);
      j++;
    }
    return j - start >= 32 ? data.slice(start, j) : null;
  }
  return data.slice(start, start + 2);
}
