// Bounded VT screen used only to inspect the command echoed by the device.
interface Cell {
  char: string;
  faint: boolean;
}
interface Row {
  cells: Cell[];
  wrapped: boolean;
}
interface Grid {
  lines: Row[];
  row: number;
  col: number;
  wrap: boolean;
  saved: [number, number];
}

export class Screen {
  #cols: number;
  #rows: number;
  #grid: Grid;
  #primary: Grid | null = null;
  #faint = false;
  #dim = false;
  #grayFg = false;
  #state: 'text' | 'escape' | 'intermediate' | 'csi' | 'string' | 'stringEscape' = 'text';
  #sequence = '';
  #overflow = false;
  #top = 0;
  #bottom: number;
  lastOutputAt = -Infinity;

  constructor(cols = 80, rows = 24, private readonly now: () => number = Date.now) {
    this.#cols = this.#size(cols, 500);
    this.#rows = this.#size(rows, 200);
    this.#bottom = this.#rows - 1;
    this.#grid = this.#empty();
  }

  #size(n: number, max: number) {
    return Number.isFinite(n) ? Math.max(1, Math.min(max, Math.floor(n))) : 1;
  }
  #blank(): Cell {
    return { char: ' ', faint: false };
  }
  #row(): Row {
    return { cells: Array.from({ length: this.#cols }, () => this.#blank()), wrapped: false };
  }
  #empty(): Grid {
    return {
      lines: Array.from({ length: this.#rows }, () => this.#row()),
      row: 0,
      col: 0,
      wrap: false,
      saved: [0, 0],
    };
  }
  get cursor() {
    return { row: this.#grid.row, col: this.#grid.col };
  }
  get alternateScreen() {
    return this.#primary !== null;
  }

  resize(cols: number, rows: number) {
    this.#cols = this.#size(cols, 500);
    this.#rows = this.#size(rows, 200);
    for (const grid of [this.#grid, this.#primary]) {
      if (!grid) continue;
      grid.lines.length = Math.min(grid.lines.length, this.#rows);
      while (grid.lines.length < this.#rows) grid.lines.push(this.#row());
      for (const row of grid.lines) {
        row.cells.length = Math.min(row.cells.length, this.#cols);
        while (row.cells.length < this.#cols) row.cells.push(this.#blank());
      }
      grid.row = Math.min(grid.row, this.#rows - 1);
      grid.col = Math.min(grid.col, this.#cols - 1);
      grid.wrap = false;
    }
    this.#top = 0;
    this.#bottom = this.#rows - 1;
  }

  logicalLine(row: number): { text: string; startRow: number; faint: boolean } {
    row = Math.max(0, Math.min(this.#rows - 1, row));
    const lines = this.#grid.lines;
    let start = row, end = row;
    while (start > 0 && lines[start].wrapped) start--;
    while (end + 1 < this.#rows && lines[end + 1].wrapped) end++;
    const cells = lines.slice(start, end + 1).flatMap((line) => line.cells);
    return {
      text: cells.map((cell) => cell.char).join('').trimEnd(),
      startRow: start,
      faint: cells.some((cell) => cell.faint),
    };
  }

  #down(wrapped = false) {
    const g = this.#grid;
    if (g.row === this.#bottom) {
      g.lines.splice(this.#top, 1);
      g.lines.splice(this.#bottom, 0, this.#row());
      g.lines[this.#top].wrapped = false;
    } else g.row = Math.min(this.#rows - 1, g.row + 1);
    g.lines[g.row].wrapped = wrapped;
    g.wrap = false;
  }

  feed(text: string) {
    this.lastOutputAt = this.now();
    for (const ch of text) {
      const g = this.#grid;
      if (this.#state === 'string' || this.#state === 'stringEscape') {
        if (ch === '\x07' || (this.#state === 'stringEscape' && ch === '\\')) this.#state = 'text';
        else this.#state = ch === '\x1b' ? 'stringEscape' : 'string';
        continue;
      }
      if (ch === '\x1b') {
        this.#state = 'escape';
        this.#sequence = '';
        this.#overflow = false;
        continue;
      }
      if (this.#state === 'intermediate') {
        if (ch >= '0' && ch <= '~') this.#state = 'text';
        continue;
      }
      if (this.#state === 'escape') {
        this.#state = ch === '[' ? 'csi' : ']PX^_'.includes(ch) ? 'string' : 'text';
        if (ch >= ' ' && ch <= '/') this.#state = 'intermediate';
        if (ch === '7') g.saved = [g.row, g.col];
        if (ch === '8') this.#move(...g.saved);
        continue;
      }
      if (this.#state === 'csi') {
        if (ch >= '@' && ch <= '~') {
          if (!this.#overflow) this.#csi(ch, this.#sequence);
          this.#state = 'text';
          this.#sequence = '';
        } else if (this.#sequence.length < 128) this.#sequence += ch;
        else this.#overflow = true;
        // Overflow stays in CSI until the final byte, without growing memory.
        continue;
      }
      if (ch === '\r') {
        g.col = 0;
        g.wrap = false;
      } else if (ch === '\n') this.#down();
      else if (ch === '\b') {
        g.col = Math.max(0, g.col - 1);
        g.wrap = false;
      } else if (ch === '\t') {
        g.col = Math.min(this.#cols - 1, (Math.floor(g.col / 8) + 1) * 8);
        g.wrap = false;
      } else if (ch >= ' ' && !(ch >= '\x7f' && ch <= '\x9f')) {
        if (g.wrap) {
          g.col = 0;
          this.#down(true);
        }
        g.lines[g.row].cells[g.col] = { char: ch, faint: this.#faint };
        if (g.col === this.#cols - 1) g.wrap = true;
        else g.col++;
      }
    }
  }

  #move(row: number, col: number) {
    this.#grid.row = Math.max(0, Math.min(this.#rows - 1, row));
    this.#grid.col = Math.max(0, Math.min(this.#cols - 1, col));
    this.#grid.wrap = false;
  }

  #csi(final: string, params: string) {
    if (params === '?1049' && (final === 'h' || final === 'l')) {
      if (final === 'h' && !this.#primary) {
        this.#primary = this.#grid;
        this.#grid = this.#empty();
      }
      if (final === 'l' && this.#primary) {
        this.#grid = this.#primary;
        this.#primary = null;
      }
      this.#top = 0;
      this.#bottom = this.#rows - 1;
      return;
    }
    if (!/^[\d;]*$/.test(params)) return;
    const p = params.split(';').map(Number), n = Math.min(10000, p[0] || 1);
    const g = this.#grid, r = g.row, c = g.col, cells = g.lines[r].cells;
    const erase = (row: number, from: number, to: number) => {
      for (let i = from; i < to; i++) g.lines[row].cells[i] = this.#blank();
    };
    switch (final) {
      case 'A':
        this.#move(r - n, c);
        break;
      case 'B':
        this.#move(r + n, c);
        break;
      case 'C':
        this.#move(r, c + n);
        break;
      case 'D':
        this.#move(r, c - n);
        break;
      case 'E':
        this.#move(r + n, 0);
        break;
      case 'F':
        this.#move(r - n, 0);
        break;
      case 'G':
        this.#move(r, n - 1);
        break;
      case 'd':
        this.#move(n - 1, c);
        break;
      case 'H':
      case 'f':
        this.#move(n - 1, (p[1] || 1) - 1);
        break;
      case 's':
        g.saved = [r, c];
        break;
      case 'u':
        this.#move(...g.saved);
        break;
      case 'K':
        if (p[0] <= 2) erase(r, p[0] === 0 ? c : 0, p[0] === 1 ? c + 1 : this.#cols);
        break;
      case 'J':
        if (p[0] > 2) break;
        for (let row = 0; row < this.#rows; row++) {
          if (p[0] === 2 || (p[0] === 0 && row > r) || (p[0] === 1 && row < r)) {
            g.lines[row] = this.#row();
          } else if (row === r) erase(row, p[0] === 0 ? c : 0, p[0] === 1 ? c + 1 : this.#cols);
        }
        break;
      case 'P':
        cells.splice(c, Math.min(n, this.#cols - c));
        while (cells.length < this.#cols) cells.push(this.#blank());
        break;
      case '@':
        cells.splice(
          c,
          0,
          ...Array.from({ length: Math.min(n, this.#cols - c) }, () => this.#blank()),
        );
        cells.length = this.#cols;
        break;
      case 'X':
        erase(r, c, Math.min(this.#cols, c + n));
        break;
      case 'L':
      case 'M':
        if (r < this.#top || r > this.#bottom) break;
        for (let i = 0; i < Math.min(n, this.#bottom - r + 1); i++) {
          g.lines.splice(final === 'L' ? this.#bottom : r, 1);
          g.lines.splice(final === 'L' ? r : this.#bottom, 0, this.#row());
        }
        break;
      case 'r': {
        const top = n - 1, bottom = (p[1] || this.#rows) - 1;
        if (top < bottom && bottom < this.#rows) {
          this.#top = top;
          this.#bottom = bottom;
          this.#move(0, 0);
        }
        break;
      }
      case 'm':
        for (let i = 0; i < p.length; i++) {
          const v = p[i];
          if (v === 0) this.#dim = this.#grayFg = false;
          else if (v === 2) this.#dim = true;
          else if (v === 22) this.#dim = false;
          else if (v === 90) this.#grayFg = true;
          else if (v === 39 || (v >= 30 && v <= 37) || (v >= 91 && v <= 97)) this.#grayFg = false;
          else if (v === 38 || v === 48) {
            if (p[i + 1] === 5) {
              if (v === 38) this.#grayFg = p[i + 2] === 8;
              i += 2;
            } else if (p[i + 1] === 2) {
              if (v === 38) this.#grayFg = false;
              i += 4;
            }
          }
        }
        this.#faint = this.#dim || this.#grayFg;
        break;
    }
  }
}
