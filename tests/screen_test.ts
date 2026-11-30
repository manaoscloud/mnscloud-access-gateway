import { Screen } from '../src/worker/screen.ts';
import { assertEquals } from './assert.ts';

Deno.test('screen: delayed wrap joins rows and scrolling drops the oldest row', () => {
  const s = new Screen(4, 3, () => 42);
  s.feed('abcdefgh');
  assertEquals(s.cursor, { row: 1, col: 3 });
  assertEquals(s.logicalLine(1), { text: 'abcdefgh', startRow: 0, faint: false });
  s.feed('ijklM');
  assertEquals(s.logicalLine(2).text, 'efghijklM');
  assertEquals(s.lastOutputAt, 42);
});

Deno.test('screen: cursor movement, saved cursor, tabs, CR LF BS and resize', () => {
  const s = new Screen(20, 4);
  s.feed('abc\bX\rQ\tZ\x07\x1b7\x1b[2;3H!\x1b8?');
  assertEquals(s.logicalLine(0).text, 'QbX     Z?');
  s.feed('\x1b[s\x1b[2B\x1b[3D\x1b[u');
  assertEquals(s.cursor, { row: 0, col: 10 });
  s.feed('\x1b[2d\x1b[4G\x1b[1C\x1b[1A');
  assertEquals(s.cursor, { row: 0, col: 4 });
  s.feed('\x1b[2E\x1b[F');
  assertEquals(s.cursor, { row: 1, col: 0 });
  s.resize(3, 1);
  assertEquals(s.cursor, { row: 0, col: 0 });
  assertEquals(s.logicalLine(0).text, 'QbX');
  s.resize(6, 2);
  s.feed('\nA');
  assertEquals(s.logicalLine(1).text, 'A');
});

Deno.test('screen: erase, insertion, deletion and scroll regions', () => {
  const s = new Screen(10, 4);
  s.feed('abcdef\r\x1b[2C\x1b[2P');
  assertEquals(s.logicalLine(0).text, 'abef');
  s.feed('\x1b[2@Z');
  assertEquals(s.logicalLine(0).text, 'abZ ef');
  s.feed('\x1b[2X');
  assertEquals(s.logicalLine(0).text, 'abZ  f');
  s.feed('\x1b[1K');
  assertEquals(s.logicalLine(0).text, '     f');
  s.feed('\x1b[K');
  assertEquals(s.logicalLine(0).text, '');
  s.feed('\rabc\x1b[2K\rxyz\x1b[2;1Htwo\x1b[3;1Hthree\x1b[2;1H\x1b[L');
  assertEquals(s.logicalLine(2).text, 'two');
  s.feed('\x1b[M');
  assertEquals(s.logicalLine(1).text, 'two');
  s.feed('\x1b[2;3r\x1b[3;1H\n');
  assertEquals(s.logicalLine(1).text, 'three');
  s.feed('\x1b[1J');
  assertEquals(s.logicalLine(0).text, '');
  s.feed('\x1b[2J');
  assertEquals(s.logicalLine(1).text, '');
});

Deno.test('screen: split alternate screen preserves the primary grid', () => {
  const s = new Screen(12, 3);
  s.feed('primary\x1b[?104');
  s.feed('9hother');
  assertEquals(s.alternateScreen, true);
  assertEquals(s.logicalLine(0).text, 'other');
  s.resize(14, 4);
  s.feed('\x1b[?1049l');
  assertEquals(s.alternateScreen, false);
  assertEquals(s.logicalLine(0).text, 'primary');
});

Deno.test('screen: faint applies to cells until reset; OSC is safely ignored', () => {
  const resets: Record<string, string[]> = {
    '2': ['0', '22'],
    '90': ['0', '39', '31'],
    '38;5;8': ['0', '39', '38;5;2'],
  };
  for (const sgr of Object.keys(resets)) {
    for (const reset of resets[sgr]) {
      const s = new Screen(20, 2);
      s.feed(`\x1b[${sgr}mghost\x1b[${reset}m normal`);
      assertEquals(s.logicalLine(0).faint, true);
      s.feed('\r\x1b[2Kreal\x1b]title');
      s.feed('x'.repeat(10000) + '\x1b\\!');
      assertEquals(s.logicalLine(0), { text: 'real!', startRow: 0, faint: false });
    }
  }
});
