import { classifyPreAuthError, isSocketErrorCode } from '../src/worker/ssh_errors.ts';
import { assertEquals, assertMatch } from './assert.ts';

const e = (props: Record<string, unknown>, message = 'x') =>
  Object.assign(new Error(message), props);

Deno.test('classifyPreAuthError maps each pre-auth failure to a reason code', () => {
  const cases: Array<[unknown, string]> = [
    [e({ code: 'ECONNREFUSED', level: 'client-socket' }), 'connect_refused'],
    [e({ code: 'ETIMEDOUT', level: 'client-socket' }), 'connect_timeout'],
    [e({ level: 'client-timeout' }, 'Timed out while waiting for handshake'), 'connect_timeout'],
    [e({}, 'Timed out while waiting for handshake'), 'connect_timeout'],
    [e({ code: 'EHOSTUNREACH' }), 'host_unreachable'],
    [e({ code: 'ENETUNREACH' }), 'host_unreachable'],
    [e({ code: 'EHOSTDOWN' }), 'host_unreachable'],
    [e({ code: 'ENETDOWN' }), 'host_unreachable'],
    [e({ code: 'ECONNRESET' }), 'connection_reset'],
    [e({ code: 'EPIPE' }), 'connection_reset'],
    [e({ level: 'protocol' }, 'Connection lost before handshake'), 'connection_reset'],
    [
      e({ level: 'handshake' }, 'Handshake failed: no matching key exchange algorithm'),
      'handshake_failed',
    ],
    [e({ level: 'protocol' }, 'Bad packet length'), 'handshake_failed'],
    [e({ code: 'EACCES' }), 'connect_failed'],
    [new Error('boom'), 'connect_failed'],
    [{}, 'connect_failed'],
    [null, 'connect_failed'],
    [undefined, 'connect_failed'],
    ['ECONNREFUSED', 'connect_failed'],
  ];
  for (const [input, expected] of cases) {
    const reason = classifyPreAuthError(input);
    assertEquals(reason, expected);
    assertMatch(reason, /^[a-z][a-z0-9_]{1,39}$/);
  }
});

Deno.test('the error message never leaks into the reason', () => {
  assertEquals(
    classifyPreAuthError(e({ code: 'ECONNREFUSED' }, 'connect 10.0.0.1:22')),
    'connect_refused',
  );
});

Deno.test('isSocketErrorCode recognises classifier socket codes only', () => {
  assertEquals(isSocketErrorCode('ECONNREFUSED'), true);
  assertEquals(isSocketErrorCode('ENETDOWN'), true);
  assertEquals(isSocketErrorCode('ERR_TLS_CERT_ALTNAME_INVALID'), false);
  assertEquals(isSocketErrorCode(undefined), false);
});
