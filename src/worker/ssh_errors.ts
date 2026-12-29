// Classifies a failure that happens before SSH authentication into a fixed reason code.
// Reasons are codes only (/^[a-z][a-z0-9_]{1,39}$/); the error message never reaches them.

const UNREACHABLE = new Set(['EHOSTUNREACH', 'ENETUNREACH', 'EHOSTDOWN', 'ENETDOWN']);

export function classifyPreAuthError(err: unknown): string {
  if (typeof err !== 'object' || err === null) return 'connect_failed';
  const { code, level, message } = err as { code?: unknown; level?: unknown; message?: unknown };
  const text = typeof message === 'string' ? message : '';
  if (code === 'ECONNREFUSED') return 'connect_refused';
  if (
    code === 'ETIMEDOUT' || level === 'client-timeout' ||
    text === 'Timed out while waiting for handshake'
  ) return 'connect_timeout';
  if (typeof code === 'string' && UNREACHABLE.has(code)) return 'host_unreachable';
  if (code === 'ECONNRESET' || code === 'EPIPE' || /Connection lost before handshake/.test(text)) {
    return 'connection_reset';
  }
  if (level === 'handshake' || level === 'protocol') return 'handshake_failed';
  return 'connect_failed';
}

/** True for a Node socket error code this classifier maps to a specific reason. */
export function isSocketErrorCode(code: unknown): boolean {
  return typeof code === 'string' &&
    (code === 'ECONNREFUSED' || code === 'ETIMEDOUT' || code === 'ECONNRESET' ||
      code === 'EPIPE' || UNREACHABLE.has(code));
}
