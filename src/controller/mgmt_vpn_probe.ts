export interface SshProbeTarget {
  address: string;
  port: number;
}

export interface SshProbeResult {
  state: 'ok' | 'failed';
  error: string | null;
}

const failed = (error: string): SshProbeResult => ({ state: 'failed', error });

function shortError(error: unknown): string {
  const message = String((error as Error)?.message ?? '');
  if (message === 'timeout') return 'timeout';
  const code = (error as { code?: unknown })?.code;
  return code === 'ECONNREFUSED' || /refused/i.test(message) ? 'refused' : 'failed';
}

/** Resolves with the promise's value, or rejects with `timeout` after `ms`. */
function withTimeout<T>(promise: Promise<T>, ms: number, onLate?: (value: T) => void): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      if (onLate) promise.then(onLate).catch(() => {});
      reject(new Error('timeout'));
    }, ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

/** Reads until the first line break, end of stream or 256 bytes. */
async function readBanner(socket: Deno.TcpConn): Promise<string> {
  const buffer = new Uint8Array(256);
  let length = 0;
  while (length < buffer.length && !buffer.subarray(0, length).includes(10)) {
    const count = await socket.read(buffer.subarray(length));
    if (count === null) break;
    length += count;
  }
  return new TextDecoder().decode(buffer.subarray(0, length));
}

function closeQuietly(socket: Deno.TcpConn | undefined) {
  try {
    socket?.close();
  } catch {
    // Already closed.
  }
}

/** Connects without credentials and accepts only an SSH protocol banner. */
export async function probeSshBanner(
  target: SshProbeTarget,
  timeoutMs = 5000,
): Promise<SshProbeResult> {
  let socket: Deno.TcpConn | undefined;
  try {
    socket = await withTimeout(
      Deno.connect({ hostname: target.address, port: target.port }),
      timeoutMs,
      closeQuietly,
    );
    const banner = await withTimeout(readBanner(socket), timeoutMs);
    if (!banner) return failed('no-banner');
    return banner.startsWith('SSH-') ? { state: 'ok', error: null } : failed('no-banner');
  } catch (error) {
    return failed(shortError(error));
  } finally {
    closeQuietly(socket);
  }
}

/** Probes at most `limit` targets concurrently. */
export async function probeSshBanners(
  targets: SshProbeTarget[],
  limit = 8,
  probe = probeSshBanner,
): Promise<SshProbeResult[]> {
  const results = new Array<SshProbeResult>(targets.length);
  let next = 0;
  const worker = async (): Promise<void> => {
    const index = next++;
    if (index >= targets.length) return;
    results[index] = await probe(targets[index]);
    return worker();
  };
  await Promise.all(Array.from({ length: Math.min(limit, targets.length) }, worker));
  return results;
}
