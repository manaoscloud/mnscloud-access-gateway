export interface SshProbeTarget {
  address: string;
  port: number;
}

export interface SshProbeResult {
  state: 'ok' | 'failed';
  error: string | null;
}

function shortError(error: unknown): string {
  const code = (error as { code?: unknown })?.code;
  const message = String((error as Error)?.message ?? '');
  if (code === 'ECONNREFUSED' || /refused/i.test(message)) return 'refused';
  return 'failed';
}

/** Connects without credentials and accepts only an SSH protocol banner. */
export async function probeSshBanner(
  target: SshProbeTarget,
  timeoutMs = 5000,
): Promise<SshProbeResult> {
  let socket: Deno.TcpConn | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let connected: Promise<Deno.TcpConn> | undefined;
  let timedOut = false;
  try {
    connected = Deno.connect({ hostname: target.address, port: target.port });
    socket = await Promise.race([
      connected,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error('timeout')), timeoutMs);
      }),
    ]);
    if (timer !== undefined) clearTimeout(timer);
    timer = setTimeout(() => {
      timedOut = true;
      socket?.close();
    }, timeoutMs);
    const buffer = new Uint8Array(256);
    let length = 0;
    while (length < buffer.length) {
      const count = await socket.read(buffer.subarray(length));
      if (count === null) break;
      length += count;
      if (buffer.subarray(0, length).includes(10)) break;
    }
    if (timedOut) return { state: 'failed', error: 'timeout' };
    if (length === 0) return { state: 'failed', error: 'no-banner' };
    const banner = new TextDecoder().decode(buffer.subarray(0, length));
    return banner.startsWith('SSH-')
      ? { state: 'ok', error: null }
      : { state: 'failed', error: 'no-banner' };
  } catch (error) {
    const message = String((error as Error).message ?? '');
    if (timedOut) return { state: 'failed', error: 'timeout' };
    if (message === 'timeout' && connected) {
      void connected.then((lateSocket) => lateSocket.close()).catch(() => {});
    }
    return { state: 'failed', error: message === 'timeout' ? 'timeout' : shortError(error) };
  } finally {
    if (timer !== undefined) clearTimeout(timer);
    try {
      socket?.close();
    } catch {
      // The timeout may have closed the socket while read was unwinding.
    }
  }
}

/** Probes at most `limit` targets concurrently. */
export async function probeSshBanners(
  targets: SshProbeTarget[],
  limit = 8,
  probe = probeSshBanner,
): Promise<SshProbeResult[]> {
  const results: SshProbeResult[] = Array(targets.length);
  let next = 0;
  const worker = async () => {
    while (next < targets.length) {
      const index = next++;
      results[index] = await probe(targets[index]);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, targets.length) }, worker));
  return results;
}
