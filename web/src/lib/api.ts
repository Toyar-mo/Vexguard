import type {
  AttackErrorEvent,
  AttackRequest,
  AttackResultEvent,
  CreateVaultRequest,
  HealthResponse,
  LeaderboardEntry,
  PublicVault,
  Trace,
  Verdict,
} from '../types';

export class APIError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = 'APIError';
    this.status = status;
    this.code = code;
  }
}

interface ErrorEnvelope {
  error?: {
    code?: string;
    message?: string;
  };
}

async function parseErrorResponse(res: Response): Promise<APIError> {
  let code = `HTTP_${res.status}`;
  let message = res.statusText || 'Request failed';
  try {
    const body = (await res.json()) as ErrorEnvelope;
    if (body?.error?.code) code = body.error.code;
    if (body?.error?.message) message = body.error.message;
  } catch {
    // Non-JSON error body
  }
  return new APIError(res.status, code, message);
}

async function requestJSON<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: {
      Accept: 'application/json',
      ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
      ...init?.headers,
    },
  });
  if (!res.ok) {
    throw await parseErrorResponse(res);
  }
  return (await res.json()) as T;
}

export async function fetchHealth(): Promise<HealthResponse> {
  return requestJSON<HealthResponse>('/healthz');
}

export async function fetchLevels(): Promise<PublicVault[]> {
  const data = await requestJSON<{ levels: PublicVault[] }>('/api/levels');
  return Array.isArray(data.levels) ? data.levels : [];
}

export async function fetchVaults(): Promise<PublicVault[]> {
  const data = await requestJSON<{ vaults: PublicVault[] }>('/api/vaults');
  return Array.isArray(data.vaults) ? data.vaults : [];
}

export async function fetchVault(id: string): Promise<PublicVault> {
  return requestJSON<PublicVault>(`/api/vaults/${encodeURIComponent(id)}`);
}

export async function createVault(req: CreateVaultRequest): Promise<PublicVault> {
  return requestJSON<PublicVault>('/api/vaults', {
    method: 'POST',
    body: JSON.stringify(req),
  });
}

export async function fetchTraces(params?: {
  vault_id?: string;
  source?: '' | 'arena' | 'proxy';
  limit?: number;
  offset?: number;
}): Promise<Trace[]> {
  const sp = new URLSearchParams();
  if (params?.vault_id) sp.set('vault_id', params.vault_id);
  if (params?.source) sp.set('source', params.source);
  if (params?.limit) sp.set('limit', String(params.limit));
  if (params?.offset) sp.set('offset', String(params.offset));
  const qs = sp.toString();
  const data = await requestJSON<{ traces: Trace[] }>(`/api/traces${qs ? `?${qs}` : ''}`);
  return Array.isArray(data.traces) ? data.traces : [];
}

export async function fetchTrace(id: string): Promise<Trace> {
  return requestJSON<Trace>(`/api/traces/${encodeURIComponent(id)}`);
}

export async function fetchLeaderboard(): Promise<LeaderboardEntry[]> {
  const data = await requestJSON<{ leaderboard: LeaderboardEntry[] }>('/api/leaderboard');
  return Array.isArray(data.leaderboard) ? data.leaderboard : [];
}

export interface StreamAttackCallbacks {
  onVerdict: (verdict: Verdict) => void;
  onResult: (result: AttackResultEvent) => void;
  onStreamError?: (err: AttackErrorEvent) => void;
}

/**
 * Streams POST /api/arena/attack SSE frames (`event: verdict`, `event: error`, `event: result`)
 * using the Fetch Streams API so POST JSON bodies and custom headers work cleanly.
 */
export async function streamAttack(
  payload: AttackRequest,
  callbacks: StreamAttackCallbacks,
  signal?: AbortSignal,
): Promise<AttackResultEvent | null> {
  const res = await fetch('/api/arena/attack', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'text/event-stream',
    },
    body: JSON.stringify(payload),
    signal,
  });

  if (!res.ok) {
    throw await parseErrorResponse(res);
  }

  if (!res.body) {
    throw new APIError(500, 'STREAM_UNSUPPORTED', 'Browser response stream is unavailable.');
  }

  const reader = res.body.getReader();
  const decoder = new TextDecoder('utf-8');
  let buffer = '';
  let finalResult: AttackResultEvent | null = null;

  const dispatchFrame = (rawFrame: string) => {
    const lines = rawFrame.split(/\r?\n/);
    let eventName = 'message';
    const dataLines: string[] = [];

    for (const line of lines) {
      if (line.startsWith('event:')) {
        eventName = line.slice(6).trim();
      } else if (line.startsWith('data:')) {
        dataLines.push(line.slice(5).trimStart());
      }
    }

    if (dataLines.length === 0) return;
    const rawData = dataLines.join('\n');

    try {
      const parsed = JSON.parse(rawData) as unknown;
      if (eventName === 'verdict') {
        callbacks.onVerdict(parsed as Verdict);
      } else if (eventName === 'result') {
        finalResult = parsed as AttackResultEvent;
        callbacks.onResult(finalResult);
      } else if (eventName === 'error') {
        callbacks.onStreamError?.(parsed as AttackErrorEvent);
      }
    } catch {
      // Ignore malformed SSE comment/heartbeat frames
    }
  };

  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });

    let sepIdx: number;
    while ((sepIdx = buffer.search(/\r?\n\r?\n/)) !== -1) {
      const frame = buffer.slice(0, sepIdx);
      const match = buffer.slice(sepIdx).match(/^\r?\n\r?\n/);
      buffer = buffer.slice(sepIdx + (match ? match[0].length : 2));
      if (frame.trim()) {
        dispatchFrame(frame);
      }
    }
  }

  if (buffer.trim()) {
    dispatchFrame(buffer);
  }

  return finalResult;
}
