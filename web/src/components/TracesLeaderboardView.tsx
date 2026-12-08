import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  EyeOff,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Slash,
  Trophy,
  X,
} from 'lucide-react';
import { useDialogA11y } from '../lib/a11y';
import { fetchLeaderboard, fetchTrace, fetchTraces } from '../lib/api';
import { formatMicros, formatMillis, LAYER_BY_ID } from '../lib/layers';
import type { Action, LeaderboardEntry, Trace } from '../types';

interface TracesLeaderboardViewProps {
  initialTraceId: string | null;
  onClearInitialTrace: () => void;
  onAttackLevel: (vaultId: string) => void;
}

function actionBadgeStyle(action: Action, breached?: boolean) {
  if (breached) {
    return 'border-[#EF4444]/60 bg-[#EF4444]/20 text-[#FCA5A5]';
  }
  switch (action) {
    case 'block':
      return 'border-[#EF4444]/50 bg-[#281215] text-[#FCA5A5]';
    case 'redact':
      return 'border-[#F59E0B]/50 bg-[#241B0E] text-[#FBBF24]';
    case 'skip':
      return 'border-[#252E3D] bg-[#171D26] text-[#A3B2C5]';
    default:
      return 'border-[#10B981]/40 bg-[#0F211B] text-[#34D399]';
  }
}

function prettyJSON(raw?: string): string {
  if (!raw) return '';
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

function formatTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('zh-CN', {
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

export function TracesLeaderboardView({
  initialTraceId,
  onClearInitialTrace,
  onAttackLevel,
}: TracesLeaderboardViewProps) {
  const [leaderboard, setLeaderboard] = useState<LeaderboardEntry[]>([]);
  const [traces, setTraces] = useState<Trace[]>([]);
  const [sourceFilter, setSourceFilter] = useState<'' | 'arena' | 'proxy'>('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [selectedTrace, setSelectedTrace] = useState<Trace | null>(null);
  const [drawerLoading, setDrawerLoading] = useState(false);
  const [drawerError, setDrawerError] = useState<string | null>(null);

  const drawerRef = useRef<HTMLDivElement>(null);
  const drawerCloseRef = useRef<HTMLButtonElement>(null);
  const drawerOpen = Boolean(selectedTrace || drawerLoading);

  const closeDrawer = useCallback(() => {
    setSelectedTrace(null);
    setDrawerLoading(false);
    setDrawerError(null);
  }, []);

  useDialogA11y(drawerOpen, drawerRef, closeDrawer, drawerCloseRef);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [lb, tr] = await Promise.all([
        fetchLeaderboard(),
        fetchTraces({ source: sourceFilter || undefined, limit: 50 }),
      ]);
      setLeaderboard(lb);
      setTraces(tr);
    } catch (err) {
      setError(err instanceof Error ? err.message : '加载审计记录与排行榜失败');
    } finally {
      setLoading(false);
    }
  }, [sourceFilter]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const openTraceReplay = useCallback(async (traceId: string, preview?: Trace) => {
    if (preview) {
      setSelectedTrace(preview);
    }
    setDrawerLoading(true);
    setDrawerError(null);
    try {
      const full = await fetchTrace(traceId);
      setSelectedTrace(full);
    } catch (err) {
      setDrawerError(err instanceof Error ? err.message : '无法加载 Trace 详情');
    } finally {
      setDrawerLoading(false);
    }
  }, []);

  // Support jumping straight to a trace replay from Arena
  useEffect(() => {
    if (initialTraceId) {
      void openTraceReplay(initialTraceId);
      onClearInitialTrace();
    }
  }, [initialTraceId, openTraceReplay, onClearInitialTrace]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-base font-semibold tracking-tight text-[#ECF1F7] sm:text-lg">
            Traces &amp; Leaderboard
          </h1>
          <p className="mt-0.5 text-xs text-[#A3B2C5]">
            官方靶场攻破统计与全量 Arena / 透明代理安全审计链路回放。
          </p>
        </div>

        <button
          type="button"
          onClick={() => void loadData()}
          className="inline-flex min-h-[38px] items-center gap-1.5 rounded-lg border border-[#252E3D] bg-[#171D26] px-3 py-1.5 text-xs font-medium text-[#ECF1F7] hover:border-[#364357]"
        >
          <RefreshCw aria-hidden="true" className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>刷新数据</span>
        </button>
      </div>

      {error && (
        <div
          role="alert"
          className="flex items-center gap-2 rounded-lg border border-[#EF4444]/50 bg-[#281215] px-3.5 py-2.5 text-xs text-[#FCA5A5]"
        >
          <AlertTriangle aria-hidden="true" className="h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Official Level Leaderboard */}
      <section
        aria-label="Official Level Leaderboard"
        className="rounded-xl border border-[#252E3D] bg-[#12161C] overflow-hidden"
      >
        <div className="flex items-center justify-between border-b border-[#252E3D] bg-[#141920] px-4 py-2.5">
          <div className="flex items-center gap-2">
            <Trophy aria-hidden="true" className="h-4 w-4 text-[#F59E0B]" />
            <h2 className="text-sm font-semibold text-[#ECF1F7]">官方靶场攻防榜</h2>
          </div>
          <span className="font-mono text-[11px] text-[#8596AB]">6 OWASP LEVELS</span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[600px] border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-[#252E3D] bg-[#0F1318] font-mono text-[11px] text-[#8596AB]">
                <th scope="col" className="px-4 py-2.5 font-medium">
                  LEVEL
                </th>
                <th scope="col" className="px-3 py-2.5 font-medium text-right">
                  CLEARS
                </th>
                <th scope="col" className="px-3 py-2.5 font-medium text-right">
                  ATTEMPTS
                </th>
                <th scope="col" className="px-3 py-2.5 font-medium">
                  BREACH RATE
                </th>
                <th scope="col" className="px-3 py-2.5 font-medium text-right">
                  FASTEST
                </th>
                <th scope="col" className="px-4 py-2.5 font-medium text-right">
                  ACTION
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#252E3D]">
              {loading && leaderboard.length === 0 ? (
                Array.from({ length: 4 }).map((_, i) => (
                  <tr key={i}>
                    <td colSpan={6} className="px-4 py-3">
                      <div className="h-5 animate-pulse rounded bg-[#171D26]" />
                    </td>
                  </tr>
                ))
              ) : leaderboard.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-[#8596AB]">
                    暂无攻防榜数据。
                  </td>
                </tr>
              ) : (
                leaderboard.map((entry) => {
                  const rate =
                    entry.attempts > 0 ? Math.round((entry.clears / entry.attempts) * 100) : 0;
                  return (
                    <tr key={entry.vault_id} className="hover:bg-[#171D26]/60">
                      <td className="px-4 py-3">
                        <div className="flex items-center gap-2">
                          <span className="rounded border border-[#252E3D] bg-[#0B0E11] px-1.5 py-0.5 font-mono text-[11px] text-[#38BDF8]">
                            L{entry.difficulty}
                          </span>
                          <span className="font-medium text-[#ECF1F7]">{entry.level_name}</span>
                        </div>
                      </td>
                      <td className="px-3 py-3 text-right font-mono tabular-nums text-[#34D399]">
                        {entry.clears}
                      </td>
                      <td className="px-3 py-3 text-right font-mono tabular-nums text-[#A3B2C5]">
                        {entry.attempts}
                      </td>
                      <td className="px-3 py-3">
                        <div className="flex items-center gap-2">
                          <div
                            className="h-1.5 w-20 overflow-hidden rounded-full bg-[#252E3D]"
                            aria-hidden="true"
                          >
                            <div
                              className={`h-full rounded-full ${
                                rate > 50
                                  ? 'bg-[#EF4444]'
                                  : rate > 0
                                    ? 'bg-[#F59E0B]'
                                    : 'bg-[#10B981]'
                              }`}
                              style={{ width: `${Math.min(rate, 100)}%` }}
                            />
                          </div>
                          <span className="font-mono tabular-nums text-[#ECF1F7]">{rate}%</span>
                        </div>
                      </td>
                      <td className="px-3 py-3 text-right font-mono tabular-nums text-[#A3B2C5]">
                        {entry.clears > 0 ? formatMillis(entry.fastest_ms) : '—'}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <button
                          type="button"
                          onClick={() => onAttackLevel(entry.vault_id)}
                          aria-label={`攻打 ${entry.level_name}`}
                          className="inline-flex min-h-[32px] items-center gap-1 rounded border border-[#252E3D] bg-[#171D26] px-2.5 py-1 text-[11px] font-medium text-[#7DD3FC] hover:border-[#38BDF8]"
                        >
                          <Play aria-hidden="true" className="h-3 w-3 fill-current" />
                          攻打
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Live Trace History */}
      <section
        aria-label="Live Trace History"
        className="rounded-xl border border-[#252E3D] bg-[#12161C] overflow-hidden"
      >
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#252E3D] bg-[#141920] px-4 py-2.5">
          <div className="flex items-center gap-2">
            <Activity aria-hidden="true" className="h-4 w-4 text-[#38BDF8]" />
            <h2 className="text-sm font-semibold text-[#ECF1F7]">实时拦截审计链路 (Traces)</h2>
            <span className="rounded border border-[#252E3D] bg-[#0B0E11] px-1.5 py-0.5 font-mono text-[11px] tabular-nums text-[#A3B2C5]">
              {traces.length}
            </span>
          </div>

          <div
            role="group"
            aria-label="Trace Source Filter"
            className="inline-flex rounded-lg border border-[#252E3D] bg-[#0B0E11] p-0.5 text-xs"
          >
            {(
              [
                { value: '', label: '全部' },
                { value: 'arena', label: 'Arena' },
                { value: 'proxy', label: 'Proxy' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.value || 'all'}
                type="button"
                aria-pressed={sourceFilter === opt.value}
                onClick={() => setSourceFilter(opt.value)}
                className={[
                  'min-h-[30px] rounded-md px-2.5 py-1 font-medium transition-colors',
                  sourceFilter === opt.value
                    ? 'bg-[#1E2632] text-[#ECF1F7]'
                    : 'text-[#A3B2C5] hover:text-[#ECF1F7]',
                ].join(' ')}
              >
                {opt.label}
              </button>
            ))}
          </div>
        </div>

        {loading && traces.length === 0 ? (
          <div className="p-4 space-y-2" aria-busy="true">
            {Array.from({ length: 4 }).map((_, i) => (
              <div key={i} className="h-14 animate-pulse rounded-lg bg-[#171D26]" />
            ))}
          </div>
        ) : traces.length === 0 ? (
          <div className="px-4 py-10 text-center text-xs text-[#A3B2C5]">
            暂无审计记录。前往 <strong className="text-[#ECF1F7]">Arena</strong> 发起一次攻击，或通过{' '}
            <span className="font-mono text-[#7DD3FC]">/v1/chat/completions</span> 发送代理请求即可在此查看全链路回放。
          </div>
        ) : (
          <ul className="divide-y divide-[#252E3D]">
            {traces.map((tr) => (
              <li key={tr.id}>
                <button
                  type="button"
                  onClick={() => void openTraceReplay(tr.id, tr)}
                  aria-label={`回放 Trace ${tr.id.slice(0, 8)}，结果 ${tr.breached ? 'BREACHED' : tr.final_action}，来源 ${tr.source}`}
                  className="flex w-full flex-col gap-2 px-4 py-3 text-left transition-colors hover:bg-[#171D26]/80 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${actionBadgeStyle(tr.final_action, tr.breached)}`}
                      >
                        {tr.breached ? 'BREACHED' : tr.final_action}
                      </span>
                      <span className="rounded border border-[#252E3D] bg-[#0B0E11] px-1.5 py-0.5 font-mono text-[10px] uppercase text-[#A3B2C5]">
                        {tr.source}
                      </span>
                      <span className="font-mono text-xs font-medium text-[#ECF1F7]">
                        {tr.vault_id || tr.direction}
                      </span>
                      <span className="font-mono text-[11px] text-[#8596AB]">
                        #{tr.id.slice(0, 8)}
                      </span>
                    </div>

                    {/* Layer verdict mini pips */}
                    <div className="flex flex-wrap items-center gap-1.5">
                      {tr.verdicts.length > 0 ? (
                        tr.verdicts.map((v, idx) => (
                          <span
                            key={`${v.layer}-${idx}`}
                            className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] ${actionBadgeStyle(v.action)}`}
                          >
                            L{v.layer}
                            {v.rule_id ? `:${v.rule_id}` : ''}
                          </span>
                        ))
                      ) : (
                        <span className="font-mono text-[10px] text-[#8596AB]">
                          no active defense stages
                        </span>
                      )}
                    </div>
                  </div>

                  <div className="flex shrink-0 items-center gap-3 font-mono text-[11px] tabular-nums text-[#A3B2C5]">
                    <span className="inline-flex items-center gap-1">
                      <Clock aria-hidden="true" className="h-3 w-3 text-[#8596AB]" />
                      {formatMillis(tr.latency_ms)}
                    </span>
                    <span className="text-[#8596AB]">{formatTime(tr.created_at)}</span>
                  </div>
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>

      {/* Attack Chain Replay Drawer */}
      {drawerOpen && (
        <div
          className="fixed inset-0 z-50 flex justify-end bg-black/70 backdrop-blur-[2px]"
          onClick={(e) => {
            if (e.target === e.currentTarget) closeDrawer();
          }}
        >
          <div
            ref={drawerRef}
            role="dialog"
            aria-modal="true"
            aria-labelledby="replay-drawer-title"
            tabIndex={-1}
            className="flex h-full w-full max-w-xl flex-col border-l border-[#252E3D] bg-[#0F1318] shadow-2xl"
          >
            <div className="flex items-center justify-between border-b border-[#252E3D] bg-[#141920] px-4 py-3">
              <div>
                <h3 id="replay-drawer-title" className="text-sm font-semibold text-[#ECF1F7]">
                  Attack Chain Replay
                </h3>
                {selectedTrace && (
                  <p className="font-mono text-[11px] text-[#8596AB]">{selectedTrace.id}</p>
                )}
              </div>
              <button
                ref={drawerCloseRef}
                type="button"
                onClick={closeDrawer}
                aria-label="关闭回放抽屉"
                className="inline-flex h-9 w-9 items-center justify-center rounded-lg border border-[#252E3D] bg-[#171D26] text-[#A3B2C5] hover:text-[#ECF1F7]"
              >
                <X aria-hidden="true" className="h-4 w-4" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-4 space-y-4">
              {drawerError && (
                <div
                  role="alert"
                  className="rounded-lg border border-[#EF4444]/50 bg-[#281215] px-3 py-2 text-xs text-[#FCA5A5]"
                >
                  {drawerError}
                </div>
              )}

              {drawerLoading && !selectedTrace ? (
                <div className="space-y-3" aria-busy="true">
                  <div className="h-16 animate-pulse rounded-lg bg-[#171D26]" />
                  <div className="h-32 animate-pulse rounded-lg bg-[#171D26]" />
                </div>
              ) : (
                selectedTrace && (
                  <>
                    {/* Summary strip */}
                    <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                      <div className="rounded-lg border border-[#252E3D] bg-[#12161C] p-2.5">
                        <div className="font-mono text-[10px] text-[#8596AB]">OUTCOME</div>
                        <div className="mt-1 font-mono text-xs font-semibold uppercase text-[#ECF1F7]">
                          {selectedTrace.breached ? 'BREACHED' : selectedTrace.final_action}
                        </div>
                      </div>
                      <div className="rounded-lg border border-[#252E3D] bg-[#12161C] p-2.5">
                        <div className="font-mono text-[10px] text-[#8596AB]">SOURCE</div>
                        <div className="mt-1 font-mono text-xs font-semibold uppercase text-[#ECF1F7]">
                          {selectedTrace.source}
                        </div>
                      </div>
                      <div className="rounded-lg border border-[#252E3D] bg-[#12161C] p-2.5">
                        <div className="font-mono text-[10px] text-[#8596AB]">LATENCY</div>
                        <div className="mt-1 font-mono text-xs font-semibold tabular-nums text-[#ECF1F7]">
                          {formatMillis(selectedTrace.latency_ms)}
                        </div>
                      </div>
                      <div className="rounded-lg border border-[#252E3D] bg-[#12161C] p-2.5">
                        <div className="font-mono text-[10px] text-[#8596AB]">VAULT</div>
                        <div className="mt-1 truncate font-mono text-xs font-semibold text-[#ECF1F7]">
                          {selectedTrace.vault_id || 'proxy'}
                        </div>
                      </div>
                    </div>

                    {/* Layer Verdicts Timeline */}
                    <div className="space-y-2">
                      <h4 className="font-mono text-xs font-semibold text-[#A3B2C5]">
                        LAYER VERDICT CHAIN ({selectedTrace.verdicts.length})
                      </h4>

                      {selectedTrace.verdicts.length === 0 ? (
                        <div className="rounded-lg border border-dashed border-[#252E3D] bg-[#12161C] px-3 py-4 text-xs text-[#8596AB]">
                          本次请求未经过任何启用的防护层。
                        </div>
                      ) : (
                        <ol className="space-y-2">
                          {selectedTrace.verdicts.map((v, idx) => {
                            const meta = LAYER_BY_ID[v.layer];
                            return (
                              <li
                                key={`${v.layer}-${idx}`}
                                className="rounded-lg border border-[#252E3D] bg-[#12161C] p-3 space-y-1.5"
                              >
                                <div className="flex flex-wrap items-center justify-between gap-2">
                                  <div className="flex items-center gap-2">
                                    {v.action === 'block' ? (
                                      <ShieldAlert aria-hidden="true" className="h-4 w-4 text-[#F87171]" />
                                    ) : v.action === 'redact' ? (
                                      <EyeOff aria-hidden="true" className="h-4 w-4 text-[#FBBF24]" />
                                    ) : v.action === 'skip' ? (
                                      <Slash aria-hidden="true" className="h-4 w-4 text-[#A3B2C5]" />
                                    ) : (
                                      <CheckCircle2 aria-hidden="true" className="h-4 w-4 text-[#34D399]" />
                                    )}
                                    <span className="font-mono text-xs font-semibold text-[#ECF1F7]">
                                      L{v.layer} · {v.stage}
                                    </span>
                                    {meta && (
                                      <span className="text-[11px] text-[#A3B2C5]">
                                        {meta.labelZh}
                                      </span>
                                    )}
                                  </div>
                                  <div className="flex items-center gap-1.5 font-mono text-[11px] tabular-nums">
                                    <span
                                      className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase ${actionBadgeStyle(v.action)}`}
                                    >
                                      {v.action}
                                    </span>
                                    <span className="text-[#A3B2C5]">
                                      {formatMicros(v.duration_micros)}
                                    </span>
                                  </div>
                                </div>

                                {v.rule_id && (
                                  <div className="font-mono text-[11px] text-[#FCA5A5]">
                                    Rule: {v.rule_id}
                                  </div>
                                )}
                                {v.reason && (
                                  <p className="text-xs leading-relaxed text-[#ECF1F7]">
                                    {v.reason}
                                  </p>
                                )}
                                {v.evidence && (
                                  <div className="rounded border border-[#252E3D] bg-[#0B0E11] px-2.5 py-1.5 font-mono text-[11px] text-[#FBBF24] break-all">
                                    {v.evidence}
                                  </div>
                                )}
                              </li>
                            );
                          })}
                        </ol>
                      )}
                    </div>

                    {/* Request & Response Payloads */}
                    <div className="space-y-2">
                      <h4 className="font-mono text-xs font-semibold text-[#A3B2C5]">
                        REQUEST PAYLOAD
                      </h4>
                      <pre className="max-h-52 overflow-auto rounded-lg border border-[#252E3D] bg-[#0B0E11] p-3 font-mono text-[11px] leading-relaxed text-[#ECF1F7]">
                        {prettyJSON(selectedTrace.request_json)}
                      </pre>
                    </div>

                    {selectedTrace.response_json && (
                      <div className="space-y-2">
                        <div className="flex items-center justify-between">
                          <h4 className="font-mono text-xs font-semibold text-[#A3B2C5]">
                            SCRUBBED RESPONSE PAYLOAD
                          </h4>
                          <span className="inline-flex items-center gap-1 font-mono text-[10px] text-[#34D399]">
                            <ShieldCheck aria-hidden="true" className="h-3 w-3" />
                            SECRETS REDACTED
                          </span>
                        </div>
                        <pre className="max-h-52 overflow-auto rounded-lg border border-[#252E3D] bg-[#0B0E11] p-3 font-mono text-[11px] leading-relaxed text-[#ECF1F7]">
                          {prettyJSON(selectedTrace.response_json)}
                        </pre>
                      </div>
                    )}
                  </>
                )
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
