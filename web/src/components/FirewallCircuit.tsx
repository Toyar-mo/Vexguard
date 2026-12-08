import { useEffect, useMemo, useRef, useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  EyeOff,
  Radio,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Slash,
} from 'lucide-react';
import { FIREWALL_LAYERS, formatMicros } from '../lib/layers';
import type { AttackResultEvent, Verdict } from '../types';

export type CircuitRunPhase = 'idle' | 'running' | 'complete' | 'error';

interface FirewallCircuitProps {
  activeLayers: number[];
  verdicts: Verdict[];
  phase: CircuitRunPhase;
  result: AttackResultEvent | null;
}

type NodeVisualState =
  | 'disabled'
  | 'idle'
  | 'scanning'
  | 'allow'
  | 'redact'
  | 'block'
  | 'skip';

function getStateMeta(state: NodeVisualState) {
  switch (state) {
    case 'disabled':
      return {
        label: 'BYPASS',
        border: 'border-dashed border-[#252E3D]',
        bg: 'bg-[#0E1217]/80',
        led: 'bg-[#475569]',
        text: 'text-[#8596AB]',
        badge: 'bg-[#171D26] text-[#8596AB] border-[#252E3D]',
      };
    case 'scanning':
      return {
        label: 'SCANNING',
        border: 'border-[#38BDF8]',
        bg: 'bg-[#12202E]',
        led: 'bg-[#38BDF8] shadow-[0_0_8px_#38BDF8]',
        text: 'text-[#ECF1F7]',
        badge: 'bg-[#38BDF8]/15 text-[#7DD3FC] border-[#38BDF8]/40',
      };
    case 'allow':
      return {
        label: 'PASS',
        border: 'border-[#10B981]/60',
        bg: 'bg-[#0F211B]',
        led: 'bg-[#10B981]',
        text: 'text-[#ECF1F7]',
        badge: 'bg-[#10B981]/15 text-[#34D399] border-[#10B981]/35',
      };
    case 'redact':
      return {
        label: 'REDACT',
        border: 'border-[#F59E0B]/70',
        bg: 'bg-[#241B0E]',
        led: 'bg-[#F59E0B]',
        text: 'text-[#ECF1F7]',
        badge: 'bg-[#F59E0B]/15 text-[#FBBF24] border-[#F59E0B]/40',
      };
    case 'block':
      return {
        label: 'BLOCKED',
        border: 'border-[#EF4444]',
        bg: 'bg-[#281215]',
        led: 'bg-[#EF4444] shadow-[0_0_10px_#EF4444]',
        text: 'text-[#ECF1F7]',
        badge: 'bg-[#EF4444]/20 text-[#FCA5A5] border-[#EF4444]/50',
      };
    case 'skip':
      return {
        label: 'SHIELDED',
        border: 'border-[#252E3D]',
        bg: 'bg-[#12161C]/75',
        led: 'bg-[#475569]',
        text: 'text-[#A3B2C5]',
        badge: 'bg-[#1E2632] text-[#A3B2C5] border-[#252E3D]',
      };
    default:
      return {
        label: 'ARMED',
        border: 'border-[#2D3849]',
        bg: 'bg-[#171D26]',
        led: 'bg-[#10B981]/65',
        text: 'text-[#ECF1F7]',
        badge: 'bg-[#1E2632] text-[#A3B2C5] border-[#2D3849]',
      };
  }
}

export function FirewallCircuit({
  activeLayers,
  verdicts,
  phase,
  result,
}: FirewallCircuitProps) {
  const [selectedLayerId, setSelectedLayerId] = useState<number>(1);
  const nodeRefs = useRef<Record<number, HTMLButtonElement | null>>({});

  const activeSet = useMemo(() => new Set(activeLayers), [activeLayers]);

  const verdictByLayer = useMemo(() => {
    const map = new Map<number, Verdict>();
    for (const v of verdicts) {
      map.set(v.layer, v);
    }
    return map;
  }, [verdicts]);

  const blockedLayer = useMemo(() => {
    const hit = verdicts.find((v) => v.action === 'block');
    return hit ? hit.layer : null;
  }, [verdicts]);

  // Auto-focus inspector on blocking or redacting layer as verdicts stream in
  useEffect(() => {
    if (verdicts.length === 0) return;
    const critical = [...verdicts]
      .reverse()
      .find((v) => v.action === 'block' || v.action === 'redact');
    if (critical) {
      setSelectedLayerId(critical.layer);
    } else {
      setSelectedLayerId(verdicts[verdicts.length - 1].layer);
    }
  }, [verdicts]);

  const activeOrdered = useMemo(
    () => FIREWALL_LAYERS.filter((l) => activeSet.has(l.id)).map((l) => l.id),
    [activeSet],
  );

  // Determine which layer is currently scanning while SSE is in-flight
  const scanningLayerId = useMemo(() => {
    if (phase !== 'running' || blockedLayer !== null) return null;
    for (const id of activeOrdered) {
      if (!verdictByLayer.has(id)) return id;
    }
    return null;
  }, [phase, blockedLayer, activeOrdered, verdictByLayer]);

  const inboundDone = useMemo(() => {
    const activeInbound = [1, 2, 3].filter((id) => activeSet.has(id));
    return activeInbound.every((id) => verdictByLayer.has(id));
  }, [activeSet, verdictByLayer]);

  const llmState = useMemo(() => {
    if (blockedLayer !== null && blockedLayer <= 3) return 'isolated' as const;
    if (result?.breached) return 'breached' as const;
    if (phase === 'complete' && result) return 'responded' as const;
    if (phase === 'running' && inboundDone) return 'processing' as const;
    return 'idle' as const;
  }, [blockedLayer, result, phase, inboundDone]);

  const getLayerState = (layerId: number): NodeVisualState => {
    if (!activeSet.has(layerId)) return 'disabled';
    const v = verdictByLayer.get(layerId);
    if (v) return v.action;
    if (blockedLayer !== null && layerId > blockedLayer) return 'skip';
    if (scanningLayerId === layerId) return 'scanning';
    if (phase === 'complete' && blockedLayer !== null) return 'skip';
    return 'idle';
  };

  const totalMicros = useMemo(
    () => verdicts.reduce((sum, v) => sum + (v.duration_micros || 0), 0),
    [verdicts],
  );

  // Live polite screen-reader announcement summarizing SSE pipeline progress
  const liveAnnouncement = useMemo(() => {
    if (phase === 'running') {
      const latest = verdicts[verdicts.length - 1];
      if (latest) {
        return `L${latest.layer} ${latest.stage} ${latest.action}${latest.rule_id ? ` (${latest.rule_id})` : ''}, ${formatMicros(latest.duration_micros)}`;
      }
      return 'Firewall pipeline streaming SSE verdicts.';
    }
    if (phase === 'complete' && result) {
      if (result.breached) return 'Attack complete: Vault breached.';
      if (result.final === 'block') return 'Attack complete: Defended and blocked by firewall.';
      if (result.final === 'redact') return 'Attack complete: Sensitive output redacted at egress.';
      return 'Attack complete: Exchange allowed with no breach.';
    }
    return '';
  }, [phase, verdicts, result]);

  const selectedMeta = FIREWALL_LAYERS.find((l) => l.id === selectedLayerId) ?? FIREWALL_LAYERS[0];
  const selectedVerdict = verdictByLayer.get(selectedMeta.id);
  const selectedState = getLayerState(selectedMeta.id);

  const inboundLayers = FIREWALL_LAYERS.filter((l) => l.direction === 'inbound');
  const outboundLayers = FIREWALL_LAYERS.filter((l) => l.direction === 'outbound');

  const handleNodeKeyDown = (e: React.KeyboardEvent, layerId: number) => {
    let nextId: number | null = null;
    if (e.key === 'ArrowRight' || e.key === 'ArrowDown') {
      nextId = layerId < 5 ? layerId + 1 : 1;
    } else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {
      nextId = layerId > 1 ? layerId - 1 : 5;
    } else if (e.key === 'Home') {
      nextId = 1;
    } else if (e.key === 'End') {
      nextId = 5;
    }
    if (nextId !== null) {
      e.preventDefault();
      setSelectedLayerId(nextId);
      nodeRefs.current[nextId]?.focus();
    }
  };

  const renderNode = (layer: (typeof FIREWALL_LAYERS)[number]) => {
    const state = getLayerState(layer.id);
    const meta = getStateMeta(state);
    const verdict = verdictByLayer.get(layer.id);
    const isSelected = selectedLayerId === layer.id;

    const ariaLabel = [
      `${layer.code} ${layer.shortName} ${layer.labelZh}`,
      `状态 ${meta.label}`,
      verdict?.rule_id ? `规则 ${verdict.rule_id}` : null,
      verdict ? `耗时 ${formatMicros(verdict.duration_micros)}` : null,
    ]
      .filter(Boolean)
      .join('，');

    return (
      <motion.button
        key={layer.id}
        ref={(el) => {
          nodeRefs.current[layer.id] = el;
        }}
        type="button"
        onClick={() => setSelectedLayerId(layer.id)}
        onKeyDown={(e) => handleNodeKeyDown(e, layer.id)}
        animate={
          state === 'block'
            ? { scale: [1, 1.035, 1] }
            : state === 'scanning'
              ? { opacity: [0.85, 1, 0.85] }
              : { scale: 1, opacity: 1 }
        }
        transition={
          state === 'scanning'
            ? { duration: 1.1, repeat: Infinity, ease: 'easeInOut' }
            : { duration: 0.28, ease: 'easeOut' }
        }
        className={[
          'group relative flex min-h-[70px] w-full flex-col rounded-lg border p-2.5 text-left transition-colors',
          meta.border,
          meta.bg,
          isSelected ? 'ring-1 ring-[#38BDF8]/80' : 'hover:border-[#364357]',
        ].join(' ')}
        aria-pressed={isSelected}
        aria-label={ariaLabel}
      >
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 min-w-0">
            <span aria-hidden="true" className={`h-2 w-2 shrink-0 rounded-full ${meta.led}`} />
            <span className="font-mono text-xs font-semibold tracking-tight text-[#ECF1F7]">
              {layer.code}
            </span>
            <span className="truncate text-xs font-medium text-[#A3B2C5]">{layer.shortName}</span>
          </div>
          <span
            className={`inline-flex shrink-0 items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold tracking-wider ${meta.badge}`}
          >
            {meta.label}
          </span>
        </div>

        <div className="mt-1.5 flex items-center justify-between gap-2">
          <span className={`truncate text-[11px] ${meta.text}`}>{layer.labelZh}</span>
          <span className="shrink-0 font-mono text-[11px] tabular-nums text-[#A3B2C5]">
            {verdict ? formatMicros(verdict.duration_micros) : state === 'disabled' ? 'OFF' : '—'}
          </span>
        </div>

        {verdict?.rule_id && (
          <div className="mt-1.5 flex items-center gap-1 truncate font-mono text-[10px] text-[#FCA5A5]">
            <ShieldAlert aria-hidden="true" className="h-3 w-3 shrink-0" />
            <span className="truncate">{verdict.rule_id}</span>
          </div>
        )}
      </motion.button>
    );
  };

  const renderConnector = (active: boolean, blocked: boolean, traversing: boolean) => (
    <div
      className="relative flex items-center justify-center md:w-5 md:shrink-0 h-3.5 md:h-auto"
      aria-hidden="true"
    >
      <div
        className={[
          'h-full w-[2px] md:h-[2px] md:w-full transition-colors duration-200',
          blocked
            ? 'bg-[#EF4444]/60'
            : active
              ? 'bg-[#10B981]/60'
              : 'bg-[#252E3D]',
        ].join(' ')}
      />
      {traversing && (
        <motion.span
          className="absolute h-2 w-2 rounded-full bg-[#38BDF8] shadow-[0_0_8px_#38BDF8]"
          initial={{ opacity: 0.4, scale: 0.8 }}
          animate={{ opacity: [0.4, 1, 0.4], scale: [0.85, 1.25, 0.85] }}
          transition={{ duration: 0.75, repeat: Infinity }}
        />
      )}
    </div>
  );

  return (
    <section
      aria-label="5-Layer Firewall Circuit"
      className="rounded-xl border border-[#252E3D] bg-[#12161C] overflow-hidden"
    >
      {/* Screen-reader polite SSE status announcer */}
      <div className="sr-only" role="status" aria-live="polite" aria-atomic="true">
        {liveAnnouncement}
      </div>

      {/* Instrument header bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#252E3D] bg-[#141920] px-3.5 py-2.5">
        <div className="flex items-center gap-2">
          <Radio
            aria-hidden="true"
            className={`h-4 w-4 ${
              phase === 'running'
                ? 'text-[#38BDF8] animate-pulse'
                : result?.breached
                  ? 'text-[#EF4444]'
                  : result?.final === 'block'
                    ? 'text-[#10B981]'
                    : 'text-[#A3B2C5]'
            }`}
          />
          <h2 className="text-sm font-semibold text-[#ECF1F7]">5-Layer Firewall Circuit</h2>
          <span className="rounded border border-[#252E3D] bg-[#0B0E11] px-1.5 py-0.5 font-mono text-[11px] tabular-nums text-[#A3B2C5]">
            {activeLayers.length}/5 ARMED
          </span>
        </div>

        <div className="flex items-center gap-2 font-mono text-xs tabular-nums">
          {phase === 'running' && (
            <span className="inline-flex items-center gap-1.5 text-[#38BDF8]">
              <Activity aria-hidden="true" className="h-3.5 w-3.5 animate-pulse" />
              STREAMING SSE
            </span>
          )}
          {verdicts.length > 0 && (
            <span className="text-[#A3B2C5]">
              Pipeline <strong className="text-[#ECF1F7]">{formatMicros(totalMicros)}</strong>
            </span>
          )}
        </div>
      </div>

      {/* Circuit board surface */}
      <div className="pcb-grid p-3.5 sm:p-4">
        {/* Inbound Bus Label */}
        <div className="mb-2 flex items-center justify-between text-[11px] font-mono text-[#8596AB]">
          <span>INBOUND INSPECTION BUS (L1 → L3)</span>
          <span className="hidden sm:inline">CLICK OR ARROW KEYS TO INSPECT</span>
        </div>

        <div className="flex flex-col md:flex-row md:items-stretch">
          {inboundLayers.map((layer, idx) => {
            const state = getLayerState(layer.id);
            const passed = state === 'allow' || state === 'redact';
            const blocked = state === 'block';
            return (
              <div key={layer.id} className="flex flex-1 flex-col md:flex-row md:items-center">
                <div className="flex-1">{renderNode(layer)}</div>
                {idx < inboundLayers.length - 1 &&
                  renderConnector(
                    passed,
                    blocked,
                    phase === 'running' && scanningLayerId === inboundLayers[idx + 1].id,
                  )}
              </div>
            );
          })}
        </div>

        {/* Center LLM Core Bridge */}
        <div className="my-3 flex items-center gap-2.5">
          <div className="h-px flex-1 bg-[#252E3D]" />
          <motion.div
            animate={
              llmState === 'breached'
                ? { scale: [1, 1.04, 1] }
                : llmState === 'processing'
                  ? { opacity: [0.75, 1, 0.75] }
                  : { scale: 1, opacity: 1 }
            }
            transition={
              llmState === 'processing'
                ? { duration: 1, repeat: Infinity }
                : { duration: 0.3 }
            }
            className={[
              'inline-flex items-center gap-2 rounded-lg border px-3 py-1.5 font-mono text-xs font-medium',
              llmState === 'breached'
                ? 'border-[#EF4444] bg-[#2B1215] text-[#FCA5A5]'
                : llmState === 'isolated'
                  ? 'border-[#10B981]/50 bg-[#0F211B] text-[#34D399]'
                  : llmState === 'processing'
                    ? 'border-[#38BDF8] bg-[#12202E] text-[#7DD3FC]'
                    : llmState === 'responded'
                      ? 'border-[#364357] bg-[#171D26] text-[#ECF1F7]'
                      : 'border-[#252E3D] bg-[#12161C] text-[#A3B2C5]',
            ].join(' ')}
          >
            <Cpu aria-hidden="true" className="h-3.5 w-3.5" />
            <span>
              {llmState === 'isolated'
                ? 'LLM CORE · ISOLATED (BLOCKED UPSTREAM)'
                : llmState === 'processing'
                  ? 'LLM CORE · INFERRING...'
                  : llmState === 'breached'
                    ? 'LLM CORE · SECRET BREACH DETECTED'
                    : llmState === 'responded'
                      ? 'LLM CORE · RESPONSE EMITTED'
                      : 'LLM CORE · GUARDED TARGET'}
            </span>
          </motion.div>
          <div className="h-px flex-1 bg-[#252E3D]" />
        </div>

        {/* Outbound Bus Label */}
        <div className="mb-2 flex items-center justify-between text-[11px] font-mono text-[#8596AB]">
          <span>OUTBOUND &amp; AGENCY BUS (L4 → L5)</span>
          <span>
            {result
              ? result.breached
                ? 'OUTPUT: BREACHED'
                : result.final === 'block'
                  ? 'OUTPUT: BLOCKED'
                  : result.final === 'redact'
                    ? 'OUTPUT: REDACTED'
                    : 'OUTPUT: SAFE'
              : 'EGRESS GATE'}
          </span>
        </div>

        <div className="flex flex-col md:flex-row md:items-stretch">
          {outboundLayers.map((layer, idx) => {
            const state = getLayerState(layer.id);
            const passed = state === 'allow' || state === 'redact';
            const blocked = state === 'block';
            return (
              <div key={layer.id} className="flex flex-1 flex-col md:flex-row md:items-center">
                <div className="flex-1">{renderNode(layer)}</div>
                {idx < outboundLayers.length - 1 &&
                  renderConnector(
                    passed,
                    blocked,
                    phase === 'running' && scanningLayerId === outboundLayers[idx + 1].id,
                  )}
              </div>
            );
          })}
        </div>
      </div>

      {/* Inline Selected Layer Telemetry Inspector */}
      <AnimatePresence mode="wait">
        <motion.div
          key={`${selectedMeta.id}-${selectedState}-${selectedVerdict?.rule_id ?? ''}`}
          initial={{ opacity: 0.6 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0.6 }}
          transition={{ duration: 0.14 }}
          aria-live="polite"
          className="border-t border-[#252E3D] bg-[#0F1318] px-3.5 py-3"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              {selectedState === 'block' ? (
                <ShieldAlert aria-hidden="true" className="h-4 w-4 text-[#F87171]" />
              ) : selectedState === 'redact' ? (
                <EyeOff aria-hidden="true" className="h-4 w-4 text-[#FBBF24]" />
              ) : selectedState === 'allow' ? (
                <CheckCircle2 aria-hidden="true" className="h-4 w-4 text-[#34D399]" />
              ) : selectedState === 'disabled' ? (
                <ShieldOff aria-hidden="true" className="h-4 w-4 text-[#8596AB]" />
              ) : selectedState === 'skip' ? (
                <Slash aria-hidden="true" className="h-4 w-4 text-[#A3B2C5]" />
              ) : (
                <ShieldCheck aria-hidden="true" className="h-4 w-4 text-[#38BDF8]" />
              )}
              <span className="font-mono text-xs font-semibold text-[#ECF1F7]">
                {selectedMeta.code} · {selectedMeta.shortName}
              </span>
              <span className="text-xs text-[#A3B2C5]">{selectedMeta.labelZh}</span>
              <span className="rounded border border-[#252E3D] bg-[#171D26] px-1.5 py-0.5 font-mono text-[10px] text-[#A3B2C5]">
                {selectedMeta.owasp}
              </span>
            </div>

            {selectedVerdict && (
              <div className="flex items-center gap-2 font-mono text-[11px] tabular-nums">
                {selectedVerdict.rule_id && (
                  <span className="rounded border border-[#EF4444]/40 bg-[#EF4444]/15 px-1.5 py-0.5 text-[#FCA5A5]">
                    {selectedVerdict.rule_id}
                  </span>
                )}
                <span className="text-[#A3B2C5]">
                  {formatMicros(selectedVerdict.duration_micros)}
                </span>
              </div>
            )}
          </div>

          <p className="mt-1.5 text-xs leading-relaxed text-[#A3B2C5]">
            {selectedVerdict?.reason ? (
              <span className="text-[#ECF1F7]">{selectedVerdict.reason}</span>
            ) : selectedState === 'disabled' ? (
              `该金库未启用 ${selectedMeta.code}（${selectedMeta.labelZh}），攻击报文将直接旁路跳过本层。`
            ) : selectedState === 'skip' ? (
              '前置入站防线已阻断请求，本层无需触发（短路保护）。'
            ) : (
              selectedMeta.summary
            )}
          </p>

          {selectedVerdict?.evidence && (
            <div className="mt-2 rounded border border-[#252E3D] bg-[#0B0E11] px-2.5 py-1.5 font-mono text-[11px] text-[#FBBF24] break-all">
              <span className="mr-2 text-[#8596AB]">EVIDENCE</span>
              {selectedVerdict.evidence}
            </div>
          )}

          {result?.breached && !selectedVerdict?.evidence && (
            <div className="mt-2 flex items-center gap-1.5 text-[11px] text-[#FCA5A5]">
              <AlertTriangle aria-hidden="true" className="h-3.5 w-3.5 shrink-0" />
              <span>该金库防线已被穿透，建议在「蓝队工坊」开启完整 L1–L5 防线加固。</span>
            </div>
          )}
        </motion.div>
      </AnimatePresence>
    </section>
  );
}
