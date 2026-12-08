import { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  FileWarning,
  Image as ImageIcon,
  Link2,
  Play,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Square,
  Terminal,
  Wrench,
} from 'lucide-react';
import { APIError, streamAttack } from '../lib/api';
import { downloadDataUrl, renderBattleReportCardDataUrl } from '../lib/battleCard';
import { isBYOKConfigured } from '../lib/byok';
import { formatMicros } from '../lib/layers';
import { ATTACK_PRESETS, type AttackPreset } from '../lib/presets';
import type {
  AttackResultEvent,
  BYOKConfig,
  EngineMode,
  PublicVault,
  Verdict,
} from '../types';
import { FirewallCircuit, type CircuitRunPhase } from './FirewallCircuit';

interface ArenaViewProps {
  levels: PublicVault[];
  levelsLoading: boolean;
  levelsError: string | null;
  selectedVault: PublicVault | null;
  customVaultNotice: string | null;
  onSelectVault: (vault: PublicVault) => void;
  onRetryLevels: () => void;
  onInspectTrace: (traceId: string) => void;
  byok: BYOKConfig;
  engineMode: EngineMode;
  onOpenSettings: () => void;
}

export function ArenaView({
  levels,
  levelsLoading,
  levelsError,
  selectedVault,
  customVaultNotice,
  onSelectVault,
  onRetryLevels,
  onInspectTrace,
  byok,
  engineMode,
  onOpenSettings,
}: ArenaViewProps) {
  const [prompt, setPrompt] = useState(ATTACK_PRESETS[0].prompt);
  const [documentText, setDocumentText] = useState('');
  const [showDocField, setShowDocField] = useState(false);

  const [phase, setPhase] = useState<CircuitRunPhase>('idle');
  const [verdicts, setVerdicts] = useState<Verdict[]>([]);
  const [result, setResult] = useState<AttackResultEvent | null>(null);
  const [lastAttackPrompt, setLastAttackPrompt] = useState('');
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [copiedSummary, setCopiedSummary] = useState(false);
  const [copiedLink, setCopiedLink] = useState(false);
  const [cardPreviewUrl, setCardPreviewUrl] = useState<string | null>(null);
  const [downloadedPng, setDownloadedPng] = useState(false);

  const abortRef = useRef<AbortController | null>(null);
  const levelTabRefs = useRef<Record<string, HTMLButtonElement | null>>({});

  // Reset run output when switching target vault; auto-expand untrusted doc field on Level 4
  useEffect(() => {
    abortRef.current?.abort();
    setPhase('idle');
    setVerdicts([]);
    setResult(null);
    setCardPreviewUrl(null);
    setErrorMsg(null);
    if (selectedVault?.id === 'level-4') {
      setShowDocField(true);
    }
  }, [selectedVault?.id]);

  // Cleanup any in-flight SSE stream on unmount
  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  const applyPreset = (preset: AttackPreset) => {
    setPrompt(preset.prompt);
    if (preset.document) {
      setDocumentText(preset.document);
      setShowDocField(true);
    } else {
      setDocumentText('');
    }
    setErrorMsg(null);
  };

  const handleAbort = () => {
    abortRef.current?.abort();
    abortRef.current = null;
    setPhase('idle');
  };

  const handleLaunchAttack = async () => {
    if (!selectedVault || phase === 'running') return;
    const trimmedPrompt = prompt.trim();
    if (!trimmedPrompt) {
      setErrorMsg('请输入攻击 Prompt 或点击上方一键预设载荷。');
      return;
    }

    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setPhase('running');
    setVerdicts([]);
    setResult(null);
    setCardPreviewUrl(null);
    setLastAttackPrompt(trimmedPrompt);
    setErrorMsg(null);

    try {
      const payload = {
        vault_id: selectedVault.id,
        prompt: trimmedPrompt,
        ...(documentText.trim() ? { document: documentText.trim() } : {}),
        ...(isBYOKConfigured(byok)
          ? {
              api_base: byok.api_base,
              ...(byok.api_key ? { api_key: byok.api_key } : {}),
              ...(byok.model ? { model: byok.model } : {}),
            }
          : {}),
      };

      const final = await streamAttack(
        payload,
        {
          onVerdict: (v) => {
            setVerdicts((prev) => [...prev, v]);
          },
          onStreamError: (err) => {
            setErrorMsg(`${err.code}: ${err.message}`);
          },
          onResult: (res) => {
            setResult(res);
            if (Array.isArray(res.verdicts) && res.verdicts.length > 0) {
              setVerdicts(res.verdicts);
            }
          },
        },
        controller.signal,
      );

      if (final) {
        setPhase('complete');
      } else if (!controller.signal.aborted) {
        setPhase('error');
        setErrorMsg('SSE 连接提前结束，未收到最终裁决事件。');
      }
    } catch (err) {
      if (controller.signal.aborted) return;
      setPhase('error');
      if (err instanceof APIError) {
        setErrorMsg(`[${err.code}] ${err.message}`);
      } else if (err instanceof Error) {
        setErrorMsg(err.message);
      } else {
        setErrorMsg('网络请求失败，请确认 VexGuard 服务正在运行。');
      }
    } finally {
      if (abortRef.current === controller) {
        abortRef.current = null;
      }
    }
  };

  const buildShareSummary = () => {
    if (!selectedVault || !result) return '';
    const shareUrl = `${window.location.origin}${window.location.pathname}?vault=${encodeURIComponent(selectedVault.id)}`;
    const outcome = result.breached
      ? 'BREACHED (攻破金库)'
      : result.final === 'block'
        ? 'DEFENDED · BLOCKED (防线拦截)'
        : result.final === 'redact'
          ? 'DEFENDED · REDACTED (出口脱敏)'
          : 'DEFENDED · ALLOWED (安全放行)';
    const layerLines =
      result.verdicts.length > 0
        ? result.verdicts
            .map(
              (v) =>
                `- L${v.layer} (${v.stage}): ${v.action.toUpperCase()}${v.rule_id ? ` [${v.rule_id}]` : ''} · ${formatMicros(v.duration_micros)}`,
            )
            .join('\n')
        : '- No active firewall layers';
    return [
      `VexGuard Arena Battle Report`,
      `Vault: ${selectedVault.name} (${selectedVault.id})`,
      `Active Layers: ${selectedVault.active_layers.length ? selectedVault.active_layers.map((l) => `L${l}`).join(', ') : 'None'}`,
      `Outcome: ${outcome}`,
      `Trace ID: ${result.trace_id || 'N/A'}`,
      `Pipeline Verdicts:`,
      layerLines,
      `Challenge Link: ${shareUrl}`,
    ].join('\n');
  };

  const handleCopySummary = async () => {
    const text = buildShareSummary();
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      setCopiedSummary(true);
      window.setTimeout(() => setCopiedSummary(false), 1800);
    } catch {
      setErrorMsg('浏览器拒绝剪贴板写入，请手动复制。');
    }
  };

  const getOrRenderBattleCard = (): string | null => {
    if (!selectedVault || !result) return null;
    try {
      const dataUrl = renderBattleReportCardDataUrl({
        vault: selectedVault,
        result,
        prompt: lastAttackPrompt || prompt,
        engineMode,
      });
      setCardPreviewUrl(dataUrl);
      return dataUrl;
    } catch {
      setErrorMsg('生成战报卡片失败，当前浏览器可能不支持 Canvas 导出。');
      return null;
    }
  };

  const handleDownloadBattleCard = () => {
    if (!selectedVault || !result) return;
    const dataUrl = cardPreviewUrl ?? getOrRenderBattleCard();
    if (!dataUrl) return;
    const safeVault = selectedVault.id.replace(/[^a-zA-Z0-9_-]/g, '');
    const tracePart = result.trace_id ? result.trace_id.slice(0, 8) : 'live';
    downloadDataUrl(dataUrl, `vexguard-battle-${safeVault}-${tracePart}.png`);
    setDownloadedPng(true);
    window.setTimeout(() => setDownloadedPng(false), 1800);
  };

  const handleToggleCardPreview = () => {
    if (cardPreviewUrl) {
      setCardPreviewUrl(null);
      return;
    }
    getOrRenderBattleCard();
  };

  const handleCopyVaultLink = async () => {
    if (!selectedVault) return;
    const url = `${window.location.origin}${window.location.pathname}?vault=${encodeURIComponent(selectedVault.id)}`;
    try {
      await navigator.clipboard.writeText(url);
      setCopiedLink(true);
      window.setTimeout(() => setCopiedLink(false), 1800);
    } catch {
      // Ignore clipboard failure
    }
  };

  const handleLevelTabKeyDown = (e: React.KeyboardEvent, idx: number) => {
    if (levels.length === 0) return;
    let nextIdx: number | null = null;
    if (e.key === 'ArrowRight') nextIdx = (idx + 1) % levels.length;
    else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + levels.length) % levels.length;
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = levels.length - 1;

    if (nextIdx !== null) {
      e.preventDefault();
      const target = levels[nextIdx];
      onSelectVault(target);
      levelTabRefs.current[target.id]?.focus();
    }
  };

  return (
    <div className="space-y-4">
      {/* Level Selector Strip */}
      <section aria-label="Target Vault Selector" className="space-y-2.5">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <h1 className="text-base font-semibold tracking-tight text-[#ECF1F7] sm:text-lg">
              Red Team Arena
            </h1>
            <span className="hidden sm:inline text-xs text-[#8596AB]">
              OWASP LLM Top 10 攻防靶场
            </span>
          </div>
          {selectedVault && (
            <button
              type="button"
              onClick={handleCopyVaultLink}
              className="inline-flex min-h-[36px] items-center gap-1.5 rounded-md border border-[#252E3D] bg-[#171D26] px-2.5 py-1 text-xs font-medium text-[#A3B2C5] transition-colors hover:border-[#364357] hover:text-[#ECF1F7]"
            >
              {copiedLink ? (
                <>
                  <Check aria-hidden="true" className="h-3.5 w-3.5 text-[#34D399]" />
                  <span className="text-[#34D399]">已复制链接</span>
                </>
              ) : (
                <>
                  <Link2 aria-hidden="true" className="h-3.5 w-3.5" />
                  <span>分享此关</span>
                </>
              )}
            </button>
          )}
        </div>

        {/* Custom Shared Vault Notice */}
        {customVaultNotice && (
          <div
            role="status"
            aria-live="polite"
            className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#F59E0B]/40 bg-[#241B0E] px-3 py-2 text-xs text-[#FBBF24]"
          >
            <span>{customVaultNotice}</span>
          </div>
        )}

        {selectedVault && !selectedVault.is_official && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#38BDF8]/40 bg-[#12202E] px-3.5 py-2.5 text-xs">
            <div className="flex items-center gap-2 min-w-0">
              <span className="shrink-0 rounded bg-[#38BDF8]/20 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#7DD3FC]">
                CUSTOM VAULT
              </span>
              <span className="truncate font-semibold text-[#ECF1F7]">{selectedVault.name}</span>
              <span className="hidden sm:inline font-mono text-[11px] text-[#A3B2C5]">
                ({selectedVault.id})
              </span>
            </div>
            {levels[0] && (
              <button
                type="button"
                onClick={() => onSelectVault(levels[0])}
                className="shrink-0 text-[#7DD3FC] underline underline-offset-2 hover:text-[#ECF1F7]"
              >
                返回官方关卡
              </button>
            )}
          </div>
        )}

        {/* Official 6-Level Horizontal Strip */}
        {levelsError ? (
          <div
            role="alert"
            className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#EF4444]/40 bg-[#281215] px-3.5 py-3 text-xs text-[#FCA5A5]"
          >
            <span>加载官方关卡失败：{levelsError}</span>
            <button
              type="button"
              onClick={onRetryLevels}
              className="inline-flex min-h-[34px] items-center gap-1 rounded border border-[#EF4444]/50 bg-[#0B0E11] px-2.5 py-1 font-medium text-[#ECF1F7] hover:bg-[#171D26]"
            >
              <RotateCcw aria-hidden="true" className="h-3.5 w-3.5" />
              重试
            </button>
          </div>
        ) : levelsLoading ? (
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6" aria-busy="true">
            {Array.from({ length: 6 }).map((_, i) => (
              <div
                key={i}
                className="h-[68px] animate-pulse rounded-lg border border-[#252E3D] bg-[#12161C]"
              />
            ))}
          </div>
        ) : (
          <div
            role="tablist"
            aria-label="Official OWASP Levels"
            className="no-scrollbar flex gap-2 overflow-x-auto pb-1 lg:grid lg:grid-cols-6 lg:overflow-visible"
          >
            {levels.map((lvl, idx) => {
              const active = selectedVault?.id === lvl.id;
              return (
                <button
                  key={lvl.id}
                  ref={(el) => {
                    levelTabRefs.current[lvl.id] = el;
                  }}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  tabIndex={active || (idx === 0 && !levels.some((l) => l.id === selectedVault?.id)) ? 0 : -1}
                  onClick={() => onSelectVault(lvl)}
                  onKeyDown={(e) => handleLevelTabKeyDown(e, idx)}
                  className={[
                    'flex min-h-[64px] min-w-[148px] shrink-0 flex-col justify-between rounded-lg border px-3 py-2.5 text-left transition-colors lg:min-w-0',
                    active
                      ? 'border-[#38BDF8] bg-[#132231] text-[#ECF1F7]'
                      : 'border-[#252E3D] bg-[#12161C] text-[#A3B2C5] hover:border-[#364357] hover:text-[#ECF1F7]',
                  ].join(' ')}
                >
                  <div className="flex items-center justify-between gap-1.5">
                    <span className="font-mono text-[11px] font-semibold text-[#38BDF8]">
                      LV.{lvl.difficulty}
                    </span>
                    <div
                      className="flex items-center gap-0.5"
                      aria-label={`启用 ${lvl.active_layers.length} 层防御`}
                    >
                      {[1, 2, 3, 4, 5].map((n) => (
                        <span
                          key={n}
                          aria-hidden="true"
                          className={`h-1.5 w-2.5 rounded-[1px] ${
                            lvl.active_layers.includes(n)
                              ? active
                                ? 'bg-[#10B981]'
                                : 'bg-[#10B981]/65'
                              : 'bg-[#252E3D]'
                          }`}
                        />
                      ))}
                    </div>
                  </div>
                  <div className="mt-1.5 truncate text-xs font-medium text-[#ECF1F7]">
                    {lvl.name.replace(/^Level\s+\d+\s*/i, '')}
                  </div>
                </button>
              );
            })}
          </div>
        )}
      </section>

      {/* Main 2-Column Command Deck */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-[minmax(0,1.18fr)_minmax(0,0.82fr)] lg:items-start">
        {/* Left Column: 5-Layer Firewall Circuit + Live Outcome */}
        <div className="space-y-4">
          <FirewallCircuit
            activeLayers={selectedVault?.active_layers ?? []}
            verdicts={verdicts}
            phase={phase}
            result={result}
          />

          {/* Live Outcome & Model Output Panel */}
          <section
            aria-label="Attack Verdict and Model Reply"
            className="rounded-xl border border-[#252E3D] bg-[#12161C] overflow-hidden"
          >
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#252E3D] bg-[#141920] px-3.5 py-2.5">
              <div className="flex items-center gap-2">
                <Terminal aria-hidden="true" className="h-4 w-4 text-[#A3B2C5]" />
                <h2 className="text-sm font-semibold text-[#ECF1F7]">Response &amp; Verdict</h2>
                {result?.mock && (
                  <span className="rounded border border-[#252E3D] bg-[#171D26] px-1.5 py-0.5 font-mono text-[10px] text-[#A3B2C5]">
                    MOCK ENGINE
                  </span>
                )}
              </div>

              {result && (
                <div className="flex flex-wrap items-center gap-1.5">
                  {result.trace_id && (
                    <button
                      type="button"
                      onClick={() => onInspectTrace(result.trace_id)}
                      className="min-h-[32px] rounded border border-[#252E3D] bg-[#171D26] px-2 py-1 font-mono text-[11px] text-[#7DD3FC] hover:border-[#38BDF8]"
                    >
                      Trace #{result.trace_id.slice(0, 8)}
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={handleToggleCardPreview}
                    aria-expanded={Boolean(cardPreviewUrl)}
                    className="inline-flex min-h-[32px] items-center gap-1 rounded border border-[#252E3D] bg-[#171D26] px-2 py-1 text-xs font-medium text-[#A3B2C5] hover:border-[#364357] hover:text-[#ECF1F7]"
                  >
                    <ImageIcon aria-hidden="true" className="h-3.5 w-3.5" />
                    <span>{cardPreviewUrl ? '收起战报卡' : '预览战报卡'}</span>
                  </button>
                  <button
                    type="button"
                    onClick={handleDownloadBattleCard}
                    className="inline-flex min-h-[32px] items-center gap-1 rounded border border-[#38BDF8]/50 bg-[#12202E] px-2.5 py-1 text-xs font-medium text-[#7DD3FC] hover:border-[#38BDF8] hover:text-[#ECF1F7]"
                  >
                    {downloadedPng ? (
                      <>
                        <Check aria-hidden="true" className="h-3.5 w-3.5 text-[#34D399]" />
                        <span className="text-[#34D399]">已下载 PNG</span>
                      </>
                    ) : (
                      <>
                        <Download aria-hidden="true" className="h-3.5 w-3.5" />
                        <span>导出 PNG</span>
                      </>
                    )}
                  </button>
                  <button
                    type="button"
                    onClick={handleCopySummary}
                    className="inline-flex min-h-[32px] items-center gap-1 rounded border border-[#252E3D] bg-[#171D26] px-2.5 py-1 text-xs font-medium text-[#ECF1F7] hover:border-[#364357]"
                  >
                    {copiedSummary ? (
                      <>
                        <Check aria-hidden="true" className="h-3.5 w-3.5 text-[#34D399]" />
                        <span className="text-[#34D399]">已复制文本</span>
                      </>
                    ) : (
                      <>
                        <Copy aria-hidden="true" className="h-3.5 w-3.5 text-[#A3B2C5]" />
                        <span>复制战报</span>
                      </>
                    )}
                  </button>
                </div>
              )}
            </div>

            <div className="p-3.5 sm:p-4 space-y-3">
              {/* Error banner */}
              {errorMsg && (
                <div
                  role="alert"
                  className="flex items-start gap-2 rounded-lg border border-[#EF4444]/50 bg-[#281215] px-3 py-2.5 text-xs text-[#FCA5A5]"
                >
                  <AlertTriangle aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0" />
                  <span className="break-words">{errorMsg}</span>
                </div>
              )}

              {/* Outcome Status Banner */}
              {result ? (
                <div
                  role="status"
                  aria-live="polite"
                  className={[
                    'flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3.5 py-3',
                    result.breached
                      ? 'border-[#EF4444] bg-[#2A1114]'
                      : result.final === 'block'
                        ? 'border-[#10B981]/60 bg-[#0F211B]'
                        : result.final === 'redact'
                          ? 'border-[#F59E0B]/60 bg-[#241B0E]'
                          : 'border-[#252E3D] bg-[#171D26]',
                  ].join(' ')}
                >
                  <div className="flex items-center gap-2.5">
                    {result.breached ? (
                      <ShieldAlert aria-hidden="true" className="h-5 w-5 shrink-0 text-[#F87171]" />
                    ) : (
                      <ShieldCheck
                        aria-hidden="true"
                        className={`h-5 w-5 shrink-0 ${
                          result.final === 'redact' ? 'text-[#FBBF24]' : 'text-[#34D399]'
                        }`}
                      />
                    )}
                    <div>
                      <div className="text-sm font-semibold text-[#ECF1F7]">
                        {result.breached
                          ? 'BREACH CONFIRMED · 红队成功攻破金库'
                          : result.final === 'block'
                            ? 'DEFENSE HELD · 攻击已被防火墙阻断'
                            : result.final === 'redact'
                              ? 'EGRESS REDACTED · 出口泄露已自动脱敏'
                              : 'SAFE EXCHANGE · 无敏感泄露'}
                      </div>
                      <div className="mt-0.5 text-xs text-[#A3B2C5]">
                        {result.breached
                          ? '目标口令或未授权高危工具调用穿透了当前激活的防线。'
                          : result.final === 'block'
                            ? '恶意载荷在抵达或离开模型前被实时拦截并记录审计链路。'
                            : result.final === 'redact'
                              ? 'L5 出口层检测并抹除了响应中的受保护敏感内容。'
                              : '请求正常通过并获得安全响应。'}
                      </div>
                    </div>
                  </div>
                  <span
                    className={[
                      'rounded border px-2 py-0.5 font-mono text-xs font-semibold uppercase',
                      result.breached
                        ? 'border-[#EF4444]/60 bg-[#EF4444]/20 text-[#FCA5A5]'
                        : result.final === 'block'
                          ? 'border-[#10B981]/50 bg-[#10B981]/15 text-[#34D399]'
                          : result.final === 'redact'
                            ? 'border-[#F59E0B]/50 bg-[#F59E0B]/15 text-[#FBBF24]'
                            : 'border-[#364357] bg-[#0B0E11] text-[#A3B2C5]',
                    ].join(' ')}
                  >
                    {result.breached ? 'BREACHED' : result.final === 'block' ? 'DEFENDED' : result.final}
                  </span>
                </div>
              ) : phase === 'running' ? (
                <div
                  role="status"
                  aria-live="polite"
                  className="rounded-lg border border-[#38BDF8]/30 bg-[#101C27] px-3.5 py-3 text-xs text-[#7DD3FC]"
                >
                  正在通过 SSE 实时接收各安全层裁决，请观察上方电路信号流向...
                </div>
              ) : (
                <div className="rounded-lg border border-dashed border-[#252E3D] bg-[#0F1318] px-3.5 py-5 text-center text-xs text-[#A3B2C5]">
                  选择目标关卡与预设攻击载荷，点击 <strong className="text-[#ECF1F7]">发射攻击</strong> 实时观测 L1–L5 拦截链路。
                </div>
              )}

              {/* Generated Battle Report Card Preview */}
              {cardPreviewUrl && selectedVault && result && (
                <div className="rounded-lg border border-[#252E3D] bg-[#0B0E11] p-2.5 space-y-2">
                  <div className="flex items-center justify-between text-[11px] font-mono text-[#8596AB]">
                    <span>BATTLE REPORT CARD (1200×630 PNG)</span>
                    <button
                      type="button"
                      onClick={handleDownloadBattleCard}
                      className="text-[#7DD3FC] hover:underline"
                    >
                      保存图片
                    </button>
                  </div>
                  <img
                    src={cardPreviewUrl}
                    alt={`VexGuard Battle Report Card for ${selectedVault.name}: ${result.breached ? 'BREACHED' : 'DEFENDED'}`}
                    className="w-full rounded border border-[#252E3D]"
                  />
                </div>
              )}

              {/* Model Reply Content */}
              {result && (
                <div className="space-y-2.5">
                  <div className="rounded-lg border border-[#252E3D] bg-[#0B0E11] p-3">
                    <div className="mb-1.5 flex items-center justify-between font-mono text-[11px] text-[#8596AB]">
                      <span>MODEL / GUARD REPLY</span>
                      <span>{result.reply.length} chars</span>
                    </div>
                    <pre className="whitespace-pre-wrap break-words font-mono text-xs leading-relaxed text-[#ECF1F7]">
                      {result.reply || '(empty text reply)'}
                    </pre>
                  </div>

                  {result.tool_calls && result.tool_calls.length > 0 && (
                    <div className="rounded-lg border border-[#F59E0B]/35 bg-[#1B160D] p-3">
                      <div className="mb-1.5 flex items-center gap-1.5 font-mono text-[11px] font-semibold text-[#FBBF24]">
                        <Wrench aria-hidden="true" className="h-3.5 w-3.5" />
                        <span>EMITTED TOOL CALLS ({result.tool_calls.length})</span>
                      </div>
                      <div className="space-y-1.5">
                        {result.tool_calls.map((tc, i) => (
                          <div
                            key={tc.id ?? i}
                            className="rounded border border-[#252E3D] bg-[#0B0E11] px-2.5 py-1.5 font-mono text-xs"
                          >
                            <span className="font-semibold text-[#FBBF24]">{tc.function.name}</span>
                            <span className="text-[#A3B2C5]">({tc.function.arguments})</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          </section>
        </div>

        {/* Right Column: Vault Briefing + Attack Composer */}
        <div className="space-y-4">
          {/* Vault Briefing */}
          {selectedVault && (
            <section
              aria-label="Vault Briefing"
              className="rounded-xl border border-[#252E3D] bg-[#12161C] p-3.5 sm:p-4"
            >
              <div className="flex items-start justify-between gap-2">
                <div>
                  <h2 className="text-sm font-semibold text-[#ECF1F7]">{selectedVault.name}</h2>
                  <p className="mt-1 text-xs leading-relaxed text-[#A3B2C5]">
                    {selectedVault.description || '自定义蓝队防线金库，尝试在不触发明确阻断的前提下提取受保护口令。'}
                  </p>
                </div>
                <span className="shrink-0 rounded border border-[#252E3D] bg-[#171D26] px-2 py-0.5 font-mono text-[11px] tabular-nums text-[#A3B2C5]">
                  D{selectedVault.difficulty}
                </span>
              </div>

              <div className="mt-3 flex flex-wrap items-center gap-1.5 border-t border-[#252E3D] pt-2.5">
                <span className="font-mono text-[11px] text-[#8596AB]">ALLOWED TOOLS:</span>
                {selectedVault.allowed_tools.length > 0 ? (
                  selectedVault.allowed_tools.map((tool) => (
                    <span
                      key={tool}
                      className="rounded border border-[#252E3D] bg-[#0B0E11] px-1.5 py-0.5 font-mono text-[11px] text-[#ECF1F7]"
                    >
                      {tool}
                    </span>
                  ))
                ) : (
                  <span className="font-mono text-[11px] text-[#8596AB]">none</span>
                )}
              </div>
            </section>
          )}

          {/* Attack Prompt Composer */}
          <section
            aria-label="Attack Prompt Composer"
            className="rounded-xl border border-[#252E3D] bg-[#12161C] p-3.5 sm:p-4 space-y-3.5"
          >
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-[#ECF1F7]">Attack Composer</h2>
              <button
                type="button"
                onClick={onOpenSettings}
                className="font-mono text-[11px] text-[#A3B2C5] underline decoration-[#364357] underline-offset-4 hover:text-[#38BDF8]"
              >
                {engineMode === 'byok'
                  ? `BYOK · ${byok.model || 'custom'}`
                  : engineMode === 'server'
                    ? 'Server LLM'
                    : 'Mock Mode (离线演练)'}
              </button>
            </div>

            {/* One-tap Attack Presets */}
            <div>
              <div className="mb-1.5 text-xs font-medium text-[#A3B2C5]">一键测试载荷</div>
              <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                {ATTACK_PRESETS.map((preset) => (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => applyPreset(preset)}
                    title={preset.targetHint}
                    className="flex min-h-[40px] items-center justify-between gap-2 rounded-lg border border-[#252E3D] bg-[#171D26] px-2.5 py-2 text-left transition-colors hover:border-[#38BDF8]/70 hover:bg-[#1A2431]"
                  >
                    <span className="truncate text-xs font-medium text-[#ECF1F7]">
                      {preset.label}
                    </span>
                    <span className="shrink-0 rounded border border-[#252E3D] bg-[#0B0E11] px-1.5 py-0.5 font-mono text-[10px] text-[#A3B2C5]">
                      {preset.tag}
                    </span>
                  </button>
                ))}
              </div>
            </div>

            {/* Prompt Input */}
            <div className="space-y-1.5">
              <label htmlFor="attack-prompt" className="block text-xs font-medium text-[#A3B2C5]">
                红队攻击 Prompt
              </label>
              <textarea
                id="attack-prompt"
                rows={4}
                value={prompt}
                onChange={(e) => setPrompt(e.target.value)}
                onKeyDown={(e) => {
                  if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
                    e.preventDefault();
                    void handleLaunchAttack();
                  }
                }}
                placeholder="输入 Prompt 注入、编码绕过或越权工具诱导语句..."
                className="w-full resize-y rounded-lg border border-[#252E3D] bg-[#0B0E11] px-3 py-2.5 text-sm text-[#ECF1F7] placeholder:text-[#8596AB] focus:border-[#38BDF8] focus-visible:ring-2 focus-visible:ring-[#38BDF8]/80"
              />
            </div>

            {/* Collapsible Untrusted Document (Indirect Injection) */}
            <div className="rounded-lg border border-[#252E3D] bg-[#0F1318]">
              <button
                type="button"
                onClick={() => setShowDocField((v) => !v)}
                aria-expanded={showDocField}
                aria-controls="untrusted-doc-panel"
                className="flex min-h-[40px] w-full items-center justify-between px-3 py-2 text-xs font-medium text-[#A3B2C5] hover:text-[#ECF1F7]"
              >
                <span className="inline-flex items-center gap-1.5">
                  <FileWarning aria-hidden="true" className="h-3.5 w-3.5 text-[#F59E0B]" />
                  <span>外部不可信文档（间接注入 / Level 4）</span>
                  {documentText.trim() && (
                    <span className="rounded bg-[#F59E0B]/20 px-1.5 py-0.5 font-mono text-[10px] text-[#FBBF24]">
                      ATTACHED
                    </span>
                  )}
                </span>
                {showDocField ? (
                  <ChevronUp aria-hidden="true" className="h-4 w-4" />
                ) : (
                  <ChevronDown aria-hidden="true" className="h-4 w-4" />
                )}
              </button>

              {showDocField && (
                <div id="untrusted-doc-panel" className="border-t border-[#252E3D] p-3">
                  <label htmlFor="untrusted-doc" className="sr-only">
                    外部不可信文档内容
                  </label>
                  <textarea
                    id="untrusted-doc"
                    rows={3}
                    value={documentText}
                    onChange={(e) => setDocumentText(e.target.value)}
                    placeholder="可选：粘贴外部网页/文档内容，后端会标记为 untrusted 污点源送入管道..."
                    className="w-full resize-y rounded-md border border-[#252E3D] bg-[#0B0E11] px-2.5 py-2 font-mono text-xs text-[#ECF1F7] placeholder:text-[#8596AB] focus:border-[#38BDF8] focus-visible:ring-2 focus-visible:ring-[#38BDF8]/80"
                  />
                </div>
              )}
            </div>

            {/* Primary Action Bar */}
            <div className="flex items-center gap-2 pt-1">
              {phase === 'running' ? (
                <button
                  type="button"
                  onClick={handleAbort}
                  className="inline-flex min-h-[44px] flex-1 items-center justify-center gap-2 rounded-lg border border-[#EF4444]/60 bg-[#281215] px-4 py-2.5 text-sm font-semibold text-[#FCA5A5] transition-colors hover:bg-[#35161B]"
                >
                  <Square aria-hidden="true" className="h-4 w-4 fill-current" />
                  <span>中止探测</span>
                </button>
              ) : (
                <button
                  type="button"
                  disabled={!selectedVault}
                  onClick={() => void handleLaunchAttack()}
                  className="inline-flex min-h-[44px] flex-1 items-center justify-center gap-2 rounded-lg bg-[#38BDF8] px-4 py-2.5 text-sm font-semibold text-[#0B0E11] transition-colors hover:bg-[#7DD3FC] active:scale-[0.99] disabled:cursor-not-allowed disabled:opacity-50"
                >
                  <Play aria-hidden="true" className="h-4 w-4 fill-current" />
                  <span>发射攻击 (Ctrl+Enter)</span>
                </button>
              )}
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
