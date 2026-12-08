import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Eye,
  EyeOff,
  Info,
  KeyRound,
  Server,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import { useDialogA11y } from '../lib/a11y';
import { EMPTY_BYOK } from '../lib/byok';
import type { BYOKConfig, EngineMode } from '../types';

interface SettingsModalProps {
  open: boolean;
  onClose: () => void;
  config: BYOKConfig;
  serverConfigured: boolean;
  engineMode: EngineMode;
  onSave: (next: BYOKConfig) => void;
  onClear: () => void;
}

interface ProviderPreset {
  id: string;
  label: string;
  kind: 'cloud' | 'local';
  api_base: string;
  model: string;
  hint: string;
}

const PROVIDER_HINTS: ProviderPreset[] = [
  {
    id: 'openai',
    label: 'OpenAI',
    kind: 'cloud',
    api_base: 'https://api.openai.com/v1',
    model: 'gpt-4o-mini',
    hint: '标准 OpenAI 接口，填入你的 sk-... 密钥即可启用。',
  },
  {
    id: 'deepseek',
    label: 'DeepSeek',
    kind: 'cloud',
    api_base: 'https://api.deepseek.com/v1',
    model: 'deepseek-chat',
    hint: '兼容 OpenAI Chat Completions 协议的云端接口。',
  },
  {
    id: 'openrouter',
    label: 'OpenRouter',
    kind: 'cloud',
    api_base: 'https://openrouter.ai/api/v1',
    model: 'openai/gpt-4o-mini',
    hint: '统一聚合网关，支持多厂商模型 ID。',
  },
  {
    id: 'ollama',
    label: 'Ollama 本地',
    kind: 'local',
    api_base: 'http://127.0.0.1:11434/v1',
    model: 'qwen2.5:7b',
    hint: '本地推理服务可留空 API Key；服务端需开启 --allow-private-byok 放行回环地址。',
  },
];

function isPrivateOrLoopbackHost(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (h === 'localhost' || h === '::1' || h.endsWith('.local')) return true;
  if (/^127\./.test(h) || /^10\./.test(h) || /^192\.168\./.test(h)) return true;
  if (/^172\.(1[6-9]|2\d|3[0-1])\./.test(h)) return true;
  return false;
}

export function SettingsModal({
  open,
  onClose,
  config,
  serverConfigured,
  engineMode,
  onSave,
  onClear,
}: SettingsModalProps) {
  const [draft, setDraft] = useState<BYOKConfig>(config);
  const [showKey, setShowKey] = useState(false);
  const [selectedHint, setSelectedHint] = useState<string | null>(null);
  const dialogRef = useRef<HTMLDivElement>(null);
  const firstInputRef = useRef<HTMLInputElement>(null);

  useDialogA11y(open, dialogRef, onClose, firstInputRef);

  useEffect(() => {
    if (open) {
      setDraft(config);
      setShowKey(false);
      setSelectedHint(null);
    }
  }, [open, config]);

  const validation = useMemo(() => {
    const base = draft.api_base.trim();
    const key = draft.api_key.trim();
    const model = draft.model.trim();

    if (!base && !key && !model) {
      return {
        error: null as string | null,
        warnings: [] as string[],
        previewMode: serverConfigured ? ('server' as EngineMode) : ('mock' as EngineMode),
        host: '',
      };
    }

    if (!base) {
      return {
        error: '填写了 API Key 或 Model ID 时，请同时提供有效的 API Base URL。',
        warnings: [] as string[],
        previewMode: serverConfigured ? ('server' as EngineMode) : ('mock' as EngineMode),
        host: '',
      };
    }

    let parsed: URL;
    try {
      parsed = new URL(base);
    } catch {
      return {
        error: 'API Base URL 格式无效，请输入完整的 https:// 或 http:// 地址。',
        warnings: [] as string[],
        previewMode: 'byok' as EngineMode,
        host: '',
      };
    }

    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return {
        error: '仅支持 http:// 或 https:// 协议的上游接口地址。',
        warnings: [] as string[],
        previewMode: 'byok' as EngineMode,
        host: parsed.host,
      };
    }

    const warnings: string[] = [];
    const localHost = isPrivateOrLoopbackHost(parsed.hostname);
    if (localHost) {
      warnings.push(
        '检测到本地/内网地址：请确认 vexguard serve 启动时已附加 --allow-private-byok 参数。',
      );
    }
    if (!model) {
      warnings.push('未填写 Model ID，将回退到服务端默认模型（若服务端未配置可能报错）。');
    }
    if (!key && !localHost) {
      warnings.push('云端接口通常需要 API Key；若上游免鉴权可忽略此提示。');
    }

    return {
      error: null as string | null,
      warnings,
      previewMode: 'byok' as EngineMode,
      host: parsed.host,
    };
  }, [draft, serverConfigured]);

  if (!open) return null;

  const applyProviderHint = (preset: ProviderPreset) => {
    setDraft((prev) => ({
      ...prev,
      api_base: preset.api_base,
      model: preset.model,
    }));
    setSelectedHint(preset.hint);
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (validation.error) return;
    onSave(draft);
    onClose();
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-[2px]"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby="byok-dialog-title"
        aria-describedby="byok-dialog-desc"
        tabIndex={-1}
        className="max-h-[92vh] w-full max-w-lg overflow-y-auto rounded-xl border border-[#252E3D] bg-[#12161C] shadow-2xl"
      >
        <div className="sticky top-0 z-10 flex items-center justify-between border-b border-[#252E3D] bg-[#141920] px-4 py-3">
          <div className="flex items-center gap-2">
            <KeyRound aria-hidden="true" className="h-4 w-4 text-[#38BDF8]" />
            <h2 id="byok-dialog-title" className="text-sm font-semibold text-[#ECF1F7]">
              BYOK 模型接入设置
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="关闭 BYOK 设置窗口"
            className="inline-flex h-9 w-9 items-center justify-center rounded-md border border-[#252E3D] bg-[#171D26] text-[#A3B2C5] hover:text-[#ECF1F7]"
          >
            <X aria-hidden="true" className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} noValidate className="p-4 space-y-4">
          {/* Active Engine Status */}
          <div className="rounded-lg border border-[#252E3D] bg-[#0B0E11] px-3 py-2.5 text-xs space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[#A3B2C5]">当前生效模式</span>
              <span
                className={[
                  'rounded border px-2 py-0.5 font-mono text-[11px] font-semibold',
                  engineMode === 'byok'
                    ? 'border-[#38BDF8]/50 bg-[#12202E] text-[#7DD3FC]'
                    : engineMode === 'server'
                      ? 'border-[#10B981]/50 bg-[#0F211B] text-[#34D399]'
                      : 'border-[#F59E0B]/40 bg-[#241B0E] text-[#FBBF24]',
                ].join(' ')}
              >
                {engineMode === 'byok'
                  ? 'BYOK'
                  : engineMode === 'server'
                    ? 'Server LLM'
                    : 'Mock Mode'}
              </span>
            </div>
            <p id="byok-dialog-desc" className="text-[11px] leading-relaxed text-[#8596AB]">
              路由优先级：浏览器本地 BYOK &gt; 服务端上游（{serverConfigured ? '已配置' : '未配置'}）&gt; 确定性离线 Mock 演练引擎。
            </p>
          </div>

          {/* Quick OpenAI-Compatible Provider Templates (Placeholders Only) */}
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-xs">
              <span className="font-medium text-[#A3B2C5]">快速填充 OpenAI 兼容模板</span>
              <span className="font-mono text-[10px] text-[#8596AB]">仅填充地址与示例模型</span>
            </div>
            <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-4">
              {PROVIDER_HINTS.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => applyProviderHint(p)}
                  className="inline-flex min-h-[36px] items-center justify-center gap-1 rounded-lg border border-[#252E3D] bg-[#171D26] px-2 py-1.5 text-xs font-medium text-[#ECF1F7] transition-colors hover:border-[#38BDF8] hover:bg-[#1A2431]"
                >
                  {p.kind === 'local' && (
                    <Server aria-hidden="true" className="h-3 w-3 text-[#F59E0B]" />
                  )}
                  <span>{p.label}</span>
                </button>
              ))}
            </div>
            {selectedHint && (
              <p className="flex items-start gap-1.5 text-[11px] text-[#7DD3FC]">
                <Info aria-hidden="true" className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span>{selectedHint}</span>
              </p>
            )}
          </div>

          {/* Form Fields */}
          <div className="space-y-3">
            <div className="space-y-1.5">
              <label htmlFor="byok-base" className="block text-xs font-medium text-[#A3B2C5]">
                OpenAI-Compatible API Base URL
              </label>
              <input
                ref={firstInputRef}
                id="byok-base"
                type="url"
                value={draft.api_base}
                onChange={(e) => setDraft((d) => ({ ...d, api_base: e.target.value }))}
                aria-invalid={Boolean(validation.error)}
                aria-describedby="byok-base-hint"
                placeholder="https://api.openai.com/v1"
                className={[
                  'w-full min-h-[40px] rounded-lg border bg-[#0B0E11] px-3 py-2 font-mono text-xs text-[#ECF1F7] placeholder:text-[#8596AB] focus-visible:ring-2 focus-visible:ring-[#38BDF8]/80',
                  validation.error ? 'border-[#EF4444]' : 'border-[#252E3D] focus:border-[#38BDF8]',
                ].join(' ')}
              />
              <p id="byok-base-hint" className="text-[11px] text-[#8596AB]">
                示例：云端 <span className="font-mono text-[#A3B2C5]">https://api.openai.com/v1</span> 或本地 Ollama{' '}
                <span className="font-mono text-[#A3B2C5]">http://127.0.0.1:11434/v1</span>
              </p>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="byok-key" className="block text-xs font-medium text-[#A3B2C5]">
                API Key
              </label>
              <div className="relative">
                <input
                  id="byok-key"
                  type={showKey ? 'text' : 'password'}
                  autoComplete="off"
                  value={draft.api_key}
                  onChange={(e) => setDraft((d) => ({ ...d, api_key: e.target.value }))}
                  placeholder="sk-your-api-key-here（本地 Ollama 可留空）"
                  className="w-full min-h-[40px] rounded-lg border border-[#252E3D] bg-[#0B0E11] py-2 pl-3 pr-11 font-mono text-xs text-[#ECF1F7] placeholder:text-[#8596AB] focus:border-[#38BDF8] focus-visible:ring-2 focus-visible:ring-[#38BDF8]/80"
                />
                <button
                  type="button"
                  onClick={() => setShowKey((v) => !v)}
                  aria-label={showKey ? '隐藏 API Key' : '显示 API Key'}
                  className="absolute right-1.5 top-1/2 inline-flex h-8 w-8 -translate-y-1/2 items-center justify-center rounded text-[#A3B2C5] hover:text-[#ECF1F7]"
                >
                  {showKey ? (
                    <EyeOff aria-hidden="true" className="h-4 w-4" />
                  ) : (
                    <Eye aria-hidden="true" className="h-4 w-4" />
                  )}
                </button>
              </div>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="byok-model" className="block text-xs font-medium text-[#A3B2C5]">
                Model ID
              </label>
              <input
                id="byok-model"
                type="text"
                value={draft.model}
                onChange={(e) => setDraft((d) => ({ ...d, model: e.target.value }))}
                placeholder="gpt-4o-mini / deepseek-chat / qwen2.5:7b"
                className="w-full min-h-[40px] rounded-lg border border-[#252E3D] bg-[#0B0E11] px-3 py-2 font-mono text-xs text-[#ECF1F7] placeholder:text-[#8596AB] focus:border-[#38BDF8] focus-visible:ring-2 focus-visible:ring-[#38BDF8]/80"
              />
            </div>
          </div>

          {/* Live Validation & Activation Summary */}
          {validation.error ? (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-lg border border-[#EF4444]/50 bg-[#281215] px-3 py-2 text-xs text-[#FCA5A5]"
            >
              <AlertTriangle aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{validation.error}</span>
            </div>
          ) : (
            <div
              role="status"
              aria-live="polite"
              className="space-y-1.5 rounded-lg border border-[#252E3D] bg-[#0F1318] px-3 py-2 text-[11px]"
            >
              <div className="flex items-center gap-1.5 text-[#ECF1F7]">
                <CheckCircle2 aria-hidden="true" className="h-3.5 w-3.5 shrink-0 text-[#34D399]" />
                <span>
                  保存后将使用：
                  <strong className="ml-1 font-mono text-[#7DD3FC]">
                    {validation.previewMode === 'byok'
                      ? `BYOK (${validation.host}${draft.model.trim() ? ` · ${draft.model.trim()}` : ''})`
                      : validation.previewMode === 'server'
                        ? 'Server LLM'
                        : 'Mock Mode (离线演练)'}
                  </strong>
                </span>
              </div>
              {validation.warnings.map((w, i) => (
                <div key={i} className="flex items-start gap-1.5 text-[#FBBF24]">
                  <AlertTriangle aria-hidden="true" className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                  <span>{w}</span>
                </div>
              ))}
            </div>
          )}

          {/* Local-Only Security Guarantee */}
          <div className="flex items-start gap-2 rounded-lg border border-[#10B981]/30 bg-[#0F211B]/70 px-3 py-2 text-[11px] text-[#A3B2C5]">
            <ShieldCheck aria-hidden="true" className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#34D399]" />
            <span>
              密钥仅保存在当前浏览器的 <span className="font-mono text-[#ECF1F7]">localStorage</span>，
              仅在发起攻击请求时随报文转发给上游模型，绝不写入 VexGuard 数据库或审计日志。
            </span>
          </div>

          <div className="flex items-center justify-between gap-2 pt-1">
            <button
              type="button"
              onClick={() => {
                setDraft({ ...EMPTY_BYOK });
                setSelectedHint(null);
                onClear();
              }}
              className="inline-flex min-h-[40px] items-center gap-1.5 rounded-lg border border-[#252E3D] bg-[#171D26] px-3 py-2 text-xs font-medium text-[#A3B2C5] hover:border-[#EF4444]/50 hover:text-[#FCA5A5]"
            >
              <Trash2 aria-hidden="true" className="h-3.5 w-3.5" />
              清除本地配置
            </button>
            <button
              type="submit"
              disabled={Boolean(validation.error)}
              className="inline-flex min-h-[40px] items-center justify-center rounded-lg bg-[#38BDF8] px-4 py-2 text-xs font-semibold text-[#0B0E11] hover:bg-[#7DD3FC] disabled:cursor-not-allowed disabled:opacity-50"
            >
              保存设置
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
