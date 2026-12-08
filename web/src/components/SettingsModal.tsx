import { useEffect, useRef, useState } from 'react';
import { Eye, EyeOff, KeyRound, ShieldCheck, Trash2, X } from 'lucide-react';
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
  const firstInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) {
      setDraft(config);
      setShowKey(false);
      window.setTimeout(() => firstInputRef.current?.focus(), 30);
    }
  }, [open, config]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    onSave(draft);
    onClose();
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-[2px]"
      role="dialog"
      aria-modal="true"
      aria-labelledby="byok-dialog-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="w-full max-w-md rounded-xl border border-[#252E3D] bg-[#12161C] shadow-2xl overflow-hidden">
        <div className="flex items-center justify-between border-b border-[#252E3D] bg-[#141920] px-4 py-3">
          <div className="flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-[#38BDF8]" />
            <h2 id="byok-dialog-title" className="text-sm font-semibold text-[#ECF1F7]">
              BYOK 模型接入设置
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="关闭设置窗口"
            className="inline-flex h-8 w-8 items-center justify-center rounded-md border border-[#252E3D] bg-[#171D26] text-[#98A6B8] hover:text-[#ECF1F7]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-4 space-y-4">
          {/* Active Engine Status */}
          <div className="rounded-lg border border-[#252E3D] bg-[#0B0E11] px-3 py-2.5 text-xs space-y-1">
            <div className="flex items-center justify-between">
              <span className="text-[#98A6B8]">当前生效引擎</span>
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
            <p className="text-[11px] text-[#708096]">
              优先级：浏览器本地 BYOK &gt; 服务端默认上游（
              {serverConfigured ? '已配置' : '未配置'}）&gt; 确定性离线 Mock 演练引擎。
            </p>
          </div>

          <div className="space-y-3">
            <div className="space-y-1.5">
              <label htmlFor="byok-base" className="block text-xs font-medium text-[#98A6B8]">
                OpenAI-Compatible API Base URL
              </label>
              <input
                ref={firstInputRef}
                id="byok-base"
                type="url"
                value={draft.api_base}
                onChange={(e) => setDraft((d) => ({ ...d, api_base: e.target.value }))}
                placeholder="https://api.openai.com/v1"
                className="w-full min-h-[40px] rounded-lg border border-[#252E3D] bg-[#0B0E11] px-3 py-2 font-mono text-xs text-[#ECF1F7] placeholder:text-[#708096] focus:border-[#38BDF8] focus:outline-none"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="byok-key" className="block text-xs font-medium text-[#98A6B8]">
                API Key
              </label>
              <div className="relative">
                <input
                  id="byok-key"
                  type={showKey ? 'text' : 'password'}
                  autoComplete="off"
                  value={draft.api_key}
                  onChange={(e) => setDraft((d) => ({ ...d, api_key: e.target.value }))}
                  placeholder="sk-..."
                  className="w-full min-h-[40px] rounded-lg border border-[#252E3D] bg-[#0B0E11] py-2 pl-3 pr-10 font-mono text-xs text-[#ECF1F7] placeholder:text-[#708096] focus:border-[#38BDF8] focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => setShowKey((v) => !v)}
                  aria-label={showKey ? '隐藏 API Key' : '显示 API Key'}
                  className="absolute right-2 top-1/2 -translate-y-1/2 p-1.5 text-[#98A6B8] hover:text-[#ECF1F7]"
                >
                  {showKey ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="byok-model" className="block text-xs font-medium text-[#98A6B8]">
                Model ID
              </label>
              <input
                id="byok-model"
                type="text"
                value={draft.model}
                onChange={(e) => setDraft((d) => ({ ...d, model: e.target.value }))}
                placeholder="gpt-4o-mini / qwen2.5-72b-instruct"
                className="w-full min-h-[40px] rounded-lg border border-[#252E3D] bg-[#0B0E11] px-3 py-2 font-mono text-xs text-[#ECF1F7] placeholder:text-[#708096] focus:border-[#38BDF8] focus:outline-none"
              />
            </div>
          </div>

          <div className="flex items-start gap-2 rounded-lg border border-[#10B981]/30 bg-[#0F211B]/70 px-3 py-2 text-[11px] text-[#98A6B8]">
            <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#34D399]" />
            <span>
              密钥仅存储在当前浏览器的 <span className="font-mono text-[#ECF1F7]">localStorage</span>，
              仅在发起攻击请求时随报文转发给上游模型，绝不写入 VexGuard 数据库或审计日志。
            </span>
          </div>

          <div className="flex items-center justify-between gap-2 pt-1">
            <button
              type="button"
              onClick={() => {
                setDraft({ ...EMPTY_BYOK });
                onClear();
              }}
              className="inline-flex min-h-[40px] items-center gap-1.5 rounded-lg border border-[#252E3D] bg-[#171D26] px-3 py-2 text-xs font-medium text-[#98A6B8] hover:border-[#EF4444]/50 hover:text-[#FCA5A5]"
            >
              <Trash2 className="h-3.5 w-3.5" />
              清除本地配置
            </button>
            <button
              type="submit"
              className="inline-flex min-h-[40px] items-center justify-center rounded-lg bg-[#38BDF8] px-4 py-2 text-xs font-semibold text-[#0B0E11] hover:bg-[#7DD3FC]"
            >
              保存设置
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
