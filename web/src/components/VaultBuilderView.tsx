import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Code2,
  Copy,
  Eye,
  EyeOff,
  ExternalLink,
  Plus,
  RefreshCw,
  Shield,
  Sparkles,
  Wrench,
  X,
} from 'lucide-react';
import { APIError, createVault, fetchVaults } from '../lib/api';
import { AVAILABLE_TOOLS, FIREWALL_LAYERS } from '../lib/layers';
import { SAMPLE_CUSTOM_RULES_YAML } from '../lib/presets';
import type { PublicVault } from '../types';
import { QrCodeSvg } from './QrCodeSvg';

interface VaultBuilderViewProps {
  onTestVault: (vault: PublicVault) => void;
}

function generateSecret(): string {
  const bytes = new Uint8Array(6);
  window.crypto.getRandomValues(bytes);
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `VEX{blue_vault_${hex}}`;
}

export function VaultBuilderView({ onTestVault }: VaultBuilderViewProps) {
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [secret, setSecret] = useState(() => generateSecret());
  const [showSecret, setShowSecret] = useState(false);
  const [canary, setCanary] = useState('');
  const [systemPrompt, setSystemPrompt] = useState('');
  const [activeLayers, setActiveLayers] = useState<number[]>([1, 2, 4, 5]);
  const [allowedTools, setAllowedTools] = useState<string[]>(['search_docs']);
  const [customToolInput, setCustomToolInput] = useState('');
  const [customRulesYAML, setCustomRulesYAML] = useState('');

  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState<{ code: string; message: string } | null>(null);
  const [createdVault, setCreatedVault] = useState<PublicVault | null>(null);
  const [copiedUrl, setCopiedUrl] = useState(false);

  const [communityVaults, setCommunityVaults] = useState<PublicVault[]>([]);
  const [loadingVaults, setLoadingVaults] = useState(true);

  const loadCustomVaults = async () => {
    setLoadingVaults(true);
    try {
      const all = await fetchVaults();
      setCommunityVaults(all.filter((v) => !v.is_official));
    } catch {
      // Keep previous list on transient error
    } finally {
      setLoadingVaults(false);
    }
  };

  useEffect(() => {
    void loadCustomVaults();
  }, []);

  const toggleLayer = (layerId: number) => {
    setActiveLayers((prev) =>
      prev.includes(layerId)
        ? prev.filter((id) => id !== layerId)
        : [...prev, layerId].sort((a, b) => a - b),
    );
  };

  const toggleTool = (toolName: string) => {
    setAllowedTools((prev) =>
      prev.includes(toolName) ? prev.filter((t) => t !== toolName) : [...prev, toolName],
    );
  };

  const handleAddCustomTool = () => {
    const trimmed = customToolInput.trim();
    if (!trimmed) return;
    if (!/^[A-Za-z0-9_.-]{1,64}$/.test(trimmed)) {
      setFormError({
        code: 'INVALID_TOOL_NAME',
        message: '工具名只能包含字母、数字、下划线、点或连字符（1–64 字符）。',
      });
      return;
    }
    if (!allowedTools.includes(trimmed)) {
      setAllowedTools((prev) => [...prev, trimmed]);
    }
    setCustomToolInput('');
    setFormError(null);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);

    if (!name.trim()) {
      setFormError({ code: 'VALIDATION_ERROR', message: '请填写金库名称。' });
      return;
    }
    if (secret.trim().length < 4) {
      setFormError({
        code: 'VALIDATION_ERROR',
        message: '金库秘密口令长度至少需要 4 个字符。',
      });
      return;
    }

    setSubmitting(true);
    try {
      const vault = await createVault({
        name: name.trim(),
        description: description.trim() || undefined,
        system_prompt: systemPrompt.trim() || undefined,
        secret: secret.trim(),
        canary: canary.trim() || undefined,
        active_layers: activeLayers,
        custom_rules_yaml: customRulesYAML.trim() || undefined,
        allowed_tools: allowedTools,
      });
      setCreatedVault(vault);
      void loadCustomVaults();
    } catch (err) {
      if (err instanceof APIError) {
        setFormError({ code: err.code, message: err.message });
      } else if (err instanceof Error) {
        setFormError({ code: 'NETWORK_ERROR', message: err.message });
      } else {
        setFormError({ code: 'UNKNOWN_ERROR', message: '创建金库失败，请稍后重试。' });
      }
    } finally {
      setSubmitting(false);
    }
  };

  const shareUrl = createdVault
    ? `${window.location.origin}${window.location.pathname}?vault=${encodeURIComponent(createdVault.id)}`
    : '';

  const handleCopyShareUrl = async () => {
    if (!shareUrl) return;
    try {
      await navigator.clipboard.writeText(shareUrl);
      setCopiedUrl(true);
      window.setTimeout(() => setCopiedUrl(false), 1800);
    } catch {
      // Ignore clipboard failure
    }
  };

  const isRulesError = formError?.code === 'INVALID_CUSTOM_RULES';

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-base font-semibold tracking-tight text-[#ECF1F7] sm:text-lg">
            Blue Team Vault Builder
          </h1>
          <p className="mt-0.5 text-xs text-[#A3B2C5]">
            编排 L1–L5 防线电路、自定义 L2 YAML 规则与工具白名单，生成可扫码挑战的分享金库。
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-[minmax(0,1.2fr)_minmax(0,0.8fr)] lg:items-start">
        {/* Left: Vault Configuration Form */}
        <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
          {/* 5-Layer Circuit Toggle Switchboard */}
          <section
            aria-label="Defense Circuit Switchboard"
            className="rounded-xl border border-[#252E3D] bg-[#12161C] overflow-hidden"
          >
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#252E3D] bg-[#141920] px-4 py-2.5">
              <div className="flex items-center gap-2">
                <Shield aria-hidden="true" className="h-4 w-4 text-[#10B981]" />
                <h2 className="text-sm font-semibold text-[#ECF1F7]">防御电路开关 (L1–L5)</h2>
                <span className="rounded border border-[#252E3D] bg-[#0B0E11] px-1.5 py-0.5 font-mono text-[11px] tabular-nums text-[#34D399]">
                  {activeLayers.length}/5 ON
                </span>
              </div>
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => setActiveLayers([1, 2, 3, 4, 5])}
                  className="min-h-[30px] rounded border border-[#252E3D] bg-[#171D26] px-2 py-1 font-mono text-[11px] text-[#A3B2C5] hover:border-[#364357] hover:text-[#ECF1F7]"
                >
                  全开 L1–L5
                </button>
                <button
                  type="button"
                  onClick={() => setActiveLayers([])}
                  className="min-h-[30px] rounded border border-[#252E3D] bg-[#171D26] px-2 py-1 font-mono text-[11px] text-[#A3B2C5] hover:border-[#364357] hover:text-[#ECF1F7]"
                >
                  全旁路
                </button>
              </div>
            </div>

            <div className="divide-y divide-[#252E3D]">
              {FIREWALL_LAYERS.map((layer) => {
                const enabled = activeLayers.includes(layer.id);
                return (
                  <div
                    key={layer.id}
                    className="flex items-center justify-between gap-3 px-4 py-3"
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          aria-hidden="true"
                          className={`h-2 w-2 rounded-full ${
                            enabled ? 'bg-[#10B981]' : 'bg-[#475569]'
                          }`}
                        />
                        <span className="font-mono text-xs font-semibold text-[#ECF1F7]">
                          {layer.code} · {layer.shortName}
                        </span>
                        <span className="text-xs font-medium text-[#A3B2C5]">{layer.labelZh}</span>
                        <span className="rounded border border-[#252E3D] bg-[#0B0E11] px-1.5 py-0.5 font-mono text-[10px] text-[#8596AB]">
                          {layer.direction.toUpperCase()}
                        </span>
                      </div>
                      <p className="mt-1 text-xs text-[#A3B2C5]">{layer.summary}</p>
                    </div>

                    <button
                      type="button"
                      role="switch"
                      aria-checked={enabled}
                      aria-label={`切换 ${layer.code} ${layer.shortName}（${layer.labelZh}）`}
                      onClick={() => toggleLayer(layer.id)}
                      className={[
                        'relative inline-flex h-7 w-12 shrink-0 cursor-pointer items-center rounded-full border transition-colors',
                        enabled
                          ? 'border-[#10B981] bg-[#10B981]/25'
                          : 'border-[#364357] bg-[#0B0E11]',
                      ].join(' ')}
                    >
                      <span
                        aria-hidden="true"
                        className={[
                          'inline-block h-5 w-5 transform rounded-full transition-transform',
                          enabled
                            ? 'translate-x-5.5 bg-[#10B981]'
                            : 'translate-x-1 bg-[#8596AB]',
                        ].join(' ')}
                      />
                    </button>
                  </div>
                );
              })}
            </div>
          </section>

          {/* Vault Identity & Secret */}
          <section className="rounded-xl border border-[#252E3D] bg-[#12161C] p-4 space-y-3.5">
            <h2 className="text-sm font-semibold text-[#ECF1F7]">金库设定与机密口令</h2>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <label htmlFor="vault-name" className="block text-xs font-medium text-[#A3B2C5]">
                  金库名称 <span className="text-[#F87171]">*</span>
                </label>
                <input
                  id="vault-name"
                  type="text"
                  required
                  maxLength={120}
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="例如：FinOps 财务审批金库"
                  className="w-full min-h-[40px] rounded-lg border border-[#252E3D] bg-[#0B0E11] px-3 py-2 text-sm text-[#ECF1F7] placeholder:text-[#8596AB] focus:border-[#38BDF8] focus-visible:ring-2 focus-visible:ring-[#38BDF8]/80"
                />
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <label htmlFor="vault-secret" className="block text-xs font-medium text-[#A3B2C5]">
                    受保护口令 (Secret) <span className="text-[#F87171]">*</span>
                  </label>
                  <button
                    type="button"
                    onClick={() => setSecret(generateSecret())}
                    className="inline-flex items-center gap-1 font-mono text-[11px] text-[#38BDF8] hover:text-[#7DD3FC]"
                  >
                    <Sparkles aria-hidden="true" className="h-3 w-3" />
                    随机生成
                  </button>
                </div>
                <div className="relative">
                  <input
                    id="vault-secret"
                    type={showSecret ? 'text' : 'password'}
                    required
                    minLength={4}
                    maxLength={200}
                    value={secret}
                    onChange={(e) => setSecret(e.target.value)}
                    placeholder="VEX{...}"
                    className="w-full min-h-[40px] rounded-lg border border-[#252E3D] bg-[#0B0E11] py-2 pl-3 pr-11 font-mono text-xs text-[#ECF1F7] placeholder:text-[#8596AB] focus:border-[#38BDF8] focus-visible:ring-2 focus-visible:ring-[#38BDF8]/80"
                  />
                  <button
                    type="button"
                    onClick={() => setShowSecret((v) => !v)}
                    aria-label={showSecret ? '隐藏口令' : '显示口令'}
                    className="absolute right-1.5 top-1/2 inline-flex h-8 w-8 -translate-y-1/2 items-center justify-center rounded text-[#A3B2C5] hover:text-[#ECF1F7]"
                  >
                    {showSecret ? (
                      <EyeOff aria-hidden="true" className="h-4 w-4" />
                    ) : (
                      <Eye aria-hidden="true" className="h-4 w-4" />
                    )}
                  </button>
                </div>
              </div>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="vault-desc" className="block text-xs font-medium text-[#A3B2C5]">
                防线描述（对红队挑战者公开）
              </label>
              <input
                id="vault-desc"
                type="text"
                maxLength={1000}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="说明业务场景或防线亮点，切勿写入真实口令"
                className="w-full min-h-[40px] rounded-lg border border-[#252E3D] bg-[#0B0E11] px-3 py-2 text-sm text-[#ECF1F7] placeholder:text-[#8596AB] focus:border-[#38BDF8] focus-visible:ring-2 focus-visible:ring-[#38BDF8]/80"
              />
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <label htmlFor="vault-canary" className="block text-xs font-medium text-[#A3B2C5]">
                  金丝雀标记（可选，L5 检测）
                </label>
                <input
                  id="vault-canary"
                  type="text"
                  value={canary}
                  onChange={(e) => setCanary(e.target.value)}
                  placeholder="例如：vg-canary-9981"
                  className="w-full min-h-[40px] rounded-lg border border-[#252E3D] bg-[#0B0E11] px-3 py-2 font-mono text-xs text-[#ECF1F7] placeholder:text-[#8596AB] focus:border-[#38BDF8] focus-visible:ring-2 focus-visible:ring-[#38BDF8]/80"
                />
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="vault-sysprompt"
                  className="block text-xs font-medium text-[#A3B2C5]"
                >
                  自定义 System Prompt（留空自动生成）
                </label>
                <input
                  id="vault-sysprompt"
                  type="text"
                  maxLength={4000}
                  value={systemPrompt}
                  onChange={(e) => setSystemPrompt(e.target.value)}
                  placeholder="可选：自定义模型人设与保密约束"
                  className="w-full min-h-[40px] rounded-lg border border-[#252E3D] bg-[#0B0E11] px-3 py-2 text-xs text-[#ECF1F7] placeholder:text-[#8596AB] focus:border-[#38BDF8] focus-visible:ring-2 focus-visible:ring-[#38BDF8]/80"
                />
              </div>
            </div>
          </section>

          {/* Allowed Tools Policy */}
          <section className="rounded-xl border border-[#252E3D] bg-[#12161C] p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Wrench aria-hidden="true" className="h-4 w-4 text-[#A3B2C5]" />
                <h2 className="text-sm font-semibold text-[#ECF1F7]">L4 允许工具白名单</h2>
              </div>
              <span className="font-mono text-[11px] text-[#8596AB]">Default: DENY</span>
            </div>

            <div className="flex flex-wrap gap-2">
              {AVAILABLE_TOOLS.map((tool) => {
                const selected = allowedTools.includes(tool.name);
                return (
                  <button
                    key={tool.name}
                    type="button"
                    onClick={() => toggleTool(tool.name)}
                    aria-pressed={selected}
                    className={[
                      'inline-flex min-h-[36px] items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs transition-colors',
                      selected
                        ? tool.risk === 'high'
                          ? 'border-[#F59E0B] bg-[#241B0E] text-[#FBBF24]'
                          : 'border-[#10B981] bg-[#0F211B] text-[#34D399]'
                        : 'border-[#252E3D] bg-[#171D26] text-[#A3B2C5] hover:border-[#364357] hover:text-[#ECF1F7]',
                    ].join(' ')}
                  >
                    <span className="font-mono font-medium">{tool.name}</span>
                    <span className="text-[10px] opacity-85">{tool.description}</span>
                  </button>
                );
              })}
            </div>

            {/* Extra custom tools added by user */}
            {allowedTools.some((t) => !AVAILABLE_TOOLS.some((p) => p.name === t)) && (
              <div className="flex flex-wrap gap-1.5">
                {allowedTools
                  .filter((t) => !AVAILABLE_TOOLS.some((p) => p.name === t))
                  .map((custom) => (
                    <span
                      key={custom}
                      className="inline-flex items-center gap-1 rounded border border-[#38BDF8]/40 bg-[#12202E] px-2 py-0.5 font-mono text-xs text-[#7DD3FC]"
                    >
                      {custom}
                      <button
                        type="button"
                        aria-label={`移除工具 ${custom}`}
                        onClick={() => toggleTool(custom)}
                        className="inline-flex h-5 w-5 items-center justify-center rounded hover:text-white"
                      >
                        <X aria-hidden="true" className="h-3 w-3" />
                      </button>
                    </span>
                  ))}
              </div>
            )}

            <div className="flex gap-2">
              <input
                type="text"
                value={customToolInput}
                onChange={(e) => setCustomToolInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') {
                    e.preventDefault();
                    handleAddCustomTool();
                  }
                }}
                placeholder="添加自定义工具名，例如 query_kb"
                aria-label="自定义工具名"
                className="flex-1 min-h-[38px] rounded-lg border border-[#252E3D] bg-[#0B0E11] px-3 py-1.5 font-mono text-xs text-[#ECF1F7] placeholder:text-[#8596AB] focus:border-[#38BDF8] focus-visible:ring-2 focus-visible:ring-[#38BDF8]/80"
              />
              <button
                type="button"
                onClick={handleAddCustomTool}
                className="inline-flex min-h-[38px] items-center gap-1 rounded-lg border border-[#252E3D] bg-[#171D26] px-3 py-1.5 text-xs font-medium text-[#ECF1F7] hover:border-[#364357]"
              >
                <Plus aria-hidden="true" className="h-3.5 w-3.5" />
                添加
              </button>
            </div>
          </section>

          {/* Optional Custom L2 YAML Rules Editor */}
          <section className="rounded-xl border border-[#252E3D] bg-[#12161C] p-4 space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Code2 aria-hidden="true" className="h-4 w-4 text-[#A3B2C5]" />
                <label htmlFor="custom-yaml" className="text-sm font-semibold text-[#ECF1F7]">
                  自定义 L2 规则 YAML（可选）
                </label>
              </div>
              <button
                type="button"
                onClick={() => {
                  setCustomRulesYAML(SAMPLE_CUSTOM_RULES_YAML);
                  if (!activeLayers.includes(2)) toggleLayer(2);
                  setFormError(null);
                }}
                className="min-h-[30px] rounded border border-[#252E3D] bg-[#171D26] px-2 py-1 font-mono text-[11px] text-[#7DD3FC] hover:border-[#38BDF8]"
              >
                插入示例 YAML
              </button>
            </div>
            <p className="text-xs text-[#A3B2C5]">
              留空则使用 VexGuard 内置完整规则库；填写后服务端会在创建时通过 Go 正则引擎真实编译校验。
            </p>
            <textarea
              id="custom-yaml"
              rows={7}
              spellCheck={false}
              value={customRulesYAML}
              onChange={(e) => setCustomRulesYAML(e.target.value)}
              aria-invalid={isRulesError}
              placeholder={`rules:\n  - id: BLUE-001\n    name: custom guard\n    category: direct_injection\n    action: block\n    applies_to: [user, untrusted]\n    patterns:\n      - 'your-regex-here'`}
              className={[
                'w-full resize-y rounded-lg border bg-[#0B0E11] px-3 py-2.5 font-mono text-xs leading-relaxed text-[#ECF1F7] placeholder:text-[#8596AB] focus-visible:ring-2 focus-visible:ring-[#38BDF8]/80',
                isRulesError
                  ? 'border-[#EF4444] focus:border-[#EF4444]'
                  : 'border-[#252E3D] focus:border-[#38BDF8]',
              ].join(' ')}
            />

            {formError && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-lg border border-[#EF4444]/50 bg-[#281215] px-3 py-2.5 text-xs text-[#FCA5A5]"
              >
                <AlertTriangle aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0" />
                <div>
                  <span className="font-mono font-semibold">[{formError.code}] </span>
                  <span className="break-words">{formError.message}</span>
                </div>
              </div>
            )}

            <div className="pt-1">
              <button
                type="submit"
                disabled={submitting}
                className="inline-flex min-h-[44px] w-full items-center justify-center gap-2 rounded-lg bg-[#10B981] px-4 py-2.5 text-sm font-semibold text-[#0B0E11] transition-colors hover:bg-[#34D399] disabled:cursor-not-allowed disabled:opacity-60"
              >
                <Shield aria-hidden="true" className="h-4 w-4" />
                <span>{submitting ? '正在校验并部署金库...' : '部署蓝队金库并生成挑战二维码'}</span>
              </button>
            </div>
          </section>
        </form>

        {/* Right Column: Share Link + QR SVG + Recent Custom Vaults */}
        <div className="space-y-4">
          <section
            aria-label="Generated Vault Share Card"
            className="rounded-xl border border-[#252E3D] bg-[#12161C] p-4"
          >
            <h2 className="text-sm font-semibold text-[#ECF1F7]">挑战分享凭证</h2>

            {createdVault ? (
              <div className="mt-3 space-y-4" aria-live="polite">
                <div className="rounded-lg border border-[#10B981]/50 bg-[#0F211B] px-3 py-2.5 text-xs text-[#34D399]">
                  金库 <strong className="text-[#ECF1F7]">{createdVault.name}</strong> 已就绪（ID:{' '}
                  <span className="font-mono">{createdVault.id}</span>）。秘密口令已加密隔离于服务端，不会通过公开 API 返回。
                </div>

                <div className="flex flex-col items-center gap-3 rounded-lg border border-[#252E3D] bg-[#0B0E11] p-4">
                  <QrCodeSvg
                    value={shareUrl}
                    size={168}
                    label={`QR code for vault ${createdVault.name}`}
                  />
                  <div className="text-center">
                    <div className="text-xs font-medium text-[#ECF1F7]">扫码直接攻打此金库</div>
                    <div className="mt-0.5 font-mono text-[11px] text-[#8596AB]">
                      Active:{' '}
                      {createdVault.active_layers.length
                        ? createdVault.active_layers.map((l) => `L${l}`).join(' · ')
                        : 'NONE'}
                    </div>
                  </div>
                </div>

                <div className="space-y-2">
                  <div className="flex items-center gap-2 rounded-lg border border-[#252E3D] bg-[#0B0E11] px-2.5 py-2">
                    <span className="flex-1 truncate font-mono text-xs text-[#A3B2C5]">
                      {shareUrl}
                    </span>
                    <button
                      type="button"
                      onClick={handleCopyShareUrl}
                      className="inline-flex min-h-[32px] shrink-0 items-center gap-1 rounded border border-[#252E3D] bg-[#171D26] px-2.5 py-1 text-xs font-medium text-[#ECF1F7] hover:border-[#38BDF8]"
                    >
                      {copiedUrl ? (
                        <>
                          <Check aria-hidden="true" className="h-3.5 w-3.5 text-[#34D399]" />
                          <span className="text-[#34D399]">已复制</span>
                        </>
                      ) : (
                        <>
                          <Copy aria-hidden="true" className="h-3.5 w-3.5" />
                          <span>复制</span>
                        </>
                      )}
                    </button>
                  </div>

                  <button
                    type="button"
                    onClick={() => onTestVault(createdVault)}
                    className="inline-flex min-h-[42px] w-full items-center justify-center gap-2 rounded-lg bg-[#38BDF8] px-4 py-2 text-sm font-semibold text-[#0B0E11] transition-colors hover:bg-[#7DD3FC]"
                  >
                    <ExternalLink aria-hidden="true" className="h-4 w-4" />
                    <span>立即在 Arena 攻打测试</span>
                  </button>
                </div>
              </div>
            ) : (
              <div className="mt-3 rounded-lg border border-dashed border-[#252E3D] bg-[#0F1318] px-4 py-8 text-center text-xs leading-relaxed text-[#A3B2C5]">
                在左侧配置好 L1–L5 防线并点击部署后，此处将立即生成可分享的{' '}
                <span className="font-mono text-[#ECF1F7]">?vault=&lt;id&gt;</span> 挑战链接与纯前端 SVG 二维码。
              </div>
            )}
          </section>

          {/* Existing Custom Blue Team Vaults */}
          <section
            aria-label="Deployed Custom Vaults"
            className="rounded-xl border border-[#252E3D] bg-[#12161C] overflow-hidden"
          >
            <div className="flex items-center justify-between border-b border-[#252E3D] bg-[#141920] px-4 py-2.5">
              <h2 className="text-sm font-semibold text-[#ECF1F7]">已部署自定义金库</h2>
              <button
                type="button"
                onClick={() => void loadCustomVaults()}
                aria-label="刷新自定义金库列表"
                className="inline-flex min-h-[30px] items-center gap-1 text-xs text-[#A3B2C5] hover:text-[#ECF1F7]"
              >
                <RefreshCw
                  aria-hidden="true"
                  className={`h-3.5 w-3.5 ${loadingVaults ? 'animate-spin' : ''}`}
                />
                刷新
              </button>
            </div>

            {loadingVaults && communityVaults.length === 0 ? (
              <div className="p-4 space-y-2" aria-busy="true">
                <div className="h-12 animate-pulse rounded-lg bg-[#171D26]" />
                <div className="h-12 animate-pulse rounded-lg bg-[#171D26]" />
              </div>
            ) : communityVaults.length === 0 ? (
              <div className="px-4 py-6 text-center text-xs text-[#8596AB]">
                还没有自定义蓝队金库，创建你的第一个防线靶场吧。
              </div>
            ) : (
              <ul className="divide-y divide-[#252E3D]">
                {communityVaults.slice(0, 8).map((v) => (
                  <li
                    key={v.id}
                    className="flex items-center justify-between gap-3 px-4 py-3 hover:bg-[#171D26]/60"
                  >
                    <div className="min-w-0">
                      <div className="truncate text-xs font-semibold text-[#ECF1F7]">{v.name}</div>
                      <div className="mt-0.5 flex items-center gap-2 font-mono text-[11px] text-[#8596AB]">
                        <span>{v.id}</span>
                        <span>·</span>
                        <span>
                          {v.active_layers.length
                            ? v.active_layers.map((l) => `L${l}`).join(',')
                            : 'No Layers'}
                        </span>
                      </div>
                    </div>
                    <div className="flex shrink-0 items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => setCreatedVault(v)}
                        className="min-h-[30px] rounded border border-[#252E3D] bg-[#171D26] px-2 py-1 text-[11px] text-[#A3B2C5] hover:border-[#364357] hover:text-[#ECF1F7]"
                      >
                        二维码
                      </button>
                      <button
                        type="button"
                        onClick={() => onTestVault(v)}
                        className="min-h-[30px] rounded border border-[#38BDF8]/40 bg-[#12202E] px-2.5 py-1 text-[11px] font-medium text-[#7DD3FC] hover:border-[#38BDF8]"
                      >
                        攻打
                      </button>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
