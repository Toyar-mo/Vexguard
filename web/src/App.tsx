import { useCallback, useEffect, useState } from 'react';
import { MotionConfig } from 'framer-motion';
import {
  Activity,
  Crosshair,
  Shield,
  SlidersHorizontal,
} from 'lucide-react';
import { fetchHealth, fetchLevels, fetchVault } from './lib/api';
import { clearBYOK, loadBYOK, resolveEngineMode, saveBYOK } from './lib/byok';
import type { AppTab, BYOKConfig, PublicVault } from './types';
import { ArenaView } from './components/ArenaView';
import { VaultBuilderView } from './components/VaultBuilderView';
import { TracesLeaderboardView } from './components/TracesLeaderboardView';
import { SettingsModal } from './components/SettingsModal';

function readVaultIdFromUrl(): string | null {
  try {
    const sp = new URLSearchParams(window.location.search);
    const id = sp.get('vault')?.trim();
    return id ? id : null;
  } catch {
    return null;
  }
}

function syncVaultUrl(vault: PublicVault | null) {
  try {
    const url = new URL(window.location.href);
    if (vault) {
      url.searchParams.set('vault', vault.id);
    } else {
      url.searchParams.delete('vault');
    }
    window.history.replaceState({}, '', `${url.pathname}${url.search}${url.hash}`);
  } catch {
    // Ignore history restrictions
  }
}

export function App() {
  const [activeTab, setActiveTab] = useState<AppTab>('arena');

  const [levels, setLevels] = useState<PublicVault[]>([]);
  const [levelsLoading, setLevelsLoading] = useState(true);
  const [levelsError, setLevelsError] = useState<string | null>(null);
  const [selectedVault, setSelectedVault] = useState<PublicVault | null>(null);
  const [customVaultNotice, setCustomVaultNotice] = useState<string | null>(null);

  const [serverLLMConfigured, setServerLLMConfigured] = useState(false);
  const [byok, setByok] = useState<BYOKConfig>(() => loadBYOK());
  const [settingsOpen, setSettingsOpen] = useState(false);

  const [inspectTraceId, setInspectTraceId] = useState<string | null>(null);

  const engineMode = resolveEngineMode(byok, serverLLMConfigured);

  const bootstrap = useCallback(async () => {
    setLevelsLoading(true);
    setLevelsError(null);
    setCustomVaultNotice(null);

    const [healthRes, levelsRes] = await Promise.allSettled([fetchHealth(), fetchLevels()]);

    if (healthRes.status === 'fulfilled') {
      setServerLLMConfigured(Boolean(healthRes.value.llm_configured));
    }

    if (levelsRes.status === 'rejected') {
      setLevelsError(
        levelsRes.reason instanceof Error ? levelsRes.reason.message : '无法连接 VexGuard API',
      );
      setLevelsLoading(false);
      return;
    }

    const official = levelsRes.value;
    setLevels(official);

    const queryVaultId = readVaultIdFromUrl();
    if (queryVaultId) {
      const matchOfficial = official.find((v) => v.id === queryVaultId);
      if (matchOfficial) {
        setSelectedVault(matchOfficial);
      } else {
        try {
          const custom = await fetchVault(queryVaultId);
          setSelectedVault(custom);
        } catch {
          setCustomVaultNotice(`未找到分享金库 "${queryVaultId}"，已自动切换至官方第 1 关。`);
          setSelectedVault(official[0] ?? null);
        }
      }
    } else {
      setSelectedVault((prev) => prev ?? official[0] ?? null);
    }

    setLevelsLoading(false);
  }, []);

  useEffect(() => {
    void bootstrap();
  }, [bootstrap]);

  const handleSelectVault = useCallback((vault: PublicVault) => {
    setSelectedVault(vault);
    setCustomVaultNotice(null);
    syncVaultUrl(vault);
  }, []);

  const handleTestVaultInArena = useCallback((vault: PublicVault) => {
    setSelectedVault(vault);
    setCustomVaultNotice(null);
    syncVaultUrl(vault);
    setActiveTab('arena');
  }, []);

  const handleAttackLevelById = useCallback(
    async (vaultId: string) => {
      const found = levels.find((l) => l.id === vaultId);
      if (found) {
        handleTestVaultInArena(found);
        return;
      }
      try {
        const fetched = await fetchVault(vaultId);
        handleTestVaultInArena(fetched);
      } catch {
        setActiveTab('arena');
      }
    },
    [levels, handleTestVaultInArena],
  );

  const handleInspectTrace = useCallback((traceId: string) => {
    setInspectTraceId(traceId);
    setActiveTab('traces');
  }, []);

  const navItems: { id: AppTab; label: string; shortLabel: string; icon: typeof Crosshair }[] = [
    { id: 'arena', label: 'Red Team Arena', shortLabel: 'Arena', icon: Crosshair },
    { id: 'builder', label: 'Blue Team Builder', shortLabel: 'Builder', icon: Shield },
    { id: 'traces', label: 'Traces & Ranks', shortLabel: 'Traces', icon: Activity },
  ];

  return (
    <MotionConfig reducedMotion="user">
      <div className="min-h-screen bg-[#0B0E11] text-[#ECF1F7] flex flex-col">
        {/* WCAG 2.2 AA Skip Navigation Link */}
        <a
          href="#main-content"
          className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-50 focus:rounded-lg focus:bg-[#38BDF8] focus:px-3.5 focus:py-2 focus:text-xs focus:font-semibold focus:text-[#0B0E11]"
        >
          跳过导航进入主内容
        </a>

        {/* Sticky Top Instrument Bar */}
        <header className="sticky top-0 z-30 border-b border-[#252E3D] bg-[#0B0E11]/95 backdrop-blur-md">
          <div className="mx-auto flex h-14 max-w-7xl items-center justify-between gap-3 px-3.5 sm:px-6">
            {/* Brand Mark */}
            <button
              type="button"
              onClick={() => setActiveTab('arena')}
              aria-label="VexGuard 首页（Red Team Arena）"
              className="flex min-h-[40px] items-center gap-2.5 rounded-lg px-1 text-left"
            >
              <svg
                width="28"
                height="28"
                viewBox="0 0 32 32"
                fill="none"
                aria-hidden="true"
                className="shrink-0"
              >
                <rect width="32" height="32" rx="7" fill="#12161C" stroke="#252E3D" />
                <path
                  d="M16 5L25 9V16C25 21.4 21.1 25.6 16 27.2C10.9 25.6 7 21.4 7 16V9L16 5Z"
                  stroke="#38BDF8"
                  strokeWidth="1.8"
                />
                <path
                  d="M11.8 16L14.7 18.9L20.5 13.1"
                  stroke="#10B981"
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              </svg>
              <div className="leading-tight">
                <div className="text-sm font-bold tracking-tight text-[#ECF1F7]">VexGuard</div>
                <div className="hidden sm:block font-mono text-[10px] tracking-wider text-[#8596AB]">
                  5-LAYER LLM FIREWALL
                </div>
              </div>
            </button>

            {/* Desktop Navigation Tabs */}
            <nav aria-label="Primary Navigation" className="hidden lg:flex items-center gap-1">
              {navItems.map((item) => {
                const Icon = item.icon;
                const active = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setActiveTab(item.id)}
                    aria-current={active ? 'page' : undefined}
                    className={[
                      'inline-flex min-h-[38px] items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold transition-colors',
                      active
                        ? 'bg-[#171D26] text-[#ECF1F7] ring-1 ring-[#364357]'
                        : 'text-[#A3B2C5] hover:bg-[#12161C] hover:text-[#ECF1F7]',
                    ].join(' ')}
                  >
                    <Icon
                      aria-hidden="true"
                      className={`h-3.5 w-3.5 ${active ? 'text-[#38BDF8]' : 'text-[#8596AB]'}`}
                    />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>

            {/* Live Engine Mode Pill (Opens BYOK Modal) */}
            <button
              type="button"
              onClick={() => setSettingsOpen(true)}
              aria-label={`打开 BYOK 模型设置，当前模式：${
                engineMode === 'byok'
                  ? 'BYOK'
                  : engineMode === 'server'
                    ? 'Server LLM'
                    : 'Mock Mode'
              }`}
              className="inline-flex min-h-[38px] items-center gap-2 rounded-lg border border-[#252E3D] bg-[#12161C] px-2.5 py-1.5 text-xs font-medium transition-colors hover:border-[#38BDF8]"
            >
              <span
                aria-hidden="true"
                className={`h-2 w-2 rounded-full ${
                  engineMode === 'byok'
                    ? 'bg-[#38BDF8]'
                    : engineMode === 'server'
                      ? 'bg-[#10B981]'
                      : 'bg-[#F59E0B]'
                }`}
              />
              <span className="font-mono text-[11px] text-[#ECF1F7]">
                {engineMode === 'byok'
                  ? 'BYOK'
                  : engineMode === 'server'
                    ? 'Server LLM'
                    : 'Mock Mode'}
              </span>
              <SlidersHorizontal aria-hidden="true" className="h-3.5 w-3.5 text-[#A3B2C5]" />
            </button>
          </div>
        </header>

        {/* Main Content Workspace */}
        <main
          id="main-content"
          tabIndex={-1}
          className="mx-auto w-full max-w-7xl flex-1 px-3.5 pt-4 pb-24 sm:px-6 lg:pb-10 focus:outline-none"
        >
          {activeTab === 'arena' && (
            <ArenaView
              levels={levels}
              levelsLoading={levelsLoading}
              levelsError={levelsError}
              selectedVault={selectedVault}
              customVaultNotice={customVaultNotice}
              onSelectVault={handleSelectVault}
              onRetryLevels={() => void bootstrap()}
              onInspectTrace={handleInspectTrace}
              byok={byok}
              engineMode={engineMode}
              onOpenSettings={() => setSettingsOpen(true)}
            />
          )}

          {activeTab === 'builder' && (
            <VaultBuilderView onTestVault={handleTestVaultInArena} />
          )}

          {activeTab === 'traces' && (
            <TracesLeaderboardView
              initialTraceId={inspectTraceId}
              onClearInitialTrace={() => setInspectTraceId(null)}
              onAttackLevel={(id) => void handleAttackLevelById(id)}
            />
          )}
        </main>

        {/* Mobile Bottom Navigation Bar (< lg) */}
        <nav
          aria-label="Mobile Navigation"
          className="fixed bottom-0 inset-x-0 z-30 border-t border-[#252E3D] bg-[#0B0E11]/95 backdrop-blur-md lg:hidden"
          style={{ paddingBottom: 'env(safe-area-inset-bottom)' }}
        >
          <div className="grid grid-cols-3">
            {navItems.map((item) => {
              const Icon = item.icon;
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveTab(item.id)}
                  aria-current={active ? 'page' : undefined}
                  className={[
                    'flex min-h-[56px] flex-col items-center justify-center gap-1 px-2 py-2 text-[11px] font-medium transition-colors',
                    active ? 'text-[#38BDF8]' : 'text-[#A3B2C5]',
                  ].join(' ')}
                >
                  <Icon aria-hidden="true" className="h-4 w-4" />
                  <span>{item.shortLabel}</span>
                </button>
              );
            })}
          </div>
        </nav>

        {/* BYOK Settings Modal */}
        <SettingsModal
          open={settingsOpen}
          onClose={() => setSettingsOpen(false)}
          config={byok}
          serverConfigured={serverLLMConfigured}
          engineMode={engineMode}
          onSave={(next) => setByok(saveBYOK(next))}
          onClear={() => setByok(clearBYOK())}
        />
      </div>
    </MotionConfig>
  );
}

export default App;
