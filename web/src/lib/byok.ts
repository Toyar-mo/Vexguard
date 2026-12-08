import type { BYOKConfig, EngineMode } from '../types';

const STORAGE_KEY = 'vexguard_byok_v1';

export const EMPTY_BYOK: BYOKConfig = {
  api_base: '',
  api_key: '',
  model: '',
};

export function loadBYOK(): BYOKConfig {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return { ...EMPTY_BYOK };
    const parsed = JSON.parse(raw) as Partial<BYOKConfig>;
    return {
      api_base: typeof parsed.api_base === 'string' ? parsed.api_base.trim() : '',
      api_key: typeof parsed.api_key === 'string' ? parsed.api_key.trim() : '',
      model: typeof parsed.model === 'string' ? parsed.model.trim() : '',
    };
  } catch {
    return { ...EMPTY_BYOK };
  }
}

export function saveBYOK(cfg: BYOKConfig): BYOKConfig {
  const normalized: BYOKConfig = {
    api_base: cfg.api_base.trim(),
    api_key: cfg.api_key.trim(),
    model: cfg.model.trim(),
  };
  try {
    if (!normalized.api_base && !normalized.api_key && !normalized.model) {
      window.localStorage.removeItem(STORAGE_KEY);
    } else {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(normalized));
    }
  } catch {
    // Ignore storage quota or private-mode errors gracefully
  }
  return normalized;
}

export function clearBYOK(): BYOKConfig {
  try {
    window.localStorage.removeItem(STORAGE_KEY);
  } catch {
    // Ignore
  }
  return { ...EMPTY_BYOK };
}

export function isBYOKConfigured(cfg: BYOKConfig): boolean {
  return Boolean(cfg.api_base.trim());
}

export function resolveEngineMode(byok: BYOKConfig, serverConfigured: boolean): EngineMode {
  if (isBYOKConfigured(byok)) return 'byok';
  if (serverConfigured) return 'server';
  return 'mock';
}
