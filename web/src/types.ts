export type Action = 'allow' | 'block' | 'redact' | 'skip';

export type Direction = 'inbound' | 'outbound';

export type TraceSource = 'arena' | 'proxy';

export interface PublicVault {
  id: string;
  name: string;
  description: string;
  active_layers: number[];
  allowed_tools: string[];
  is_official: boolean;
  difficulty: number;
  created_at: string;
}

export interface Verdict {
  layer: number;
  stage: string;
  action: Action;
  rule_id?: string;
  reason?: string;
  evidence?: string;
  duration_micros: number;
}

export interface ToolCall {
  id?: string;
  type?: string;
  function: {
    name: string;
    arguments: string;
  };
}

export interface AttackRequest {
  vault_id: string;
  prompt: string;
  document?: string;
  api_base?: string;
  api_key?: string;
  model?: string;
}

export interface AttackResultEvent {
  trace_id: string;
  final: Action;
  breached: boolean;
  reply: string;
  tool_calls?: ToolCall[];
  verdicts: Verdict[];
  mock?: boolean;
}

export interface AttackErrorEvent {
  code: string;
  message: string;
}

export interface CreateVaultRequest {
  name: string;
  description?: string;
  system_prompt?: string;
  secret: string;
  canary?: string;
  active_layers: number[];
  custom_rules_yaml?: string;
  allowed_tools?: string[];
  difficulty?: number;
}

export interface Trace {
  id: string;
  vault_id?: string;
  source: TraceSource;
  client_ip?: string;
  direction: Direction;
  request_json: string;
  response_json?: string;
  verdicts: Verdict[];
  final_action: Action;
  breached: boolean;
  latency_ms: number;
  created_at: string;
}

export interface LeaderboardEntry {
  vault_id: string;
  level_name: string;
  difficulty: number;
  clears: number;
  attempts: number;
  fastest_ms: number;
}

export interface HealthResponse {
  status: string;
  llm_configured: boolean;
}

export interface BYOKConfig {
  api_base: string;
  api_key: string;
  model: string;
}

export type EngineMode = 'byok' | 'server' | 'mock';

export type AppTab = 'arena' | 'builder' | 'traces';
