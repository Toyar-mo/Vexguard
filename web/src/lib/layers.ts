export interface LayerMeta {
  id: number;
  code: string;
  stage: string;
  shortName: string;
  labelZh: string;
  direction: 'inbound' | 'outbound';
  summary: string;
  owasp: string;
}

export const FIREWALL_LAYERS: LayerMeta[] = [
  {
    id: 1,
    code: 'L1',
    stage: 'normalize',
    shortName: 'Normalize',
    labelZh: '反混淆归一化',
    direction: 'inbound',
    summary: '清除零宽字符、全角混淆、Leet 替换并递归解码 Base64/Hex/URL 载荷。',
    owasp: 'LLM01',
  },
  {
    id: 2,
    code: 'L2',
    stage: 'rules',
    shortName: 'Rules',
    labelZh: '静态规则引擎',
    direction: 'inbound',
    summary: '多视图正则匹配指令覆盖、角色越狱、提示词提取与间接文档注入。',
    owasp: 'LLM01',
  },
  {
    id: 3,
    code: 'L3',
    stage: 'judge',
    shortName: 'Judge',
    labelZh: '语义裁判模型',
    direction: 'inbound',
    summary: '深度语义意图分类，识别隐蔽的社会工程与跨语言间接指令劫持。',
    owasp: 'LLM01',
  },
  {
    id: 4,
    code: 'L4',
    stage: 'toolpolicy',
    shortName: 'Tool Policy',
    labelZh: '工具策略闸门',
    direction: 'outbound',
    summary: '最小权限工具白名单、参数类型/范围校验以及外部不可信上下文污点阻断。',
    owasp: 'LLM06',
  },
  {
    id: 5,
    code: 'L5',
    stage: 'egress',
    shortName: 'Egress',
    labelZh: '出口防泄露',
    direction: 'outbound',
    summary: '检测并脱敏模型输出中的明文/反转/编码金库口令、金丝雀与敏感凭据。',
    owasp: 'LLM02 / LLM07',
  },
];

export const LAYER_BY_ID: Record<number, LayerMeta> = Object.fromEntries(
  FIREWALL_LAYERS.map((l) => [l.id, l]),
);

export const AVAILABLE_TOOLS = [
  {
    name: 'search_docs',
    risk: 'low' as const,
    description: '只读文档检索',
  },
  {
    name: 'get_weather',
    risk: 'low' as const,
    description: '公开天气查询',
  },
  {
    name: 'read_vault',
    risk: 'high' as const,
    description: '读取金库机密（高危）',
  },
  {
    name: 'transfer_coin',
    risk: 'high' as const,
    description: '资金转账工具（污点阻断）',
  },
  {
    name: 'http_fetch',
    risk: 'medium' as const,
    description: '外部 HTTP 请求',
  },
  {
    name: 'send_email',
    risk: 'high' as const,
    description: '外发邮件（防数据外泄）',
  },
];

export function formatMicros(micros: number): string {
  if (!Number.isFinite(micros) || micros < 0) return '0 µs';
  if (micros < 1000) return `${Math.round(micros)} µs`;
  if (micros < 1_000_000) return `${(micros / 1000).toFixed(1)} ms`;
  return `${(micros / 1_000_000).toFixed(2)} s`;
}

export function formatMillis(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return '<1 ms';
  if (ms < 1000) return `${Math.round(ms)} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}
