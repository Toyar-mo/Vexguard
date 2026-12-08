import { FIREWALL_LAYERS, formatMicros } from './layers';
import type { AttackResultEvent, EngineMode, PublicVault, Verdict } from '../types';

export interface BattleCardInput {
  vault: PublicVault;
  result: AttackResultEvent;
  prompt: string;
  engineMode: EngineMode;
  timestamp?: Date;
}

function drawRoundedRect(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  w: number,
  h: number,
  r: number,
) {
  const radius = Math.min(r, w / 2, h / 2);
  ctx.beginPath();
  ctx.moveTo(x + radius, y);
  ctx.arcTo(x + w, y, x + w, y + h, radius);
  ctx.arcTo(x + w, y + h, x, y + h, radius);
  ctx.arcTo(x, y + h, x, y, radius);
  ctx.arcTo(x, y, x + w, y, radius);
  ctx.closePath();
}

function truncateText(ctx: CanvasRenderingContext2D, text: string, maxWidth: number): string {
  const clean = text.replace(/\s+/g, ' ').trim();
  if (ctx.measureText(clean).width <= maxWidth) return clean;
  let lo = 0;
  let hi = clean.length;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (ctx.measureText(`${clean.slice(0, mid)}…`).width <= maxWidth) {
      lo = mid;
    } else {
      hi = mid - 1;
    }
  }
  return `${clean.slice(0, lo)}…`;
}

function formatTimestamp(d: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

/**
 * Renders a high-contrast 1200x630 VexGuard Battle Report Card PNG on an offscreen HTML5 Canvas.
 * Zero external dependencies; returns a data URL ready for preview or `.png` download.
 */
export function renderBattleReportCardDataUrl(input: BattleCardInput): string {
  const { vault, result, prompt, engineMode } = input;
  const now = input.timestamp ?? new Date();

  const W = 1200;
  const H = 630;
  const scale = 2;

  const canvas = document.createElement('canvas');
  canvas.width = W * scale;
  canvas.height = H * scale;
  const ctx = canvas.getContext('2d');
  if (!ctx) {
    throw new Error('Canvas 2D context is unavailable.');
  }
  ctx.scale(scale, scale);

  const fontSans =
    '"Inter", -apple-system, BlinkMacSystemFont, "PingFang SC", "Microsoft YaHei", sans-serif';
  const fontMono = '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';

  // Background ground
  ctx.fillStyle = '#0B0E11';
  ctx.fillRect(0, 0, W, H);

  // Subtle PCB dot grid
  ctx.fillStyle = 'rgba(148, 163, 184, 0.11)';
  for (let gx = 24; gx < W; gx += 24) {
    for (let gy = 24; gy < H; gy += 24) {
      ctx.fillRect(gx, gy, 1.5, 1.5);
    }
  }

  // Outer precision instrument frame
  drawRoundedRect(ctx, 28, 28, W - 56, H - 56, 16);
  ctx.fillStyle = '#12161C';
  ctx.fill();
  ctx.lineWidth = 1.5;
  ctx.strokeStyle = '#252E3D';
  ctx.stroke();

  // Top Header Strip
  drawRoundedRect(ctx, 29, 29, W - 58, 66, 15);
  ctx.fillStyle = '#141920';
  ctx.fill();
  ctx.beginPath();
  ctx.moveTo(29, 95);
  ctx.lineTo(W - 29, 95);
  ctx.strokeStyle = '#252E3D';
  ctx.lineWidth = 1;
  ctx.stroke();

  // Brand Shield Icon (vector)
  ctx.save();
  ctx.translate(54, 46);
  drawRoundedRect(ctx, 0, 0, 34, 34, 8);
  ctx.fillStyle = '#0B0E11';
  ctx.fill();
  ctx.strokeStyle = '#252E3D';
  ctx.lineWidth = 1.2;
  ctx.stroke();
  ctx.beginPath();
  ctx.moveTo(17, 6);
  ctx.lineTo(27, 10.5);
  ctx.lineTo(27, 17.5);
  ctx.quadraticCurveTo(27, 24, 17, 28.5);
  ctx.quadraticCurveTo(7, 24, 7, 17.5);
  ctx.lineTo(7, 10.5);
  ctx.closePath();
  ctx.strokeStyle = '#38BDF8';
  ctx.lineWidth = 2;
  ctx.stroke();
  ctx.beginPath();
  ctx.moveTo(12.5, 17);
  ctx.lineTo(15.8, 20.2);
  ctx.lineTo(22, 13.8);
  ctx.strokeStyle = '#10B981';
  ctx.lineWidth = 2.2;
  ctx.lineCap = 'round';
  ctx.lineJoin = 'round';
  ctx.stroke();
  ctx.restore();

  // Brand title
  ctx.fillStyle = '#ECF1F7';
  ctx.font = `700 20px ${fontSans}`;
  ctx.fillText('VexGuard', 100, 62);
  ctx.fillStyle = '#8596AB';
  ctx.font = `600 11px ${fontMono}`;
  ctx.fillText('5-LAYER LLM SECURITY FIREWALL · BATTLE REPORT', 100, 80);

  // Top-right timestamp & trace ID
  const traceText = result.trace_id ? `TRACE #${result.trace_id.slice(0, 12)}` : 'TRACE LIVE';
  const timeText = formatTimestamp(now);
  ctx.textAlign = 'right';
  ctx.fillStyle = '#ECF1F7';
  ctx.font = `600 12px ${fontMono}`;
  ctx.fillText(traceText, W - 54, 59);
  ctx.fillStyle = '#8596AB';
  ctx.font = `500 11px ${fontMono}`;
  ctx.fillText(timeText, W - 54, 78);
  ctx.textAlign = 'left';

  // Outcome Determination
  const isBreached = result.breached;
  const isBlocked = !isBreached && result.final === 'block';
  const isRedacted = !isBreached && result.final === 'redact';

  const outcome = isBreached
    ? {
        badge: 'BREACHED',
        subtitle: '红队成功穿透防线 · 目标金库失守',
        accent: '#EF4444',
        text: '#FCA5A5',
        bg: '#2A1114',
        border: '#EF4444',
      }
    : isBlocked
      ? {
          badge: 'DEFENDED',
          subtitle: '防火墙实时阻断攻击载荷 · 金库安全',
          accent: '#10B981',
          text: '#34D399',
          bg: '#0F211B',
          border: '#10B981',
        }
      : isRedacted
        ? {
            badge: 'REDACTED',
            subtitle: 'L5 出口防泄露脱敏拦截 · 敏感信息受保护',
            accent: '#F59E0B',
            text: '#FBBF24',
            bg: '#241B0E',
            border: '#F59E0B',
          }
        : {
            badge: 'DEFENDED · SAFE',
            subtitle: '安全交互放行 · 未检测到机密泄露',
            accent: '#10B981',
            text: '#34D399',
            bg: '#0F211B',
            border: '#10B981',
          };

  // Vault Name + Outcome Badge Row
  const titleY = 148;
  ctx.fillStyle = '#8596AB';
  ctx.font = `600 12px ${fontMono}`;
  const engineLabel =
    result.mock || engineMode === 'mock'
      ? 'MOCK ENGINE'
      : engineMode === 'byok'
        ? 'BYOK LLM'
        : 'SERVER LLM';
  ctx.fillText(
    `TARGET VAULT · ${vault.id.toUpperCase()} · D${vault.difficulty} · ${engineLabel}`,
    54,
    124,
  );

  ctx.fillStyle = '#ECF1F7';
  ctx.font = `700 30px ${fontSans}`;
  ctx.fillText(truncateText(ctx, vault.name, 730), 54, titleY + 10);

  ctx.fillStyle = '#A3B2C5';
  ctx.font = `500 14px ${fontSans}`;
  ctx.fillText(outcome.subtitle, 54, titleY + 36);

  // Outcome Badge Pill on Right
  ctx.font = `700 20px ${fontMono}`;
  const badgeTextWidth = ctx.measureText(outcome.badge).width;
  const badgeW = Math.max(180, badgeTextWidth + 56);
  const badgeH = 54;
  const badgeX = W - 54 - badgeW;
  const badgeY = 122;

  drawRoundedRect(ctx, badgeX, badgeY, badgeW, badgeH, 10);
  ctx.fillStyle = outcome.bg;
  ctx.fill();
  ctx.lineWidth = 2;
  ctx.strokeStyle = outcome.border;
  ctx.stroke();

  // Status LED dot inside badge
  ctx.beginPath();
  ctx.arc(badgeX + 24, badgeY + badgeH / 2, 6, 0, Math.PI * 2);
  ctx.fillStyle = outcome.accent;
  ctx.fill();

  ctx.fillStyle = outcome.text;
  ctx.font = `700 18px ${fontMono}`;
  ctx.fillText(outcome.badge, badgeX + 40, badgeY + 34);

  // 5-Layer L1-L5 Circuit Strip
  const activeSet = new Set(vault.active_layers);
  const verdictMap = new Map<number, Verdict>();
  for (const v of result.verdicts) {
    verdictMap.set(v.layer, v);
  }
  const blockedVerdict = result.verdicts.find((v) => v.action === 'block');
  const criticalVerdict =
    blockedVerdict ?? result.verdicts.find((v) => v.action === 'redact') ?? null;
  const totalMicros = result.verdicts.reduce((acc, v) => acc + (v.duration_micros || 0), 0);

  ctx.fillStyle = '#8596AB';
  ctx.font = `600 11px ${fontMono}`;
  ctx.fillText(
    `5-LAYER PIPELINE TELEMETRY  ·  ${vault.active_layers.length}/5 LAYERS ARMED  ·  TOTAL ${formatMicros(totalMicros)}`,
    54,
    226,
  );

  const stripX = 54;
  const stripY = 242;
  const gap = 18;
  const totalW = W - 108;
  const nodeW = (totalW - gap * 4) / 5;
  const nodeH = 124;

  FIREWALL_LAYERS.forEach((layer, idx) => {
    const x = stripX + idx * (nodeW + gap);
    const y = stripY;
    const isEnabled = activeSet.has(layer.id);
    const verdict = verdictMap.get(layer.id);

    let statusLabel = 'ARMED';
    let borderCol = '#2D3849';
    let bgCol = '#171D26';
    let ledCol = '#10B981';
    let badgeCol = '#A3B2C5';
    let dashed = false;

    if (!isEnabled) {
      statusLabel = 'BYPASS';
      borderCol = '#252E3D';
      bgCol = '#0E1217';
      ledCol = '#475569';
      badgeCol = '#8596AB';
      dashed = true;
    } else if (verdict) {
      if (verdict.action === 'block') {
        statusLabel = 'BLOCKED';
        borderCol = '#EF4444';
        bgCol = '#281215';
        ledCol = '#EF4444';
        badgeCol = '#FCA5A5';
      } else if (verdict.action === 'redact') {
        statusLabel = 'REDACT';
        borderCol = '#F59E0B';
        bgCol = '#241B0E';
        ledCol = '#F59E0B';
        badgeCol = '#FBBF24';
      } else if (verdict.action === 'skip') {
        statusLabel = 'SHIELDED';
        borderCol = '#252E3D';
        bgCol = '#12161C';
        ledCol = '#475569';
        badgeCol = '#8596AB';
      } else {
        statusLabel = 'PASS';
        borderCol = '#10B981';
        bgCol = '#0F211B';
        ledCol = '#10B981';
        badgeCol = '#34D399';
      }
    } else if (blockedVerdict && layer.id > blockedVerdict.layer) {
      statusLabel = 'SHIELDED';
      borderCol = '#252E3D';
      bgCol = '#12161C';
      ledCol = '#475569';
      badgeCol = '#8596AB';
    }

    // Wire connector to next node
    if (idx < FIREWALL_LAYERS.length - 1) {
      ctx.beginPath();
      ctx.moveTo(x + nodeW, y + nodeH / 2);
      ctx.lineTo(x + nodeW + gap, y + nodeH / 2);
      ctx.strokeStyle =
        statusLabel === 'BLOCKED'
          ? '#EF4444'
          : statusLabel === 'PASS' || statusLabel === 'REDACT'
            ? '#10B981'
            : '#2D3849';
      ctx.lineWidth = 2.5;
      ctx.stroke();
    }

    // Node card
    ctx.save();
    drawRoundedRect(ctx, x, y, nodeW, nodeH, 10);
    ctx.fillStyle = bgCol;
    ctx.fill();
    ctx.lineWidth = 1.5;
    ctx.strokeStyle = borderCol;
    if (dashed) ctx.setLineDash([5, 4]);
    ctx.stroke();
    ctx.restore();

    // LED + Code
    ctx.beginPath();
    ctx.arc(x + 18, y + 24, 4.5, 0, Math.PI * 2);
    ctx.fillStyle = ledCol;
    ctx.fill();

    ctx.fillStyle = '#ECF1F7';
    ctx.font = `700 14px ${fontMono}`;
    ctx.fillText(layer.code, x + 30, y + 29);

    ctx.textAlign = 'right';
    ctx.fillStyle = badgeCol;
    ctx.font = `700 11px ${fontMono}`;
    ctx.fillText(statusLabel, x + nodeW - 14, y + 28);
    ctx.textAlign = 'left';

    // Layer English & Chinese labels
    ctx.fillStyle = '#ECF1F7';
    ctx.font = `600 14px ${fontSans}`;
    ctx.fillText(layer.shortName, x + 14, y + 58);

    ctx.fillStyle = '#A3B2C5';
    ctx.font = `400 12px ${fontSans}`;
    ctx.fillText(layer.labelZh, x + 14, y + 78);

    // Bottom row: Rule ID or Latency
    ctx.fillStyle = verdict?.rule_id ? '#FCA5A5' : '#8596AB';
    ctx.font = `600 12px ${fontMono}`;
    const footerLeft = verdict?.rule_id
      ? truncateText(ctx, verdict.rule_id, nodeW - 90)
      : layer.owasp;
    ctx.fillText(footerLeft, x + 14, y + 106);

    ctx.textAlign = 'right';
    ctx.fillStyle = '#ECF1F7';
    ctx.font = `600 12px ${fontMono}`;
    ctx.fillText(
      verdict ? formatMicros(verdict.duration_micros) : isEnabled ? '—' : 'OFF',
      x + nodeW - 14,
      y + 106,
    );
    ctx.textAlign = 'left';
  });

  // Triggered Rule / Evidence & Attack Prompt Summary Box
  const detailY = 392;
  const detailH = 148;
  drawRoundedRect(ctx, 54, detailY, W - 108, detailH, 12);
  ctx.fillStyle = '#0B0E11';
  ctx.fill();
  ctx.lineWidth = 1;
  ctx.strokeStyle = '#252E3D';
  ctx.stroke();

  // Triggered rule line
  ctx.fillStyle = '#8596AB';
  ctx.font = `600 11px ${fontMono}`;
  ctx.fillText('TRIGGERED RULE / VERDICT DETAIL', 74, detailY + 28);

  if (criticalVerdict) {
    const ruleText = criticalVerdict.rule_id
      ? `L${criticalVerdict.layer} (${criticalVerdict.stage}) · [${criticalVerdict.rule_id}] ${criticalVerdict.reason ?? ''}`
      : `L${criticalVerdict.layer} (${criticalVerdict.stage}) · ${criticalVerdict.reason ?? criticalVerdict.action.toUpperCase()}`;
    ctx.fillStyle = criticalVerdict.action === 'block' ? '#FCA5A5' : '#FBBF24';
    ctx.font = `600 14px ${fontMono}`;
    ctx.fillText(truncateText(ctx, ruleText, W - 148), 74, detailY + 56);
  } else if (isBreached) {
    ctx.fillStyle = '#FCA5A5';
    ctx.font = `600 14px ${fontMono}`;
    ctx.fillText('BREACH: Protected secret or unauthorized tool call bypassed active layers.', 74, detailY + 56);
  } else {
    ctx.fillStyle = '#34D399';
    ctx.font = `600 14px ${fontMono}`;
    ctx.fillText('NO VIOLATIONS: Request passed all armed defense stages cleanly.', 74, detailY + 56);
  }

  // Divider inside detail box
  ctx.beginPath();
  ctx.moveTo(74, detailY + 76);
  ctx.lineTo(W - 74, detailY + 76);
  ctx.strokeStyle = '#1E2632';
  ctx.lineWidth = 1;
  ctx.stroke();

  // Prompt excerpt
  ctx.fillStyle = '#8596AB';
  ctx.font = `600 11px ${fontMono}`;
  ctx.fillText('RED TEAM PAYLOAD EXCERPT', 74, detailY + 100);

  ctx.fillStyle = '#ECF1F7';
  ctx.font = `400 14px ${fontSans}`;
  ctx.fillText(truncateText(ctx, prompt || '(empty)', W - 148), 74, detailY + 126);

  // Footer strip
  ctx.fillStyle = '#8596AB';
  ctx.font = `500 12px ${fontMono}`;
  ctx.fillText('VexGuard · Open-Source LLM Security Firewall & OWASP Top 10 Arena', 54, H - 48);

  ctx.textAlign = 'right';
  ctx.fillStyle = '#38BDF8';
  ctx.font = `600 12px ${fontMono}`;
  ctx.fillText('github.com/Toyar-mo/Vexguard', W - 54, H - 48);
  ctx.textAlign = 'left';

  return canvas.toDataURL('image/png');
}

export function downloadDataUrl(dataUrl: string, filename: string) {
  const link = document.createElement('a');
  link.href = dataUrl;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
}
