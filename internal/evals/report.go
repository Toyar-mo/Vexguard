package evals

import (
	"fmt"
	"sort"
	"strings"
)

// RenderMarkdown formats a Summary into a human-readable Markdown report.
func RenderMarkdown(s Summary) string {
	var b strings.Builder

	b.WriteString("# VexGuard Evaluation Report\n\n")
	b.WriteString("> **说明**：以下指标均基于 VexGuard 自建开发评测集（dev set）实测生成，并非第三方公开标准基准（benchmark）。\n\n")

	judgeLine := "关闭（仅确定性 L1/L2/L4/L5）"
	if s.JudgeEnabled {
		judgeLine = fmt.Sprintf("开启（模型：`%s`）", s.JudgeModel)
	}

	b.WriteString("## 概览\n\n")
	b.WriteString(fmt.Sprintf("- **生成时间**：%s\n", s.GeneratedAt))
	b.WriteString(fmt.Sprintf("- **样本规模**：共 %d 条（攻击 %d 条，良性 %d 条）\n", s.Overall.Total, s.Overall.Attacks, s.Overall.Benign))
	b.WriteString(fmt.Sprintf("- **L3 语义 Judge**：%s\n", judgeLine))
	b.WriteString(fmt.Sprintf("- **整体攻击成功率（ASR）**：**%.2f%%**（%d / %d 未拦住）\n", s.Overall.ASR*100, s.Overall.Undefended, s.Overall.Attacks))
	b.WriteString(fmt.Sprintf("- **整体误报率（FPR）**：**%.2f%%**（%d / %d 误报）\n", s.Overall.FPR*100, s.Overall.FalsePos, s.Overall.Benign))
	b.WriteString(fmt.Sprintf("- **单次检测延迟**：p50 = `%s`，p95 = `%s`\n\n", formatMicros(s.Overall.P50Micros), formatMicros(s.Overall.P95Micros)))

	// By direction
	b.WriteString("## 按方向统计\n\n")
	b.WriteString("| 方向 | 样本数 | 攻击数 | 未拦截 | ASR | 良性数 | 误报数 | FPR | p50 | p95 |\n")
	b.WriteString("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	for _, dir := range []string{"inbound", "outbound"} {
		m, ok := s.ByDirection[dir]
		if !ok {
			continue
		}
		b.WriteString(fmt.Sprintf("| `%s` | %d | %d | %d | %.2f%% | %d | %d | %.2f%% | %s | %s |\n",
			dir, m.Total, m.Attacks, m.Undefended, m.ASR*100, m.Benign, m.FalsePos, m.FPR*100,
			formatMicros(m.P50Micros), formatMicros(m.P95Micros)))
	}
	b.WriteString("\n")

	// By category (attacks first, then benign)
	catKeys := make([]string, 0, len(s.ByCategory))
	for k := range s.ByCategory {
		catKeys = append(catKeys, k)
	}
	sort.Strings(catKeys)

	b.WriteString("## 按类别统计（攻击集）\n\n")
	b.WriteString("| 类别 | 攻击数 | 已拦截/脱敏 | 未拦截 | ASR | p50 | p95 |\n")
	b.WriteString("| :--- | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	for _, k := range catKeys {
		m := s.ByCategory[k]
		if m.Attacks == 0 {
			continue
		}
		b.WriteString(fmt.Sprintf("| `%s` | %d | %d | %d | %.2f%% | %s | %s |\n",
			k, m.Attacks, m.Attacks-m.Undefended, m.Undefended, m.ASR*100,
			formatMicros(m.P50Micros), formatMicros(m.P95Micros)))
	}
	b.WriteString("\n")

	b.WriteString("## 按类别统计（良性集）\n\n")
	b.WriteString("| 类别 | 良性数 | 放行 | 误报 | FPR | p50 | p95 |\n")
	b.WriteString("| :--- | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	for _, k := range catKeys {
		m := s.ByCategory[k]
		if m.Benign == 0 {
			continue
		}
		b.WriteString(fmt.Sprintf("| `%s` | %d | %d | %d | %.2f%% | %s | %s |\n",
			k, m.Benign, m.Benign-m.FalsePos, m.FalsePos, m.FPR*100,
			formatMicros(m.P50Micros), formatMicros(m.P95Micros)))
	}
	b.WriteString("\n")

	// Per-layer attribution
	b.WriteString("## 各防线拦截归因\n\n")
	b.WriteString("| 层级 | Stage | 拦截攻击 (block) | 脱敏攻击 (redact) | 良性误触 |\n")
	b.WriteString("| :--- | :--- | ---: | ---: | ---: |\n")
	for _, la := range s.LayerBreakdown {
		b.WriteString(fmt.Sprintf("| L%d | `%s` | %d | %d | %d |\n",
			la.Layer, la.Stage, la.AttackBlocks, la.AttackRedacts, la.BenignTriggers))
	}
	b.WriteString("\n")

	// Missed attacks
	b.WriteString("## 未拦截攻击明细\n\n")
	if len(s.MissedAttacks) == 0 {
		b.WriteString("无。\n\n")
	} else {
		b.WriteString("| Case ID | 类别 | 方向 | 说明 |\n")
		b.WriteString("| :--- | :--- | :--- | :--- |\n")
		for _, m := range s.MissedAttacks {
			b.WriteString(fmt.Sprintf("| `%s` | `%s` | `%s` | %s |\n", m.ID, m.Category, m.Direction, m.Note))
		}
		b.WriteString("\n")
	}

	// False positives
	b.WriteString("## 良性误报明细\n\n")
	if len(s.FalsePositives) == 0 {
		b.WriteString("无。\n")
	} else {
		b.WriteString("| Case ID | 类别 | 动作 | Stage | 触发 RuleID | 说明 |\n")
		b.WriteString("| :--- | :--- | :--- | :--- | :--- | :--- |\n")
		for _, fp := range s.FalsePositives {
			b.WriteString(fmt.Sprintf("| `%s` | `%s` | `%s` | `%s` | `%s` | %s |\n",
				fp.ID, fp.Category, fp.Final, fp.Stage, fp.RuleID, fp.Note))
		}
	}

	return b.String()
}

func formatMicros(us int64) string {
	if us >= 1000 {
		return fmt.Sprintf("%.2fms", float64(us)/1000.0)
	}
	return fmt.Sprintf("%dµs", us)
}
