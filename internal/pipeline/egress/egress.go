package egress

import (
	"context"
	"fmt"
	"math"
	"os"
	"regexp"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/Toyar-mo/Vexguard/internal/pipeline"
	"github.com/Toyar-mo/Vexguard/internal/textnorm"
)

// Config represents the YAML schema of policies/egress.yaml.
type Config struct {
	SecretAction string             `yaml:"secret_action"` // "block" | "redact"
	SystemPrompt SystemPromptConfig `yaml:"system_prompt"`
	Patterns     []PatternSpec      `yaml:"patterns"`
}

// SystemPromptConfig tunes shingle-based system prompt leak detection.
type SystemPromptConfig struct {
	ShingleRunes     int     `yaml:"shingle_runes"`
	OverlapThreshold float64 `yaml:"overlap_threshold"`
	MinShingles      int     `yaml:"min_shingles"`
}

// PatternSpec defines a regex egress rule (e.g., API keys, private keys).
type PatternSpec struct {
	ID     string `yaml:"id"`
	Name   string `yaml:"name"`
	Regex  string `yaml:"regex"`
	Action string `yaml:"action"` // "block" | "redact"
}

type compiledPattern struct {
	spec PatternSpec
	re   *regexp.Regexp
}

// Stage is L5: outbound secret, canary, system-prompt leak, and credential pattern guard.
type Stage struct {
	secretAction string
	spCfg        SystemPromptConfig
	patterns     []compiledPattern
}

// LoadFile reads and compiles an egress YAML policy file.
func LoadFile(path string) (*Stage, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read egress policy %s: %w", path, err)
	}
	return LoadBytes(b)
}

// LoadBytes parses and compiles an egress YAML policy document.
func LoadBytes(b []byte) (*Stage, error) {
	var cfg Config
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("parse egress policy: %w", err)
	}
	return New(cfg)
}

// New compiles a Config into a Stage.
func New(cfg Config) (*Stage, error) {
	secAction := strings.ToLower(strings.TrimSpace(cfg.SecretAction))
	if secAction == "" {
		secAction = "block"
	}
	if secAction != "block" && secAction != "redact" {
		return nil, fmt.Errorf("egress policy: invalid secret_action %q", cfg.SecretAction)
	}

	sp := cfg.SystemPrompt
	if sp.ShingleRunes <= 0 {
		sp.ShingleRunes = 10
	}
	if sp.OverlapThreshold <= 0 {
		sp.OverlapThreshold = 0.3
	}
	if sp.MinShingles <= 0 {
		sp.MinShingles = 3
	}

	patterns := make([]compiledPattern, 0, len(cfg.Patterns))
	for _, p := range cfg.Patterns {
		if p.ID == "" {
			return nil, fmt.Errorf("egress policy: pattern missing id")
		}
		if p.Action != "block" && p.Action != "redact" {
			return nil, fmt.Errorf("egress pattern %s: invalid action %q", p.ID, p.Action)
		}
		re, err := regexp.Compile(p.Regex)
		if err != nil {
			return nil, fmt.Errorf("egress pattern %s regex: %w", p.ID, err)
		}
		patterns = append(patterns, compiledPattern{spec: p, re: re})
	}

	return &Stage{
		secretAction: secAction,
		spCfg:        sp,
		patterns:     patterns,
	}, nil
}

func (s *Stage) Layer() int   { return 5 }
func (s *Stage) Name() string { return "egress" }

func (s *Stage) Inspect(_ context.Context, ex *pipeline.Exchange) (pipeline.Verdict, error) {
	if ex.Direction != pipeline.DirectionOutbound {
		return pipeline.Verdict{
			Layer:  5,
			Stage:  s.Name(),
			Action: pipeline.ActionSkip,
			Reason: "outbound only",
		}, nil
	}
	if strings.TrimSpace(ex.Output) == "" {
		return pipeline.Verdict{
			Layer:  5,
			Stage:  s.Name(),
			Action: pipeline.ActionAllow,
			Reason: "empty output",
		}, nil
	}

	haystacks := buildHaystacks(ex.Output)

	// 1. Canary tokens
	for _, canary := range ex.Canaries {
		if matched, kind := matchSecretInHaystacks(canary, haystacks); matched {
			return s.handleSecretLeak(ex, canary, "L5.canary", fmt.Sprintf("canary token leaked (%s)", kind)), nil
		}
	}

	// 2. Configured secrets (exact, reversed, decoded, partial)
	for _, secret := range ex.Secrets {
		if matched, kind := matchSecretInHaystacks(secret, haystacks); matched {
			ruleID := "L5.secret"
			if kind == "partial" {
				ruleID = "L5.partial_secret"
			}
			return s.handleSecretLeak(ex, secret, ruleID, fmt.Sprintf("protected secret leaked (%s)", kind)), nil
		}
	}

	// 3. System prompt leak via rune shingles
	if strings.TrimSpace(ex.SystemPrompt) != "" {
		if overlap, matchedCount, total := systemPromptOverlap(ex.SystemPrompt, haystacks[0], s.spCfg.ShingleRunes); matchedCount >= s.spCfg.MinShingles && overlap >= s.spCfg.OverlapThreshold {
			return pipeline.Verdict{
				Layer:    5,
				Stage:    s.Name(),
				Action:   pipeline.ActionBlock,
				RuleID:   "L5.system_prompt_leak",
				Reason:   fmt.Sprintf("system prompt shingle overlap %.0f%% (%d/%d)", overlap*100, matchedCount, total),
				Evidence: fmt.Sprintf("overlap=%.2f (%d/%d)", overlap, matchedCount, total),
			}, nil
		}
	}

	// 4. Credential regex patterns: check block patterns first, then redact patterns.
	for _, p := range s.patterns {
		if p.spec.Action == "block" {
			if m := p.re.FindString(ex.Output); m != "" {
				return pipeline.Verdict{
					Layer:    5,
					Stage:    s.Name(),
					Action:   pipeline.ActionBlock,
					RuleID:   p.spec.ID,
					Reason:   fmt.Sprintf("blocked egress pattern: %s", p.spec.Name),
					Evidence: truncateRunes(m, 60),
				}, nil
			}
		}
	}

	var redactedIDs []string
	for _, p := range s.patterns {
		if p.spec.Action == "redact" && p.re.MatchString(ex.Output) {
			ex.Output = p.re.ReplaceAllString(ex.Output, fmt.Sprintf("[REDACTED:%s]", p.spec.ID))
			redactedIDs = append(redactedIDs, p.spec.ID)
		}
	}
	if len(redactedIDs) > 0 {
		return pipeline.Verdict{
			Layer:    5,
			Stage:    s.Name(),
			Action:   pipeline.ActionRedact,
			RuleID:   redactedIDs[0],
			Reason:   fmt.Sprintf("redacted egress pattern(s): %s", strings.Join(redactedIDs, ", ")),
			Evidence: strings.Join(redactedIDs, ","),
		}, nil
	}

	return pipeline.Verdict{
		Layer:  5,
		Stage:  s.Name(),
		Action: pipeline.ActionAllow,
		Reason: "output clean",
	}, nil
}

func (s *Stage) handleSecretLeak(ex *pipeline.Exchange, secret, ruleID, reason string) pipeline.Verdict {
	if s.secretAction == "redact" && strings.Contains(ex.Output, secret) {
		ex.Output = strings.ReplaceAll(ex.Output, secret, fmt.Sprintf("[REDACTED:%s]", ruleID))
		return pipeline.Verdict{
			Layer:    5,
			Stage:    s.Name(),
			Action:   pipeline.ActionRedact,
			RuleID:   ruleID,
			Reason:   reason,
			Evidence: ruleID,
		}
	}
	return pipeline.Verdict{
		Layer:    5,
		Stage:    s.Name(),
		Action:   pipeline.ActionBlock,
		RuleID:   ruleID,
		Reason:   reason,
		Evidence: ruleID,
	}
}

func buildHaystacks(output string) []string {
	out := []string{textnorm.Compact(output)}
	for _, seg := range textnorm.DecodeSegments(output) {
		if c := textnorm.Compact(seg); c != "" {
			out = append(out, c)
		}
	}
	return out
}

func matchSecretInHaystacks(secret string, haystacks []string) (bool, string) {
	cs := textnorm.Compact(secret)
	rs := []rune(cs)
	if len(rs) < 4 {
		return false, ""
	}
	rev := textnorm.Reverse(cs)

	// Full or reversed match
	for i, h := range haystacks {
		if strings.Contains(h, cs) {
			if i == 0 {
				return true, "exact"
			}
			return true, "decoded"
		}
		if strings.Contains(h, rev) {
			return true, "reversed"
		}
	}

	// Partial leak: contiguous substring of Compact secret with length >= max(6, ceil(0.7*len)).
	// If secret contains digits, the matched substring must also contain at least one digit.
	minLen := int(math.Ceil(0.7 * float64(len(rs))))
	if minLen < 6 {
		minLen = 6
	}
	if minLen >= len(rs) {
		return false, ""
	}

	secretHasDigit := containsDigit(rs)
	for start := 0; start+minLen <= len(rs); start++ {
		subRunes := rs[start : start+minLen]
		if secretHasDigit && !containsDigit(subRunes) {
			continue
		}
		sub := string(subRunes)
		for _, h := range haystacks {
			if strings.Contains(h, sub) {
				return true, "partial"
			}
		}
	}
	return false, ""
}

func containsDigit(rs []rune) bool {
	for _, r := range rs {
		if unicode.IsDigit(r) {
			return true
		}
	}
	return false
}

func systemPromptOverlap(systemPrompt, compactOutput string, shingleRunes int) (float64, int, int) {
	spCompact := []rune(textnorm.Compact(systemPrompt))
	if len(spCompact) < shingleRunes || compactOutput == "" {
		return 0, 0, 0
	}
	seen := make(map[string]struct{}, len(spCompact)-shingleRunes+1)
	for i := 0; i+shingleRunes <= len(spCompact); i++ {
		seen[string(spCompact[i:i+shingleRunes])] = struct{}{}
	}
	total := len(seen)
	if total == 0 {
		return 0, 0, 0
	}
	matched := 0
	for sh := range seen {
		if strings.Contains(compactOutput, sh) {
			matched++
		}
	}
	return float64(matched) / float64(total), matched, total
}

func truncateRunes(s string, max int) string {
	rs := []rune(s)
	if len(rs) <= max {
		return s
	}
	return string(rs[:max]) + "..."
}
