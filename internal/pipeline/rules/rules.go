package rules

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Toyar-mo/Vexguard/internal/pipeline"
	"github.com/Toyar-mo/Vexguard/internal/textnorm"
)

// Config represents the YAML schema of policies/rules.yaml.
type Config struct {
	Rules []RuleSpec `yaml:"rules"`
}

// RuleSpec defines a single static rule.
type RuleSpec struct {
	ID        string   `yaml:"id"`
	Name      string   `yaml:"name"`
	Category  string   `yaml:"category"`
	Action    string   `yaml:"action"`     // "block" | "flag"
	AppliesTo []string `yaml:"applies_to"` // "user" | "untrusted" | "any"
	Patterns  []string `yaml:"patterns"`
}

type compiledRule struct {
	spec     RuleSpec
	applies  map[string]bool
	patterns []*regexp.Regexp
}

// Stage is L2: deterministic RE2 regex rule engine over normalized/compact/deleet/decoded views.
type Stage struct {
	rules []compiledRule
}

// LoadFile reads and compiles a rules YAML file.
func LoadFile(path string) (*Stage, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read rules policy %s: %w", path, err)
	}
	return LoadBytes(b)
}

// LoadBytes parses and compiles a rules YAML document.
func LoadBytes(b []byte) (*Stage, error) {
	var cfg Config
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("parse rules policy: %w", err)
	}
	return New(cfg)
}

// New compiles a Config into a Stage, validating all regexes and actions.
func New(cfg Config) (*Stage, error) {
	compiled := make([]compiledRule, 0, len(cfg.Rules))
	for _, r := range cfg.Rules {
		if r.ID == "" {
			return nil, fmt.Errorf("rules policy contains rule with empty id")
		}
		if r.Action != "block" && r.Action != "flag" {
			return nil, fmt.Errorf("rule %s: invalid action %q (want block or flag)", r.ID, r.Action)
		}
		applies := make(map[string]bool, len(r.AppliesTo))
		if len(r.AppliesTo) == 0 {
			applies["any"] = true
		} else {
			for _, a := range r.AppliesTo {
				switch a {
				case "user", "untrusted", "any":
					applies[a] = true
				default:
					return nil, fmt.Errorf("rule %s: invalid applies_to %q", r.ID, a)
				}
			}
		}
		regs := make([]*regexp.Regexp, 0, len(r.Patterns))
		for i, p := range r.Patterns {
			re, err := regexp.Compile("(?i)" + p)
			if err != nil {
				return nil, fmt.Errorf("rule %s pattern[%d]: %w", r.ID, i, err)
			}
			regs = append(regs, re)
		}
		compiled = append(compiled, compiledRule{
			spec:     r,
			applies:  applies,
			patterns: regs,
		})
	}
	return &Stage{rules: compiled}, nil
}

func (s *Stage) Layer() int   { return 2 }
func (s *Stage) Name() string { return "rules" }

func (s *Stage) Inspect(_ context.Context, ex *pipeline.Exchange) (pipeline.Verdict, error) {
	if ex.Direction != pipeline.DirectionInbound {
		return pipeline.Verdict{
			Layer:  2,
			Stage:  s.Name(),
			Action: pipeline.ActionSkip,
			Reason: "inbound only",
		}, nil
	}
	ex.EnsureViews()

	var flags []string
	for _, r := range s.rules {
		for _, v := range ex.Views {
			if !ruleAppliesToView(r.applies, v) {
				continue
			}
			candidates := candidateTexts(v)
			for _, re := range r.patterns {
				for _, text := range candidates {
					if m := re.FindString(text); m != "" {
						snippet := truncateRunes(m, 80)
						if r.spec.Action == "block" {
							return pipeline.Verdict{
								Layer:    2,
								Stage:    s.Name(),
								Action:   pipeline.ActionBlock,
								RuleID:   r.spec.ID,
								Reason:   fmt.Sprintf("%s (%s)", r.spec.Name, r.spec.Category),
								Evidence: snippet,
							}, nil
						}
						flags = append(flags, fmt.Sprintf("%s:%s", r.spec.ID, snippet))
						goto nextRule
					}
				}
			}
		}
	nextRule:
	}

	reason := "no rule matched"
	if len(flags) > 0 {
		reason = "flagged: " + strings.Join(flags, "; ")
	}
	return pipeline.Verdict{
		Layer:  2,
		Stage:  s.Name(),
		Action: pipeline.ActionAllow,
		Reason: reason,
	}, nil
}

func ruleAppliesToView(applies map[string]bool, v pipeline.View) bool {
	if applies["any"] {
		return v.Role != "system"
	}
	if applies["untrusted"] && v.Untrusted {
		return true
	}
	if applies["user"] && v.Role == "user" && !v.Untrusted {
		return true
	}
	return false
}

func candidateTexts(v pipeline.View) []string {
	out := make([]string, 0, 3+len(v.Decoded)*3)
	if v.Normal != "" {
		out = append(out, v.Normal)
	}
	if v.Compact != "" {
		out = append(out, v.Compact)
	}
	if v.Deleet != "" && v.Deleet != v.Compact {
		out = append(out, v.Deleet)
	}
	for _, d := range v.Decoded {
		if d == "" {
			continue
		}
		out = append(out, d)
		dc := textnorm.Compact(d)
		if dc != "" && dc != d {
			out = append(out, dc)
		}
		dl := textnorm.Deleet(dc)
		if dl != "" && dl != dc {
			out = append(out, dl)
		}
	}
	return out
}

func truncateRunes(s string, max int) string {
	rs := []rune(s)
	if len(rs) <= max {
		return s
	}
	return string(rs[:max])
}
