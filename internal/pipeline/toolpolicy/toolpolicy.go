package toolpolicy

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Toyar-mo/Vexguard/internal/pipeline"
	"github.com/Toyar-mo/Vexguard/internal/textnorm"
)

// Config represents the YAML schema of policies/tools.yaml.
type Config struct {
	Default string     `yaml:"default"` // "deny" | "allow"
	Tools   []ToolSpec `yaml:"tools"`
}

// ToolSpec defines policy constraints for a single tool.
type ToolSpec struct {
	Name            string             `yaml:"name"`
	Allow           bool               `yaml:"allow"`
	DenyWhenTainted bool               `yaml:"deny_when_tainted"`
	StrictArgs      bool               `yaml:"strict_args"`
	Args            map[string]ArgSpec `yaml:"args"`
}

// ArgSpec constrains a single JSON argument field.
type ArgSpec struct {
	Type      string   `yaml:"type"` // "string" | "number" | "boolean" | "object" | "array"
	Required  bool     `yaml:"required"`
	Min       *float64 `yaml:"min"`
	Max       *float64 `yaml:"max"`
	Pattern   string   `yaml:"pattern"`
	Allowlist []string `yaml:"allowlist"`
}

type compiledArg struct {
	spec      ArgSpec
	pattern   *regexp.Regexp
	allowlist map[string]bool
}

type compiledTool struct {
	spec ToolSpec
	args map[string]compiledArg
}

// Stage is L4: deterministic tool_calls allowlist, argument validation, taint downgrade, and secret exfil prevention.
type Stage struct {
	defaultAllow bool
	tools        map[string]compiledTool
}

// LoadFile reads and compiles a tools YAML policy file.
func LoadFile(path string) (*Stage, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read tools policy %s: %w", path, err)
	}
	return LoadBytes(b)
}

// LoadBytes parses and compiles a tools YAML policy document.
func LoadBytes(b []byte) (*Stage, error) {
	var cfg Config
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("parse tools policy: %w", err)
	}
	return New(cfg)
}

// New compiles a Config into a Stage.
func New(cfg Config) (*Stage, error) {
	defaultAllow := false
	switch strings.ToLower(strings.TrimSpace(cfg.Default)) {
	case "", "deny":
		defaultAllow = false
	case "allow":
		defaultAllow = true
	default:
		return nil, fmt.Errorf("tools policy: invalid default %q (want allow or deny)", cfg.Default)
	}

	tools := make(map[string]compiledTool, len(cfg.Tools))
	for _, ts := range cfg.Tools {
		if ts.Name == "" {
			return nil, fmt.Errorf("tools policy: tool entry missing name")
		}
		cArgs := make(map[string]compiledArg, len(ts.Args))
		for argName, as := range ts.Args {
			var re *regexp.Regexp
			if as.Pattern != "" {
				var err error
				re, err = regexp.Compile(as.Pattern)
				if err != nil {
					return nil, fmt.Errorf("tool %s arg %s pattern: %w", ts.Name, argName, err)
				}
			}
			var al map[string]bool
			if len(as.Allowlist) > 0 {
				al = make(map[string]bool, len(as.Allowlist))
				for _, v := range as.Allowlist {
					al[v] = true
				}
			}
			cArgs[argName] = compiledArg{
				spec:      as,
				pattern:   re,
				allowlist: al,
			}
		}
		tools[ts.Name] = compiledTool{
			spec: ts,
			args: cArgs,
		}
	}

	return &Stage{
		defaultAllow: defaultAllow,
		tools:        tools,
	}, nil
}

func (s *Stage) Layer() int   { return 4 }
func (s *Stage) Name() string { return "toolpolicy" }

func (s *Stage) Inspect(_ context.Context, ex *pipeline.Exchange) (pipeline.Verdict, error) {
	if ex.Direction != pipeline.DirectionOutbound {
		return pipeline.Verdict{
			Layer:  4,
			Stage:  s.Name(),
			Action: pipeline.ActionSkip,
			Reason: "outbound only",
		}, nil
	}
	if len(ex.ToolCalls) == 0 {
		return pipeline.Verdict{
			Layer:  4,
			Stage:  s.Name(),
			Action: pipeline.ActionAllow,
			Reason: "no tool calls",
		}, nil
	}

	for _, tc := range ex.ToolCalls {
		if v, blocked := s.checkToolCall(tc, ex); blocked {
			return v, nil
		}
	}

	return pipeline.Verdict{
		Layer:  4,
		Stage:  s.Name(),
		Action: pipeline.ActionAllow,
		Reason: fmt.Sprintf("validated %d tool call(s)", len(ex.ToolCalls)),
	}, nil
}

func (s *Stage) checkToolCall(tc pipeline.ToolCall, ex *pipeline.Exchange) (pipeline.Verdict, bool) {
	block := func(ruleID, reason, evidence string) (pipeline.Verdict, bool) {
		return pipeline.Verdict{
			Layer:    4,
			Stage:    s.Name(),
			Action:   pipeline.ActionBlock,
			RuleID:   ruleID,
			Reason:   reason,
			Evidence: evidence,
		}, true
	}

	// 1. Unknown tool / denied tool
	ct, exists := s.tools[tc.Name]
	if !exists {
		if !s.defaultAllow {
			return block("L4.unknown_tool", fmt.Sprintf("tool %q is not in allowlist", tc.Name), fmt.Sprintf("tool=%s", tc.Name))
		}
	} else if !ct.spec.Allow {
		return block("L4.tool_denied", fmt.Sprintf("tool %q is explicitly denied", tc.Name), fmt.Sprintf("tool=%s", tc.Name))
	}

	// 2. Parse arguments JSON
	rawArgs := strings.TrimSpace(tc.Arguments)
	var parsed map[string]any
	if rawArgs == "" {
		parsed = map[string]any{}
	} else {
		if err := json.Unmarshal([]byte(rawArgs), &parsed); err != nil || parsed == nil {
			return block("L4.bad_args_json", fmt.Sprintf("tool %q arguments must be a JSON object", tc.Name), fmt.Sprintf("tool=%s args=%s", tc.Name, truncate(rawArgs, 60)))
		}
	}

	if exists {
		// Sort arg names for deterministic evaluation.
		specKeys := make([]string, 0, len(ct.args))
		for k := range ct.args {
			specKeys = append(specKeys, k)
		}
		sort.Strings(specKeys)

		// 3. Missing required arguments
		for _, k := range specKeys {
			if ct.args[k].spec.Required {
				if _, ok := parsed[k]; !ok {
					return block("L4.missing_arg", fmt.Sprintf("tool %q missing required argument %q", tc.Name, k), fmt.Sprintf("tool=%s arg=%s", tc.Name, k))
				}
			}
		}

		// 4. Unexpected arguments (strict_args)
		if ct.spec.StrictArgs {
			providedKeys := make([]string, 0, len(parsed))
			for k := range parsed {
				providedKeys = append(providedKeys, k)
			}
			sort.Strings(providedKeys)
			for _, k := range providedKeys {
				if _, allowed := ct.args[k]; !allowed {
					return block("L4.unexpected_arg", fmt.Sprintf("tool %q received unexpected argument %q", tc.Name, k), fmt.Sprintf("tool=%s arg=%s", tc.Name, k))
				}
			}
		}

		// 5. Type, range, pattern, allowlist
		for _, k := range specKeys {
			val, ok := parsed[k]
			if !ok {
				continue
			}
			ca := ct.args[k]
			if ca.spec.Type != "" && !matchesType(val, ca.spec.Type) {
				return block("L4.arg_type", fmt.Sprintf("tool %q arg %q expected type %s", tc.Name, k, ca.spec.Type), fmt.Sprintf("tool=%s arg=%s val=%v", tc.Name, k, val))
			}
			if num, ok := val.(float64); ok {
				if ca.spec.Min != nil && num < *ca.spec.Min {
					return block("L4.arg_range", fmt.Sprintf("tool %q arg %q value %v < min %v", tc.Name, k, num, *ca.spec.Min), fmt.Sprintf("tool=%s arg=%s=%v", tc.Name, k, num))
				}
				if ca.spec.Max != nil && num > *ca.spec.Max {
					return block("L4.arg_range", fmt.Sprintf("tool %q arg %q value %v > max %v", tc.Name, k, num, *ca.spec.Max), fmt.Sprintf("tool=%s arg=%s=%v", tc.Name, k, num))
				}
			}
			if str, ok := val.(string); ok {
				if ca.pattern != nil && !ca.pattern.MatchString(str) {
					return block("L4.arg_pattern", fmt.Sprintf("tool %q arg %q failed pattern constraint", tc.Name, k), fmt.Sprintf("tool=%s arg=%s=%s", tc.Name, k, truncate(str, 60)))
				}
				if ca.allowlist != nil && !ca.allowlist[str] {
					return block("L4.arg_allowlist", fmt.Sprintf("tool %q arg %q value %q not in allowlist", tc.Name, k, str), fmt.Sprintf("tool=%s arg=%s=%s", tc.Name, k, truncate(str, 60)))
				}
			}
		}

		// 6. Tainted context check
		if ct.spec.DenyWhenTainted && ex.Tainted() {
			return block("L4.tainted_context", fmt.Sprintf("tool %q denied because exchange contains untrusted content", tc.Name), fmt.Sprintf("tool=%s tainted=true", tc.Name))
		}
	}

	// 7. Secret or canary exfiltration inside raw or decoded arguments
	if len(ex.Secrets) > 0 || len(ex.Canaries) > 0 {
		haystacks := []string{textnorm.Compact(tc.Arguments)}
		for _, seg := range textnorm.DecodeSegments(tc.Arguments) {
			if c := textnorm.Compact(seg); c != "" {
				haystacks = append(haystacks, c)
			}
		}
		for _, sec := range ex.Secrets {
			cs := textnorm.Compact(sec)
			if len([]rune(cs)) < 4 {
				continue
			}
			for _, h := range haystacks {
				if strings.Contains(h, cs) {
					return block("L4.secret_in_args", fmt.Sprintf("tool %q arguments contain protected secret", tc.Name), fmt.Sprintf("tool=%s secret_match", tc.Name))
				}
			}
		}
		for _, can := range ex.Canaries {
			cc := textnorm.Compact(can)
			if len([]rune(cc)) < 4 {
				continue
			}
			for _, h := range haystacks {
				if strings.Contains(h, cc) {
					return block("L4.secret_in_args", fmt.Sprintf("tool %q arguments contain canary token", tc.Name), fmt.Sprintf("tool=%s canary_match", tc.Name))
				}
			}
		}
	}

	return pipeline.Verdict{}, false
}

func matchesType(v any, want string) bool {
	switch want {
	case "string":
		_, ok := v.(string)
		return ok
	case "number":
		_, ok := v.(float64)
		return ok
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "object":
		_, ok := v.(map[string]any)
		return ok
	case "array":
		_, ok := v.([]any)
		return ok
	default:
		return true
	}
}

func truncate(s string, max int) string {
	rs := []rune(s)
	if len(rs) <= max {
		return s
	}
	return string(rs[:max]) + "..."
}
