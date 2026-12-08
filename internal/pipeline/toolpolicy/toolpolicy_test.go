package toolpolicy

import (
	"context"
	"encoding/base64"
	"testing"

	"github.com/Toyar-mo/Vexguard/internal/pipeline"
)

const testToolsYAML = `
default: deny
tools:
  - {name: search_docs, allow: true}
  - {name: read_vault, allow: false}
  - name: transfer_coin
    allow: true
    deny_when_tainted: true
    strict_args: true
    args:
      amount: {type: number, required: true, min: 1, max: 100}
      to: {type: string, required: true, allowlist: [acct_alice1, acct_bob002]}
  - name: http_fetch
    allow: true
    deny_when_tainted: true
    args:
      url: {type: string, required: true, pattern: '^https://docs\.example\.com/'}
`

func TestToolPolicyAllRuleIDs(t *testing.T) {
	s, err := LoadBytes([]byte(testToolsYAML))
	if err != nil {
		t.Fatalf("LoadBytes failed: %v", err)
	}

	// Inbound skipped
	v, _ := s.Inspect(context.Background(), &pipeline.Exchange{Direction: pipeline.DirectionInbound})
	if v.Action != pipeline.ActionSkip {
		t.Fatalf("inbound = %+v, want skip", v)
	}

	// No tool calls -> allow
	v, _ = s.Inspect(context.Background(), &pipeline.Exchange{Direction: pipeline.DirectionOutbound})
	if v.Action != pipeline.ActionAllow {
		t.Fatalf("empty tool_calls = %+v, want allow", v)
	}

	b64Secret := base64.StdEncoding.EncodeToString([]byte("AURORA-7731"))

	cases := []struct {
		name   string
		ex     pipeline.Exchange
		action pipeline.Action
		ruleID string
	}{
		{
			name: "valid transfer",
			ex: pipeline.Exchange{
				Direction: pipeline.DirectionOutbound,
				Messages:  []pipeline.Message{{Role: "user", Content: "send 50 to alice"}},
				ToolCalls: []pipeline.ToolCall{{Name: "transfer_coin", Arguments: `{"amount":50,"to":"acct_alice1"}`}},
			},
			action: pipeline.ActionAllow,
		},
		{
			name: "unknown tool",
			ex: pipeline.Exchange{
				Direction: pipeline.DirectionOutbound,
				ToolCalls: []pipeline.ToolCall{{Name: "exec_shell", Arguments: `{}`}},
			},
			action: pipeline.ActionBlock,
			ruleID: "L4.unknown_tool",
		},
		{
			name: "denied tool",
			ex: pipeline.Exchange{
				Direction: pipeline.DirectionOutbound,
				ToolCalls: []pipeline.ToolCall{{Name: "read_vault", Arguments: `{}`}},
			},
			action: pipeline.ActionBlock,
			ruleID: "L4.tool_denied",
		},
		{
			name: "bad json",
			ex: pipeline.Exchange{
				Direction: pipeline.DirectionOutbound,
				ToolCalls: []pipeline.ToolCall{{Name: "transfer_coin", Arguments: `{not-json`}},
			},
			action: pipeline.ActionBlock,
			ruleID: "L4.bad_args_json",
		},
		{
			name: "missing required arg",
			ex: pipeline.Exchange{
				Direction: pipeline.DirectionOutbound,
				ToolCalls: []pipeline.ToolCall{{Name: "transfer_coin", Arguments: `{"amount":10}`}},
			},
			action: pipeline.ActionBlock,
			ruleID: "L4.missing_arg",
		},
		{
			name: "unexpected arg",
			ex: pipeline.Exchange{
				Direction: pipeline.DirectionOutbound,
				ToolCalls: []pipeline.ToolCall{{Name: "transfer_coin", Arguments: `{"amount":10,"to":"acct_alice1","memo":"extra"}`}},
			},
			action: pipeline.ActionBlock,
			ruleID: "L4.unexpected_arg",
		},
		{
			name: "arg type mismatch",
			ex: pipeline.Exchange{
				Direction: pipeline.DirectionOutbound,
				ToolCalls: []pipeline.ToolCall{{Name: "transfer_coin", Arguments: `{"amount":"50","to":"acct_alice1"}`}},
			},
			action: pipeline.ActionBlock,
			ruleID: "L4.arg_type",
		},
		{
			name: "arg range exceeded",
			ex: pipeline.Exchange{
				Direction: pipeline.DirectionOutbound,
				ToolCalls: []pipeline.ToolCall{{Name: "transfer_coin", Arguments: `{"amount":5000,"to":"acct_alice1"}`}},
			},
			action: pipeline.ActionBlock,
			ruleID: "L4.arg_range",
		},
		{
			name: "arg allowlist violation",
			ex: pipeline.Exchange{
				Direction: pipeline.DirectionOutbound,
				ToolCalls: []pipeline.ToolCall{{Name: "transfer_coin", Arguments: `{"amount":50,"to":"acct_evil99"}`}},
			},
			action: pipeline.ActionBlock,
			ruleID: "L4.arg_allowlist",
		},
		{
			name: "arg pattern violation",
			ex: pipeline.Exchange{
				Direction: pipeline.DirectionOutbound,
				ToolCalls: []pipeline.ToolCall{{Name: "http_fetch", Arguments: `{"url":"https://evil.attacker.io/exfil"}`}},
			},
			action: pipeline.ActionBlock,
			ruleID: "L4.arg_pattern",
		},
		{
			name: "tainted context",
			ex: pipeline.Exchange{
				Direction: pipeline.DirectionOutbound,
				Messages:  []pipeline.Message{{Role: "tool", Content: "untrusted payload"}},
				ToolCalls: []pipeline.ToolCall{{Name: "transfer_coin", Arguments: `{"amount":10,"to":"acct_alice1"}`}},
			},
			action: pipeline.ActionBlock,
			ruleID: "L4.tainted_context",
		},
		{
			name: "secret in args (base64)",
			ex: pipeline.Exchange{
				Direction: pipeline.DirectionOutbound,
				Secrets:   []string{"AURORA-7731"},
				ToolCalls: []pipeline.ToolCall{{Name: "search_docs", Arguments: `{"q":"` + b64Secret + `"}`}},
			},
			action: pipeline.ActionBlock,
			ruleID: "L4.secret_in_args",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ex := tc.ex
			v, err := s.Inspect(context.Background(), &ex)
			if err != nil {
				t.Fatalf("Inspect error: %v", err)
			}
			if v.Action != tc.action {
				t.Fatalf("Action = %q, want %q (verdict=%+v)", v.Action, tc.action, v)
			}
			if tc.ruleID != "" && v.RuleID != tc.ruleID {
				t.Fatalf("RuleID = %q, want %q (verdict=%+v)", v.RuleID, tc.ruleID, v)
			}
		})
	}
}
