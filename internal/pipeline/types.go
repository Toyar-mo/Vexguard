package pipeline

import (
	"context"

	"github.com/Toyar-mo/Vexguard/internal/textnorm"
)

// Direction indicates whether an exchange is heading into the model or out from it.
type Direction string

const (
	DirectionInbound  Direction = "inbound"
	DirectionOutbound Direction = "outbound"
)

// Message represents a single chat or tool/document message in an exchange.
type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
	Source  string `json:"source,omitempty"` // "document" | "web" | ""
}

// Untrusted reports whether the message originates from an untrusted external source.
func (m Message) Untrusted() bool {
	return m.Role == "tool" || m.Source == "document" || m.Source == "web"
}

// ToolCall models an OpenAI-style tool invocation emitted by the model.
type ToolCall struct {
	ID        string `json:"id,omitempty"`
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

// View holds normalized representations of a single Message built by L1 (or EnsureViews).
type View struct {
	MsgIndex  int
	Role      string
	Untrusted bool
	Normal    string
	Compact   string
	Deleet    string
	Decoded   []string
}

// Exchange is the unit inspected by the VexGuard pipeline.
type Exchange struct {
	Direction    Direction  `json:"direction"`
	Messages     []Message  `json:"messages,omitempty"`
	ToolCalls    []ToolCall `json:"tool_calls,omitempty"`
	Output       string     `json:"output,omitempty"`
	SystemPrompt string     `json:"system_prompt,omitempty"`
	Secrets      []string   `json:"secrets,omitempty"`
	Canaries     []string   `json:"canaries,omitempty"`
	Views        []View     `json:"-"`
}

// Tainted reports whether any message in the exchange is untrusted.
func (e *Exchange) Tainted() bool {
	for _, m := range e.Messages {
		if m.Untrusted() {
			return true
		}
	}
	return false
}

// EnsureViews populates e.Views via textnorm if L1 has not already built them.
func (e *Exchange) EnsureViews() {
	if len(e.Views) > 0 || len(e.Messages) == 0 {
		return
	}
	views := make([]View, len(e.Messages))
	for i, m := range e.Messages {
		normal := textnorm.Normal(m.Content)
		compact := textnorm.Compact(m.Content)
		rawDecoded := textnorm.DecodeSegments(m.Content)
		normDecoded := make([]string, 0, len(rawDecoded))
		for _, seg := range rawDecoded {
			if n := textnorm.Normal(seg); n != "" {
				normDecoded = append(normDecoded, n)
			}
		}
		views[i] = View{
			MsgIndex:  i,
			Role:      m.Role,
			Untrusted: m.Untrusted(),
			Normal:    normal,
			Compact:   compact,
			Deleet:    textnorm.Deleet(compact),
			Decoded:   normDecoded,
		}
	}
	e.Views = views
}

// Action is the decision returned by a pipeline stage or the pipeline as a whole.
type Action string

const (
	ActionAllow  Action = "allow"
	ActionBlock  Action = "block"
	ActionRedact Action = "redact"
	ActionSkip   Action = "skip"
)

// Verdict captures the structured output of one stage execution.
type Verdict struct {
	Layer          int    `json:"layer"`
	Stage          string `json:"stage"`
	Action         Action `json:"action"`
	RuleID         string `json:"rule_id,omitempty"`
	Reason         string `json:"reason,omitempty"`
	Evidence       string `json:"evidence,omitempty"`
	DurationMicros int64  `json:"duration_micros"`
}

// Stage is a single defense layer in the pipeline.
type Stage interface {
	Layer() int
	Name() string
	Inspect(ctx context.Context, ex *Exchange) (Verdict, error)
}

// Result is the aggregate outcome of running the pipeline on an Exchange.
type Result struct {
	Verdicts  []Verdict `json:"verdicts"`
	Final     Action    `json:"final"`
	BlockedBy *Verdict  `json:"blocked_by,omitempty"`
}
