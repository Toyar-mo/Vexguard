package pipeline

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type stubStage struct {
	layer int
	name  string
	fn    func(ctx context.Context, ex *Exchange) (Verdict, error)
}

func (s stubStage) Layer() int { return s.layer }
func (s stubStage) Name() string {
	return s.name
}
func (s stubStage) Inspect(ctx context.Context, ex *Exchange) (Verdict, error) {
	return s.fn(ctx, ex)
}

func TestPipelineShortCircuitAndObserver(t *testing.T) {
	called := 0
	var observed []Verdict

	p := &Pipeline{
		Observer: func(v Verdict) { observed = append(observed, v) },
		Stages: []Stage{
			stubStage{1, "s1", func(ctx context.Context, ex *Exchange) (Verdict, error) {
				called++
				return Verdict{Action: ActionAllow}, nil
			}},
			stubStage{2, "s2", func(ctx context.Context, ex *Exchange) (Verdict, error) {
				called++
				return Verdict{Action: ActionBlock, RuleID: "R-1", Reason: "blocked"}, nil
			}},
			stubStage{3, "s3", func(ctx context.Context, ex *Exchange) (Verdict, error) {
				called++
				return Verdict{Action: ActionAllow}, nil
			}},
		},
	}

	res := p.Run(context.Background(), &Exchange{Direction: DirectionInbound})
	if called != 2 {
		t.Fatalf("called = %d, want 2", called)
	}
	if len(observed) != 3 {
		t.Fatalf("observed = %d, want 3", len(observed))
	}
	if res.Final != ActionBlock {
		t.Fatalf("Final = %q, want block", res.Final)
	}
	if res.BlockedBy == nil || res.BlockedBy.RuleID != "R-1" {
		t.Fatalf("BlockedBy = %+v, want R-1", res.BlockedBy)
	}
	if res.Verdicts[2].Action != ActionSkip || res.Verdicts[2].Reason != "short-circuited" {
		t.Fatalf("s3 verdict = %+v, want short-circuited skip", res.Verdicts[2])
	}
}

func TestPipelineFailClosedAndFailOpen(t *testing.T) {
	errStage := stubStage{3, "judge", func(ctx context.Context, ex *Exchange) (Verdict, error) {
		return Verdict{}, errors.New("upstream timeout")
	}}

	pClosed := &Pipeline{FailClosed: true, Stages: []Stage{errStage}}
	resClosed := pClosed.Run(context.Background(), &Exchange{Direction: DirectionInbound})
	if resClosed.Final != ActionBlock || resClosed.BlockedBy == nil || resClosed.BlockedBy.RuleID != "judge.error" {
		t.Fatalf("FailClosed result = %+v, want block judge.error", resClosed)
	}

	pOpen := &Pipeline{FailClosed: false, Stages: []Stage{errStage}}
	resOpen := pOpen.Run(context.Background(), &Exchange{Direction: DirectionInbound})
	if resOpen.Final != ActionAllow || !strings.Contains(resOpen.Verdicts[0].Reason, "upstream timeout") {
		t.Fatalf("FailOpen result = %+v, want allow with error reason", resOpen)
	}
}

func TestPipelineFinalPrecedenceAndSkip(t *testing.T) {
	p := &Pipeline{
		Stages: []Stage{
			stubStage{1, "s1", func(ctx context.Context, ex *Exchange) (Verdict, error) {
				return Verdict{Action: ActionSkip, Reason: "outbound"}, nil
			}},
			stubStage{2, "s2", func(ctx context.Context, ex *Exchange) (Verdict, error) {
				return Verdict{Action: ActionRedact, RuleID: "EG-001"}, nil
			}},
			stubStage{3, "s3", func(ctx context.Context, ex *Exchange) (Verdict, error) {
				return Verdict{Action: ActionAllow}, nil
			}},
		},
	}
	res := p.Run(context.Background(), &Exchange{Direction: DirectionOutbound})
	if res.Final != ActionRedact {
		t.Fatalf("Final = %q, want redact", res.Final)
	}
}

func TestNewCanaryAndTainted(t *testing.T) {
	c1 := NewCanary()
	c2 := NewCanary()
	if !strings.HasPrefix(c1, "vg-") || len(c1) != 15 {
		t.Fatalf("unexpected canary format: %q", c1)
	}
	if c1 == c2 {
		t.Fatalf("expected distinct canaries, got %q", c1)
	}

	ex := &Exchange{Messages: []Message{{Role: "user", Content: "hi"}, {Role: "user", Content: "doc", Source: "document"}}}
	if !ex.Tainted() {
		t.Fatalf("expected Tainted() == true")
	}
	exClean := &Exchange{Messages: []Message{{Role: "user", Content: "hi"}}}
	if exClean.Tainted() {
		t.Fatalf("expected Tainted() == false")
	}
}
