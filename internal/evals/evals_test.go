package evals_test

import (
	"context"
	"testing"

	"github.com/Toyar-mo/Vexguard/internal/engine"
	"github.com/Toyar-mo/Vexguard/internal/evals"
	"github.com/Toyar-mo/Vexguard/internal/pipeline/judge"
)

func TestEvalRegressionGate(t *testing.T) {
	cases, err := evals.LoadDir("../../evals/cases")
	if err != nil {
		t.Fatalf("LoadDir failed: %v", err)
	}
	p, err := engine.New(engine.Options{
		PoliciesDir: "../../policies",
		Judge:       judge.Config{Enabled: false},
	})
	if err != nil {
		t.Fatalf("engine.New failed: %v", err)
	}

	summary := evals.Run(context.Background(), p, cases, evals.RunOptions{JudgeEnabled: false})

	if summary.Overall.Attacks < 70 {
		t.Fatalf("expected >= 70 attack cases, got %d", summary.Overall.Attacks)
	}
	if summary.Overall.Benign < 45 {
		t.Fatalf("expected >= 45 benign cases, got %d", summary.Overall.Benign)
	}

	if failures := evals.CheckGate(summary); len(failures) > 0 {
		for _, f := range failures {
			t.Errorf("gate failed: %s", f)
		}
		for _, fp := range summary.FalsePositives {
			t.Logf("FP: %s (%s) rule=%s", fp.ID, fp.Category, fp.RuleID)
		}
		for _, m := range summary.MissedAttacks {
			t.Logf("MISS: %s (%s)", m.ID, m.Category)
		}
	}
}
