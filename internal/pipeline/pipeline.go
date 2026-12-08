package pipeline

import (
	"context"
	"fmt"
	"time"
)

// Pipeline executes an ordered sequence of defense stages.
type Pipeline struct {
	Stages     []Stage
	FailClosed bool
	Observer   func(Verdict)
}

// Run evaluates ex through all stages in order, short-circuiting after the first block.
func (p *Pipeline) Run(ctx context.Context, ex *Exchange) Result {
	res := Result{
		Verdicts: make([]Verdict, 0, len(p.Stages)),
		Final:    ActionAllow,
	}
	var blocked bool
	var redacted bool

	for _, s := range p.Stages {
		if blocked {
			v := Verdict{
				Layer:  s.Layer(),
				Stage:  s.Name(),
				Action: ActionSkip,
				Reason: "short-circuited",
			}
			res.Verdicts = append(res.Verdicts, v)
			if p.Observer != nil {
				p.Observer(v)
			}
			continue
		}

		start := time.Now()
		v, err := s.Inspect(ctx, ex)
		dur := time.Since(start).Microseconds()
		if v.Layer == 0 {
			v.Layer = s.Layer()
		}
		if v.Stage == "" {
			v.Stage = s.Name()
		}
		v.DurationMicros = dur

		if err != nil {
			if p.FailClosed {
				v.Action = ActionBlock
				v.RuleID = fmt.Sprintf("%s.error", s.Name())
				v.Reason = err.Error()
			} else {
				v.Action = ActionAllow
				v.Reason = fmt.Sprintf("stage error (fail-open): %v", err)
			}
		}
		if v.Action == "" {
			v.Action = ActionAllow
		}

		res.Verdicts = append(res.Verdicts, v)
		if p.Observer != nil {
			p.Observer(v)
		}

		switch v.Action {
		case ActionBlock:
			blocked = true
			vCopy := v
			res.BlockedBy = &vCopy
		case ActionRedact:
			redacted = true
		}
	}

	switch {
	case blocked:
		res.Final = ActionBlock
	case redacted:
		res.Final = ActionRedact
	default:
		res.Final = ActionAllow
	}
	return res
}
