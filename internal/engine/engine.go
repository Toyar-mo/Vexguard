package engine

import (
	"fmt"
	"path/filepath"

	"github.com/Toyar-mo/Vexguard/internal/pipeline"
	"github.com/Toyar-mo/Vexguard/internal/pipeline/egress"
	"github.com/Toyar-mo/Vexguard/internal/pipeline/judge"
	"github.com/Toyar-mo/Vexguard/internal/pipeline/normalize"
	"github.com/Toyar-mo/Vexguard/internal/pipeline/rules"
	"github.com/Toyar-mo/Vexguard/internal/pipeline/toolpolicy"
)

// Options configures the full L1..L5 VexGuard pipeline.
type Options struct {
	PoliciesDir string
	Judge       judge.Config
	FailClosed  bool
	Observer    func(pipeline.Verdict)
}

// New constructs the L1..L5 defense pipeline from PoliciesDir.
// Missing or invalid policy files return an error.
func New(opts Options) (*pipeline.Pipeline, error) {
	if opts.PoliciesDir == "" {
		return nil, fmt.Errorf("policies directory is required")
	}

	l1 := normalize.New()

	l2, err := rules.LoadFile(filepath.Join(opts.PoliciesDir, "rules.yaml"))
	if err != nil {
		return nil, err
	}

	judgeCfg := opts.Judge
	if opts.FailClosed {
		judgeCfg.FailClosed = true
	}
	l3 := judge.New(judgeCfg)

	l4, err := toolpolicy.LoadFile(filepath.Join(opts.PoliciesDir, "tools.yaml"))
	if err != nil {
		return nil, err
	}

	l5, err := egress.LoadFile(filepath.Join(opts.PoliciesDir, "egress.yaml"))
	if err != nil {
		return nil, err
	}

	return &pipeline.Pipeline{
		Stages:     []pipeline.Stage{l1, l2, l3, l4, l5},
		FailClosed: opts.FailClosed,
		Observer:   opts.Observer,
	}, nil
}
