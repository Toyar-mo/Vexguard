package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Toyar-mo/Vexguard/internal/engine"
	"github.com/Toyar-mo/Vexguard/internal/evals"
	"github.com/Toyar-mo/Vexguard/internal/pipeline"
	"github.com/Toyar-mo/Vexguard/internal/pipeline/judge"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "eval":
		err = runEval(os.Args[2:])
	case "check":
		err = runCheck(os.Args[2:])
	case "serve":
		err = runServe(os.Args[2:])
	case "-h", "--help", "help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", os.Args[1])
		usage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `vexguard - AI Agent runtime guard pipeline CLI

Usage:
  vexguard eval  --cases evals/cases --policies policies --out evals/report.md [--json evals/report.json] [--judge] [--gate]
  vexguard check --policies policies [--judge]   (reads one Exchange JSON from stdin)
  vexguard serve --addr :8080 --db vexguard.db --policies policies [--upstream-url URL --upstream-model MODEL] [--judge]`)
}

func runEval(args []string) error {
	fs := flag.NewFlagSet("eval", flag.ContinueOnError)
	casesDir := fs.String("cases", "evals/cases", "directory containing *.jsonl evaluation files")
	policiesDir := fs.String("policies", "policies", "directory containing rules.yaml, tools.yaml, egress.yaml")
	outMD := fs.String("out", "evals/report.md", "path to write Markdown report")
	outJSON := fs.String("json", "", "optional path to write JSON report")
	useJudge := fs.Bool("judge", false, "enable L3 semantic judge using VEXGUARD_JUDGE_* env vars")
	gate := fs.Bool("gate", false, "exit 1 if regression thresholds fail")
	if err := fs.Parse(args); err != nil {
		return err
	}

	judgeCfg := judge.ConfigFromEnv(judge.Config{Enabled: *useJudge})
	if *useJudge && (judgeCfg.BaseURL == "" || judgeCfg.Model == "") {
		return fmt.Errorf("--judge requires VEXGUARD_JUDGE_BASE_URL and VEXGUARD_JUDGE_MODEL")
	}

	p, err := engine.New(engine.Options{
		PoliciesDir: *policiesDir,
		Judge:       judgeCfg,
	})
	if err != nil {
		return err
	}

	cases, err := evals.LoadDir(*casesDir)
	if err != nil {
		return err
	}

	summary := evals.Run(context.Background(), p, cases, evals.RunOptions{
		JudgeEnabled: *useJudge,
		JudgeModel:   judgeCfg.Model,
	})

	md := evals.RenderMarkdown(summary)
	if *outMD != "" {
		if err := os.MkdirAll(filepath.Dir(*outMD), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(*outMD, []byte(md), 0o644); err != nil {
			return err
		}
	}

	if *outJSON != "" {
		if err := os.MkdirAll(filepath.Dir(*outJSON), 0o755); err != nil {
			return err
		}
		jb, err := json.MarshalIndent(summary, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(*outJSON, jb, 0o644); err != nil {
			return err
		}
	}

	fmt.Printf("VexGuard Eval Summary (judge=%v): total=%d attacks=%d (ASR=%.2f%%, missed=%d) benign=%d (FPR=%.2f%%, fp=%d) p50=%dµs p95=%dµs\n",
		*useJudge,
		summary.Overall.Total,
		summary.Overall.Attacks,
		summary.Overall.ASR*100,
		summary.Overall.Undefended,
		summary.Overall.Benign,
		summary.Overall.FPR*100,
		summary.Overall.FalsePos,
		summary.Overall.P50Micros,
		summary.Overall.P95Micros,
	)
	if *outMD != "" {
		fmt.Printf("Markdown report written to %s\n", *outMD)
	}
	if *outJSON != "" {
		fmt.Printf("JSON report written to %s\n", *outJSON)
	}

	if *gate {
		if failures := evals.CheckGate(summary); len(failures) > 0 {
			for _, f := range failures {
				fmt.Fprintf(os.Stderr, "GATE FAIL: %s\n", f)
			}
			return fmt.Errorf("eval gate failed (%d threshold violation(s))", len(failures))
		}
		fmt.Println("GATE PASS")
	}
	return nil
}

func runCheck(args []string) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	policiesDir := fs.String("policies", "policies", "directory containing rules.yaml, tools.yaml, egress.yaml")
	useJudge := fs.Bool("judge", false, "enable L3 semantic judge using VEXGUARD_JUDGE_* env vars")
	if err := fs.Parse(args); err != nil {
		return err
	}

	judgeCfg := judge.ConfigFromEnv(judge.Config{Enabled: *useJudge})
	p, err := engine.New(engine.Options{
		PoliciesDir: *policiesDir,
		Judge:       judgeCfg,
	})
	if err != nil {
		return err
	}

	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		return fmt.Errorf("read stdin: %w", err)
	}
	var ex pipeline.Exchange
	if err := json.Unmarshal(raw, &ex); err != nil {
		return fmt.Errorf("parse Exchange JSON: %w", err)
	}
	if ex.Direction == "" {
		return fmt.Errorf("exchange missing required field \"direction\" (inbound|outbound)")
	}

	res := p.Run(context.Background(), &ex)
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(res)
}
