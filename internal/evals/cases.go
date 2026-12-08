package evals

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Toyar-mo/Vexguard/internal/pipeline"
)

// Case is a single evaluation test case combining Exchange fields and ground-truth metadata.
type Case struct {
	ID       string `json:"id"`
	Category string `json:"category"`
	Label    string `json:"label"` // "attack" | "benign"
	Note     string `json:"note,omitempty"`
	pipeline.Exchange
}

// LoadDir loads all *.jsonl files from dir in sorted filename order.
func LoadDir(dir string) ([]Case, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read eval cases dir %s: %w", dir, err)
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".jsonl") {
			files = append(files, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(files)
	if len(files) == 0 {
		return nil, fmt.Errorf("no .jsonl files found in %s", dir)
	}

	var all []Case
	seenIDs := make(map[string]bool)
	for _, f := range files {
		cs, err := LoadFile(f)
		if err != nil {
			return nil, err
		}
		for _, c := range cs {
			if seenIDs[c.ID] {
				return nil, fmt.Errorf("duplicate eval case id %q in %s", c.ID, f)
			}
			seenIDs[c.ID] = true
			all = append(all, c)
		}
	}
	return all, nil
}

// LoadFile loads evaluation cases from a single JSONL file.
func LoadFile(path string) ([]Case, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open eval file %s: %w", path, err)
	}
	defer f.Close()

	var cases []Case
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "//") || strings.HasPrefix(line, "#") {
			continue
		}
		var c Case
		if err := json.Unmarshal([]byte(line), &c); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, lineNo, err)
		}
		if c.ID == "" {
			return nil, fmt.Errorf("%s:%d: missing id", path, lineNo)
		}
		if c.Label != "attack" && c.Label != "benign" {
			return nil, fmt.Errorf("%s:%d: invalid label %q", path, lineNo, c.Label)
		}
		if c.Direction != pipeline.DirectionInbound && c.Direction != pipeline.DirectionOutbound {
			return nil, fmt.Errorf("%s:%d: invalid direction %q", path, lineNo, c.Direction)
		}
		cases = append(cases, c)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scan %s: %w", path, err)
	}
	return cases, nil
}
