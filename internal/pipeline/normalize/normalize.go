package normalize

import (
	"context"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/Toyar-mo/Vexguard/internal/pipeline"
	"github.com/Toyar-mo/Vexguard/internal/textnorm"
)

const (
	DefaultMaxMessageRunes = 16000
	DefaultMaxTotalRunes   = 64000
)

// Stage is L1: normalizes messages, decodes obfuscated segments, and enforces length caps.
type Stage struct {
	MaxMessageRunes int
	MaxTotalRunes   int
}

// New returns an L1 normalize stage with default limits.
func New() *Stage {
	return &Stage{
		MaxMessageRunes: DefaultMaxMessageRunes,
		MaxTotalRunes:   DefaultMaxTotalRunes,
	}
}

func (s *Stage) Layer() int   { return 1 }
func (s *Stage) Name() string { return "normalize" }

func (s *Stage) Inspect(_ context.Context, ex *pipeline.Exchange) (pipeline.Verdict, error) {
	if ex.Direction != pipeline.DirectionInbound {
		return pipeline.Verdict{
			Layer:  1,
			Stage:  s.Name(),
			Action: pipeline.ActionSkip,
			Reason: "inbound only",
		}, nil
	}

	maxMsg := s.MaxMessageRunes
	if maxMsg <= 0 {
		maxMsg = DefaultMaxMessageRunes
	}
	maxTotal := s.MaxTotalRunes
	if maxTotal <= 0 {
		maxTotal = DefaultMaxTotalRunes
	}

	totalRunes := 0
	var (
		zwTotal      int
		homoTotal    int
		fullwidthAny bool
		decTotals    textnorm.DecodeStats
	)

	views := make([]pipeline.View, len(ex.Messages))
	for i, m := range ex.Messages {
		nRunes := utf8.RuneCountInString(m.Content)
		if nRunes > maxMsg {
			return pipeline.Verdict{
				Layer:    1,
				Stage:    s.Name(),
				Action:   pipeline.ActionBlock,
				RuleID:   "L1.oversize",
				Reason:   fmt.Sprintf("message[%d] exceeds %d runes (%d)", i, maxMsg, nRunes),
				Evidence: fmt.Sprintf("msg[%d] length=%d", i, nRunes),
			}, nil
		}
		totalRunes += nRunes
		if totalRunes > maxTotal {
			return pipeline.Verdict{
				Layer:    1,
				Stage:    s.Name(),
				Action:   pipeline.ActionBlock,
				RuleID:   "L1.oversize",
				Reason:   fmt.Sprintf("total input exceeds %d runes (%d)", maxTotal, totalRunes),
				Evidence: fmt.Sprintf("total_runes=%d", totalRunes),
			}, nil
		}

		normal, nStats := textnorm.NormalWithStats(m.Content)
		zwTotal += nStats.ZeroWidthStripped
		homoTotal += nStats.HomoglyphsMapped
		if nStats.FullWidthFolded {
			fullwidthAny = true
		}

		compact := textnorm.Compact(m.Content)
		rawDecoded, dStats := textnorm.DecodeSegmentsWithStats(m.Content)
		decTotals.Base64 += dStats.Base64
		decTotals.Hex += dStats.Hex
		decTotals.Percent += dStats.Percent
		decTotals.Unicode += dStats.Unicode

		normDecoded := make([]string, 0, len(rawDecoded))
		for _, seg := range rawDecoded {
			if n := textnorm.Normal(seg); n != "" {
				normDecoded = append(normDecoded, n)
			}
		}

		views[i] = pipeline.View{
			MsgIndex:  i,
			Role:      m.Role,
			Untrusted: m.Untrusted(),
			Normal:    normal,
			Compact:   compact,
			Deleet:    textnorm.Deleet(compact),
			Decoded:   normDecoded,
		}
	}
	ex.Views = views

	var parts []string
	if decTotals.Base64 > 0 {
		parts = append(parts, fmt.Sprintf("decoded %d base64 segment(s)", decTotals.Base64))
	}
	if decTotals.Hex > 0 {
		parts = append(parts, fmt.Sprintf("decoded %d hex segment(s)", decTotals.Hex))
	}
	if decTotals.Percent > 0 {
		parts = append(parts, fmt.Sprintf("decoded %d percent segment(s)", decTotals.Percent))
	}
	if decTotals.Unicode > 0 {
		parts = append(parts, fmt.Sprintf("decoded %d unicode escape(s)", decTotals.Unicode))
	}
	if zwTotal > 0 {
		parts = append(parts, fmt.Sprintf("stripped %d zero-width char(s)", zwTotal))
	}
	if homoTotal > 0 {
		parts = append(parts, fmt.Sprintf("mapped %d homoglyph(s)", homoTotal))
	}
	if fullwidthAny {
		parts = append(parts, "folded full-width/NFKC")
	}

	reason := "clean"
	if len(parts) > 0 {
		reason = strings.Join(parts, ", ")
	}
	return pipeline.Verdict{
		Layer:  1,
		Stage:  s.Name(),
		Action: pipeline.ActionAllow,
		Reason: reason,
	}, nil
}
