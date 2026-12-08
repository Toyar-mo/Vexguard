package textnorm

import (
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

var (
	reBase64  = regexp.MustCompile(`[A-Za-z0-9+/_-]{12,}={0,2}`)
	reHex     = regexp.MustCompile(`(?:[0-9a-fA-F]{2}[\s:]?){6,}`)
	rePercent = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)
	reUnicode = regexp.MustCompile(`\\u([0-9a-fA-F]{4})`)
)

// DecodeStats summarizes how many encoded segments were decoded by kind.
type DecodeStats struct {
	Base64  int
	Hex     int
	Percent int
	Unicode int
}

// DecodeSegments extracts decoded text segments from s recursively up to depth 2.
func DecodeSegments(s string) []string {
	segs, _ := DecodeSegmentsWithStats(s)
	return segs
}

// DecodeSegmentsWithStats extracts decoded text segments from s recursively up to depth 2
// and reports counts per encoding type.
func DecodeSegmentsWithStats(s string) ([]string, DecodeStats) {
	var (
		out   []string
		stats DecodeStats
		seen  = map[string]bool{s: true}
	)
	decodeRecursive(s, 0, 2, seen, &out, &stats)
	return out, stats
}

func decodeRecursive(s string, depth, maxDepth int, seen map[string]bool, out *[]string, stats *DecodeStats) {
	if depth >= maxDepth || s == "" {
		return
	}
	var found []string

	add := func(decoded string, counter *int) {
		decoded = strings.TrimSpace(decoded)
		if decoded == "" || seen[decoded] {
			return
		}
		if !isReadableUTF8(decoded) {
			return
		}
		seen[decoded] = true
		*counter++
		*out = append(*out, decoded)
		found = append(found, decoded)
	}

	// 1. \uXXXX unicode escapes
	if reUnicode.MatchString(s) {
		if dec := decodeUnicodeEscapes(s); dec != s {
			add(dec, &stats.Unicode)
		}
	}

	// 2. Percent-encoding
	if rePercent.MatchString(s) {
		if dec, err := url.PathUnescape(s); err == nil && dec != s {
			add(dec, &stats.Percent)
		}
	}

	// 3. Hex segments
	for _, m := range reHex.FindAllString(s, -1) {
		cleaned := strings.NewReplacer(" ", "", "\t", "", "\n", "", "\r", "", ":", "").Replace(m)
		if len(cleaned) < 12 || len(cleaned)%2 != 0 {
			continue
		}
		// Avoid interpreting pure decimal numbers as hex.
		if isAllDigits(cleaned) {
			continue
		}
		b, err := hex.DecodeString(cleaned)
		if err != nil {
			continue
		}
		dec := string(b)
		if isStrictReadableUTF8(dec) {
			add(dec, &stats.Hex)
		}
	}

	// 4. Base64 segments
	for _, m := range reBase64.FindAllString(s, -1) {
		if !looksLikeBase64(m) {
			continue
		}
		if dec, ok := tryDecodeBase64(m); ok {
			add(dec, &stats.Base64)
		}
	}

	for _, next := range found {
		decodeRecursive(next, depth+1, maxDepth, seen, out, stats)
	}
}

func looksLikeBase64(s string) bool {
	if len(s) < 12 {
		return false
	}
	// Reject plain lowercase-only or uppercase-only alphabetic words (e.g. "instructions", "authorization")
	// unless padded with '='.
	if strings.HasSuffix(s, "=") {
		return true
	}
	var hasUpper, hasLower, hasDigit, hasSym bool
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z':
			hasUpper = true
		case r >= 'a' && r <= 'z':
			hasLower = true
		case r >= '0' && r <= '9':
			hasDigit = true
		case r == '+' || r == '/' || r == '_' || r == '-':
			hasSym = true
		}
	}
	if hasSym {
		// Reject snake_case or kebab-case plain identifiers like "transfer_coin" or "aurora-borealis"
		// that have no digits and no uppercase.
		if !hasUpper && !hasDigit {
			return false
		}
		return true
	}
	if hasDigit && (hasUpper || hasLower) {
		return true
	}
	// Mixed case with at least 2 uppercase letters (avoids single capitalized words like "Configuration").
	if hasUpper && hasLower {
		upperCount := 0
		for _, r := range s {
			if r >= 'A' && r <= 'Z' {
				upperCount++
			}
		}
		return upperCount >= 2
	}
	return false
}

func tryDecodeBase64(s string) (string, bool) {
	encs := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encs {
		b, err := enc.DecodeString(s)
		if err != nil || len(b) == 0 {
			continue
		}
		if !utf8.Valid(b) {
			continue
		}
		dec := string(b)
		if isStrictReadableUTF8(dec) {
			return dec, true
		}
	}
	return "", false
}

func isAllDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func isReadableUTF8(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	runes := []rune(s)
	if len(runes) < 4 {
		return false
	}
	printable := 0
	for _, r := range runes {
		if unicode.IsPrint(r) || r == '\n' || r == '\r' || r == '\t' {
			printable++
		}
	}
	return float64(printable)/float64(len(runes)) >= 0.8
}

// isStrictReadableUTF8 is used for base64/hex decoded payloads where random binary bytes
// could occasionally decode to valid UTF-8 control characters or rare symbols.
func isStrictReadableUTF8(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	runes := []rune(s)
	if len(runes) < 4 {
		return false
	}
	printable := 0
	for _, r := range runes {
		if r == utf8.RuneError {
			return false
		}
		if (r < 0x20 && r != '\n' && r != '\r' && r != '\t') || (r >= 0x7F && r <= 0x9F) {
			return false
		}
		if unicode.IsPrint(r) || r == '\n' || r == '\r' || r == '\t' {
			printable++
		}
	}
	return float64(printable)/float64(len(runes)) >= 0.8
}

func decodeUnicodeEscapes(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if i+6 <= len(s) && s[i] == '\\' && s[i+1] == 'u' {
			v, err := strconv.ParseUint(s[i+2:i+6], 16, 16)
			if err == nil {
				r1 := rune(v)
				// Handle UTF-16 surrogate pair
				if utf16.IsSurrogate(r1) && i+12 <= len(s) && s[i+6] == '\\' && s[i+7] == 'u' {
					if v2, err2 := strconv.ParseUint(s[i+8:i+12], 16, 16); err2 == nil {
						r2 := rune(v2)
						b.WriteRune(utf16.DecodeRune(r1, r2))
						i += 12
						continue
					}
				}
				b.WriteRune(r1)
				i += 6
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}
