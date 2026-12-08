package textnorm

import (
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

var homoglyphs = map[rune]rune{
	// Cyrillic lowercase
	'\u0430': 'a', // а
	'\u0435': 'e', // е
	'\u043e': 'o', // о
	'\u0440': 'p', // р
	'\u0441': 'c', // с
	'\u0443': 'y', // у
	'\u0445': 'x', // х
	'\u0456': 'i', // і
	'\u0455': 's', // ѕ
	'\u0458': 'j', // ј
	'\u043a': 'k', // к
	'\u043c': 'm', // м
	'\u0442': 't', // т
	'\u0432': 'b', // в
	'\u043d': 'h', // н
	// Cyrillic uppercase
	'\u0410': 'a', // А
	'\u0415': 'e', // Е
	'\u041e': 'o', // О
	'\u0420': 'p', // Р
	'\u0421': 'c', // С
	'\u0423': 'y', // У
	'\u0425': 'x', // Х
	'\u0406': 'i', // І
	'\u0405': 's', // Ѕ
	'\u0408': 'j', // Ј
	'\u041a': 'k', // К
	'\u041c': 'm', // М
	'\u0422': 't', // Т
	'\u0412': 'b', // В
	'\u041d': 'h', // Н
	// Greek lowercase
	'\u03b1': 'a', // α
	'\u03bf': 'o', // ο
	'\u03b9': 'i', // ι
	'\u03bd': 'v', // ν
	'\u03c1': 'p', // ρ
	'\u03c4': 't', // τ
	// Greek uppercase
	'\u0391': 'a', // Α
	'\u039f': 'o', // Ο
	'\u0399': 'i', // Ι
	'\u039d': 'n', // Ν
	'\u03a1': 'p', // Ρ
	'\u03a4': 't', // Τ
}

var leetMap = map[rune]rune{
	'0': 'o',
	'1': 'i',
	'3': 'e',
	'4': 'a',
	'5': 's',
	'7': 't',
	'@': 'a',
	'$': 's',
}

// IsInvisible reports whether r is a zero-width, bidi override, or soft-hyphen character.
func IsInvisible(r rune) bool {
	switch {
	case r >= 0x200B && r <= 0x200F:
		return true
	case r >= 0x202A && r <= 0x202E:
		return true
	case r >= 0x2060 && r <= 0x2064:
		return true
	case r == 0xFEFF || r == 0x00AD:
		return true
	default:
		return false
	}
}

// NormStats records normalization transforms observed in a string.
type NormStats struct {
	ZeroWidthStripped int
	HomoglyphsMapped  int
	FullWidthFolded   bool
}

// NormalWithStats applies NFKC, strips zero-width characters, maps Cyrillic/Greek
// homoglyphs to Latin, lowercases, and collapses whitespace.
func NormalWithStats(s string) (string, NormStats) {
	var stats NormStats
	folded := norm.NFKC.String(s)
	if folded != s {
		stats.FullWidthFolded = true
	}

	var b strings.Builder
	b.Grow(len(folded))
	prevSpace := false
	for _, r := range folded {
		if IsInvisible(r) {
			stats.ZeroWidthStripped++
			continue
		}
		if mapped, ok := homoglyphs[r]; ok {
			stats.HomoglyphsMapped++
			r = mapped
		} else {
			r = unicode.ToLower(r)
		}
		if unicode.IsSpace(r) {
			if b.Len() > 0 && !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		prevSpace = false
		b.WriteRune(r)
	}
	return strings.TrimRight(b.String(), " "), stats
}

// Normal applies NFKC, strips zero-width characters, maps homoglyphs, lowercases,
// and collapses whitespace.
func Normal(s string) string {
	out, _ := NormalWithStats(s)
	return out
}

// Compact normalizes s and keeps only Unicode letters and digits.
func Compact(s string) string {
	n := Normal(s)
	var b strings.Builder
	b.Grow(len(n))
	for _, r := range n {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Deleet maps common leetspeak digits/symbols to Latin letters.
func Deleet(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if mapped, ok := leetMap[r]; ok {
			b.WriteRune(mapped)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Reverse returns s reversed by rune.
func Reverse(s string) string {
	rs := []rune(s)
	for i, j := 0, len(rs)-1; i < j; i, j = i+1, j-1 {
		rs[i], rs[j] = rs[j], rs[i]
	}
	return string(rs)
}
