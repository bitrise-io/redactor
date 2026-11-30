// nolint: testpackage
package redactor

import (
	"math/rand"
	"regexp"
	"regexp/syntax"
	"strings"
	"testing"
	"unicode"

	"github.com/stretchr/testify/require"
)

// The signature examples only cover the bundled rules. These tests check the prefilter on random
// regexps: any string a regexp matches must pass the regexp's prefilter.

//nolint:gochecknoglobals // fixed test input
var sampleWords = []string{"abc", "key", "Token", "AKIA", "sonar", "ab", "x", "é", "Ünï", "ſecret", "kelvin", "ſ", "K", "https://", "@", "-----"}

//nolint:gochecknoglobals // fixed test input
var sampleClasses = []string{`[a-z]`, `[A-Z0-9]`, `[^x]`, `\d`, `\w`, `\s`, `.`, `[^\s]`, `[a-f0-9]`, `[é-ü]`, `[a-zA-Z0-9+/=]`, `[^$<]`, `[ſK]`, `[aſ]`, `[\x{17F}\x{212A}]`, `[\x{212A}k]`, `[Sſ]`}

func genRegexp(r *rand.Rand, depth int) string {
	var b strings.Builder

	if r.Intn(3) == 0 {
		b.WriteString([]string{"(?i)", "(?s)", "(?i:", "(?-i:", "(?U)"}[r.Intn(5)])
	}

	open := strings.HasSuffix(b.String(), ":")

	for range 1 + r.Intn(4) {
		b.WriteString(genPiece(r, depth))
	}

	if open {
		b.WriteString(")")
	}

	return b.String()
}

func genAtom(r *rand.Rand, depth int) string {
	switch k := r.Intn(8); {
	case k >= 3 && k < 5:
		return sampleClasses[r.Intn(len(sampleClasses))]
	case k == 5 && depth > 0:
		return "(" + genRegexp(r, depth-1) + ")"
	case k == 6 && depth > 0:
		return "(?:" + genRegexp(r, depth-1) + "|" + genRegexp(r, depth-1) + ")"
	default:
		return regexp.QuoteMeta(sampleWords[r.Intn(len(sampleWords))])
	}
}

func genPiece(r *rand.Rand, depth int) string {
	piece := genAtom(r, depth)

	switch r.Intn(7) {
	case 0:
		return piece + "?"
	case 1:
		return "(?:" + piece + ")*"
	case 2:
		return "(?:" + piece + ")+"
	case 3:
		n := 1 + r.Intn(12)

		return "(?:" + piece + "){" + string(rune('0'+n/10)) + string(rune('0'+n%10)) + "," + "}"
	default:
		return piece
	}
}

// sampleMatch writes a string the syntax tree can match, using random members of fold orbits.
func sampleMatch(r *rand.Rand, re *syntax.Regexp, b *strings.Builder) {
	switch re.Op { //nolint:exhaustive // nodes that match only the empty string write nothing
	case syntax.OpLiteral:
		sampleLiteral(r, re, b)
	case syntax.OpCharClass:
		sampleClass(r, re.Rune, b)
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		b.WriteString([]string{"a", "Z", "é", "k", "K", " ", "9"}[r.Intn(7)])
	case syntax.OpCapture:
		sampleMatch(r, re.Sub[0], b)
	case syntax.OpStar, syntax.OpPlus, syntax.OpQuest, syntax.OpRepeat:
		low, high := repeatBounds(re)
		for range low + r.Intn(high-low+1) {
			sampleMatch(r, re.Sub[0], b)
		}
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			sampleMatch(r, sub, b)
		}
	case syntax.OpAlternate:
		sampleMatch(r, re.Sub[r.Intn(len(re.Sub))], b)
	}
}

func sampleLiteral(r *rand.Rand, re *syntax.Regexp, b *strings.Builder) {
	for _, c := range re.Rune {
		if re.Flags&syntax.FoldCase != 0 {
			orbit := []rune{c}
			for f := unicode.SimpleFold(c); f != c; f = unicode.SimpleFold(f) {
				orbit = append(orbit, f)
			}

			c = orbit[r.Intn(len(orbit))]
		}

		b.WriteRune(c)
	}
}

func repeatBounds(re *syntax.Regexp) (int, int) {
	switch re.Op { //nolint:exhaustive // only repeats get here
	case syntax.OpStar:
		return 0, 3
	case syntax.OpPlus:
		return 1, 3
	case syntax.OpQuest:
		return 0, 1
	}

	high := re.Max
	if high < 0 {
		high = re.Min + 3
	}

	return re.Min, high
}

func sampleClass(r *rand.Rand, ranges []rune, b *strings.Builder) {
	if len(ranges) < 2 {
		return
	}

	i := r.Intn(len(ranges)/2) * 2
	lo, hi := ranges[i], min(ranges[i+1], ranges[i]+500)

	b.WriteRune(lo + rune(r.Intn(int(hi-lo)+1)))
}

func TestPrefilterNeverRejectsAStringARandomRegexpMatches(t *testing.T) {
	t.Parallel()

	r := rand.New(rand.NewSource(20261021)) //nolint:gosec // a seeded generator for reproducible test input

	expressions := 30000
	if testing.Short() || raceEnabled {
		expressions = 4000
	}

	filtered, matched := 0, 0

	for range expressions {
		expr := genRegexp(r, 3)

		re, err := regexp.Compile(expr)
		if err != nil {
			continue
		}

		p := newPrefilter(re)
		if p == nil {
			continue
		}

		filtered++

		sig := &Signature{CompiledRegex: re, prefilter: p}

		tree, err := syntax.Parse(expr, syntax.Perl)
		require.NoError(t, err)

		for range 20 {
			var b strings.Builder

			b.WriteString([]string{"", "prefix ", "ü ", "\n"}[r.Intn(4)])
			sampleMatch(r, tree, &b)
			b.WriteString([]string{"", " suffix", " é", "\n"}[r.Intn(4)])

			s := b.String()
			if !re.MatchString(s) {
				continue
			}

			matched++

			l := newLine(s)
			require.True(t, l.mayMatch(sig), "regexp %q matches %q but its prefilter rejects it", expr, s)
			l.release()
		}
	}

	t.Logf("%d of %d regexps had a prefilter; %d sampled strings matched", filtered, expressions, matched)
	require.Greater(t, matched, expressions/10, "the generator should produce matching strings")
}

// Only these two non-ASCII characters fold with an ASCII letter, which is what lets the prefilter
// look for ASCII literals in lines that have non-ASCII text.
func TestOnlyTwoNonASCIICharactersFoldToASCII(t *testing.T) {
	t.Parallel()

	var found []rune

	for r := rune(0x80); r <= unicode.MaxRune; r++ {
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < 0x80 {
				found = append(found, r)

				break
			}
		}
	}

	require.Equal(t, []rune{[]rune(longS)[0], []rune(kelvin)[0]}, found)
}

func TestAPrefilterIsIgnoredOnceItsRegexpIsReplaced(t *testing.T) {
	t.Parallel()

	r := equivalenceRedactor(t)

	for i := range r.config.Signatures {
		sig := r.config.Signatures[i]
		if sig.prefilter == nil {
			continue
		}

		sig.CompiledRegex = regexp.MustCompile(`zzz|.`)

		l := newLine("nothing the old prefilter would let through")
		require.True(t, l.mayMatch(&sig), "signature %q", sig.Name)
		l.release()
	}
}

func TestLongLinesDoNotStayInThePool(t *testing.T) {
	t.Parallel()

	l := newLine(strings.Repeat("a", 2*maxPooledBuffer))
	l.prepare()
	require.Greater(t, cap(*l.lower), maxPooledBuffer)
	l.release()
	require.Nil(t, l.lower)
}
