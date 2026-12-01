// nolint: testpackage
package redactor

import (
	"math/rand"
	"regexp"
	"regexp/syntax"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The match path runs a signature's regexp in cheaper ways. These tests hold both ways to the regexp
// itself on random regexps: the core must match exactly the strings the regexp matches, and the
// one-pass replacement must give what the ReplaceAllFunc path gives.

func randomString(r *rand.Rand, tree *syntax.Regexp) string {
	var b strings.Builder

	for range 1 + r.Intn(4) {
		switch r.Intn(4) {
		case 0:
			sampleMatch(r, tree, &b)
		case 1:
			b.WriteString(sampleWords[r.Intn(len(sampleWords))])
		case 2:
			b.WriteString([]string{" ", "=", ":", "\n", "'", "$", "é"}[r.Intn(7)])
		default:
			b.WriteString([]string{"$FOO", "${BAR}", "\"$X\" \\", "key=$K", "Token: $T", "<hmac@12345678>", "<sha256@0a1b2c3d>"}[r.Intn(7)])
		}
	}

	return b.String()
}

func TestCoreRegexpMatchesExactlyWhatTheRegexpMatches(t *testing.T) {
	t.Parallel()

	r := rand.New(rand.NewSource(20261029)) //nolint:gosec // a seeded generator for reproducible test input

	expressions := 30000
	if testing.Short() || raceEnabled {
		expressions = 4000
	}

	stripped, matched := 0, 0

	for range expressions {
		// Optional parts around the regexp are what the core strips.
		expr := []string{"", ".*", "(.*)", "(?:x|)", "[a-z]*"}[r.Intn(5)] + genRegexp(r, 3) + []string{"", ".*", "(?:y)?", "\\s*"}[r.Intn(4)]

		re, err := regexp.Compile(expr)
		if err != nil {
			continue
		}

		p := newMatchPath(re)
		require.NotNil(t, p, expr)

		if p.core != re {
			stripped++
		}

		tree, err := syntax.Parse(expr, syntax.Perl)
		require.NoError(t, err)

		for range 20 {
			s := randomString(r, tree)

			want := re.MatchString(s)
			if want {
				matched++
			}

			require.Equal(t, want, p.core.MatchString(s), "regexp %q, core %q, on %q", expr, p.core, s)
		}
	}

	t.Logf("%d of %d regexps had a stripped core; %d sampled strings matched", stripped, expressions, matched)
	require.Greater(t, stripped, expressions/4, "the generator should produce strippable regexps")
	require.Greater(t, matched, expressions, "the generator should produce matching strings")
}

func TestOnePassReplacementMatchesTheReplaceAllFuncPath(t *testing.T) {
	t.Parallel()

	r := rand.New(rand.NewSource(20261029)) //nolint:gosec // a seeded generator for reproducible test input

	expressions := 30000
	if testing.Short() || raceEnabled {
		expressions = 4000
	}

	onePass, replaced := 0, 0

	for range expressions {
		// Group 1 is sometimes not at the start of the match, as the freeform rules have it.
		expr := []string{"", "", "x?", genRegexp(r, 1)}[r.Intn(4)] + "(" + genRegexp(r, 2) + ")" + genRegexp(r, 2)

		re, err := regexp.Compile(expr)
		if err != nil {
			continue
		}

		sig := &Signature{
			CompiledRegex: re,
			Part:          []string{PartContents, PartFreeform}[r.Intn(2)],
			Replace:       []string{"", "$1[REDACTED]", "[REDACTED]", "<$1|[REDACTED]|$2>"}[r.Intn(4)],
			match:         newMatchPath(re),
		}

		if sig.match.onePass {
			onePass++
		}

		tree, err := syntax.Parse(expr, syntax.Perl)
		require.NoError(t, err)

		for range 20 {
			s := randomString(r, tree)

			want := refReplaceAll(sig, sig.CompiledRegex, nil, s, placeholders{})
			if want != s {
				replaced++
			}

			require.Equal(t, want, replaceAllMatches(sig, s, placeholders{}, nil), "regexp %q (%s, %q) on %q", expr, sig.Part, sig.Replace, s)
		}
	}

	t.Logf("%d of %d regexps took the one-pass path; %d sampled strings were changed", onePass, expressions, replaced)
	require.Greater(t, onePass, expressions/4, "the generator should produce one-pass regexps")
	require.Greater(t, replaced, expressions, "the generator should produce replaced strings")
}
