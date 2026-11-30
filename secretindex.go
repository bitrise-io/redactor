package redactor

import (
	"sort"
	"strings"
)

// maxPairSecret is the longest secret the pair scan compares at a candidate; a longer one is searched
// for on its own, in time linear in the string, so neither a long near-miss nor a long secret that
// overlaps itself can cost line length times secret length.
const maxPairSecret = 64

// secretIndex finds every occurrence of the declared secrets in one pass over a string, by the
// first two bytes of each secret, instead of searching for the secrets one by one.
type secretIndex struct {
	// pairs holds the first two bytes of every secret the pair scan looks for.
	pairs bigramSet
	// byPair lists the secrets starting with a pair, the longest first.
	byPair  map[uint16][]int
	secrets []string
	// single holds the one-byte secrets, which have no pair.
	single    [256]bool
	hasSingle bool
	// long holds the secrets longer than maxPairSecret, searched for one at a time.
	long   []longSecret
	minLen int
}

type longSecret struct {
	secret string
	// border[i] is the length of the longest proper prefix of secret[:i] that is also its suffix.
	border []int32
}

type span struct{ start, end int }

func newSecretIndex(secrets map[string]struct{}) *secretIndex {
	x := &secretIndex{byPair: map[uint16][]int{}, minLen: -1}

	for secret := range secrets {
		i := len(x.secrets)
		x.secrets = append(x.secrets, secret)

		if x.minLen < 0 || len(secret) < x.minLen {
			x.minLen = len(secret)
		}

		switch {
		case len(secret) == 1:
			x.single[secret[0]], x.hasSingle = true, true
		case len(secret) > maxPairSecret:
			x.long = append(x.long, longSecret{secret: secret, border: borders(secret)})
		default:
			x.pairs.add(secret[0], secret[1])
			x.byPair[pair(secret[0], secret[1])] = append(x.byPair[pair(secret[0], secret[1])], i)
		}
	}

	for _, bucket := range x.byPair {
		sort.Slice(bucket, func(i, j int) bool { return len(x.secrets[bucket[i]]) > len(x.secrets[bucket[j]]) })
	}

	return x
}

func borders(secret string) []int32 {
	border := make([]int32, len(secret)+1)

	for i, k := 1, 0; i < len(secret); i++ {
		for k > 0 && secret[i] != secret[k] {
			k = int(border[k])
		}

		if secret[i] == secret[k] {
			k++
		}

		border[i+1] = int32(k) //nolint:gosec // a secret longer than 2 GiB is not a thing
	}

	return border
}

func pair(a, b byte) uint16 { return uint16(a)<<8 | uint16(b) }

// cover adds [start, end) to spans, which the caller fills in order of start: a span that overlaps
// or touches the last one extends it.
func cover(spans []span, start, end int) []span {
	if n := len(spans); n > 0 && start <= spans[n-1].end {
		if end > spans[n-1].end {
			spans[n-1].end = end
		}

		return spans
	}

	return append(spans, span{start: start, end: end})
}

// find returns what the secrets cover in s, every occurrence of each counted: a secret that overlaps
// itself, like "abab" in "ababab", covers all of the repetition. Of an occurrence that overlaps a
// placeholder already in s only what lies outside the placeholder counts, so that no secret made of
// what a placeholder is made of breaks one up.
// The spans of one kind of search are in order and apart; those of different kinds may overlap.
// There are never more than a few per byte of s, however many secrets match at a place.
func (x *secretIndex) find(s string) []span {
	if x == nil || len(s) < x.minLen {
		return nil
	}

	var spans []span

	for i := range x.long {
		spans = appendLongOccurrences(spans, s, &x.long[i])
	}

	var placeholders [][]int
	if strings.Contains(s, RedactedMarker) || strings.Contains(s, LegacyRedactedMarker) {
		placeholders = anyPlaceholder.FindAllStringIndex(s, -1)
	}

	if x.hasSingle {
		spans = x.appendSingleOccurrences(spans, s)
	}

	var short []span

	for i := 0; i+1 < len(s); i++ {
		if !x.pairs.has(s[i], s[i+1]) {
			continue
		}

		if end := x.longestAt(s, i); end > i {
			short = cover(short, i, end)
		}
	}

	return outsidePlaceholders(append(spans, short...), placeholders)
}

func (x *secretIndex) appendSingleOccurrences(spans []span, s string) []span {
	var single []span

	for i := range len(s) {
		if x.single[s[i]] {
			single = cover(single, i, i+1)
		}
	}

	return append(spans, single...)
}

// outsidePlaceholders returns the parts of the spans that lie outside the placeholders, which are in
// order and apart.
func outsidePlaceholders(spans []span, placeholders [][]int) []span {
	if len(placeholders) == 0 {
		return spans
	}

	var out []span

	for _, sp := range spans {
		at := sort.Search(len(placeholders), func(k int) bool { return placeholders[k][1] > sp.start })

		for start := sp.start; start < sp.end; at++ {
			if at == len(placeholders) || placeholders[at][0] >= sp.end {
				out = append(out, span{start: start, end: sp.end})

				break
			}

			if placeholders[at][0] > start {
				out = append(out, span{start: start, end: placeholders[at][0]})
			}

			start = max(start, placeholders[at][1])
		}
	}

	return out
}

// longestAt returns the end of the longest secret of the pair scan that starts at i, or i. The
// longest covers what the others there would.
func (x *secretIndex) longestAt(s string, i int) int {
	for _, k := range x.byPair[pair(s[i], s[i+1])] {
		if secret := x.secrets[k]; strings.HasPrefix(s[i:], secret) {
			return i + len(secret)
		}
	}

	return i
}

// appendLongOccurrences adds what one long secret covers. It follows the secret through the string
// by its borders (Knuth-Morris-Pratt), so that neither a near-miss nor a secret that overlaps itself
// costs more than the length of the string, and skips ahead to the secret's first byte whenever no
// prefix of it is under way.
func appendLongOccurrences(spans []span, s string, l *longSecret) []span {
	secret, n := l.secret, len(l.secret)

	var own []span

	for i, k := 0, 0; i < len(s); {
		if k == 0 {
			j := strings.IndexByte(s[i:], secret[0])
			if j < 0 || len(s)-(i+j) < n {
				break
			}

			i, k = i+j+1, 1
		} else {
			for k > 0 && s[i] != secret[k] {
				k = int(l.border[k])
			}

			if s[i] == secret[k] {
				k++
			}

			i++
		}

		if k == n {
			own = cover(own, i-n, i)
			k = int(l.border[n])
		}
	}

	return append(spans, own...)
}
