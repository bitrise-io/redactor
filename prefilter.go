package redactor

import (
	"bytes"
	"regexp"
	"regexp/syntax"
	"slices"
	"sort"
	"strings"
	"sync"
)

// A prefilter is a cheap necessary condition for a signature's regexp to match, derived from its
// syntax tree: literals and runs of characters every match contains. A line that fails it skips the
// regexp.

const (
	// minLiteralStrength is the weakest literal condition worth checking; see strength.
	minLiteralStrength = 2
	// minRunLen is the shortest run of characters worth scanning for.
	minRunLen = 8
	// maxLiteralAlternatives bounds the literals one condition can list.
	maxLiteralAlternatives = 16
	// maxSpelledAlternatives bounds the spellings of a run of concatenated nodes; see spellings.
	maxSpelledAlternatives = 32
	// maxConditions bounds the literal conditions kept per signature.
	maxConditions = 2
	// maxPooledBuffer is the largest line buffer kept for reuse.
	maxPooledBuffer = 64 << 10
)

// commonBytes are single bytes too common in log lines for a literal of one of them to filter anything.
const commonBytes = " .,:;/\\-_=()[]{}<>'\"`!?*+#%&|\t"

// prefilter is what every match must satisfy: each literal condition needs one of its literals, and
// each run condition that many consecutive characters of its class.
type prefilter struct {
	// re is the regexp the conditions were derived from; a signature whose regexp was replaced
	// since is not filtered.
	re       *regexp.Regexp
	literals []literalCondition
	runs     []runCondition
}

// literalCondition holds the spellings a match has one of. A folded condition, from a
// case-insensitive part of the regexp, is looked for in the lowercased line; an exact one in the line
// itself, with its lowercased spellings only ruling it out first.
type literalCondition struct {
	lits  [][]byte
	exact []string
}

type runCondition struct {
	class [128]bool
	// nonASCII is set when the class has characters beyond ASCII.
	nonASCII bool
	length   int
}

// literals is a set of spellings found while analyzing a regexp: as written when the regexp has them
// case-sensitively (exact), lowercased otherwise.
type literals struct {
	lits  [][]byte
	exact bool
}

type conditions struct {
	literals []literals
	runs     []runCondition
}

// newPrefilter returns the prefilter of a compiled signature regexp, or nil when none of its
// conditions is worth checking.
func newPrefilter(re *regexp.Regexp) *prefilter {
	tree, err := syntax.Parse(re.String(), syntax.Perl)
	if err != nil {
		return nil
	}

	c := analyze(tree)
	p := &prefilter{re: re}

	for _, l := range selectLiterals(c.literals) {
		p.literals = append(p.literals, l.condition())
	}

	longest := 0

	for _, r := range c.runs {
		if r.length >= minRunLen && r.length > longest {
			p.runs, longest = []runCondition{r}, r.length
		}
	}

	if len(p.literals) == 0 && len(p.runs) == 0 {
		return nil
	}

	return p
}

// selectLiterals keeps the strongest conditions that are not redundant, the cheaper to check first.
func selectLiterals(found []literals) []literals {
	sort.SliceStable(found, func(i, j int) bool { return weaker(found[j], found[i]) })

	var kept []literals

	for _, l := range found {
		if strength(l) >= minLiteralStrength && !redundant(&kept, l) && len(kept) < maxConditions {
			kept = append(kept, l)
		}
	}

	// Both conditions must hold, so the one with fewer literals is checked first.
	sort.SliceStable(kept, func(i, j int) bool { return len(kept[i].lits) < len(kept[j].lits) })

	return kept
}

// redundant reports whether the candidate adds nothing to the kept conditions: one of them implies
// it, and is no dearer to check. Otherwise the kept conditions the candidate implies are dropped,
// unless they are cheaper, since a cheap condition checked first saves the dearer one on most lines.
func redundant(kept *[]literals, candidate literals) bool {
	if slices.ContainsFunc(*kept, func(k literals) bool {
		return implies(k, candidate) && len(k.lits) <= len(candidate.lits)
	}) {
		return true
	}

	*kept = slices.DeleteFunc(*kept, func(k literals) bool {
		return implies(candidate, k) && len(k.lits) >= len(candidate.lits)
	})

	return false
}

// implies reports whether a line satisfying a satisfies b: every spelling of a has one of b in it.
func implies(a, b literals) bool {
	if b.exact && !a.exact {
		return false
	}

	for _, x := range a.lits {
		if a.exact && !b.exact {
			x = bytes.ToLower(x)
		}

		if !slices.ContainsFunc(b.lits, func(y []byte) bool { return bytes.Contains(x, y) }) {
			return false
		}
	}

	return true
}

func (l literals) condition() literalCondition {
	if !l.exact {
		return literalCondition{lits: l.lits}
	}

	c := literalCondition{lits: make([][]byte, len(l.lits)), exact: make([]string, len(l.lits))}

	for i, lit := range l.lits {
		c.exact[i] = string(lit)
		c.lits[i] = bytes.ToLower(lit)
	}

	return c
}

// folded returns the literals lowercased, to be looked for in the lowercased line.
func (l literals) folded() literals {
	out := literals{lits: make([][]byte, len(l.lits))}
	for i, lit := range l.lits {
		out.lits[i] = bytes.ToLower(lit)
	}

	return out
}

// weaker reports whether a is a weaker condition than b: less selective literals, or more of them.
func weaker(a, b literals) bool {
	if strength(a) != strength(b) {
		return strength(a) < strength(b)
	}

	return len(a.lits) > len(b.lits)
}

// strength is how selective the weakest literal of a condition is: its length, except that a single
// byte counts as 2 when it is rare in build output, like @, and as 1 when it is a letter, a digit or
// common punctuation.
func strength(l literals) int {
	n := 0

	for i, lit := range l.lits {
		s := len(lit)
		if len(lit) == 1 && !isAlnum(lit[0]) && !strings.ContainsRune(commonBytes, rune(lit[0])) {
			s = 2
		}

		if i == 0 || s < n {
			n = s
		}
	}

	return n
}

func analyze(re *syntax.Regexp) conditions {
	switch re.Op { //nolint:exhaustive // every other node requires nothing we can check cheaply
	case syntax.OpLiteral:
		if lit, ok := asciiLiteral(re); ok {
			return conditions{literals: []literals{lit}}
		}
	case syntax.OpCapture, syntax.OpPlus:
		return analyze(re.Sub[0])
	case syntax.OpRepeat:
		return analyzeRepeat(re)
	case syntax.OpConcat:
		var all conditions

		for _, sub := range re.Sub {
			c := analyze(sub)
			all.literals = append(all.literals, c.literals...)
			all.runs = append(all.runs, c.runs...)
		}

		all.literals = append(all.literals, joinedSpellings(re.Sub)...)

		return all
	case syntax.OpAlternate:
		return analyzeAlternate(re)
	}

	return conditions{}
}

func analyzeRepeat(re *syntax.Regexp) conditions {
	if re.Min < 1 {
		return conditions{}
	}

	if sub := re.Sub[0]; sub.Op == syntax.OpCharClass {
		run := runCondition{length: re.Min}
		run.class, run.nonASCII = asciiClass(sub.Rune)

		return conditions{runs: []runCondition{run}}
	}

	return analyze(re.Sub[0])
}

// analyzeAlternate needs a literal condition from every branch; a match then has one of them.
func analyzeAlternate(re *syntax.Regexp) conditions {
	var set literals

	for i, branch := range re.Sub {
		c := analyze(branch)
		if len(c.literals) == 0 {
			return conditions{}
		}

		best := c.literals[0]
		for _, l := range c.literals[1:] {
			if weaker(best, l) {
				best = l
			}
		}

		if i == 0 {
			set = best
		} else {
			set = union(set, best)
		}
	}

	if len(set.lits) > maxLiteralAlternatives {
		return conditions{}
	}

	return conditions{literals: []literals{set}}
}

// joinedSpellings joins consecutive nodes that have few spellings into literal conditions, so
// `key[:=\s]` needs one of `key:`, `key=`, `key ` and so on rather than just `key`.
func joinedSpellings(subs []*syntax.Regexp) []literals {
	var (
		out   []literals
		cur   literals
		nodes int
	)

	// A single node's literals are already a condition of its own.
	flush := func() {
		if nodes > 1 && !slices.ContainsFunc(cur.lits, func(l []byte) bool { return len(l) == 0 }) {
			out = append(out, cur)
		}

		cur, nodes = literals{}, 0
	}

	for _, sub := range subs {
		set, ok := spellings(sub)
		if !ok {
			// The joined spellings can still end with what every match of this node starts with.
			if p, ok := prefixes(sub); ok && nodes > 0 {
				if joined, ok := product(cur, p); ok {
					cur, nodes = joined, nodes+1
				}
			}

			flush()

			continue
		}

		if nodes == 0 {
			cur, nodes = set, 1

			continue
		}

		if joined, ok := product(cur, set); ok {
			cur, nodes = joined, nodes+1

			continue
		}

		flush()

		cur, nodes = set, 1
	}

	flush()

	return out
}

// prefixes returns the strings every match of re starts with, when there are few of them and they
// are not all empty.
func prefixes(re *syntax.Regexp) (literals, bool) {
	if set, ok := spellings(re); ok {
		return set, true
	}

	switch re.Op { //nolint:exhaustive // any other node can start with too many things
	case syntax.OpCapture, syntax.OpPlus:
		return prefixes(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min > 0 {
			return prefixes(re.Sub[0])
		}
	case syntax.OpAlternate:
		var all literals

		for i, sub := range re.Sub {
			p, ok := prefixes(sub)
			if !ok {
				return literals{}, false
			}

			if i == 0 {
				all = p
			} else {
				all = union(all, p)
			}
		}

		return all, len(all.lits) <= maxSpelledAlternatives
	case syntax.OpConcat:
		return concatPrefixes(re.Sub)
	}

	return literals{}, false
}

// concatPrefixes is the spellings of the leading nodes, up to and including the prefixes of the first
// node that has too many.
func concatPrefixes(subs []*syntax.Regexp) (literals, bool) {
	acc := literals{lits: [][]byte{{}}, exact: true}

	for _, sub := range subs {
		set, full := spellings(sub)
		if !full {
			var ok bool
			if set, ok = prefixes(sub); !ok {
				break
			}
		}

		var ok bool
		if acc, ok = product(acc, set); !ok {
			return literals{}, false
		}

		if !full {
			break
		}
	}

	return acc, !slices.ContainsFunc(acc.lits, func(l []byte) bool { return len(l) == 0 })
}

// spellings returns every ASCII string re can match, when there are few of them.
func spellings(re *syntax.Regexp) (literals, bool) {
	switch re.Op { //nolint:exhaustive // any other node has too many spellings
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText,
		syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return literals{lits: [][]byte{{}}, exact: true}, true
	case syntax.OpLiteral:
		return asciiLiteral(re)
	case syntax.OpCharClass:
		return classSpellings(re.Rune)
	case syntax.OpCapture:
		return spellings(re.Sub[0])
	case syntax.OpQuest:
		return alternateSpellings([]*syntax.Regexp{re.Sub[0], {Op: syntax.OpEmptyMatch}})
	case syntax.OpAlternate:
		return alternateSpellings(re.Sub)
	case syntax.OpConcat:
		return concatSpellings(re.Sub)
	case syntax.OpRepeat:
		if re.Min == re.Max && re.Min <= 4 {
			return concatSpellings(slices.Repeat([]*syntax.Regexp{re.Sub[0]}, re.Min))
		}
	}

	return literals{}, false
}

func alternateSpellings(subs []*syntax.Regexp) (literals, bool) {
	var all literals

	for i, sub := range subs {
		set, ok := spellings(sub)
		if !ok {
			return literals{}, false
		}

		if i == 0 {
			all = set
		} else {
			all = union(all, set)
		}

		if len(all.lits) > maxSpelledAlternatives {
			return literals{}, false
		}
	}

	return all, true
}

func concatSpellings(subs []*syntax.Regexp) (literals, bool) {
	all := literals{lits: [][]byte{{}}, exact: true}

	for _, sub := range subs {
		set, ok := spellings(sub)
		if !ok {
			return literals{}, false
		}

		if all, ok = product(all, set); !ok {
			return literals{}, false
		}
	}

	return all, true
}

// classSpellings lists the characters of a class. A class is written out with every case it matches,
// so it is exact unless it has one of the non-ASCII characters that fold with an ASCII letter.
func classSpellings(ranges []rune) (literals, bool) {
	set := literals{exact: true}

	for i := 0; i+1 < len(ranges); i += 2 {
		if ranges[i+1]-ranges[i] >= maxSpelledAlternatives {
			return literals{}, false
		}

		for r := ranges[i]; r <= ranges[i+1]; r++ {
			var c byte

			switch {
			case r < 0x80:
				c = byte(r)
			case string(r) == longS:
				c, set.exact = 's', false
			case string(r) == kelvin:
				c, set.exact = 'k', false
			default:
				return literals{}, false
			}

			set.lits = append(set.lits, []byte{c})
		}
	}

	if !set.exact {
		set = set.folded()
	}

	set.lits = dedupe(set.lits)

	return set, len(set.lits) > 0 && len(set.lits) <= maxSpelledAlternatives
}

// union is the spellings of either; an exact and a folded set join as folded.
func union(a, b literals) literals {
	if a.exact != b.exact {
		a, b = a.folded(), b.folded()
	}

	return literals{lits: dedupe(append(slices.Clone(a.lits), b.lits...)), exact: a.exact}
}

func dedupe(lits [][]byte) [][]byte {
	var out [][]byte

	for _, l := range lits {
		if !slices.ContainsFunc(out, func(m []byte) bool { return bytes.Equal(l, m) }) {
			out = append(out, l)
		}
	}

	return out
}

// product is every string of a followed by one of b, unless there are too many.
func product(a, b literals) (literals, bool) {
	if len(a.lits)*len(b.lits) > maxSpelledAlternatives {
		return literals{}, false
	}

	if a.exact != b.exact {
		a, b = a.folded(), b.folded()
	}

	out := literals{exact: a.exact}

	for _, x := range a.lits {
		for _, y := range b.lits {
			out.lits = append(out.lits, append(append([]byte{}, x...), y...))
		}
	}

	out.lits = dedupe(out.lits)

	return out, true
}

// asciiLiteral returns a literal node's spelling, if it is non-empty ASCII: lowercased when the
// regexp matches it case-insensitively.
func asciiLiteral(re *syntax.Regexp) (literals, bool) {
	if len(re.Rune) == 0 {
		return literals{}, false
	}

	out := make([]byte, len(re.Rune))

	for i, r := range re.Rune {
		if r >= 0x80 {
			return literals{}, false
		}

		out[i] = byte(r)
	}

	if re.Flags&syntax.FoldCase != 0 {
		return literals{lits: [][]byte{bytes.ToLower(out)}}, true
	}

	return literals{lits: [][]byte{out}, exact: true}, true
}

// asciiClass returns the ASCII characters of a character class given as pairs of range bounds, and
// whether it has others. Runs are looked for in the lowercased line, so the class holds both cases
// of every letter it holds.
func asciiClass(ranges []rune) ([128]bool, bool) {
	var (
		class    [128]bool
		nonASCII bool
	)

	for i := 0; i+1 < len(ranges); i += 2 {
		nonASCII = nonASCII || ranges[i+1] >= 0x80

		for r := ranges[i]; r <= ranges[i+1] && r < 0x80; r++ {
			class[r] = true
		}

		// The lowercased line has these two as the letters they fold with.
		for _, fold := range []struct {
			r rune
			b byte
		}{{[]rune(longS)[0], 's'}, {[]rune(kelvin)[0], 'k'}} {
			if ranges[i] <= fold.r && fold.r <= ranges[i+1] {
				class[fold.b] = true
			}
		}
	}

	for c := 'a'; c <= 'z'; c++ {
		if class[c] || class[c-'a'+'A'] {
			class[c], class[c-'a'+'A'] = true, true
		}
	}

	return class, nonASCII
}

func isAlnum(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
}

func lowerASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + 'a' - 'A'
	}

	return b
}

// The only characters beyond ASCII that regexp case folding treats as ASCII letters. They are lowered
// to the letter, so a literal still finds them; any other non-ASCII byte is left alone and never
// matches an ASCII literal.
const (
	longS  = "ſ" // folds with s
	kelvin = "K" // folds with k
)

// bigramSet is a bloom filter of byte pairs: it may report a pair it was not given, never miss one it
// was. The line keeps the pairs it has, to rule out literals without searching for them; the secret
// index keeps the pairs its secrets start with, to rule out positions without looking secrets up.
type bigramSet [bloomBits / 64]uint64

const bloomBits = 4096

// bigram hashes two bytes to a bit of the set.
func bigram(a, b byte) uint {
	return (uint(a)<<4 ^ uint(b)) & (bloomBits - 1)
}

func (b *bigramSet) add(x, y byte) {
	h := bigram(x, y)
	b[h>>6] |= 1 << (h & 63)
}

func (b *bigramSet) has(x, y byte) bool {
	h := bigram(x, y)

	return b[h>>6]&(1<<(h&63)) != 0
}

// line is a string prepared for prefiltering: its lowercase, and the byte pairs in it, which rule out
// most literals without searching for them. It is prepared on first use.
type line struct {
	text     string
	lower    *[]byte
	bloom    bigramSet
	prepared bool
}

//nolint:gochecknoglobals // a pool of buffers is shared by design
var lowerPool = sync.Pool{New: func() any {
	b := make([]byte, 0, 512)

	return &b
}}

func newLine(text string) *line {
	return &line{text: text}
}

func (l *line) prepare() {
	l.prepared = true
	l.bloom = bigramSet{}

	buf := lowerPool.Get().(*[]byte) //nolint:forcetypeassert // the pool only holds *[]byte
	b := (*buf)[:0]

	for i := 0; i < len(l.text); i++ {
		c := l.text[i]

		switch {
		case c < 0x80:
			c = lowerASCII(c)
		case strings.HasPrefix(l.text[i:], longS):
			c, i = 's', i+len(longS)-1
		case strings.HasPrefix(l.text[i:], kelvin):
			c, i = 'k', i+len(kelvin)-1
		}

		b = append(b, c)

		if n := len(b); n > 1 {
			l.bloom.add(b[n-2], c)
		}
	}

	*buf = b
	l.lower = buf
}

func (l *line) release() {
	if l.lower != nil && cap(*l.lower) <= maxPooledBuffer {
		lowerPool.Put(l.lower)
	}

	l.lower, l.prepared = nil, false
}

// reset prepares the line again, when it is next used, after its text changed.
func (l *line) reset(text string) {
	l.release()
	l.text = text
}

// mayMatch reports whether the line can match the signature's regexp.
func (l *line) mayMatch(sig *Signature) bool {
	p := sig.prefilter
	if p == nil || p.re != sig.CompiledRegex {
		return true
	}

	if !l.prepared {
		l.prepare()
	}

	lower := *l.lower

	for i := range p.literals {
		if !l.containsAny(lower, &p.literals[i]) {
			return false
		}
	}

	for i := range p.runs {
		if !hasRun(lower, &p.runs[i]) {
			return false
		}
	}

	return true
}

func (l *line) containsAny(lower []byte, c *literalCondition) bool {
	for i, lit := range c.lits {
		if len(lit) == 1 {
			if c.exact != nil && strings.IndexByte(l.text, c.exact[i][0]) >= 0 ||
				c.exact == nil && bytes.IndexByte(lower, lit[0]) >= 0 {
				return true
			}

			continue
		}

		if !l.mayContain(lit) {
			continue
		}

		if c.exact != nil && strings.Contains(l.text, c.exact[i]) || c.exact == nil && bytes.Contains(lower, lit) {
			return true
		}
	}

	return false
}

// mayContain reports whether all of lit's byte pairs occur in the line. The literal has at least two bytes.
func (l *line) mayContain(lit []byte) bool {
	for i := 1; i < len(lit); i++ {
		if !l.bloom.has(lit[i-1], lit[i]) {
			return false
		}
	}

	return true
}

// hasRun reports whether s has run.length consecutive characters of the class. A byte beyond ASCII
// belongs to a run when the class has such characters; counting bytes, not characters, only lengthens
// a run, which keeps the check from rejecting a line it should not.
func hasRun(s []byte, run *runCondition) bool {
	n := 0

	for _, c := range s {
		if c < 0x80 && run.class[c] || c >= 0x80 && run.nonASCII {
			if n++; n >= run.length {
				return true
			}

			continue
		}

		n = 0
	}

	return false
}
