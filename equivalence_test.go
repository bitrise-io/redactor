// nolint: testpackage
package redactor

import (
	"encoding/base64"
	"maps"
	"math"
	"math/rand"
	"regexp"
	"regexp/syntax"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
)

// The redaction paths skip signatures with a prefilter and scan base64 candidates by hand. These tests
// hold them to a reference kept below, which runs every regexp on every string with no shortcut, on
// every example the rules are written for and on a large amount of generated input.
//
// The reference checks how signatures are run, not what is decided around them. It calls the
// production code for these, so a mistake in one of them is in both and no test here finds it:
// keepsWhole and alreadyRedacted (whether a match or a value is placeholders already), randomSpans
// (what looks random in an env value, with the paths, git objects and repository names it keeps),
// isPlainEnv, isCommandEnv, secretReference, refersToAnEnv, namesASetting, decodeBase64 and the
// placeholder itself. Their own tests are in redactor_test.go, and the golden corpus of 1.0.0
// (TestRedactsAtLeastWhatVersion1Did) holds randomSpans to what 1.0.0 took. What decides that a
// mask or a list of env names is exempt, how the text around a placeholder is split and that a URL's
// placeholder password keeps its host are written here again.

var refBase64Run = regexp.MustCompile(`[A-Za-z0-9+/_-]{20,}={0,2}`)

var refBase64Candidate = regexp.MustCompile(`[A-Za-z0-9+/_-]{20,}(?:\s+[A-Za-z0-9+/_-]{20,})*={0,2}`)

// The signatures a string goes through: a line through the contents and the freeform ones, the value
// of an env through the contents ones, and the value of an env of free text through the precise ones.
const (
	refLine     = "line"
	refContents = "contents"
	refPrecise  = "precise"
	// refFreeTextScope is every contents signature, of which those that are not precise leave a
	// value that runs into prose.
	refFreeTextScope = "freetext"
)

func refApplies(sig *Signature, to string) bool {
	switch to {
	case refLine:
		return sig.Part == PartContents || sig.Part == PartFreeform
	case refPrecise:
		return sig.Part == PartContents && sig.Precise
	case refFreeTextScope:
		return sig.Part == PartContents
	}

	return sig.Part == PartContents
}

func (r *Redactor) refContentSignatures(s string, p placeholders) string {
	return r.refSignatures(s, p, refLine)
}

func (r *Redactor) refSignatures(s string, p placeholders, to string) string {
	for i := range r.config.Signatures {
		if sig := &r.config.Signatures[i]; refApplies(sig, to) {
			s = refReplaceAll(sig, r.refRegexp(sig), r.config.SkipSets, s, p)
		}
	}

	return s
}

type refRegexpKey struct {
	config *Config
	regex  string
}

var refExpanded sync.Map //nolint:gochecknoglobals // a signature's regexp with the values put in, by config and text

// refRegexp is the signature's regexp, with the config's values put in by the reference's own
// substitution; one set in code without a Regex is used as it is.
func (r *Redactor) refRegexp(sig *Signature) *regexp.Regexp {
	if sig.Regex == "" {
		return sig.CompiledRegex
	}

	key := refRegexpKey{config: r.config, regex: sig.Regex}
	if re, ok := refExpanded.Load(key); ok {
		return re.(*regexp.Regexp) //nolint:forcetypeassert // the map only holds these
	}

	expr := sig.Regex
	for name, fragment := range r.config.Values {
		expr = strings.ReplaceAll(expr, "${value:"+name+"}", "(?:"+fragment+")")
	}

	re := refCompile(expr)
	refExpanded.Store(key, re)

	return re
}

var refCompiled sync.Map //nolint:gochecknoglobals // regexps the reference compiled, by their text

func refCompile(expr string) *regexp.Regexp {
	if re, ok := refCompiled.Load(expr); ok {
		return re.(*regexp.Regexp) //nolint:forcetypeassert // the map only holds these
	}

	re := regexp.MustCompile(expr)
	refCompiled.Store(expr, re)

	return re
}

// refFollows is the signature's Before, read from its text: the 128 bytes before start must end in it.
func refFollows(sig *Signature, s string, start int) bool {
	return sig.Before == "" || refCompile("(?:"+sig.Before+")$").MatchString(s[max(0, start-128):start])
}

// refSkips is the signature's Skip, Skips and SkipSets, read from their text, one regexp at a time.
func refSkips(sig *Signature, sets map[string][]string, rest string) bool {
	if sig.Skip != "" && refCompile(sig.Skip).MatchString(rest) {
		return true
	}

	for _, entry := range sig.Skips {
		if refCompile(entry.Regex).MatchString(rest) {
			return true
		}
	}

	for _, name := range sig.SkipSets {
		for _, expr := range sets[name] {
			if refCompile("^(?:" + expr + ")").MatchString(rest) {
				return true
			}
		}
	}

	return false
}

// refLabelled reports whether the signature keeps its first group as a label in front of the placeholder.
func refLabelled(sig *Signature) bool {
	return sig.Part == PartFreeform || strings.HasPrefix(sig.Replace, "$1[REDACTED]") ||
		strings.HasPrefix(sig.Replace, "${1}[REDACTED]")
}

// refLabel is the group a signature's regexp begins with, read from its text, or nil when it begins
// with none or with one that can be empty.
func refLabel(re *regexp.Regexp) *regexp.Regexp {
	if label, ok := refLabels.Load(re); ok {
		return label.(*regexp.Regexp) //nolint:forcetypeassert // the map only holds these
	}

	var label *regexp.Regexp

	tree, err := syntax.Parse(re.String(), syntax.Perl)
	if err == nil && tree.Op == syntax.OpConcat && tree.Sub[0].Op == syntax.OpCapture && tree.Sub[0].Cap == 1 {
		if l := refCompile(tree.Sub[0].String()); !l.MatchString("") {
			label = l
		}
	}

	refLabels.Store(re, label)

	return label
}

// refLabels holds what refLabel read from each regexp, which parsing again on every call made the
// comparison too slow for CI under the race detector.
var refLabels sync.Map //nolint:gochecknoglobals // a cache for the reference

// refMatches returns the matches of a signature that count: all of them, or with a Before the ones it
// allows. Those are looked for one position at a time: the next place the label is found, or the
// regexp when it begins with no label, counts if Before allows it and the regexp matches right there.
// The search goes on after a match that counts, after the label of one Before rejects, and one
// character on otherwise.
func refMatches(sig *Signature, re *regexp.Regexp, s string) [][]int {
	if sig.Before == "" {
		return re.FindAllStringIndex(s, -1)
	}

	label := refLabel(re)

	candidate := label
	if candidate == nil {
		candidate = re
	}

	var matches [][]int

	for from := 0; from < len(s); {
		c := candidate.FindStringIndex(s[from:])
		if c == nil {
			break
		}

		start := from + c[0]
		_, width := utf8.DecodeRuneInString(s[start:])
		next := start + max(width, 1)

		if !refFollows(sig, s, start) {
			if label != nil {
				next = max(next, from+c[1])
			}

			from = next

			continue
		}

		m := re.FindStringIndex(s[start:])
		if m == nil {
			break
		}

		if m[0] != 0 {
			from = next

			continue
		}

		matches = append(matches, []int{start, start + m[1]})
		from = max(next, start+m[1])
	}

	return matches
}

// refReplaceAll replaces the matches of a signature one by one, each on its own.
func refReplaceAll(sig *Signature, re *regexp.Regexp, sets map[string][]string, s string, p placeholders) string {
	return refApply(s, refReplacements(sig, re, sets, s, p))
}

// refEdit is a part of a string, from start to end, what takes its place, and whether that may have
// a copy of some of the part in it.
type refEdit struct {
	start, end int
	text       string
	copies     bool
}

// refApply puts the edits, apart and in order, in s.
func refApply(s string, edits []refEdit) string {
	var b strings.Builder

	last := 0

	for _, e := range edits {
		b.WriteString(s[last:e.start] + e.text)
		last = e.end
	}

	return b.String() + s[last:]
}

// refReplacements are the replaced matches of a signature, each without what its template keeps
// before and after the placeholder.
func refReplacements(sig *Signature, re *regexp.Regexp, sets map[string][]string, s string, p placeholders) []refEdit {
	matches := refMatches(sig, re, s)
	edits := make([]refEdit, 0, len(matches))

	for _, m := range matches {
		found := s[m[0]:m[1]]

		out := refReplaceOne(sig, re, sets, s, m[0], found, p)
		if out == found {
			continue
		}

		start, end, told := 0, len(found), true
		if sig.Replace != "" {
			start, end, told = refStandsForAt(sig, re, found)
		}

		toEnd := strings.Contains(sig.Regex, "${value:toEndOfLine}")

		if from, to, cut := refOutsidePlaceholders(s, m[0]+start, m[0]+end); cut {
			edits = append(edits, refOutsideEdits(s, from, to, p, toEnd)...)

			continue
		}

		if !told {
			out = refCopyKeepingPlaceholders(sig, re, s, m, out, p, toEnd)
		}

		if keep := refURLKeep(found); keep > 0 && refURLUser.MatchString(s[max(0, m[0]-256):m[0]]) {
			if !told {
				end = len(found)
			}

			edits = append(edits, refURLTail(s, m[0]+keep, m[0]+max(keep, end), p)...)

			continue
		}

		if told && refPlaceholder.MatchString(found[start:end]) {
			edits = append(edits, refAroundPlaceholders(s, m[0]+start, m[0]+end, p, toEnd)...)

			continue
		}

		edits = append(edits, refEdit{start: m[0] + start, end: m[0] + end, text: out[start : len(out)-(len(found)-end)], copies: !told})
	}

	return edits
}

var refPlaceholder = regexp.MustCompile(`<(?:hmac|sha256)@[0-9a-f]{8}>`)

// refOutsideEdits are the edits for s[from:to], what a match that cuts a placeholder replaces
// outside it.
func refOutsideEdits(s string, from, to int, p placeholders, toEnd bool) []refEdit {
	switch {
	case from >= to:
		return nil
	case refPlaceholder.MatchString(s[from:to]):
		return refAroundPlaceholders(s, from, to, p, toEnd)
	}

	return []refEdit{{start: from, end: to, text: p.of(refUnquote(s[from:to]))}}
}

// refCopyKeepingPlaceholders is out, what the match m of s becomes with a template that may copy what
// it replaces, with the placeholders in the match kept and placeholders of their own around them.
func refCopyKeepingPlaceholders(sig *Signature, re *regexp.Regexp, s string, m []int, out string, p placeholders, toEnd bool) string {
	found := s[m[0]:m[1]]
	if !refPlaceholder.MatchString(found) {
		return out
	}

	kept := refAroundPlaceholders(s, m[0], m[1], p, toEnd)
	for i := range kept {
		kept[i].start -= m[0]
		kept[i].end -= m[0]
	}

	part := strings.ReplaceAll(refApply(found, kept), "$", "$$")

	return re.ReplaceAllString(found, strings.Replace(sig.Replace, "[REDACTED]", part, 1))
}

// refOutsidePlaceholders is s[start:end] moved out of any placeholder of s that either end cuts, and
// whether one did. What a match replaces then is that alone, around the placeholders in it.
func refOutsidePlaceholders(s string, start, end int) (int, int, bool) {
	cut := false

	for _, loc := range refPlaceholder.FindAllStringIndex(s, -1) {
		if loc[0] < start && start < loc[1] {
			start, cut = loc[1], true
		}

		if loc[0] < end && end < loc[1] {
			end, cut = loc[0], true
		}
	}

	return start, end, cut
}

// refOnlyPlaceholders matches a value of placeholders and spaces alone.
var refOnlyPlaceholders = regexp.MustCompile(`^\s*(?:<(?:hmac|sha256)@[0-9a-f]{8}>\s*)+$`)

// refURLPassword matches the start of a match that is the end of a URL's user name, a placeholder for
// its password and the host and port after it, before a slash, refURLPathPart a part of the path
// after it, a placeholder or a run of URL characters, and refURLUser the start of the user name
// before the match.
var (
	refURLPassword = regexp.MustCompile(`^[-A-Za-z0-9._~%+]*:<(?:hmac|sha256)@[0-9a-f]{8}>@[-A-Za-z0-9]+(?:\.[-A-Za-z0-9]+)+(?::\d{1,5})?/`)
	refURLPathPart = regexp.MustCompile(`^/(?:<(?:hmac|sha256)@[0-9a-f]{8}>|([-A-Za-z0-9._~]+))`)
	refURLUser     = regexp.MustCompile(`//[-A-Za-z0-9._~%+]*$`)
	refDigits      = regexp.MustCompile(`[0-9]+`)
	refWord        = regexp.MustCompile(`^[A-Za-z0-9]+(?:[-_~][A-Za-z0-9]+)*$`)
)

// refURLKeep is how much of found stays when it starts with a URL's placeholder password: the user
// name's end, the password, the host and port, and up to two parts of the path, each a placeholder or
// a word shorter than 32 with fewer than three runs of digits and letters and digits between its
// dots, hyphens, underscores and tildes; 0 when no
// part of the path stays.
func refURLKeep(found string) int {
	keep := len(refURLPassword.FindString(found))
	if keep == 0 {
		return 0
	}

	keep--
	host := keep

	for range 2 {
		m := refURLPathPart.FindStringSubmatchIndex(found[keep:])
		if m == nil {
			break
		}

		if m[2] >= 0 && !refPlainWord(found[keep+m[2]:keep+m[3]]) {
			break
		}

		keep += m[1]
	}

	if keep == host {
		return 0
	}

	return keep
}

func refPlainWord(word string) bool {
	if len(word) >= 32 || len(refDigits.FindAllString(word, -1)) >= 3 {
		return false
	}

	for piece := range strings.SplitSeq(word, ".") {
		if !refWord.MatchString(piece) {
			return false
		}
	}

	return true
}

// refURLTail are the edits for what a rule takes after a URL's placeholder password with its host and
// path, the tail s[start:end]: placeholders around the placeholders in it, or one for all of it.
func refURLTail(s string, start, end int, p placeholders) []refEdit {
	switch tail := s[start:end]; {
	case tail == "":
		return nil
	case refPlaceholder.MatchString(tail):
		return refAroundPlaceholders(s, start, end, p, false)
	}

	return []refEdit{{start: start, end: end, text: p.of(s[start:end])}}
}

// refLeadingDelimiters and refTrailingDelimiters match what is left out of a stretch next to a
// placeholder at its start and at its end: spaces, quotes (escaped ones too), brackets, and a comma or
// a semicolon right after a closing quote or bracket. refSeparatorsOnly matches a stretch between two
// placeholders that is kept whole: list and map punctuation, escaped line breaks and delimiters.
var (
	refLeadingDelimiters  = regexp.MustCompile("^(?:\\\\*[\"'`][,;]?|[)\\]}][,;]?|[ \\t\\r\\n\\v\\f(\\[{])*")
	refTrailingDelimiters = regexp.MustCompile("(?:\\\\*[\"'`][,;]?|[)\\]}][,;]?|[ \\t\\r\\n\\v\\f(\\[{])*$")
	refSeparatorsOnly     = regexp.MustCompile("^(?:\\\\[nrt]|[,;:=&#\\\\ \\t\\r\\n\\v\\f\"'`()\\[\\]{}])*$")
)

// refLeadingQuote matches one delimiter of those refLeadingDelimiters matches, the quote of a quote
// in a group.
var refLeadingQuote = regexp.MustCompile("\\\\*([\"'`])[,;]?|[)\\]}][,;]?|[ \\t\\r\\n\\v\\f(\\[{]")

// refTrailingDelimiter matches one delimiter at the end of a stretch, as refTrailingDelimiters
// matches them all.
var refTrailingDelimiter = regexp.MustCompile("(?:\\\\*([\"'`])([,;]?)|[)\\]}][,;]?|[ \\t\\r\\n\\v\\f(\\[{])$")

// refTrimTrailing is core without the delimiters at its end, but for a quote that closes one opened
// in what is left, which stays, as does what is before a comma or a semicolon after it.
func refTrimTrailing(core string) string {
	for {
		m := refTrailingDelimiter.FindStringSubmatchIndex(core)
		if m == nil || m[0] == m[1] {
			return core
		}

		if m[2] >= 0 {
			quote := core[m[2]:m[3]]
			if kept := core[:m[3]]; strings.Count(kept, quote)%2 == 0 {
				return kept
			}
		}

		core = core[:m[0]]
	}
}

// refStretch is a stretch of a part between placeholders: its core, from and to, without the
// delimiters at its ends, where the last quote left out at its start begins (its backslashes too, -1
// for none) and that quote, and whether the core gets a placeholder.
type refStretch struct {
	from, to int
	opener   int
	quote    string
	edit     bool
}

// refStretches are the stretches of part around its placeholders.
func refStretches(part string) []refStretch {
	var stretches []refStretch

	add := func(from, to int, between bool) {
		text := part[from:to]
		lead := len(refLeadingDelimiters.FindString(text))
		core := refTrimTrailing(text[lead:])

		st := refStretch{from: from + lead, to: from + lead + len(core), opener: -1}
		for _, u := range slices.Backward(refLeadingQuote.FindAllStringSubmatchIndex(text[:lead], -1)) {
			if u[2] >= 0 {
				// One after another quote is not taken.
				if !strings.ContainsAny(text[:u[0]], "\"'`") {
					st.opener, st.quote = from+u[0], text[u[2]:u[3]]
				}

				break
			}
		}

		st.edit = core != "" && (!between || !refSeparatorsOnly.MatchString(core))
		stretches = append(stretches, st)
	}

	last := 0
	for i, loc := range refPlaceholder.FindAllStringIndex(part, -1) {
		add(last, loc[0], i > 0)
		last = loc[1]
	}

	add(last, len(part), false)

	return stretches
}

// refTakeOpeners takes the last quote left out at the start of a stretch with it when, left in
// clear, it would pair with another quote than the one that closes it: that one is in an edit, or is
// a quote taken already, and another like it follows in part or in rest, the line after part, or
// none does and the value does not run to the end of the line (toEnd); or there is none in part,
// one is in rest and the stretch has an edit. Stretches are looked at from the last.
func refTakeOpeners(part, rest string, stretches []refStretch, toEnd bool) {
	taken := map[int]bool{}
	covered := func(i int) bool { return taken[i] || refInEdit(stretches, i) }

	for i := len(stretches) - 1; i >= 0; i-- {
		st := &stretches[i]
		if st.opener < 0 {
			continue
		}

		q := st.quote
		again := strings.Contains(rest, q) && st.edit

		if c := strings.Index(part[st.from:], q); c >= 0 {
			c += st.from

			from := c + 1
			if end := refEditEnd(stretches, c); end >= 0 {
				from = end
			}

			later := strings.Index(part[from:]+rest, q)

			again = covered(c) && refPairsAgain(later, from, refEditEnd(stretches, c), toEnd)
		}

		if !again {
			continue
		}

		taken[st.opener+strings.Index(part[st.opener:], q)] = true

		if !st.edit {
			st.to, st.edit = st.from, true
		}

		st.from = st.opener
	}
}

// refPairsAgain reports whether the opener pairs with another quote than its closing one: the next
// one, later past from (-1 for none), is not glued to the edit that ends at editEnd, or there is none
// and the value does not run to the end of the line.
func refPairsAgain(later, from, editEnd int, toEnd bool) bool {
	if later < 0 {
		return !toEnd
	}

	return from+later != editEnd
}

// refEditEnd returns where the core that holds the byte at i and gets a placeholder ends, or -1.
func refEditEnd(stretches []refStretch, i int) int {
	for _, st := range stretches {
		if st.edit && st.from <= i && i < st.to {
			return st.to
		}
	}

	return -1
}

// refInEdit reports whether the byte at i is in the core of a stretch that gets a placeholder.
func refInEdit(stretches []refStretch, i int) bool {
	for _, st := range stretches {
		if st.edit && st.from <= i && i < st.to {
			return true
		}
	}

	return false
}

// refAroundPlaceholders are the edits that put placeholders in place of what is around the placeholders
// of s[start:end]: each stretch between two of them, or before the first or after the last, without
// delimiters at its ends, when anything is left and it is not separators alone between two
// placeholders, with the quotes refTakeOpeners takes; toEnd is set for a value that runs to the end of
// the line.
func refAroundPlaceholders(s string, start, end int, p placeholders, toEnd bool) []refEdit {
	part := s[start:end]

	rest := s[end:]
	if i := strings.IndexByte(rest, '\n'); i >= 0 {
		rest = rest[:i]
	}

	stretches := refStretches(part)
	refTakeOpeners(part, rest, stretches, toEnd)

	var edits []refEdit

	for _, st := range stretches {
		if st.edit {
			edits = append(edits, refEdit{start: start + st.from, end: start + st.to, text: p.of(part[st.from:st.to])})
		}
	}

	return edits
}

// refWholeValue is what a name rule puts in place of a value.
func refWholeValue(value string, p placeholders) string {
	if refPlaceholder.MatchString(value) {
		return refApply(value, refAroundPlaceholders(value, 0, len(value), p, true))
	}

	return p.of(refUnquote(value))
}

// refReplaceOne is what a match becomes, or the match itself when it is to be left alone. Whether
// the match is placeholders already is asked of the production code (keepsWhole), which reads
// CompiledRegex: TestTheReferenceExpandsValuesAsTheConfigDoes holds the two regexps to one text.
func refReplaceOne(sig *Signature, re *regexp.Regexp, sets map[string][]string, s string, at int, found string, p placeholders) string {
	rest, label, labelled := found, "", false

	if refLabelled(sig) {
		if g := re.FindStringSubmatch(found); len(g) > 1 {
			rest, label, labelled = found[len(g[1]):], g[1], true
		}
	}

	if labelled && refersToAnEnv(s, at, label, rest) || refSkips(sig, sets, rest) || sig.keepsWhole(found) {
		return found
	}

	if sig.oneWord && runsIntoProse(refStandsFor(sig, re, found)) {
		return found
	}

	if sig.Replace == "" {
		return p.of(refUnquote(found))
	}

	return re.ReplaceAllString(found, strings.Replace(sig.Replace, "[REDACTED]", p.of(refUnquote(refStandsFor(sig, re, found))), 1))
}

// refSentinel marks where the placeholder goes, to read off what the template keeps around it.
const refSentinel = "\x00\x01placeholder\x01\x00"

// refStandsFor is the part of a match that [REDACTED] stands for: the match without what the
// template, filled in with the match's groups, keeps before and after the placeholder.
func refStandsFor(sig *Signature, re *regexp.Regexp, found string) string {
	start, end, _ := refStandsForAt(sig, re, found)

	return found[start:end]
}

// refStandsForAt is where in found the part is that refStandsFor returns, and whether the template
// keeps only what found starts and ends with, so that it can be told.
func refStandsForAt(sig *Signature, re *regexp.Regexp, found string) (int, int, bool) {
	filled := re.ReplaceAllString(found, strings.Replace(sig.Replace, "[REDACTED]", refSentinel, 1))

	head, tail, ok := strings.Cut(filled, refSentinel)
	if !ok || !strings.HasPrefix(found, head) || !strings.HasSuffix(found[len(head):], tail) {
		return 0, len(found), false
	}

	return len(head), len(found) - len(tail), true
}

// refUnquote is a value without one pair of the same quotes, escaped or not, around it.
func refUnquote(value string) string {
	for _, quote := range []string{`\"`, `\'`, `"`, "'"} {
		if len(value) >= 2*len(quote) && strings.HasPrefix(value, quote) && strings.HasSuffix(value, quote) {
			return strings.TrimSuffix(strings.TrimPrefix(value, quote), quote)
		}
	}

	return value
}

func (r *Redactor) refBase64(value string, p placeholders, to string) string {
	return refApply(value, r.refBase64Replacements(value, p, to))
}

// refBase64Replacements are the base64 blobs refBase64 replaces, each with its placeholder.
func (r *Redactor) refBase64Replacements(value string, p placeholders, to string) []refEdit {
	secret := func(found string) bool {
		decoded, ok := decodeBase64(found)

		return ok && r.refAnySignatureRedacts(decoded, p, to)
	}

	var edits []refEdit

	replace := func(start, end int) {
		edits = append(edits, refEdit{start: start, end: end, text: p.of(value[start:end])})
	}

	for _, c := range refBase64Candidate.FindAllStringIndex(value, -1) {
		found := value[c[0]:c[1]]
		if secret(found) {
			replace(c[0], c[1])

			continue
		}

		runs := refBase64Run.FindAllStringIndex(found, -1)
		if len(runs) < 2 {
			continue
		}

		inner := func() bool {
			if n := len(runs); n >= 3 {
				for _, in := range [][2]int{{runs[1][0], len(found)}, {0, runs[n-2][1]}, {runs[1][0], runs[n-2][1]}} {
					if secret(found[in[0]:in[1]]) {
						replace(c[0]+in[0], c[0]+in[1])

						return true
					}
				}
			}

			return false
		}

		if inner() {
			continue
		}

		for _, run := range runs {
			if secret(found[run[0]:run[1]]) {
				replace(c[0]+run[0], c[0]+run[1])
			}
		}
	}

	return edits
}

// refAnySignatureRedacts reports whether a signature that applies changes the decoded string.
func (r *Redactor) refAnySignatureRedacts(s string, p placeholders, to string) bool {
	for i := range r.config.Signatures {
		sig := &r.config.Signatures[i]
		if refApplies(sig, to) && refReplaceAll(sig, r.refRegexp(sig), r.config.SkipSets, s, p) != s {
			return true
		}
	}

	return false
}

var refCamel = regexp.MustCompile(`([a-z0-9])([A-Z])`)

func (r *Redactor) refBySignatures(key, value, redactedString string, p placeholders) string {
	named := refCamel.ReplaceAllString(key, "${1}_${2}")

	for i := range r.config.Signatures {
		s := &r.config.Signatures[i]
		if s.Part != PartName || namesASetting(named) || !r.refRegexp(s).MatchString(named) {
			continue
		}

		if s.Replace != "" {
			return strings.Replace(s.Replace, "[REDACTED]", redactedString, 1)
		}

		return redactedString
	}

	return r.refBase64(r.refSignatures(value, p, refContents), p, refLine)
}

// refKeyValue is RedactKeyValue, with the reference for each of its steps.
func (s *Session) refKeyValue(key, value string) string {
	s.mu.RLock()
	secrets := slices.Sorted(maps.Keys(s.secrets))
	s.mu.RUnlock()

	key = strings.TrimSpace(key)
	runs := refJoin(refSecretRuns(secrets, value))
	masked := refMask(value, runs, s.placeholders)
	exempt := isPlainEnv(key, masked) || refMaskedValue.MatchString(strings.TrimSpace(masked)) || refEnvNames(key, masked)

	switch {
	case alreadyRedacted.MatchString(value), secretReference.MatchString(value) && secretReference.MatchString(masked):
		return masked
	case !exempt && s.r.refBySignatures(key, "", "<named>", s.placeholders) == "<named>":
		return s.r.refBySignatures(key, value, refWholeValue(value, s.placeholders), s.placeholders)
	case len(runs) > 0 && refOnlyPlaceholders.MatchString(masked):
		return masked
	case exempt:
		return s.refTracked(value, runs, s.r.refSteps(refExemptScope(key), s.placeholders, nil))
	case isCommandEnv(key):
		return s.refTracked(value, runs, s.r.refSteps(refLine, s.placeholders, nil))
	}

	random := func(str string) []refEdit {
		var edits []refEdit
		for _, sp := range randomSpans(key, str) {
			edits = append(edits, refEdit{start: sp.start, end: sp.end, text: s.placeholders.of(str[sp.start:sp.end])})
		}

		return edits
	}

	return s.refTracked(value, runs, s.r.refSteps(refContents, s.placeholders, random))
}

// refExemptScope is the signatures the value of an exempt env goes through: the precise ones for an
// env of free text, every contents one for any other.
func refExemptScope(key string) string {
	if refFreeText.MatchString(key) && !strings.HasPrefix(key, "BITRISE_CACHE_HIT__") {
		return refFreeTextScope
	}

	return refContents
}

// refMaskedValue matches a value masked upstream, and refEnvNameList and refEnvNameListKey a list of
// names of envs and a key that says its value is one, which refSecretWord says it is not when it
// names a secret; DestinationKeys and SourceKeys are lists whatever they name.
var (
	refMaskedValue    = regexp.MustCompile(`^(?:\[REDACTED\]|\*\*\*+|<(?:unset|empty|none|null|redacted|hidden|masked|not set|secret)>)(?:(?:\\r)?\\n)*$`)
	refEnvNameList    = regexp.MustCompile(`^` + refEnvName + `(?:,\s*` + refEnvName + `)*$`)
	refEnvNameListKey = regexp.MustCompile(`^[A-Z]+(?:_[A-Z]+)*_(?:ENVS|ENV_NAMES|VARS|VARIABLES)$`)
	refListKeys       = regexp.MustCompile(`^(?:DestinationKeys|SourceKeys)$`)
	refDotenvKeysKey  = regexp.MustCompile(`^([A-Z]+(?:_[A-Z]+)*)_(?:DOT)?ENV_KEYS$`)
	refDotenvNames    = regexp.MustCompile(`^` + refDotenvName + `(?:,\s*` + refDotenvName + `)+$`)
	refFreeText       = regexp.MustCompile(`^(?:BITRISE_GIT_MESSAGE|BITRISE_GIT_COMMIT_MESSAGES|GIT_CLONE_COMMIT_MESSAGE_SUBJECT|` +
		`GIT_CLONE_COMMIT_MESSAGE_BODY|RELEASE_NOTES|ITERM_PROFILE|BITRISE_JIRA_ACCOUNT_ID|BITRISE_SECRET_FILTERING|` +
		`BITRISE_SECRET_ENVS_FILTERING|BITRISE_SECRET_ENV_KEY_LIST|BUILDKITE_MESSAGE|CI_COMMIT_MESSAGE|CI_COMMIT_TITLE|CI_COMMIT_DESCRIPTION|.*[^A-Za-z](?i:cache|version)_(?i:key)|(?i:cache|version)_(?i:key))$`)
	refSecretWord = regexp.MustCompile(`(?i)pass|pwd|secret|token|credential|auth|api|private|signing|access|crypt|license|ssh|gpg|pgp|cert|cookie|session|master|deploy|shared|server|service|client|account|storage|jwt|rsa|aes|hmac|sdk|key|pin`)
)

const (
	refEnvName    = `[A-Z]+\d*(?:_(?:[A-Z]+\d*|\d+))+`
	refDotenvName = `[A-Z]+\d*(?:_(?:[A-Z]+\d*|\d+))*`
)

func refEnvNames(key, value string) bool {
	if m := refDotenvKeysKey.FindStringSubmatch(key); m != nil && !refSecretWord.MatchString(m[1]) {
		value = strings.TrimSpace(value)

		return refEnvNameList.MatchString(value) || refDotenvNames.MatchString(value)
	}

	listKey := refListKeys.MatchString(key) || refEnvNameListKey.MatchString(key) && !refSecretWord.MatchString(key)

	return listKey && refEnvNameList.MatchString(strings.TrimSpace(value))
}

func (s *Session) refRedact(str string) string {
	s.mu.RLock()
	secrets := slices.Sorted(maps.Keys(s.secrets))
	s.mu.RUnlock()

	return s.refTracked(str, refJoin(refSecretRuns(secrets, str)), s.r.refSteps(refLine, s.placeholders, nil))
}

// refSteps are the passes that redact a string, each giving its edits: every signature that applies
// to it, base64 (with the signatures of a line, as for an env value too), and then last, if there is one.
func (r *Redactor) refSteps(to string, p placeholders, last func(string) []refEdit) []func(string) []refEdit {
	var steps []func(string) []refEdit

	for i := range r.config.Signatures {
		if sig := &r.config.Signatures[i]; refApplies(sig, to) {
			if to == refFreeTextScope {
				oneWord := *sig
				oneWord.oneWord = !sig.Precise && sig.Replace != ""
				sig = &oneWord
			}

			steps = append(steps, func(str string) []refEdit {
				return refReplacements(sig, r.refRegexp(sig), r.config.SkipSets, str, p)
			})
		}
	}

	base64 := refLine
	if to == refFreeTextScope {
		base64 = refPrecise
	}

	steps = append(steps, func(str string) []refEdit { return r.refBase64Replacements(str, p, base64) })
	if last != nil {
		steps = append(steps, last)
	}

	return steps
}

// refTracked runs the steps on str as it is, follows each byte of each run of declared secrets
// through them, masks what each run became, and runs the steps again on the result. With no declared
// secret in str they run once.
func (s *Session) refTracked(str string, runs []span, steps []func(string) []refEdit) string {
	run := func(str string, passes *[][]refEdit) string {
		for _, step := range steps {
			edits := step(str)
			if passes != nil {
				*passes = append(*passes, edits)
			}

			str = refApply(str, edits)
		}

		return str
	}

	if len(runs) > 0 {
		var passes [][]refEdit

		size := len(str)
		kept := refPlaceholder.FindAllString(str, -1)
		str = run(str, &passes)
		str = refMaskKeeping(str, refFollow(size, runs, passes), s.placeholders, kept)
	}

	return run(str, nil)
}

// refFollow marks the bytes of each run in a string of the size, carries the marks through the
// passes with refCarry, and returns what is left of each run: all from its first marked byte to its
// last.
func refFollow(size int, runs []span, passes [][]refEdit) []span {
	var regions []span

	for _, run := range runs {
		marked := make([]bool, size)
		for i := run.start; i < run.end; i++ {
			marked[i] = true
		}

		gone := false
		for _, edits := range passes {
			if marked, gone = refCarry(marked, edits); gone {
				break
			}
		}

		if first, end := refMarked(marked); !gone && first >= 0 {
			regions = append(regions, span{start: first, end: end})
		}
	}

	slices.SortFunc(regions, func(a, b span) int { return a.start - b.start })

	return regions
}

// refCarry carries the marks of one run through the edits of one pass: what takes the place of a
// marked byte is marked, and so is what is put in between two of its bytes. It reports whether one
// edit that copies nothing took all of the run, which is then gone.
func refCarry(marked []bool, edits []refEdit) ([]bool, bool) {
	first, end := refMarked(marked)
	for i := first; i < end; i++ {
		marked[i] = true
	}

	var next []bool

	last := 0

	for _, e := range edits {
		if first >= e.start && end <= e.end && !e.copies {
			return nil, true
		}

		in := slices.Contains(marked[e.start:e.end], true) || e.start == e.end && first < e.start && e.start < end

		next = append(next, marked[last:e.start]...)
		for range len(e.text) {
			next = append(next, in)
		}

		last = e.end
	}

	return append(next, marked[last:]...), false
}

// refMarked is where the first marked byte is, -1 for none, and where the last one ends.
func refMarked(marked []bool) (int, int) {
	end := len(marked)
	for end > 0 && !marked[end-1] {
		end--
	}

	return slices.Index(marked, true), end
}

// refJoin joins the spans, sorted by start, where they overlap or touch.
func refJoin(spans []span) []span {
	joined := make([]span, 0, len(spans))

	for _, sp := range spans {
		if n := len(joined); n > 0 && sp.start <= joined[n-1].end {
			joined[n-1].end = max(joined[n-1].end, sp.end)

			continue
		}

		joined = append(joined, sp)
	}

	return joined
}

// refMask puts the placeholder of what they cover in place of the regions, sorted by start, joined
// where they overlap or touch.
func refMask(str string, regions []span, p placeholders) string {
	joined := refJoin(regions)
	edits := make([]refEdit, 0, len(joined))

	for _, r := range joined {
		edits = append(edits, refEdit{start: r.start, end: r.end, text: p.of(str[r.start:r.end])})
	}

	return refApply(str, edits)
}

// refMaskKeeping is refMask that leaves each placeholder that is one of kept whole, and masks each
// stretch of a region between those on its own.
func refMaskKeeping(str string, regions []span, p placeholders, kept []string) string {
	var edits []refEdit

	for _, r := range refJoin(regions) {
		from := r.start

		for _, loc := range refPlaceholder.FindAllStringIndex(str[r.start:r.end], -1) {
			if !slices.Contains(kept, str[r.start+loc[0]:r.start+loc[1]]) {
				continue
			}

			if from < r.start+loc[0] {
				edits = append(edits, refEdit{start: from, end: r.start + loc[0], text: p.of(str[from : r.start+loc[0]])})
			}

			from = r.start + loc[1]
		}

		if from < r.end || from == r.start {
			edits = append(edits, refEdit{start: from, end: r.end, text: p.of(str[from:r.end])})
		}
	}

	return refApply(str, edits)
}

// mustNew is New for a config the test expects to be valid.
func mustNew(tb testing.TB, cfg *Config) *Redactor {
	tb.Helper()

	r, err := New(cfg)
	if err != nil {
		tb.Fatal(err)
	}

	return r
}

func equivalenceRedactor(t *testing.T) *Redactor {
	t.Helper()

	cfg, err := DefaultConfig()
	require.NoError(t, err)

	return mustNew(t, cfg)
}

func rep(s string, n int) string { return strings.Repeat(s, n) }

// signatureExamples has, by signature name, strings the signature matches. At least one of them is
// redacted by that signature alone (TestEverySignatureRedactsAnExampleNoOtherRuleDoes).
var signatureExamples = map[string][]string{ //nolint:gochecknoglobals
	"Authorization header": {
		"Authorization: Bearer abc.def.ghi",
		"authorization=abc.def",
		"Authorization: Basic dXNlcjpwYXNz",
		`"Authorization": "token abc+def/ghi~"`,
		`{\"Authorization\":\"Bearer abc\"}`,
		"Authorization:[Bearer abc]",
	},
	"Password, session or connection string": {"DB_PASS", "MYSQL_PWD", "SENTRY_DSN", "FASTLANE_SESSION", "NPM_AUTH", "auth_header", "WEBHOOK_HMAC", "PASSWORD_SALT", "SESSION_COOKIE", "MATCH_GIT_BASIC_AUTHORIZATION", "API_BEARER"},
	"Webhook URL":                            {"SLACK_WEBHOOK_URL", "TEAMS_WEBHOOK", "discordWebhookUrl"},
	"Password in prose":                      {"the passphrase is hunter2", "password => hunter2"},
	"Password after a space":                 {"with password hunter2", "PASSWORD hunter2"},
	"Labelled password":                      {"password=abc", "x.secret: abc", `"client_secret":"abc"`},
	"SonarQube token":                        {"sonar.login=" + rep("0123456789", 4), "SONAR_TOKEN: " + rep("ab12", 10)},
	"Tailscale key":                          {"tskey-auth-kAbC12CNTRL-" + rep("aB3dE6gH", 4), "tskey-api-kAbC12CNTRL-" + rep("aB3dE6gH", 4)},
	"LaunchDarkly key":                       {"sdk-" + "1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d", "api-" + "1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d", "mob-" + "1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d"},
	"Stripe webhook secret":                  {"whsec_" + rep("aB3dE6gH", 4)},
	"Grafana token":                          {"glsa_" + rep("aB3dE6gH", 4) + "_1a2b3c4d", "glc_" + rep("aB3dE6gH", 6)},
	"New Relic key":                          {"NRAK-" + rep("AB3DE6GH", 3) + "ABC", "NRII-" + rep("aB3dE6gH", 4)},
	"HubSpot private app token":              {"pat-na1-1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d"},
	"OpenAI legacy API key":                  {"sk-" + rep("aB3dE", 4) + "T3BlbkFJ" + rep("aB3dE", 4)},
	"Chargebee API key":                      {"live_" + rep("aB3dE6gH", 4), "test_" + rep("aB3dE6gH", 4)},
	"Docker login password":                  {"docker login -u ci -p hunter2 registry.example.com", `docker login --username ci -p "hunter 2"`, `docker login -u ci -p 'hun'\''ter2' registry.example.com`, "docker login -u ci -p \\\n  hunter2"},
	"curl user password":                     {"curl -u ci:hunter2 https://example.com", `curl -sS --user "ci:hunter2" https://example.com`, `curl -u 'ci:hun'\''ter2' --user-agent x https://example.com`, "curl -u ci:hunter2 -U px:hunter3 https://example.com"},
	"curl last user password":                {"curl -u ci:hunter2 --proxy-user px:hunter3 https://example.com", `curl -U "px:hunter 3" --user=ci:hunter2 https://example.com`, "curl -u <hmac@12345678> -U px:hunter3"},
	"Keystore password option":               {"jarsigner -keystore a.jks -storepass hunter2 -keypass hunter3 app.apk", "apksigner sign --ks-pass pass:hunter2 --key-pass pass:hunter3", "keytool -storepass=hunter2", `keytool -storepass "hunter 2" -v`, `apksigner sign --ks-pass "pass:hunter 2" --key-pass pass:'hunter 3'`},
	"Password in a DSN":                      {"app:hunter2@tcp(db.internal:3306)/app?parseTime=true", "root:pw@unix(/tmp/mysql.sock)/db"},
	"Option value":                           {"--db-password abc", "--client-secret abc", "--token abc", "--access-token-value abc", "--github_pat abc", "--token \\\n  abc", "--token\nabc"},
	"Key option":                             {"--api-key abc", "--json_key_data abc", "--aws-secret-key abc", "--api-key \\\n  abc", "--api-key\nabc"},
	"Bundler host credentials":               {"BUNDLE_GEMS__EXAMPLE__COM", "bundle_github__com"},
	"Keychain password":                      {"security unlock-keychain -p hunter2 build.keychain", "security import cert.p12 -k build.keychain -P hunter2"},
	"Keychain partition list password":       {"security set-key-partition-list -S apple-tool:,apple: -s -k hunter2 build.keychain"},
	"altool password":                        {"xcrun altool --upload-app -f App.ipa -u dev@example.com -p abcd-efgh-ijkl-mnop"},
	"OpenSSL password argument":              {"openssl pkcs12 -in cert.p12 -passin pass:hunter2", "-passout pass:hunter2", `-passin pass:"hunter 2" -nodes`},
	"OpenSSL quoted password argument":       {`openssl pkcs12 -in cert.p12 -passin "pass:hunter 2" -nodes`, "-passout 'pass:hunter 2'"},
	"Property list secret":                   {"<key>CodePushDeploymentKey</key><string>abc</string>", "<key>API_KEY</key>\n\t<string>abc</string>"},
	"Android resource secret":                {`<string name="mapbox_access_token">abc</string>`, `<string name="api_key" translatable="false">abc</string>`},
	"Android manifest secret":                {`<meta-data android:name="com.example.API_KEY" android:value="abc" />`},
	"npm legacy auth":                        {"_auth=ZGV2OmFiYw==", "//registry.example.com/:_auth = abc"},
	"Mapbox secret token":                    {"sk.eyJ1IjoiYWNtZSIsImEiOiJj" + rep("a1B2", 6) + "." + rep("c3D4", 6)},
	"Sentry auth token":                      {"sntrys_" + rep("a1B2c3D4", 6), "sntryu_" + rep("a1b2c3d4", 8)},
	"Config set command":                     {"aws configure set aws_secret_access_key abc", "npm config set //registry.npmjs.org/:_authToken abc"},
	"JWT":                                    {"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc-def_123"},
	"GitHub token":                           {"ghp_" + rep("a1B2", 9), "GITHUB_TOKEN=ghs_" + rep("a1B2", 9), "oauth2:gho_" + rep("a1B2", 9) + "@github.com"},
	"GitHub fine-grained token":              {"github_pat_" + rep("a1B2_", 10), "GH=github_pat_" + rep("a1B2", 6) + "_" + rep("c3D4", 15)},
	"Bitrise personal access token":          {"bitpat_" + rep("a1B2_c3-", 4), "BITRISE_PAT:bitpat_" + rep("Zx9", 10)},
	"GitLab token":                           {"glpat-" + rep("a1B2", 5)},
	"npm token":                              {"npm_" + rep("a1B2", 9), "npm_" + rep("a1B2", 12)},
	"OpenAI or Anthropic API key":            {"sk-proj-" + rep("a1B2", 6), "sk-ant-api03-" + rep("a1B2_", 5)},
	"Docker Hub token":                       {"dckr_pat_" + rep("a1B2", 6)},
	"Cloudflare API token":                   {"cfut_" + rep("aB1c", 12), "cfat_" + rep("aB1c", 12), "X-Auth-Key: cfk_" + rep("aB1c", 12), "cfast_" + rep("aB1c", 12)},
	"Cloudflare Origin CA key":               {"v1.0-" + rep("0123456789abcdef", 2)[:24] + "-" + rep("0123456789abcdef", 10)[:146]},
	"Azure client secret":                    {"abc8Q~defghijklmnopqrstuvwxyz-_.~0123456", "-p abc8Q~defghijklmnopqrstuvwxyz-_.~0123456 --tenant t"},
	"Azure connection string key": {
		"AccountName=acme;AccountKey=" + rep("Ab1+Cd2/", 11) + "==;EndpointSuffix=core.windows.net",
		"SharedAccessKeyName=root;SharedAccessKey=" + rep("Ab1+Cd2/", 5) + "abc=",
		"Endpoint=sb://acme.servicebus.windows.net/;SharedAccessSignature=sr-acme-x7Kq2Lm9",
	},
	"Google OAuth refresh token":      {"1//0" + rep("aB1c-", 12), "got 1//0" + rep("aB1c-", 12) + " back"},
	"Hugging Face token":              {"hf_" + rep("a1B2", 8) + "c3", "HUB=hf_" + rep("Zq7", 11) + "x"},
	"Shopify token":                   {"shpat_" + rep("0aB1", 8)},
	"Google OAuth client secret":      {"GOCSPX-" + rep("a1B2", 7)},
	"PyPI token":                      {"pypi-AgE" + rep("a1B2-", 12)},
	"Slack token":                     {"xox" + "b-1234567890-1234567890123-" + rep("aB1", 8), "xapp-1-A0123456789-" + rep("ab1", 8)},
	"URL credentials":                 {"https://user:pass@host.com/x", "git+ssh://deploy:abc123@gitlab.com"},
	"Signed URL token":                {"https://x.com/f?X-Amz-Signature=0123456789abcdef0123", "u?a=b&token=0123456789abcdefgh&c=d"},
	"Contains a private key":          {"-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----", "-----BEGIN PRIVATE KEY-----\nMIIabc\n-----END PRIVATE KEY-----\nimported 1 key"},
	"Unterminated private key":        {"-----BEGIN PRIVATE KEY", "-----BEGIN RSA PRIVATE KEY-----\nMIIabc"},
	"Orphaned private key body":       {rep("MIIEvQIBADANBgkqhkiG9w0B", 3) + "\n-----END PRIVATE KEY-----"},
	"Contains a PGP message":          {"-----BEGIN PGP MESSAGE-----\nabc\n-----END PGP MESSAGE-----"},
	"Token":                           {"API_TOKEN", "token", "github_Token_value", "ACCESS_TOKENS"},
	"Personal access token":           {"MY_PAT", "pat"},
	"Key":                             {"MY_KEY", "ssh_key", "APIKEY", "API_KEY_STAGING", "SIGNING_KEYS"},
	"Secret":                          {"MY_SECRET", "client_secret_id"},
	"Password":                        {"DB_PASSWORD", "passphrase", "passwd_file", "PASSCODE", "devicePasscode"},
	"Credential":                      {"CREDENTIALS", "gcp_credential"},
	"Inline key":                      {"my_api_key=abc", "AWS_SECRET_KEY: abc", `{"apiKey":"abc"}`, "-Psigning.key=abc", "key=abc"},
	"URL query key":                   {"https://maps.example.com/x?key=abc123def456", "GET /v1/x?alt=json&KEY=abc123"},
	"Inline account":                  {"account_id: 123", "my-account-id=abc"},
	"Inline token":                    {"token: abc", "x-auth-token=abc", `"access_token":"abc"`, "NPM_TOKEN_RO=abc", "access_token_v2: abc"},
	"Inline secret":                   {"secret=abc", "client_secret_key: abc", "CLIENT-SECRET=abc def"},
	"Inline password":                 {"password=abc", "PASSWD: abc", `"password": "abc"`, `{\"password\":\"abc\"}`, "db.password = my pass phrase", "passphrase => 'abc'"},
	"Inline credential":               {"credentials: abc", "credential=abc"},
	"Inline personal access token":    {"x_pat=abc", "MY_PAT: abc"},
	"AWS Access Key ID Value":         {"AKIAIOSFODNN7EXAMPLE", "xx ASIAABCDEFGHIJKLMNOP yy", "A3TXABCDEFGHIJKLMNOP"},
	"AWS Access Key ID":               {`aws_access_key_id = "AKIAIOSFODNN7EXAMPLE"`, "access_key_id=AKIAIOSFODNN7EXAMPLE", "ACCESS: ASIAABCDEFGHIJKLMNOP", "access_key_id: AIDAQ7ZEXAMPLEKEY234"},
	"AWS Account ID":                  {"aws_account_id=123456789012", `account_id: "1234-5678-9012"`, "ACCOUNT=123456789012"},
	"AWS Secret Access Key":           {`aws_secret_access_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"`, "secret=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", `SECRET_ACCESS = "` + rep("q7Zt+Lm2/", 4) + `Xk9w"`},
	"AWS Session Token":               {"aws_session_token=" + rep("abcdefghij", 12), `"SessionToken": "` + rep("A1b2C3d4E5", 12) + `"`, "aws_session_token =\n" + rep("Zq7+Lm2/Xk", 11)},
	"AWS session token by its prefix": {"creds IQoJb3JpZ2luX2Vj" + rep("Ab1+", 30), "FwoGZXIvYXdz" + rep("Ab1/", 30)},
	"Artifactory":                     {"artifactory " + rep("a", 112), "ARTIFACTORY=\"" + rep("Ab1", 38)},
	"CodeClimate":                     {"codeclimate token " + rep("0123456789abcdef", 4), "CODECLIMATE " + rep("ab", 32)},
	"Facebook access token":           {"EAACEdEose0cBAabc123"},
	"Stripe API key":                  {"sk_" + "live_0123456789abcdefghijklmn", "rk_" + "test_0123456789abcdefghijklmn"},
	"Google OAuth Key":                {"123456-abcdefghijklmnopqrstuvwxyz012345.apps.googleusercontent.com"},
	"Google Cloud API Key":            {"AIza" + "SyA1234567890abcdefghijklmnopqrstuv"},
	"Google OAuth Access Token":       {"ya29.a0Ab_cd-EF123"},
	"Square Access Token":             {"sq0atp-" + rep("a", 22)},
	"Square OAuth Secret":             {"sq0csp-" + rep("b", 43)},
	"PayPal/Braintree Access Token":   {"access_token$production$0123456789abcdef$0123456789abcdef0123456789abcdef"},
	"Amazon MWS Auth Token":           {"amzn.mws.12345678-1234-1234-1234-123456789012"},
	"Twilio API Key":                  {"SK0123456789abcdef0123456789abcdef", "sid SK0123456789ABCDEF0123456789abcdef ok"},
	"SendGrid API Key":                {"SG." + rep("a", 22) + "." + rep("b", 43)},
	"MailGun API Key":                 {"key-0123456789abcdef0123456789abcdef", "MAILGUN=key-0123456789abcdef0123456789abcdef"},
	"MailChimp API Key":               {"0123456789abcdef0123456789abcdef-us21"},
	"SSH Password":                    {"sshpass -p 'pw'", `sshpass -p "x"`, "sshpass -p pw ssh host"},
	"Outlook team":                    {"https://outlook.office.com/webhook/12345678-90ab-cdef-1234-567890abcdef@x"},
	"Sauce Token":                     {"sauce_key=12345678-1234-1234-1234-123456789012", `SAUCE_ACCESS = "12345678-1234-1234-1234-123456789012"`},
	"Slack Webhook":                   {"https://hooks.slack" + ".com/services/TABCDEFGH/BABCDEFGH/abcdefghijklmnopqrstuvwx"},
	"Username and password in URI":    {"https://user:pass@example.com/path", "ftp://bob:secret@files.example.org/x", "postgres://ci:pw#9xT@db.example.com/app"},
	"Username and password in file":   {"user=bob;pwd=1", "username=bob,password=x"},
	"NuGet API Key":                   {"oy2" + rep("a", 43)},
	"OpenWeather API Key":             {"appid=0123456789abcdef0123456789abcdef", "APPID='" + rep("ab", 16) + "'"},
	"StackHawk API Key":               {"hawk." + rep("a", 20) + "." + rep("b", 20)},
	"WP-Config":                       {"define('DB_PASSWORD', 'x');", "define( 'AUTH_KEY',  'put your unique phrase here' );"},
	"AWS cred file info":              {"aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE12", "aws_access_key_id=LKIAQ7ZEXAMPLEKEY234X"},
	"Facebook Secret Key":             {`FB_APP_SECRET="0123456789abcdef0123456789abcdef"`, `facebook.secret: '0123456789abcdef0123456789abcdef'`, `FB_APP_SIG="` + rep("0f1e2d3c", 4) + `"`},
	"Twitter Secret Key":              {`twitter_secret = "` + rep("a1b2c3d4e5", 4) + `"`, `twitter_consumer = "` + rep("q7z2m9x4k1", 4) + `"`},
	"Github Key":                      {`github_key: "` + rep("a1b2c3d4e5", 4) + `"`, `GITHUB = '` + rep("a1b2c", 7) + `'`},
	"LinkedIn Secret Key":             {`linkedin_secret="0123456789abcdef"`, `linkedin_client="q7z2m9x4k1w8v5t3"`},
}

// examplesFor returns the examples of a signature, failing when the table lacks one.
func examplesFor(t *testing.T, name string) []string {
	t.Helper()

	examples, ok := signatureExamples[name]
	require.True(t, ok, "no examples for signature %q: add some to signatureExamples", name)

	return examples
}

// variants are the ways an example may show up in a line.
func variants(example string) []string {
	return []string{
		example,
		strings.ToUpper(example),
		strings.ToLower(example),
		"prefix " + example,
		example + " suffix",
		"build step: " + example + " (done)\n",
		"héllo — " + example,
		example + " ✓",
		strings.Repeat("x ", 40) + example,
		foldToNonASCII(example, true),
		foldToNonASCII(example, false),
	}
}

// foldToNonASCII swaps the letters k and s for the non-ASCII characters regexp case folding treats as
// them, all of them or only the lower-case ones.
func foldToNonASCII(s string, all bool) string {
	var b strings.Builder

	for _, r := range s {
		switch {
		case r == 'k' || r == 'K' && all:
			b.WriteString(kelvin)
		case r == 's' || r == 'S' && all:
			b.WriteString(longS)
		default:
			b.WriteRune(r)
		}
	}

	return b.String()
}

func TestPrefilterNeverRejectsALineItsSignatureMatches(t *testing.T) {
	t.Parallel()

	r := equivalenceRedactor(t)

	for _, sig := range r.config.Signatures {
		for _, example := range examplesFor(t, sig.Name) {
			for _, v := range variants(example) {
				if !sig.CompiledRegex.MatchString(v) {
					continue
				}

				l := newLine(v)
				require.True(t, l.mayMatch(&sig), "signature %q (%s) matches %q but its prefilter rejects it",
					sig.Name, sig.Regex, v)
				l.release()
			}
		}
	}
}

func TestEverySignatureIsMatchedByAnExample(t *testing.T) {
	t.Parallel()

	r := equivalenceRedactor(t)

	var unmatched []string

	for _, sig := range r.config.Signatures {
		found := false

		for _, example := range examplesFor(t, sig.Name) {
			for _, v := range variants(example) {
				found = found || sig.CompiledRegex.MatchString(v)
			}
		}

		if !found {
			unmatched = append(unmatched, sig.Name+": "+sig.Regex)
		}
	}

	require.Empty(t, unmatched, "no example matches these signatures, so the soundness test would not exercise them")
}

func TestMostBundledSignaturesHaveAPrefilter(t *testing.T) {
	t.Parallel()

	r := equivalenceRedactor(t)

	var without []string

	for _, sig := range r.config.Signatures {
		if sig.prefilter == nil {
			without = append(without, sig.Name)
		}
	}

	t.Logf("signatures without a prefilter: %v", without)
	require.LessOrEqual(t, len(without), 4, "signatures without a prefilter run on every line: %v", without)
}

// equivalenceKeys are the env keys a value is redacted under. No name rule matches the first two, the
// second for the way it ends, so their values go through the contents signatures.
var equivalenceKeys = []string{"BUILD_LOG", "TOKEN_TTL", "SOME_KEY", "apiToken"} //nolint:gochecknoglobals

// entryKeys are the env keys a whole entry is redacted under: one of free text, whose value goes
// through the precise signatures, exempt ones, whose values go through the contents signatures and
// nothing that looks for random strings, and one that holds a command.
var entryKeys = []string{"RELEASE_NOTES", "PWD", "SIGNING_PUBLIC_KEY", "BITRISE_CACHE_HIT__gradle", "content"} //nolint:gochecknoglobals

func TestEquivalenceKeysCoverBothWaysToRedactAnEnv(t *testing.T) {
	t.Parallel()

	r := equivalenceRedactor(t)

	for i, named := range []bool{false, false, true, true} {
		key := equivalenceKeys[i]

		require.Equal(t, named, r.matchesName(key), key)
		require.Equal(t, named, r.refBySignatures(key, "ya29.a0Ab_cd-EF123", "<x>", placeholders{}) == "<x>", key)
	}
}

func TestEntryKeysCoverExemptAndCommandEnvs(t *testing.T) {
	t.Parallel()

	// Only the freeform rules, which a command env goes through and an exempt one does not, take it.
	const line = "with password hunter2"

	session := equivalenceRedactor(t).NewSession()

	for i, exempt := range []bool{true, true, true, true, false} {
		key := entryKeys[i]

		require.Equal(t, exempt, isExemptEnv(key, line), key)
		require.Equal(t, exempt, session.refKeyValue(key, line) == line, key)
		require.Equal(t, exempt, session.RedactKeyValue(key, line) == line, key)
	}

	// Only a label rule whose value runs into prose, which an exempt env takes and one of free text
	// leaves, takes it.
	const labelled = "Authorization: set it up"

	for i, freeText := range []bool{true, false, false, false} {
		key := entryKeys[i]

		require.Equal(t, freeText, isFreeTextEnv(key), key)
		require.Equal(t, freeText, session.refKeyValue(key, labelled) == labelled, key)
		require.Equal(t, freeText, session.RedactKeyValue(key, labelled) == labelled, key)
	}

	require.True(t, isCommandEnv(entryKeys[4]))
}

func TestRedactionMatchesTheReferenceOnExamples(t *testing.T) {
	t.Parallel()

	r := equivalenceRedactor(t)
	session := r.NewSession()

	for _, examples := range signatureExamples {
		for _, example := range examples {
			for _, v := range variants(example) {
				require.Equal(t, r.refContentSignatures(v, session.placeholders), r.redactContentSignatures(v, session.placeholders, nil), "content: %q", v)

				for to, sc := range map[string]scope{refLine: scopeLine, refContents: scopeContents, refPrecise: scopePrecise} {
					require.Equal(t, r.refBase64(v, session.placeholders, to), r.redactBase64(v, session.placeholders, sc, nil), "base64 for %s: %q", to, v)
				}

				require.Equal(t, session.refRedact(v), session.Redact(v), "redact: %q", v)

				for _, key := range entryKeys {
					require.Equal(t, session.refKeyValue(key, v), session.RedactKeyValue(key, v), "entry %s: %q", key, v)
				}

				for _, key := range equivalenceKeys {
					require.Equal(t, r.refBySignatures(key, v, "<x>", session.placeholders), r.redactBySignatures(key, v, "<x>", session.placeholders), "signatures of %s: %q", key, v)
				}
			}
		}
	}
}

// fragments builds generated lines: things the rules look for, near misses, base64 and noise.
func fragments() []string {
	var out []string

	for _, examples := range signatureExamples {
		out = append(out, examples...)
	}

	out = append(out,
		"key", "KEY", "token", "Token", "secret", "password", "account", "credential", "authorization", "bearer",
		"=", ":", ": ", "=>", "'", `"`, "`", " ", "  ", "\t", "\n", "\r\n", "-----", "BEGIN", "END", "PRIVATE KEY",
		"://", "@", ".", "/", "_", "-", "+", "$", "<", ">", "\\", ",", ";",
		"external/envoy/source/common/http/conn_manager_impl_1.cc", "bazel-out/k8-fastbuild/bin/external/x/y.o",
		"0123456789abcdef0123456789abcdef", rep("A", 20), rep("a1", 25), rep("Z", 100), rep("=", 3), "ey", "eyJ",
		"héllo", "—", "✓", "\u65e5\u672c\u8a9e", "K", "ſecret", "Kelvin", "ınfo",
		"$FOO", "${BAR}", `"$TOKEN"`, "token=$TOKEN", "password=${DB_PASSWORD}",
	)

	// The last four are what a rule matches and leaves: base64 of them is left too.
	for _, secret := range []string{
		"password=hunter2", "aws_access_key_id=AKIAIOSFODNN7EXAMPLE", "https://u:p@h.com/x", "ya29.a0Ab_cd-EF123",
		"Authorization: Bearer abc.def.ghi", "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----",
		"credential: true", "deploy --token --verbose", "token=$TOKEN", "token: <hmac@12345678>",
	} {
		for _, enc := range []*base64.Encoding{
			base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding,
		} {
			out = append(out, enc.EncodeToString([]byte(secret)), enc.EncodeToString([]byte("pre "+secret+" post")))
		}
	}

	return out
}

func TestRedactionMatchesTheReferenceOnGeneratedLines(t *testing.T) {
	t.Parallel()

	r := equivalenceRedactor(t)
	session := r.NewSession()
	// The last three reach over where a rule's match begins or ends.
	session.AddSecrets("hunter2", "s3cr3t-value", "AKIAIOSFODNN7EXAMPLE", "Bearer abc", "en=$TOK", "-----\nabc")

	pool := fragments()
	rng := rand.New(rand.NewSource(20261021)) //nolint:gosec // a seeded generator for reproducible test input

	n := 20000
	if testing.Short() || raceEnabled {
		n = 1000 // the race detector makes the reference several times slower; the plain run covers all
	}

	for i := range n {
		var b strings.Builder

		for range 1 + rng.Intn(6) {
			b.WriteString(pool[rng.Intn(len(pool))])

			if rng.Intn(3) == 0 {
				b.WriteString([]string{" ", "\n", "  ", "\t", "", ",", ": "}[rng.Intn(7)])
			}
		}

		line := b.String()

		require.Equal(t, r.refContentSignatures(line, session.placeholders), r.redactContentSignatures(line, session.placeholders, nil), "case %d content: %q", i, line)

		for to, sc := range map[string]scope{refLine: scopeLine, refContents: scopeContents, refPrecise: scopePrecise} {
			require.Equal(t, r.refBase64(line, session.placeholders, to), r.redactBase64(line, session.placeholders, sc, nil), "case %d base64 for %s: %q", i, to, line)
		}

		require.Equal(t, session.refRedact(line), session.Redact(line), "case %d redact: %q", i, line)

		for _, key := range entryKeys {
			require.Equal(t, session.refKeyValue(key, line), session.RedactKeyValue(key, line), "case %d entry %s: %q", i, key, line)
		}

		for _, key := range equivalenceKeys {
			require.Equal(t, r.refBySignatures(key, line, "<x>", session.placeholders), r.redactBySignatures(key, line, "<x>", session.placeholders),
				"case %d signatures of %s: %q", i, key, line)
		}
	}
}

func TestBase64CandidateScanMatchesTheRegexp(t *testing.T) {
	t.Parallel()

	rng := rand.New(rand.NewSource(7)) //nolint:gosec // a seeded generator for reproducible test input
	alphabet := []string{"a", "Z", "9", "+", "/", "_", "-", "=", " ", "\t", "\n", "\f", "\r", "\v", ".", "é", "!"}

	n := 200000
	if testing.Short() || raceEnabled {
		n = 20000
	}

	for i := range n {
		var b strings.Builder

		for range rng.Intn(70) {
			// Longer runs than the alphabet gives by chance, around the 20 character threshold.
			if rng.Intn(8) == 0 {
				b.WriteString(strings.Repeat(alphabet[rng.Intn(4)], 17+rng.Intn(6)))
			} else {
				b.WriteString(alphabet[rng.Intn(len(alphabet))])
			}
		}

		s := b.String()

		var got [][]int

		for from := 0; from < len(s); {
			start, end, ok := nextBase64Candidate(s, from)
			if !ok {
				break
			}

			got = append(got, []int{start, end})
			from = end
		}

		want := refBase64Candidate.FindAllStringIndex(s, -1)
		require.Equal(t, want, got, "case %d: %q", i, s)
	}
}

// refBySecretValues is redactBySecretValues searching for the secrets one at a time.
func refBySecretValues(secrets []string, str string, p placeholders) string {
	return refMask(str, refSecretRuns(secrets, str), p)
}

// refSecretRuns are where the secrets stand in str, but for what of them is inside a placeholder,
// sorted by start.
func refSecretRuns(secrets []string, str string) []span {
	var spans []span

	for _, secret := range secrets {
		for from := 0; from <= len(str); {
			i := strings.Index(str[from:], secret)
			if i < 0 {
				break
			}

			start := from + i
			spans = append(spans, span{start: start, end: start + len(secret)})
			from = start + 1
		}
	}

	placeholder := make([]bool, len(str))
	for _, p := range anyPlaceholder.FindAllStringIndex(str, -1) {
		for i := p[0]; i < p[1]; i++ {
			placeholder[i] = true
		}
	}

	var outside []span

	for _, sp := range spans {
		for i := sp.start; i < sp.end; i++ {
			if placeholder[i] {
				continue
			}

			if n := len(outside); n > 0 && outside[n-1].end == i && outside[n-1].start >= sp.start {
				outside[n-1].end = i + 1
			} else {
				outside = append(outside, span{start: i, end: i + 1})
			}
		}
	}

	spans = outside

	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })

	return spans
}

func TestSecretValueRedactionMatchesTheReference(t *testing.T) {
	t.Parallel()

	rng := rand.New(rand.NewSource(20261028)) //nolint:gosec // a seeded generator for reproducible test input

	// A small alphabet makes secrets overlap, repeat and contain each other often.
	word := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = "abc-"[rng.Intn(4)]
		}

		return string(b)
	}

	r := equivalenceRedactor(t)

	n := 20000
	if testing.Short() || raceEnabled {
		n = 4000
	}

	for i := range n {
		var secrets []string
		for range 1 + rng.Intn(6) {
			secrets = append(secrets, word(1+rng.Intn(5)))
		}

		// Secrets longer than maxPairSecret are searched for apart from the rest.
		if rng.Intn(4) == 0 {
			secrets = append(secrets, word(maxPairSecret+rng.Intn(3)))
		}

		session := r.NewSession()
		session.AddSecrets(secrets...)

		line := word(rng.Intn(40))

		if rng.Intn(4) == 0 {
			line = word(maxPairSecret + rng.Intn(80))
		}

		require.Equal(t, refBySecretValues(secrets, line, session.placeholders), session.RedactBySecretValues(line), "case %d: %q in %q", i, secrets, line)
	}
}

// Secrets made of what a placeholder is made of occur inside placeholders, next to them and across
// their ends.
func TestSecretValueRedactionMatchesTheReferenceAroundPlaceholders(t *testing.T) {
	t.Parallel()

	rng := rand.New(rand.NewSource(20261126)) //nolint:gosec // a seeded generator for reproducible test input
	pieces := []string{"<hmac@12345678>", "<sha256@8a8a8a8a>", "<", ">", "8", "a", "@", "hmac", "<hmac@", "8>", " "}

	text := func(n int) string {
		var b strings.Builder
		for range n {
			b.WriteString(pieces[rng.Intn(len(pieces))])
		}

		return b.String()
	}

	r := equivalenceRedactor(t)

	for i := range 4000 {
		var secrets []string

		for range 1 + rng.Intn(4) {
			if secret := text(1 + rng.Intn(3)); !anyPlaceholder.MatchString(secret) {
				secrets = append(secrets, secret)
			}
		}

		session := r.NewSession()
		session.AddSecrets(secrets...)

		line := text(rng.Intn(12))

		require.Equal(t, refBySecretValues(secrets, line, session.placeholders), session.RedactBySecretValues(line), "case %d: %q in %q", i, secrets, line)
	}
}

const (
	// growthFactor is how many times larger the large input of a measurement is than the small one.
	growthFactor = 16
	// growthRuns is how many times each input is run; the fastest run counts.
	growthRuns = 16
	// growthTries is how many measurements may fail before the cost is taken for more than linear.
	growthTries = 3
	// maxLinearGrowth is well above the 16 of a linear cost and well below the 256 of a quadratic one.
	maxLinearGrowth = 64
)

// growth is how many times longer work takes on an input growthFactor times the size. Comparing two
// sizes holds on a slow machine, where a limit in seconds would not. The inputs are built before
// anything is timed, and runs of the two sizes alternate, so that a pause of the machine slows both.
func growth[T any](size int, build func(n int) T, work func(T)) float64 {
	small, large := build(size), build(growthFactor*size)

	runtime.GC()

	fastestSmall, fastestLarge := time.Duration(math.MaxInt64), time.Duration(math.MaxInt64)

	for range growthRuns {
		fastestSmall = min(fastestSmall, timed(work, small))
		fastestLarge = min(fastestLarge, timed(work, large))
	}

	return float64(fastestLarge) / float64(max(fastestSmall, time.Microsecond))
}

func timed[T any](work func(T), input T) time.Duration {
	start := time.Now()

	work(input)

	return time.Since(start)
}

// requireLinear fails when the cost of work grows faster than linearly in every one of growthTries
// measurements: one that does in a single try was slowed by the machine.
func requireLinear[T any](t *testing.T, name string, size int, build func(n int) T, work func(T)) {
	t.Helper()

	ratios := make([]float64, 0, growthTries)

	for range growthTries {
		ratio := growth(size, build, work)
		if ratio < maxLinearGrowth {
			return
		}

		ratios = append(ratios, ratio)
	}

	t.Fatalf("%s: %v times longer on an input %d times the size, more than %d", name, ratios, growthFactor, maxLinearGrowth)
}

// A secret that overlaps itself must not cost its length at every byte of the line, nor a span for
// every occurrence of every secret.
func TestSecretsThatOverlapThemselvesAreFoundInLinearTime(t *testing.T) { //nolint:paralleltest // it measures time
	if testing.Short() || raceEnabled {
		t.Skip("measures time, which the race detector distorts; the plain run checks it")
	}

	type input struct {
		index   *secretIndex
		secrets int
		line    string
	}

	for name, build := range map[string]func(n int) (secrets []string, line string){
		"a near miss": func(n int) ([]string, string) {
			return []string{rep("b"+rep("a", 15), n/32) + "X"}, rep("b"+rep("a", 15), n/16)
		},
		"one long run":   func(n int) ([]string, string) { return []string{rep("a", n/2)}, rep("a", n) },
		"one long cycle": func(n int) ([]string, string) { return []string{rep("ab", n/4)}, rep("ab", n/2) },
		"many runs": func(n int) ([]string, string) {
			return []string{rep("a", 2), rep("a", 7), rep("a", 33), rep("a", 64), rep("a", 65), "a"}, rep("a", n)
		},
	} {
		requireLinear(t, name, 1<<16, func(n int) input {
			secrets, line := build(n)

			set := map[string]struct{}{}
			for _, s := range secrets {
				set[s] = struct{}{}
			}

			return input{index: newSecretIndex(set), secrets: len(set), line: line}
		}, func(in input) {
			require.LessOrEqual(t, len(in.index.find(in.line)), in.secrets, name)
		})
	}
}

// A line of labels that Before rejects, each in the value of the one before it, must not be read
// once for every label, nor one long rejected label once for each of its characters, nor a line of
// placeholders once for every secret found in it.
func TestRejectedMatchesAndPlaceholdersCostLinearTime(t *testing.T) { //nolint:paralleltest // it measures time
	if testing.Short() || raceEnabled {
		t.Skip("measures time, which the race detector distorts; the plain run checks it")
	}

	session := equivalenceRedactor(t).NewSession()
	session.AddSecrets("ab")

	repeated := func(unit string) func(n int) string {
		return func(n int) string { return rep(unit, n/len(unit)) }
	}

	for name, build := range map[string]func(n int) string{
		"key=[":            repeated("key=["),
		"key={":            repeated("key={"),
		`key="`:            repeated(`key="`),
		"x--token ":        repeated("x--token "),
		"placeholders":     repeated("<hmac@abababab> ab "),
		"one long option":  func(n int) string { return "x" + rep("-", n) + "token v" },
		"one long key":     func(n int) string { return "x-" + rep("a", n) + "-key v" },
		"labels, no value": func(n int) string { return rep("api_key=,key=[", n/14) },
		// Quotes left out around placeholders, each looked at against the rest of the line.
		"quoted placeholders": repeated(`token="<hmac@0123abcd>x"y `),
		"quote openers":       func(n int) string { return "password: " + rep(`"a"b<hmac@0123abcd>`, n/20) + `"` },
	} {
		requireLinear(t, name, 1<<11, build, func(line string) { require.NotEmpty(t, session.Redact(line), name) })
	}

	line := rep("<hmac@abababab> ab ", 1<<12)
	require.Equal(t, rep("<hmac@abababab> "+session.Placeholder("ab")+" ", 1<<12), session.RedactBySecretValues(line))

	requireLinear(t, "declared secrets among placeholders", 1<<11, repeated("<hmac@abababab> ab "),
		func(line string) { session.RedactBySecretValues(line) })
}

// The search by label needs the bundled rules with a Before to begin with one.
func TestBundledRulesWithABeforeBeginWithALabel(t *testing.T) {
	t.Parallel()

	r := equivalenceRedactor(t)
	with := 0

	for i := range r.config.Signatures {
		sig := &r.config.Signatures[i]
		if sig.Before == "" {
			continue
		}

		with++

		require.NotNil(t, sig.labels, sig.Name)
		require.NotNil(t, refLabel(r.refRegexp(sig)), sig.Name)
	}

	require.Positive(t, with)
}

// A regexp with an assertion is run again on each match alone, where \B at its start no longer
// holds and a later alternative matches less than the match: the label it keeps is still not hashed.
func TestAMatchTheRegexpDoesNotMatchWholeOnItsOwnHashesItsValue(t *testing.T) {
	t.Parallel()

	sig := Signature{Name: "Key", Part: PartContents, Regex: `(\Bkey=|ey=)(\w+)`, Replace: "$1[REDACTED]"}
	s := mustNew(t, &Config{Signatures: []Signature{sig}}).NewSession(WithKey("k"))

	require.Equal(t, "apikey="+s.Placeholder("abc"), s.Redact("apikey=abc"))
	require.Equal(t, s.refRedact("apikey=abc"), s.Redact("apikey=abc"))
}

// A template that puts a group elsewhere than where it stood copies it out of the part the placeholder
// takes the place of: a declared secret in that group is masked where it was copied to.
func TestADeclaredSecretATemplateCopiesIsMasked(t *testing.T) {
	t.Parallel()

	sig := Signature{Name: "Moved", Part: PartContents, Regex: `(abc)def`, Replace: "[$1][REDACTED]"}
	r := mustNew(t, &Config{Signatures: []Signature{sig}})
	none, declared := r.NewSession(WithKey("k")), r.NewSession(WithKey("k"))
	declared.AddSecrets("abc")

	for _, line := range []string{"abcdef", "x abcdef y", "abcdef,abcdef"} {
		with := declared.Redact(line)

		require.NotContains(t, with, "abc", line)
		require.Equal(t, declared.refRedact(line), with, line)
		require.Equal(t, with, declared.Redact(with), line)

		part, ok := hidesAtLeast(with, none.Redact(line))
		require.True(t, ok, "%q leaves %q in clear", line, part)
	}

	require.NotContains(t, declared.RedactKeyValue("SOME_VALUE", "abcdef"), "abc")
	require.Equal(t, declared.refKeyValue("SOME_VALUE", "abcdef"), declared.RedactKeyValue("SOME_VALUE", "abcdef"))
}

// A placeholder that was in the line stays whole when a template copies a declared secret next to it.
func TestACopiedDeclaredSecretKeepsAPlaceholderWhole(t *testing.T) {
	t.Parallel()

	for _, re := range []string{`pw=(\S+) user=(\S+)`, `\bpw=(\S+) user=(\S+)`} {
		sig := Signature{Name: "Reordered", Part: PartContents, Regex: re, Replace: "user=$2 pw=[REDACTED]"}
		s := mustNew(t, &Config{Signatures: []Signature{sig}}).NewSession(WithKey("k"))
		s.AddSecrets("alice")

		line := "pw=<hmac@0123abcd>suffix user=alice"
		got := s.Redact(line)

		require.Contains(t, got, "<hmac@0123abcd>", re)
		require.NotContains(t, got, "alice", re)
		require.Equal(t, s.refRedact(line), got, re)
	}
}

func TestTheReferenceExpandsValuesAsTheConfigDoes(t *testing.T) {
	t.Parallel()

	r := equivalenceRedactor(t)
	expanded := 0

	for i := range r.config.Signatures {
		sig := &r.config.Signatures[i]
		require.Equal(t, sig.CompiledRegex.String(), r.refRegexp(sig).String(), sig.Name)

		if strings.Contains(sig.Regex, "${value:") {
			expanded++
		}
	}

	require.Positive(t, expanded)
}

// TestTrackerFollowsRunsLikeTheReference holds the tracker to refFollow on random runs and passes of
// random edits, empty ones and ones at the ends of a run among them.
func TestTrackerFollowsRunsLikeTheReference(t *testing.T) {
	t.Parallel()

	rng := rand.New(rand.NewSource(20261127)) //nolint:gosec // a seeded generator for reproducible test input

	for i := range 20000 {
		size := 1 + rng.Intn(30)

		var runs []span

		for at := rng.Intn(3); at < size; {
			end := min(size, at+1+rng.Intn(5))
			runs = append(runs, span{start: at, end: end})
			at = end + 1 + rng.Intn(4)
		}

		tr := &tracker{runs: slices.Clone(runs)}

		var passes [][]refEdit

		for range 1 + rng.Intn(4) {
			var edits []refEdit

			for at := rng.Intn(4); at <= size; {
				end := min(size, at+rng.Intn(6))
				text := strings.Repeat("x", rng.Intn(8))
				copies := text != "" && rng.Intn(4) == 0
				edits = append(edits, refEdit{start: at, end: end, text: text, copies: copies})
				tr.add(at, end, len(text), copies)
				at = end + 1 + rng.Intn(6)
			}

			tr.apply()

			passes = append(passes, edits)
			size += sizeChange(edits)
		}

		var want []span
		if regions := refJoin(refFollow(sizeBefore(size, passes), runs, passes)); len(regions) > 0 {
			want = regions
		}

		require.Equal(t, want, tr.regions(), "case %d: %v through %v", i, runs, passes)
	}
}

func sizeChange(edits []refEdit) int {
	n := 0
	for _, e := range edits {
		n += len(e.text) - (e.end - e.start)
	}

	return n
}

func sizeBefore(size int, passes [][]refEdit) int {
	for _, edits := range passes {
		size -= sizeChange(edits)
	}

	return size
}
