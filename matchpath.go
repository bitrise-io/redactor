package redactor

import (
	"regexp"
	"regexp/syntax"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"
)

// matchPath is a cheaper way to run a signature's regexp that gives the same results.
type matchPath struct {
	// re is the regexp the path was derived from; a signature whose regexp was replaced since runs the
	// regexp itself.
	re *regexp.Regexp
	// core matches a string exactly when re does: re without the leading and trailing parts that can
	// match the empty string, like the `.*` around a freeform rule's keyword.
	core *regexp.Regexp
	// onePass is set when the groups of a match found in the whole string are the ones re finds in the
	// match alone, so a replacement needs one search instead of one per match.
	onePass bool
}

func newMatchPath(re *regexp.Regexp) *matchPath {
	tree, err := syntax.Parse(re.String(), syntax.Perl)
	if err != nil {
		return nil
	}

	p := &matchPath{re: re, core: re, onePass: !hasAssertion(tree) && !re.MatchString("")}

	if core := strip(tree); core != nil && core != tree {
		if c, err := regexp.Compile(core.String()); err == nil {
			p.core = c
		}
	}

	return p
}

func (sig *Signature) path() *matchPath {
	if p := sig.match; p != nil && p.re == sig.CompiledRegex {
		return p
	}

	return nil
}

// matches reports whether the signature's regexp matches s.
func (sig *Signature) matches(s string) bool {
	if p := sig.path(); p != nil {
		return p.core.MatchString(s)
	}

	return sig.CompiledRegex.MatchString(s)
}

// strip removes the leading and trailing parts of a concatenation that can match the empty string,
// and the groups around what is left.
func strip(re *syntax.Regexp) *syntax.Regexp {
	for {
		switch re.Op { //nolint:exhaustive // only groups and concatenations have parts to strip
		case syntax.OpCapture:
			re = re.Sub[0]

			continue
		case syntax.OpConcat:
			subs := re.Sub
			for len(subs) > 0 && optional(subs[0]) {
				subs = subs[1:]
			}

			for len(subs) > 0 && optional(subs[len(subs)-1]) {
				subs = subs[:len(subs)-1]
			}

			switch {
			case len(subs) == 0:
				return nil
			case len(subs) == 1:
				re = subs[0]

				continue
			case len(subs) < len(re.Sub):
				re = &syntax.Regexp{Op: syntax.OpConcat, Flags: re.Flags, Sub: subs}
			}
		}

		return re
	}
}

// optional reports whether re matches the empty string whatever surrounds it.
func optional(re *syntax.Regexp) bool {
	switch re.Op { //nolint:exhaustive // any other node consumes text or asserts something about it
	case syntax.OpStar, syntax.OpQuest, syntax.OpEmptyMatch:
		return true
	case syntax.OpRepeat:
		return re.Min == 0 || optional(re.Sub[0])
	case syntax.OpCapture, syntax.OpPlus:
		return optional(re.Sub[0])
	case syntax.OpConcat:
		return !slices.ContainsFunc(re.Sub, func(sub *syntax.Regexp) bool { return !optional(sub) })
	case syntax.OpAlternate:
		return slices.ContainsFunc(re.Sub, optional)
	}

	return false
}

// hasAssertion reports whether re asserts something about the text around a position, which can
// hold differently in a match taken out of its string.
func hasAssertion(re *syntax.Regexp) bool {
	switch re.Op { //nolint:exhaustive // only these look outside the text they match
	case syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText,
		syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return true
	}

	return slices.ContainsFunc(re.Sub, hasAssertion)
}

const placeholderPattern = `<(?:hmac|sha256)@[0-9a-f]{8}>`

// alreadyRedacted matches text that is nothing but placeholders, of this format or the earlier one, and
// the punctuation that may surround a value. The scheme of an Authorization header may come first.
var alreadyRedacted = regexp.MustCompile(`^(?i:(?:bearer|basic|token|digest|negotiate|ntlm|oauth)\s+)?` +
	`[\s"'\\\[\]{}(),;]*(?:` + placeholderPattern + `[\s"'\\\[\]{}(),;]*)+$`)

// onlyPlaceholders matches text that is placeholders and spaces alone.
var onlyPlaceholders = regexp.MustCompile(`^\s*(?:` + placeholderPattern + `\s*)+$`)

// userName matches the user name in front of the password of a URL.
var userName = regexp.MustCompile(`^[A-Za-z0-9._~%+-]*:`)

// anyPlaceholder matches a placeholder, in which a declared secret is not looked for.
var anyPlaceholder = regexp.MustCompile(placeholderPattern)

// urlPassword matches the start of a match that is the end of the user name of a URL, its password,
// which is a placeholder already, and the host and port after it, when a path follows them:
// token:<hmac@…>@github.com/acme/app.git. urlUserBefore matches what stands before the match then,
// the start of the user name after two slashes: https://x-access-. That much of the match is left as
// it is, as a rule took a word of the user name for its label, with the first parts of the path
// (urlPathEnd); the rest of the path, a query or a fragment after it is redacted. Without a path, or
// a first part of it to keep, what follows the @ may be the rest of the password, and is redacted.
var (
	urlPassword = regexp.MustCompile(`^[A-Za-z0-9._~%+-]*:` + placeholderPattern +
		`@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?::[0-9]{1,5})?/`)
	urlUserBefore      = regexp.MustCompile(`//[A-Za-z0-9._~%+-]*$`)
	placeholderAtStart = regexp.MustCompile(`^` + placeholderPattern)
)

// urlUserWindow is how far back the start of a URL's user name is looked for.
const urlUserWindow = 256

// maxURLPathParts is how many parts of the path after a URL's placeholder password stay: an owner
// and a repository (acme/app.git). Further parts may hold a token, as a webhook's do.
const maxURLPathParts = 2

// urlPasswordEnd returns how long the start of the match s[start:end] is that is a URL's placeholder
// password with its host, port and the first parts of its path (urlPassword, urlPathEnd), or 0.
func urlPasswordEnd(s string, start, end int) int {
	if !strings.Contains(s[start:end], ">@") || !urlUserBefore.MatchString(s[max(0, start-urlUserWindow):start]) {
		return 0
	}

	host := len(urlPassword.FindString(s[start:end]))
	if host == 0 {
		return 0
	}

	// Without a part of the path, what stays would end with the host, which another pass would not
	// know for one.
	path := urlPathEnd(s[start+host-1 : end])
	if path == 0 {
		return 0
	}

	return host - 1 + path
}

// urlPathEnd returns how long the start of path is that stays after a URL's placeholder password: up
// to maxURLPathParts parts of it, each a placeholder or a plain word (urlPathWord), up to the first
// that is neither or what follows it in the part.
func urlPathEnd(path string) int {
	at := 0

	for range maxURLPathParts {
		if at >= len(path) || path[at] != '/' {
			break
		}

		n := len(placeholderAtStart.FindString(path[at+1:]))
		if n == 0 {
			n = urlPathWord(path[at+1:])
		}

		if n == 0 {
			break
		}

		at += 1 + n
	}

	return at
}

// urlPathWord returns how long the plain word is that s starts with, or 0: letters, digits and . _ ~ -
// up to anything else (a slash, %, \, :), shorter than minHexSecret, with fewer than minDigitRuns
// runs of digits, and letters and digits between its dots, hyphens and underscores (plainPart), as
// acme, BitriseIO, app.git and ios-app are.
func urlPathWord(s string) int {
	n := 0
	for n < len(s) && isURLPathChar(s[n]) {
		n++
	}

	word := s[:n]
	if n == 0 || n >= minHexSecret || tally(word).digitRuns >= minDigitRuns {
		return 0
	}

	for piece := range strings.SplitSeq(word, ".") {
		if !plainPart.MatchString(piece) {
			return 0
		}
	}

	return n
}

func isURLPathChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("._~-", c) >= 0
}

// keepURLPassword appends what the match found becomes when its first keep bytes are a URL's
// placeholder password with its host and path (urlPasswordEnd): those stay, and the rest of what the
// placeholder takes the place of, up to end, gets placeholders around the placeholders in it, as one
// run when it has none. Where found starts in its string is at; after is what follows end on its line.
func keepURLPassword(dst []byte, found string, after lineRest, keep, end int, p placeholders, t *tracker, at int) []byte {
	if end <= keep {
		return append(dst, found...)
	}

	tail := found[keep:end]

	runs, ok := aroundPlaceholders(tail, after)
	if !ok {
		runs = []span{{start: 0, end: len(tail)}}
	}

	dst = append(dst, found[:keep]...)
	dst = redactRuns(dst, tail, runs, p, t, at+keep)

	return append(dst, found[end:]...)
}

// isDelimiter reports whether c, at an end of the text next to a placeholder, delimits it rather
// than being a part of a secret: a space, a quote or a bracket.
func isDelimiter(c byte) bool {
	return strings.IndexByte(" \t\r\n\v\f\"'`()[]{}", c) >= 0
}

func isQuote(c byte) bool { return c == '"' || c == '\'' || c == '`' }

// delimiterAfter and delimiterBefore return how long the delimiter s begins or ends with is, or 0: a
// space, a bracket, or a quote with the backslashes that escape it (\", as JSON in a string has it).
func delimiterAfter(s string) int {
	n := 0
	for n < len(s) && s[n] == '\\' {
		n++
	}

	switch {
	case n < len(s) && isQuote(s[n]):
		return n + 1
	case n == 0 && s != "" && isDelimiter(s[0]):
		return 1
	}

	return 0
}

func delimiterBefore(s string) int {
	if s == "" || !isDelimiter(s[len(s)-1]) {
		return 0
	}

	n := 1
	for isQuote(s[len(s)-1]) && n < len(s) && s[len(s)-1-n] == '\\' {
		n++
	}

	return n
}

// withoutDelimiters returns where part[start:end] begins and ends without the delimiters at its ends,
// and a comma or a semicolon after a closing quote or bracket among them. A quote at the end that
// closes one opened within what is left stays with it (0"0" of 0"0""'0), or what follows would pair
// with its opening quote the next time. opener is where the last quote left out at the start begins
// (with the backslashes that escape it), or -1.
func withoutDelimiters(part string, start, end int) (int, int, int) {
	opener := -1

	for from := start; start < end; {
		if n := delimiterAfter(part[start:end]); n > 0 {
			if isQuote(part[start+n-1]) {
				opener = start
			}

			start += n
		} else if start > from && listAfter(part[start-1], part[start]) {
			start++
		} else {
			break
		}
	}

	for start < end {
		if n := delimiterBefore(part[start:end]); n > 0 && !closesQuote(part[start:end]) {
			end -= n
		} else if n == 0 && end-2 >= start && listAfter(part[end-2], part[end-1]) {
			end--
		} else {
			break
		}
	}

	return start, end, opener
}

// closesQuote reports whether s ends in a quote that it has an even number of: one that closes a
// quote opened in s.
func closesQuote(s string) bool {
	q := s[len(s)-1]

	return isQuote(q) && strings.Count(s, string(q))%2 == 0
}

// listAfter reports whether c, after prev, separates the entries of a list: a comma or a semicolon
// after a closing quote or bracket, as in "<hmac@…>", "abc".
func listAfter(prev, c byte) bool {
	return (c == ',' || c == ';') && (isQuote(prev) || prev == ')' || prev == ']' || prev == '}')
}

// onlySeparators reports whether s holds nothing but what separates the entries of a list, a map or
// lines (, ; : = & # \ and the escapes \n, \r and \t) and delimiters.
func onlySeparators(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && (s[i+1] == 'n' || s[i+1] == 'r' || s[i+1] == 't') {
			i++

			continue
		}

		if !isDelimiter(s[i]) && strings.IndexByte(",;:=&#\\", s[i]) < 0 {
			return false
		}
	}

	return true
}

// lineAhead finds the next quote of each kind (quoteChars) and the next line break in s, at or after
// positions that do not go back, as the matches of a signature do: each search starts past where the
// last one ended, so that all of them read s once.
type lineAhead struct {
	s  string
	at [4]int // where the next one stands, len(s) for none; -1 before the first search
}

func newLineAhead(s string) *lineAhead {
	return &lineAhead{s: s, at: [4]int{-1, -1, -1, -1}}
}

func (a *lineAhead) next(from, k int) int {
	if a.at[k] < from {
		c := byte('\n')
		if k < len(quoteChars) {
			c = quoteChars[k]
		}

		a.at[k] = len(a.s)
		if j := strings.IndexByte(a.s[from:], c); j >= 0 {
			a.at[k] = from + j
		}
	}

	return a.at[k]
}

// rest is what follows a part a rule takes on its line, which starts at from.
func (a *lineAhead) rest(from int) lineRest {
	return lineRest{ahead: a, from: from}
}

// restOf is rest for a part the signature takes.
func (a *lineAhead) restOf(sig *Signature, from int) lineRest {
	return lineRest{ahead: a, from: from, toEnd: sig.toEndOfLine}
}

// lineRest is what follows a part on its line; the zero lineRest is none. toEnd is set when the
// part is a value that runs to the end of the line.
type lineRest struct {
	ahead *lineAhead
	from  int
	toEnd bool
}

// quote returns where the first quote quoteChars[k] of the rest of the line stands in it, or -1.
func (r lineRest) quote(k int) int {
	if r.ahead == nil {
		return -1
	}

	if q := r.ahead.next(r.from, k); q < r.ahead.next(r.from, len(quoteChars)) {
		return q - r.from
	}

	return -1
}

func hasPlaceholderMarker(s string) bool {
	return strings.Contains(s, RedactedMarker) || strings.Contains(s, LegacyRedactedMarker)
}

// aroundPlaceholders returns, for a part a rule redacts that has placeholders in it, the runs of it to
// put a placeholder of their own in place of: between and around the placeholders, each run without
// the delimiters at its ends (withoutDelimiters). Between two placeholders a run of separators alone
// (onlySeparators) is kept too; before the first or after the last one they may be the start or the
// end of a secret, and are redacted. A placeholder is never part of a run, so that redacting again
// changes no placeholder. A quote left out at the start of a run may be taken too (withOpeners);
// after is what follows part on its line. It is not ok when part has no placeholder.
func aroundPlaceholders(part string, after lineRest) ([]span, bool) {
	if !hasPlaceholderMarker(part) {
		return nil, false
	}

	found := anyPlaceholder.FindAllStringIndex(part, -1)
	if found == nil {
		return nil, false
	}

	var runs, openers []span

	add := func(start, end int, between bool) {
		from := start

		// A quote left out after another (";"0, ";'0) is not taken: taken, it would leave the one
		// before it to pair with a quote after it.
		start, end, opener := withoutDelimiters(part, start, end)
		if opener >= 0 && !strings.ContainsAny(part[from:opener], quoteChars) {
			openers = append(openers, span{start: opener, end: start})
		}

		if start < end && (!between || !onlySeparators(part[start:end])) {
			runs = append(runs, span{start: start, end: end})
		}
	}

	from := 0
	for i, f := range found {
		add(from, f[0], i > 0)
		from = f[1]
	}

	add(from, len(part), false)

	return withOpeners(part, after, runs, openers), true
}

// withOpeners returns the runs with each quote left out at the start of one (openers, sorted: from
// the quote to where the run begins) that, left in clear, would pair with another quote than the one
// that closes it the next time a rule reads the line: the run that begins right after it takes it,
// or it is a run of its own. That is so when the closing quote is in a run, which a placeholder takes
// the place of, and another like it follows, in part or after it on its line (the run before the
// placeholder of "<sha256@…>\t"keep me", the opening quote of "x"y<hmac@…>z)"a b"), or when it is
// after part, beyond what the rule took, and a run begins after the opener (<hmac@…>"keep me"). When
// the closing quote in a run is the last of its kind on the line, the opener is taken too, but for a
// value that runs to the end of the line (password="a"b<hmac@…>c d): what a rule reads after it the
// next time is the rest of the line, which the first pass took too. The openers are looked at from
// the last, as the closing quote may be a later one taken; a scan from the end finds the quotes after
// each, so that it all takes linear time.
func withOpeners(part string, after lineRest, runs, openers []span) []span {
	if len(openers) == 0 {
		return runs
	}

	scan := quotesAfter{part: part, at: len(part), next: [3]int{-1, -1, -1}, then: [3]int{-1, -1, -1}}
	beyond := scan
	taken := map[int]bool{}
	added := make([]span, 0, len(openers))

	for i := len(openers) - 1; i >= 0; i-- {
		o := openers[i]
		scan.back(o.end)

		quote := o.start + delimiterAfter(part[o.start:o.end]) - 1
		k := strings.IndexByte(quoteChars, part[quote])

		at := sort.Search(len(runs), func(j int) bool { return runs[j].start >= o.end })
		own := at < len(runs) && runs[at].start == o.end

		c := scan.next[k]
		end, later := laterQuote(part, after, runs, c, scan.then[k], &beyond, k)

		if c < 0 && (later < 0 || !own) || c >= 0 && !pairsAgain(taken[c], end, later, after.toEnd) {
			continue
		}

		taken[quote] = true

		if own {
			runs[at].start = o.start
		} else {
			added = append(added, o)
		}
	}

	slices.Reverse(added)

	return mergeSpans(runs, added)
}

const quoteChars = "\"'`"

// quotesAfter finds, as at moves back over part, the first two of each quote (quoteChars) at or
// after at: next and then, -1 for none.
type quotesAfter struct {
	part       string
	at         int
	next, then [3]int
}

// from returns where the first quote quoteChars[k] at or after i stands, or -1. Called with i that
// do not grow, it scans part once.
func (q *quotesAfter) from(i, k int) int {
	if i > q.at {
		if j := strings.IndexByte(q.part[i:], quoteChars[k]); j >= 0 {
			return i + j
		}

		return -1
	}

	q.back(i)

	return q.next[k]
}

func (q *quotesAfter) back(to int) {
	for q.at > to {
		q.at--
		if k := strings.IndexByte(quoteChars, q.part[q.at]); k >= 0 {
			q.next[k], q.then[k] = q.at, q.next[k]
		}
	}
}

// mergeSpans returns a and b, each sorted and apart from the other, in one sorted slice.
func mergeSpans(a, b []span) []span {
	if len(b) == 0 {
		return a
	}

	merged := make([]span, 0, len(a)+len(b))

	for len(a) > 0 || len(b) > 0 {
		if len(b) == 0 || len(a) > 0 && a[0].start < b[0].start {
			merged, a = append(merged, a[0]), a[1:]
		} else {
			merged, b = append(merged, b[0]), b[1:]
		}
	}

	return merged
}

// laterQuote returns where the run that holds the closing quote c ends (-1 for none) and where the
// next quote quoteChars[k] stands after c, past that run, in part and then after it (-1 for none);
// then is the next one after c in part.
func laterQuote(part string, after lineRest, runs []span, c, then int, beyond *quotesAfter, k int) (int, int) {
	end, later := -1, then

	if c >= 0 {
		if end = runEnd(runs, c); end >= 0 {
			later = beyond.from(end, k)
		}
	}

	if a := after.quote(k); later < 0 && a >= 0 {
		later = len(part) + a
	}

	return end, later
}

// pairsAgain reports whether an opener whose closing quote is in part would pair with another quote
// the next time: the closing one is taken, an opener taken or in a run that ends at end, and another
// like it follows past that run at later, not glued to it (0"0""" keeps its quotes after 0"0""), or
// none does and the value does not run to the end of the line (toEnd).
func pairsAgain(taken bool, end, later int, toEnd bool) bool {
	return (taken || end >= 0) && later != end && (later >= 0 || !toEnd)
}

// runEnd returns where the run that holds the byte at i ends, or -1 when none does; the runs are
// sorted.
func runEnd(runs []span, i int) int {
	if at := sort.Search(len(runs), func(j int) bool { return runs[j].end > i }); at < len(runs) && runs[at].start <= i {
		return runs[at].end
	}

	return -1
}

// redactRuns puts the placeholder of each of the runs, sorted and apart, in place of it in s, and
// tells t (when not nil) where, offset by at.
func redactRuns(dst []byte, s string, runs []span, p placeholders, t *tracker, at int) []byte {
	last := 0

	for _, r := range runs {
		placeholder := p.of(s[r.start:r.end])
		t.add(at+r.start, at+r.end, len(placeholder), false)
		dst = append(dst, s[last:r.start]...)
		dst = append(dst, placeholder...)
		last = r.end
	}

	return append(dst, s[last:]...)
}

// wholeValue is what a name rule puts in place of a value: its placeholder, or, when there are
// placeholders in it, the placeholders of the runs around them.
func wholeValue(value string, p placeholders) string {
	if runs, ok := aroundPlaceholders(value, lineRest{toEnd: true}); ok {
		return string(redactRuns(nil, value, runs, p, nil, 0))
	}

	return p.of(unquote(value))
}

// replacesOnlyPlaceholders reports whether the part of the match m of s that the signature would put
// a placeholder in place of is already placeholders. Such a match is left as it is: redacting it again
// would only change placeholders that were made elsewhere, by an earlier version or with another key.
func (sig *Signature) replacesOnlyPlaceholders(s string, m []int) bool {
	found := s[m[0]:m[1]]
	if !strings.Contains(found, RedactedMarker) && !strings.Contains(found, LegacyRedactedMarker) {
		return false
	}

	start, end, ok := sig.replaced(s, m)
	if !ok {
		return false
	}

	rest := s[start:end]

	// In the credentials of a URL a user name may stand before a redacted password.
	if end < m[1] && s[end:m[1]] == "@" {
		rest = rest[len(userName.FindString(rest)):]
	}

	return alreadyRedacted.MatchString(rest)
}

// replaced returns where in s the part of the match m (with its groups) is that [REDACTED] stands
// for: the match without what the Replace template keeps before and after it. It is not ok when
// what the template keeps is not what the match starts and ends with.
func (sig *Signature) replaced(s string, m []int) (int, int, bool) {
	if sig.Replace == "" {
		return m[0], m[1], true
	}

	before, after, _ := strings.Cut(sig.Replace, "[REDACTED]")
	head := sig.CompiledRegex.ExpandString(nil, before, s, m)
	tail := sig.CompiledRegex.ExpandString(nil, after, s, m)
	found := s[m[0]:m[1]]

	if len(head)+len(tail) > len(found) || found[:len(head)] != string(head) || found[len(found)-len(tail):] != string(tail) {
		return m[0], m[1], false
	}

	return m[0] + len(head), m[1] - len(tail), true
}

const placeholderMark = "\x00placeholder\x00"

// standsFor is where in found the part is that [REDACTED] stands for when the regexp does not match
// all of found on its own: found without what the Replace template, filled in on found, keeps before
// and after the placeholder. It is all of found, and not ok, when that can't be told.
func (sig *Signature) standsFor(found string) (int, int, bool) {
	if sig.Replace == "" {
		return 0, len(found), true
	}

	filled := sig.CompiledRegex.ReplaceAllString(found, strings.Replace(sig.Replace, "[REDACTED]", placeholderMark, 1))

	head, tail, ok := strings.Cut(filled, placeholderMark)
	if !ok || !strings.HasPrefix(found, head) || !strings.HasSuffix(found[len(head):], tail) {
		return 0, len(found), false
	}

	return len(head), len(found) - len(tail), true
}

// unquote takes off one pair of matching quotes around a value, escaped ones included, so that
// `token="abc"`, `token=abc`, `\"token\":\"abc\"` and the declared secret abc have one placeholder.
func unquote(value string) string {
	n := len(value)
	if n >= 4 && value[0] == '\\' && (value[1] == '"' || value[1] == '\'') && value[n-2] == '\\' && value[n-1] == value[1] {
		return value[2 : n-2]
	}

	if n >= 2 && (value[0] == '"' || value[0] == '\'') && value[n-1] == value[0] {
		return value[1 : n-1]
	}

	return value
}

// hasLabel reports whether the signature keeps a label, its first group, in front of the value it
// replaces. Such a value is left alone when it is only a reference to a shell variable.
func (sig *Signature) hasLabel() bool {
	return sig.Part == PartFreeform || strings.HasPrefix(sig.Replace, "$1[REDACTED]") ||
		strings.HasPrefix(sig.Replace, "${1}[REDACTED]")
}

// keepsWhole is replacesOnlyPlaceholders for a match taken out of its string.
func (sig *Signature) keepsWhole(found string) bool {
	m := sig.CompiledRegex.FindStringSubmatchIndex(found)

	return m != nil && m[0] == 0 && m[1] == len(found) && sig.replacesOnlyPlaceholders(found, m)
}

// beforeWindow is how far back a signature's Before may look: past a compilation cache key of Xcode
// (0~ and up to 90 characters), for the provider tokens.
const beforeWindow = 128

// follows reports whether what stands before the match starting at start is what the signature's
// Before asks for.
func (sig *Signature) follows(s string, start int) bool {
	return sig.before == nil || sig.before.MatchString(s[max(0, start-beforeWindow):start])
}

// skips reports whether what the match would have replaced is something the signature's Skip says to
// leave: rest is the match without the label its Replace keeps.
func (sig *Signature) skips(rest string) bool {
	return sig.skip != nil && sig.skip.MatchString(rest) || sig.skipSets != nil && sig.skipSets.MatchString(rest)
}

// labelSearch finds the matches of a signature with a Before by their label, which is cheap to find and
// to reject, where the whole regexp would read a rejected match to its end each time.
type labelSearch struct {
	re *regexp.Regexp
	// label is the group the regexp begins with, and anchored the regexp at the start of a string.
	label, anchored *regexp.Regexp
}

// newLabelSearch returns nil for a regexp that does not begin with its first group, or whose first
// group can be empty.
func newLabelSearch(re *regexp.Regexp) *labelSearch {
	tree, err := syntax.Parse(re.String(), syntax.Perl)
	if err != nil || tree.Op != syntax.OpConcat || tree.Sub[0].Op != syntax.OpCapture || tree.Sub[0].Cap != 1 {
		return nil
	}

	label, err := regexp.Compile(tree.Sub[0].String())
	if err != nil || label.MatchString("") {
		return nil
	}

	anchored, err := regexp.Compile(`\A(?:` + re.String() + `)`)
	if err != nil {
		return nil
	}

	return &labelSearch{re: re, label: label, anchored: anchored}
}

// leadsWithAssertion reports whether re may assert something about the text before a match at its
// very start (^, \b, \B), which a search that starts in the middle of a string gets wrong.
func leadsWithAssertion(re *syntax.Regexp) bool {
	switch re.Op { //nolint:exhaustive // any other node consumes text or looks ahead only
	case syntax.OpBeginLine, syntax.OpBeginText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return true
	case syntax.OpCapture, syntax.OpStar, syntax.OpPlus, syntax.OpQuest, syntax.OpRepeat:
		return leadsWithAssertion(re.Sub[0])
	case syntax.OpAlternate:
		return slices.ContainsFunc(re.Sub, leadsWithAssertion)
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			if leadsWithAssertion(sub) {
				return true
			}

			if !optional(sub) {
				return false
			}
		}
	}

	return false
}

// matchesAfterBefore returns the matches of a signature with a Before, with their groups if asked to,
// at most limit of them unless it is negative. After a match Before rejects the search goes on where
// its label ends, or one character after its start when the regexp does not begin with a label.
func (sig *Signature) matchesAfterBefore(s string, groups bool, limit int) [][]int {
	search := sig.labels
	if search == nil || search.re != sig.CompiledRegex {
		return sig.matchesAfterBeforeUnlabelled(s, groups, limit)
	}

	var matches [][]int

	for from := 0; from < len(s) && len(matches) != limit; {
		label := search.label.FindStringIndex(s[from:])
		if label == nil {
			break
		}

		start := from + label[0]
		_, width := utf8.DecodeRuneInString(s[start:])

		if !sig.follows(s, start) {
			from = max(from+label[1], start+width)

			continue
		}

		var m []int
		if groups {
			m = search.anchored.FindStringSubmatchIndex(s[start:])
		} else {
			m = search.anchored.FindStringIndex(s[start:])
		}

		if m == nil {
			from = start + width

			continue
		}

		for i := range m {
			if m[i] >= 0 {
				m[i] += start
			}
		}

		matches = append(matches, m)
		from = max(m[1], start+width)
	}

	return matches
}

// matchesAfterBeforeUnlabelled is matchesAfterBefore for a regexp that does not begin with a label.
// It reads every rejected match to its end, so a line of them nested in each other costs its length
// for each.
func (sig *Signature) matchesAfterBeforeUnlabelled(s string, groups bool, limit int) [][]int {
	var matches [][]int

	for from := 0; from < len(s) && len(matches) != limit; {
		var m []int
		if groups {
			m = sig.CompiledRegex.FindStringSubmatchIndex(s[from:])
		} else {
			m = sig.CompiledRegex.FindStringIndex(s[from:])
		}

		if m == nil {
			break
		}

		for i := range m {
			if m[i] >= 0 {
				m[i] += from
			}
		}

		_, width := utf8.DecodeRuneInString(s[m[0]:])
		next := m[0] + max(width, 1)

		if sig.follows(s, m[0]) {
			matches = append(matches, m)
			from = max(m[1], next)
		} else {
			from = next
		}
	}

	return matches
}

func (sig *Signature) allMatches(s string, groups bool) [][]int {
	switch {
	case sig.before != nil:
		return sig.matchesAfterBefore(s, groups, -1)
	case groups:
		return sig.CompiledRegex.FindAllStringSubmatchIndex(s, -1)
	default:
		return sig.CompiledRegex.FindAllStringIndex(s, -1)
	}
}

// replaceAllMatches replaces every match of the signature in s with its placeholder, and tells t
// (when not nil) where it put each.
func replaceAllMatches(sig *Signature, s string, p placeholders, t *tracker) string {
	if path := sig.path(); path != nil && path.onePass {
		return replaceInOnePass(sig, s, p, t)
	}

	matches := sig.allMatches(s, false)
	if matches == nil {
		return s
	}

	b := make([]byte, 0, len(s)+len(matches)*len(RedactedMarker))
	last := 0
	ahead := newLineAhead(s)
	kept := newPlaceholderSpans(s)

	for _, m := range matches {
		found := s[m[0]:m[1]]
		b = append(b, s[last:m[0]]...)
		last = m[1]

		out, start, end, copies := sig.replaceFound(s, m[0], found, p)
		if out == found {
			b = append(b, found...)

			continue
		}

		if from, to, cut := kept.outside(m[0]+start, m[0]+end); cut {
			b = redactOutside(b, s, m, from, to, ahead.restOf(sig, to), p, t)

			continue
		}

		if copies {
			out = sig.copyKeepingPlaceholders(found, out, ahead.restOf(sig, m[1]), p)
		}

		if keep := urlPasswordEnd(s, m[0], m[1]); keep > 0 {
			if copies {
				end = len(found)
			}

			b = keepURLPassword(b, found, ahead.rest(m[0]+end), keep, end, p, t, m[0])

			continue
		}

		if runs, ok := aroundPlaceholders(found[start:end], ahead.restOf(sig, m[0]+end)); ok && !copies {
			b = append(b, found[:start]...)
			b = redactRuns(b, found[start:end], runs, p, t, m[0]+start)
			b = append(b, found[end:]...)

			continue
		}

		t.add(m[0]+start, m[0]+end, len(out)-start-(len(found)-end), copies)
		b = append(b, out...)
	}

	return string(append(b, s[last:]...))
}

// replaceFound is what a match becomes, with its groups taken from the match on its own, where in
// found the part is that the placeholder took the place of, and whether what took its place may have
// a copy of some of that part in it: it may when what the template keeps is not what found starts and
// ends with, and that part is then all of found. A caller puts placeholders around the ones already
// in that part (aroundPlaceholders).
func (sig *Signature) replaceFound(s string, at int, found string, p placeholders) (string, int, int, bool) {
	// A match whose value is a bare shell variable reference carries no literal secret — leave it
	// intact instead of over-redacting.
	rest := found

	if sig.hasLabel() {
		if m := sig.CompiledRegex.FindStringSubmatch(found); len(m) > 1 {
			rest = found[len(m[1]):]

			if refersToAnEnv(s, at, m[1], rest) {
				return found, 0, 0, false
			}
		}
	}

	if sig.skips(rest) {
		return found, 0, 0, false
	}

	m := sig.CompiledRegex.FindStringSubmatchIndex(found)
	whole := m != nil && m[0] == 0 && m[1] == len(found)

	if whole && sig.replacesOnlyPlaceholders(found, m) {
		return found, 0, 0, false
	}

	start, end, ok := sig.replacedPart(found, m, whole)
	if sig.oneWord && runsIntoProse(found[start:end]) {
		return found, 0, 0, false
	}

	replace := p.of(unquote(found[start:end]))
	if sig.Replace == "" {
		return replace, 0, len(found), false
	}

	return sig.CompiledRegex.ReplaceAllString(found, strings.Replace(sig.Replace, "[REDACTED]", replace, 1)), start, end, !ok
}

// replacedPart is where in found the part is that the placeholder takes the place of: from its groups
// m when the regexp matches all of found on its own (whole), else as standsFor tells it.
func (sig *Signature) replacedPart(found string, m []int, whole bool) (int, int, bool) {
	if whole {
		return sig.replaced(found, m)
	}

	return sig.standsFor(found)
}

// leavesInOnePass reports whether the match m of s, with its groups, is to be left as it is.
func (sig *Signature) leavesInOnePass(s string, m []int) bool {
	found := s[m[0]:m[1]]

	// Group 1 is taken as it was from the match alone: its length from the match start, and empty
	// when it did not take part.
	if sig.hasLabel() && len(m) > 3 {
		group := 0
		if m[2] >= 0 {
			group = m[3] - m[2]
		}

		if refersToAnEnv(s, m[0], found[:group], found[group:]) || sig.skips(found[group:]) {
			return true
		}
	} else if sig.skips(found) {
		return true
	}

	if start, end, _ := sig.replaced(s, m); sig.oneWord && runsIntoProse(s[start:end]) {
		return true
	}

	return sig.replacesOnlyPlaceholders(s, m)
}

// replaceInOnePass is what replaceAllMatches does, with the matches and their groups taken from one search.
func replaceInOnePass(sig *Signature, s string, p placeholders, t *tracker) string {
	matches := sig.allMatches(s, true)
	if matches == nil {
		return s
	}

	b := make([]byte, 0, len(s)+len(matches)*len(RedactedMarker))
	last := 0
	ahead := newLineAhead(s)
	kept := newPlaceholderSpans(s)

	for _, m := range matches {
		found := s[m[0]:m[1]]
		b = append(b, s[last:m[0]]...)
		last = m[1]

		if sig.leavesInOnePass(s, m) {
			b = append(b, found...)

			continue
		}

		start, end, ok := sig.replaced(s, m)
		if from, to, cut := kept.outside(start, end); cut {
			b = redactOutside(b, s, m, from, to, ahead.restOf(sig, to), p, t)

			continue
		}

		if keep := urlPasswordEnd(s, m[0], m[1]); keep > 0 {
			if !ok {
				end = m[1]
			}

			b = keepURLPassword(b, s[m[0]:m[1]], ahead.rest(end), keep, end-m[0], p, t, m[0])

			continue
		}

		if runs, has := aroundPlaceholders(s[start:end], ahead.restOf(sig, end)); has && ok {
			b = append(b, s[m[0]:start]...)
			b = redactRuns(b, s[start:end], runs, p, t, start)
			b = append(b, s[end:m[1]]...)

			continue
		}

		replace := p.of(unquote(s[start:end]))
		if runs, has := aroundPlaceholders(s[start:end], ahead.restOf(sig, end)); has && !ok {
			replace = string(redactRuns(nil, s[start:end], runs, p, nil, 0))
		}

		before := len(b)

		if sig.Replace == "" {
			b = append(b, replace...)
		} else {
			b = sig.CompiledRegex.ExpandString(b, sig.withPart(replace), s, m)
		}

		t.add(start, end, len(b)-before-(start-m[0])-(m[1]-end), !ok)
	}

	return string(append(b, s[last:]...))
}

// copyKeepingPlaceholders is out, what found becomes with a template that may copy what it replaces,
// with the placeholders in found kept and placeholders of their own around them.
func (sig *Signature) copyKeepingPlaceholders(found, out string, after lineRest, p placeholders) string {
	runs, has := aroundPlaceholders(found, after)
	if !has {
		return out
	}

	return sig.CompiledRegex.ReplaceAllString(found, sig.withPart(string(redactRuns(nil, found, runs, p, nil, 0))))
}

// withPart is the signature's Replace with part in place of [REDACTED], a $ in it escaped.
func (sig *Signature) withPart(part string) string {
	return strings.Replace(sig.Replace, "[REDACTED]", strings.ReplaceAll(part, "$", "$$"), 1)
}

// placeholderSpans are the placeholders of a string, so that a match that cuts one is kept out of it.
type placeholderSpans struct {
	found [][]int
	at    int
}

func newPlaceholderSpans(s string) *placeholderSpans {
	if !hasPlaceholderMarker(s) {
		return &placeholderSpans{}
	}

	return &placeholderSpans{found: anyPlaceholder.FindAllStringIndex(s, -1)}
}

// outside returns start and end moved out of a placeholder that either one cuts, and whether one
// did. The spans it is asked about do not go back, so that it reads the placeholders once.
func (ps *placeholderSpans) outside(start, end int) (int, int, bool) {
	for ps.at < len(ps.found) && ps.found[ps.at][1] <= start {
		ps.at++
	}

	cut := false
	if ps.at < len(ps.found) && ps.found[ps.at][0] < start {
		start, cut = ps.found[ps.at][1], true
	}

	for j := ps.at; j < len(ps.found) && ps.found[j][0] < end; j++ {
		if end < ps.found[j][1] {
			end, cut = ps.found[j][0], true

			break
		}
	}

	return start, end, cut
}

// redactOutside appends what the match m of s becomes when what it replaces cuts a placeholder: only
// s[from:to], what it replaces outside the placeholders, is redacted, around the placeholders in it,
// and the rest of the match stays as it is. Replace's template is not used, as it may not keep the
// placeholder whole.
func redactOutside(dst []byte, s string, m []int, from, to int, after lineRest, p placeholders, t *tracker) []byte {
	if from >= to {
		return append(dst, s[m[0]:m[1]]...)
	}

	dst = append(dst, s[m[0]:from]...)

	if runs, has := aroundPlaceholders(s[from:to], after); has {
		dst = redactRuns(dst, s[from:to], runs, p, t, from)
	} else {
		placeholder := p.of(unquote(s[from:to]))
		t.add(from, to, len(placeholder), false)
		dst = append(dst, placeholder...)
	}

	return append(dst, s[to:m[1]]...)
}
