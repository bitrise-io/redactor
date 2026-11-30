// nolint: testpackage
package redactor

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// goldenSpan is a run of placeholders, P, that redactor v1.0.0 put in place of the bytes of an
// input from F to T.
type goldenSpan struct {
	F int    `json:"f"`
	T int    `json:"t"`
	P string `json:"p"`
}

// goldenRecord is where v1.0.0 put placeholders in the input of the golden corpus with the id ID:
// testdata/v1golden/v1.0.0.jsonl.gz, written by testdata/v1golden from v1.0.0 itself.
type goldenRecord struct {
	ID    string       `json:"id"`
	Spans []goldenSpan `json:"r,omitempty"`
}

func goldenRecords(tb testing.TB) map[string]goldenRecord {
	tb.Helper()

	f, err := os.Open("testdata/v1golden/v1.0.0.jsonl.gz")
	require.NoError(tb, err)

	defer f.Close()

	zr, err := gzip.NewReader(f)
	require.NoError(tb, err)

	records := map[string]goldenRecord{}

	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 1<<20), 64<<20)

	for sc.Scan() {
		var rec goldenRecord
		require.NoError(tb, json.Unmarshal(sc.Bytes(), &rec))

		_, dup := records[rec.ID]
		require.False(tb, dup, "the golden corpus has %s twice", rec.ID)

		records[rec.ID] = rec
	}

	require.NoError(tb, sc.Err())

	return records
}

// version1Output is what v1.0.0 made of in: in with the spans in place of what they stand for.
func version1Output(in string, spans []goldenSpan) string {
	var b strings.Builder

	at := 0
	for _, sp := range spans {
		b.WriteString(in[at:sp.F])
		b.WriteString(sp.P)
		at = sp.T
	}

	b.WriteString(in[at:])

	return b.String()
}

// outputPiece is a piece of an output: text kept from the input, or placeholders (one or more next
// to each other), which stand for the input between the kept text around them.
type outputPiece struct {
	text        string
	placeholder bool
	// from and to are where in the input the piece stands: for kept text, its copy; for placeholders,
	// what they took the place of, which may be nothing or a placeholder of the input.
	from, to int
}

// alignOutput finds the pieces of out in the input in: the kept text at the start and at the end of
// out where in starts and ends with it, and every other piece of kept text at the first place after
// the piece before it. It is not ok when out is not in made of kept text and placeholders in place of
// other text.
func alignOutput(in, out string) ([]outputPiece, bool) {
	pieces := outputPieces(out)
	at := 0

	for i := range pieces {
		p := &pieces[i]
		if p.placeholder {
			p.from = at

			continue
		}

		from, ok := placeKept(in, p.text, at, i == 0, i == len(pieces)-1)
		if !ok {
			return nil, false
		}

		p.from, p.to = from, from+len(p.text)

		if i > 0 && pieces[i-1].placeholder {
			pieces[i-1].to = p.from
		}

		at = p.to
	}

	switch n := len(pieces); {
	case n == 0:
		return nil, in == ""
	case pieces[n-1].placeholder:
		pieces[n-1].to = len(in)
	case pieces[n-1].to != len(in):
		return nil, false
	}

	return pieces, true
}

// outputPieces splits out into kept text and runs of placeholders.
func outputPieces(out string) []outputPiece {
	var pieces []outputPiece

	last := 0
	for _, loc := range anyPlaceholder.FindAllStringIndex(out, -1) {
		if loc[0] > last {
			pieces = append(pieces, outputPiece{text: out[last:loc[0]]})
		}

		if n := len(pieces); n > 0 && pieces[n-1].placeholder {
			pieces[n-1].text += out[loc[0]:loc[1]]
		} else {
			pieces = append(pieces, outputPiece{text: out[loc[0]:loc[1]], placeholder: true})
		}

		last = loc[1]
	}

	if last < len(out) {
		pieces = append(pieces, outputPiece{text: out[last:]})
	}

	return pieces
}

// placeKept returns where the kept text stands in the input, from the offset at on: at its start for the first
// piece, at the end for the last.
func placeKept(in, text string, at int, first, last bool) (int, bool) {
	switch {
	case first:
		return 0, strings.HasPrefix(in, text) && (!last || len(in) == len(text))
	case last:
		return len(in) - len(text), strings.HasSuffix(in, text) && len(in)-len(text) >= at
	}

	idx := strings.Index(in[at:], text)

	return at + idx, idx >= 0
}

// removedBytes marks the bytes of in that a placeholder of v1.0.0 took the place of. It is not ok
// when the spans are not in order within in.
func removedBytes(in string, spans []goldenSpan) ([]bool, bool) {
	removed := make([]bool, len(in))
	at := 0

	for _, sp := range spans {
		if sp.F < at || sp.T < sp.F || sp.T > len(in) || !anyPlaceholder.MatchString(sp.P) {
			return nil, false
		}

		for i := sp.F; i < sp.T; i++ {
			removed[i] = true
		}

		at = sp.T
	}

	return removed, true
}

// keptByDesign reports whether the kept piece of the 1.0.1 output may hold the bytes of in from start
// to end that 1.0.0 removed, as the README says: the delimiters next to a placeholder that a rule
// took with it (spaces, quotes, brackets, and a comma or a semicolon after a closing quote or
// bracket), and between two placeholders a piece of separators alone. It reads them with the
// reference's regexps.
func keptByDesign(pieces []outputPiece, i, start, end int) bool {
	p := pieces[i]
	before := i > 0 && pieces[i-1].placeholder
	after := i < len(pieces)-1 && pieces[i+1].placeholder

	if before && after && refSeparatorsOnly.MatchString(p.text) {
		return true
	}

	lead, trail := 0, len(p.text)
	if before {
		lead = len(refLeadingDelimiters.FindString(p.text))
	}

	if after {
		trail -= len(refTrailingDelimiters.FindString(p.text))
	}

	return end-p.from <= lead || start-p.from >= trail
}

// goldenException is a kind of text 1.0.1 deliberately keeps where 1.0.0 removed it: what 1.0.0 took
// for a secret and is none, as build logs showed. covers returns how much of the input, from start,
// is such text, given what stands before start; envKey, when not nil, is what the key of an env
// entry must match for it, and only an env entry has it then.
type goldenException struct {
	why    string
	envKey func(key string) bool
	covers func(in string, start int) int
}

// goldenEnvNameListKey is a key that says its value is a list of names of envs: its last word is
// keys, envs, names, vars or variables, and no word of it names a secret.
func goldenEnvNameListKey(key string) bool {
	words := strings.ToLower(regexp.MustCompile(`([a-z0-9])([A-Z])`).ReplaceAllString(key, "${1}_${2}"))
	last := words[strings.LastIndexByte(words, '_')+1:]

	if last != "keys" && last != "envs" && last != "names" && last != "vars" && last != "variables" {
		return false
	}

	for _, w := range []string{"pass", "pwd", "secret", "token", "credential", "auth", "api", "private", "signing", "access",
		"crypt", "license", "ssh", "gpg", "pgp", "cert", "cookie", "session"} {
		if strings.Contains(words, w) {
			return false
		}
	}

	return true
}

func anyKey(string) bool { return true }

// matchAfter returns covers for an exception whose text matches kept, after what matches before (or
// anything when before is nil).
func matchAfter(before, kept *regexp.Regexp) func(string, int) int {
	return func(in string, start int) int {
		if before != nil && !before.MatchString(in[:start]) {
			return 0
		}

		if loc := kept.FindStringSubmatchIndex(in[start:]); loc != nil {
			if len(loc) > 2 && loc[3] >= 0 {
				return loc[3]
			}

			return loc[1]
		}

		return 0
	}
}

const goldenPathChars = `[^\s"'=:,;(\[{<>|]`

var goldenExceptions = []goldenException{ //nolint:gochecknoglobals
	{"the host and path after a URL's password that is a placeholder already", nil, matchAfter(
		regexp.MustCompile(`//[A-Za-z0-9._~%+-]*:<(?:hmac|sha256)@[0-9a-f]{8}>$`),
		regexp.MustCompile(`^@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?:[/?#][^\s"'@]*)?`))},
	{"a value masked upstream", anyKey, matchAfter(regexp.MustCompile(`^\s*$`),
		regexp.MustCompile(`^(?:\[REDACTED\]|\*{3,}|<(?:unset|empty|none|null|redacted|hidden|masked|not set|secret)>)\s*$`))},
	{"names of envs under a key that says so", goldenEnvNameListKey, matchAfter(regexp.MustCompile(`^\s*$`),
		regexp.MustCompile(`^[A-Z]+[0-9]*(?:_[A-Z0-9]+)+(?:,\s*[A-Z]+[0-9]*(?:_[A-Z0-9]+)+)*\s*$`))},
	{"the next entry of an env dump", nil, matchAfter(regexp.MustCompile(`[:=]\s*$`),
		regexp.MustCompile(`^((?:[A-Z][A-Z0-9_]{2,}|[a-z]+(?:_[a-z]+)+):(?:\[REDACTED\]|\*{3,}|~?/[A-Za-z0-9._-]+/[A-Za-z0-9._/:-]*\]?|(?i:true|false|null|yes|no)|[0-9]{1,4})?)(?:$|\s)`))},
	{"the rest of an absolute path after a dot directory", anyKey, matchAfter(
		regexp.MustCompile(`(?:^|[\s"'=:,;(\[{<>|])~?/`+goldenPathChars+`*/\.`+goldenPathChars+`*$`),
		regexp.MustCompile(`^`+goldenPathChars+`+`))},
	{"a file name in an absolute path up to its extension", anyKey, matchAfter(
		regexp.MustCompile(`(?:^|[\s"'=:,;(\[{<>|])~?/`+goldenPathChars+`*\.$`),
		regexp.MustCompile(`^([A-Za-z0-9+_-]+\.[A-Za-z]{1,16})(?:$|[\s"'=:,;()\[\]{}<>|])`))},
	{"a git object a forge URL names", anyKey, matchAfter(
		regexp.MustCompile(`//[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?:/[A-Za-z0-9_][A-Za-z0-9_.-]*){2,}/(?:-/)?(?:commits?|tree|blob|compare|releases/tag)/(?:[0-9a-f]{7,64}\.\.\.?)?$`),
		regexp.MustCompile(`^([0-9a-f]{7,64})(?:$|[^0-9a-f])`))},
	// 1.0.0 took the words of the path with the object where one of them was no word to it (-).
	{"a forge URL that names a git object", anyKey, matchAfter(
		regexp.MustCompile(`//[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.$`),
		regexp.MustCompile(`^([A-Za-z0-9-]+(?:/[A-Za-z0-9_][A-Za-z0-9_.-]*){2,}/(?:-/)?(?:commits?|tree|blob|compare|releases/tag)/[0-9a-f]{7,64})(?:$|[^0-9a-f])`))},
	// 1.0.0 took an owner that is a word, or the slash before the name, with the name.
	{"the name of a repository before .git", anyKey, matchAfter(regexp.MustCompile(`[/:]$`),
		regexp.MustCompile(`^((?:[A-Za-z][A-Za-z0-9_-]*/)*[^/\s:@]+)\.git(?:$|[/\s"'#?@)\]}>,;])`))},
	{"the name of a repository before .git", anyKey, matchAfter(nil,
		regexp.MustCompile(`^(/[^/\s:@]+)\.git(?:$|[/\s"'#?@)\]}>,;])`))},
	{"a path to a file after an Authorization label", nil, matchAfter(regexp.MustCompile(`(?i)authorization[^A-Za-z0-9]*$`),
		regexp.MustCompile(`^((?:~|\.{0,2}/)[A-Za-z0-9._/-]*\.[A-Za-z]{1,10})(?:$|[\s"'])`))},
	{"a token prefix glued to a letter or a digit", nil, matchAfter(regexp.MustCompile(`[A-Za-z0-9]$`),
		regexp.MustCompile(`^(?:hf_|gh[pousr]_|github_pat_|gl[a-z]+-|npm_|bitpat_)[A-Za-z0-9_.-]+`))},
}

// TestRedactsAtLeastWhatVersion1Did holds the redactor to invariant 1 of 1.0.1: on the inputs of the
// golden corpus, no byte that 1.0.0 removed is left in clear, but for what keptByDesign allows next
// to placeholders and the goldenExceptions, which each must be needed. Every record of the corpus
// must be of an input goldenInputs builds, and every input that is always kept must have one.
func TestRedactsAtLeastWhatVersion1Did(t *testing.T) {
	t.Parallel()

	cfg, err := DefaultConfig()
	require.NoError(t, err)

	r := mustNew(t, cfg)
	used := map[string]int{}
	records := goldenRecords(t)
	found := map[string]bool{}
	checked := 0

	require.NotEmpty(t, records)

	for _, in := range goldenInputs(t) {
		rec, ok := records[in.ID]
		if !ok {
			if in.Always {
				t.Errorf("%s %s %q %q: no record in the golden corpus; write it again (see golden_inputs_test.go)", in.Src, in.Mode, in.Key, in.In)
			}

			continue
		}

		found[in.ID] = true
		checked++

		s := r.NewSession(WithKey("golden"))
		s.AddSecrets(in.Secrets...)

		got := s.Redact(in.In)
		if in.Mode == "kv" {
			got = s.RedactKeyValue(in.Key, in.In)
		}

		if left, why, ok := keepsWhatVersion1Removed(in, rec.Spans, got); !ok {
			t.Errorf("%s %s %q %q: 1.0.0 made %q, now %q, which leaves %q", in.Src, in.Mode, in.Key, in.In,
				version1Output(in.In, rec.Spans), got, left)
		} else if why != "" {
			used[why]++
		}
	}

	for id := range records {
		if !found[id] {
			t.Errorf("the golden corpus has a record of %s, which is no input goldenInputs builds; write it again (see golden_inputs_test.go)", id)
		}
	}

	for _, e := range goldenExceptions {
		if used[e.why] == 0 {
			t.Errorf("no input of the golden corpus needs the exception for %s", e.why)
		}
	}

	t.Logf("%d inputs; kept by exception: %v", checked, used)
}

// keepsWhatVersion1Removed returns the first stretch of the input that the spans of 1.0.0 removed
// and the 1.0.1 output got leaves in clear, and not ok, or the exception that allowed what it left.
// It is not ok either when the output is not the input with placeholders in place of some of it.
func keepsWhatVersion1Removed(in goldenInput, spans []goldenSpan, got string) (string, string, bool) {
	removed, okOld := removedBytes(in.In, spans)
	gotPieces, okGot := alignOutput(in.In, got)

	if !okOld || !okGot {
		return "output not aligned with the input", "", false
	}

	why := ""

	for i, p := range gotPieces {
		if p.placeholder {
			continue
		}

		for start := p.from; start < p.to; start++ {
			if !removed[start] {
				continue
			}

			end := start
			for end < p.to && removed[end] {
				end++
			}

			if !keptByDesign(gotPieces, i, start, end) {
				e := exceptionFor(in, start, end)
				if e == "" {
					return in.In[start:end], "", false
				}

				why = e
			}

			start = end
		}
	}

	return "", why, true
}

// exceptionFor returns the exception that covers the input from start to end, or "".
func exceptionFor(in goldenInput, start, end int) string {
	for _, e := range goldenExceptions {
		if e.envKey != nil && (in.Mode != "kv" || !e.envKey(in.Key)) {
			continue
		}

		if e.covers(in.In, start) >= end-start {
			return e.why
		}
	}

	return ""
}
