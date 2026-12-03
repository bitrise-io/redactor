// nolint: testpackage
package redactor

import (
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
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
// testdata/v1golden/v1.0.0.jsonl.gz, written by testdata/v1golden from v1.0.0 itself. Its last
// record, with the id goldenManifestID, has in Sum the goldenInputsSum of all the inputs it was
// written from, those 1.0.0 left as they were included.
type goldenRecord struct {
	ID    string       `json:"id"`
	Spans []goldenSpan `json:"r,omitempty"`
	Sum   string       `json:"sum,omitempty"`
}

const goldenManifestID = "inputs"

// goldenInputsSum is the sha256 of the ids of the inputs, in their order, a line each.
func goldenInputsSum(inputs []goldenInput) string {
	h := sha256.New()
	for _, in := range inputs {
		h.Write([]byte(in.ID + "\n"))
	}

	return hex.EncodeToString(h.Sum(nil))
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
// the piece before it, or with fromEnd at the last place before the piece after it. It is not ok
// when out is not in made of kept text and placeholders in place of other text.
func alignOutput(in, out string, fromEnd bool) ([]outputPiece, bool) {
	pieces := outputPieces(out)
	n := len(pieces)

	if n == 0 {
		return nil, in == ""
	}

	if n == 1 {
		pieces[0].to = len(in)

		return pieces, pieces[0].placeholder || in == out
	}

	first, last := pieces[0], pieces[n-1]
	lo, hi := 0, len(in)

	if !first.placeholder {
		if !strings.HasPrefix(in, first.text) {
			return nil, false
		}

		pieces[0].to, lo = len(first.text), len(first.text)
	}

	if !last.placeholder {
		if !strings.HasSuffix(in, last.text) || len(in)-len(last.text) < lo {
			return nil, false
		}

		pieces[n-1].from, pieces[n-1].to, hi = len(in)-len(last.text), len(in), len(in)-len(last.text)
	}

	if !placeMiddle(in, pieces, lo, hi, fromEnd) {
		return nil, false
	}

	placePlaceholders(pieces, len(in))

	return pieces, true
}

// placePlaceholders sets where each run of placeholders stands in an input of size n: between the
// kept text around it.
func placePlaceholders(pieces []outputPiece, n int) {
	for i := range pieces {
		if !pieces[i].placeholder {
			continue
		}

		pieces[i].from, pieces[i].to = 0, n

		if i > 0 {
			pieces[i].from = pieces[i-1].to
		}

		if i < len(pieces)-1 {
			pieces[i].to = pieces[i+1].from
		}
	}
}

// placeMiddle places the kept pieces between the first and the last piece within in[lo:hi], each at
// the first place after the one before it, or with fromEnd at the last place before the one after it.
func placeMiddle(in string, pieces []outputPiece, lo, hi int, fromEnd bool) bool {
	n := len(pieces)

	if !fromEnd {
		for i := 1; i < n-1; i++ {
			if pieces[i].placeholder {
				continue
			}

			idx := strings.Index(in[lo:hi], pieces[i].text)
			if idx < 0 {
				return false
			}

			pieces[i].from, pieces[i].to = lo+idx, lo+idx+len(pieces[i].text)
			lo = pieces[i].to
		}

		return true
	}

	for i := n - 2; i > 0; i-- {
		if pieces[i].placeholder {
			continue
		}

		idx := strings.LastIndex(in[lo:hi], pieces[i].text)
		if idx < 0 {
			return false
		}

		pieces[i].from, pieces[i].to = lo+idx, lo+idx+len(pieces[i].text)
		hi = pieces[i].from
	}

	return true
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

// goldenEnvNameListKey is a key that says its value is a list of names of envs, of a shape build logs
// showed: DestinationKeys or SourceKeys, or upper-case words, the last of them ENVS, VARS or VARIABLES
// or ENV and NAMES, of which none names a secret.
func goldenEnvNameListKey(key string) bool {
	if key == "DestinationKeys" || key == "SourceKeys" {
		return true
	}

	if !regexp.MustCompile(`^[A-Z]+(?:_[A-Z]+)*_(?:ENVS|VARS|VARIABLES|ENV_NAMES)$`).MatchString(key) {
		return false
	}

	lower := strings.ToLower(key)

	return !slices.ContainsFunc([]string{"pass", "pwd", "secret", "token", "credential", "auth", "api", "private", "signing",
		"access", "crypt", "license", "ssh", "gpg", "pgp", "cert", "cookie", "session", "master", "deploy", "shared", "server",
		"service", "client", "account", "storage", "jwt", "rsa", "aes", "hmac", "sdk", "key", "keystore", "pin"}, func(w string) bool { return strings.Contains(lower, w) })
}

func anyKey(string) bool { return true }

// goldenFreeTextKey is a key of an env of free text: a commit message, release notes, and the others
// 1.1.0 lists, or a key that ends in CACHE_KEY or VERSION_KEY as a word.
func goldenFreeTextKey(key string) bool {
	if strings.HasPrefix(key, "BITRISE_CACHE_HIT__") {
		return false
	}

	return regexp.MustCompile(`^(?:BITRISE_GIT_MESSAGE|BITRISE_GIT_COMMIT_MESSAGES|GIT_CLONE_COMMIT_MESSAGE_SUBJECT|` +
		`GIT_CLONE_COMMIT_MESSAGE_BODY|RELEASE_NOTES|ITERM_PROFILE|BITRISE_JIRA_ACCOUNT_ID|BITRISE_SECRET_FILTERING|` +
		`BITRISE_SECRET_ENVS_FILTERING|BITRISE_SECRET_ENV_KEY_LIST|BUILDKITE_MESSAGE|CI_COMMIT_MESSAGE|CI_COMMIT_TITLE|CI_COMMIT_DESCRIPTION)$|(?i:(?:^|[^a-z])(?:cache|version)_key$)`).MatchString(key)
}

// goldenDotenvKey is a key that ends in ENV_KEYS or DOTENV_KEYS after upper-case words that name no
// secret.
func goldenDotenvKey(key string) bool {
	m := regexp.MustCompile(`^([A-Z]+(?:_[A-Z]+)*)_(?:DOT)?ENV_KEYS$`).FindStringSubmatch(key)

	return m != nil && !regexp.MustCompile(`(?i)pass|pwd|secret|token|credential|auth|api|private|signing|access|crypt|license|ssh|`+
		`gpg|pgp|cert|cookie|session|master|deploy|shared|server|service|client|account|storage|jwt|rsa|aes|hmac|sdk|key|pin`).MatchString(m[1])
}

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

// goldenOwner is the owner of a repository, and goldenOwnerBefore what stands before it: a slash
// after a part of a path or a host, or a colon after a host with a dot in it or an @ before it.
const (
	goldenOwner       = `[A-Za-z0-9][A-Za-z0-9_-]*`
	goldenOwnerBefore = `(?:[A-Za-z0-9_.-]/|@[A-Za-z0-9_.-]+:|(?:^|[^A-Za-z0-9_.-])[A-Za-z0-9_-]*\.[A-Za-z0-9_.-]*:)`
)

// goldenPlaceholder is a placeholder, and goldenForgePath the path of a forge's URL before a git
// object.
const (
	goldenPlaceholder = `<(?:hmac|sha256)@[0-9a-f]{8}>`
	goldenForgePath   = `(?:/[A-Za-z0-9_][A-Za-z0-9_.-]*){2,}/(?:-/)?(?:commits?|tree|blob|compare|releases/tag)/`
)

// afterDotDirectory covers the rest of an absolute path after a dot directory, as far as base64
// characters go from start, after /. and the path before it, when it has a slash and is plain words:
// each part letters and digits between hyphens, underscores or tildes that does not look random
// (looksRandom), and of those words none with three runs of digits in the name, or in another part
// longer than 16.
func afterDotDirectory(in string, start int) int {
	// The path starts after a space or a delimiter, with / (not //) or ~/.
	const (
		delimiter = "[\\x00-\\x20\"'`=:,;(\\[{<>|]"
		pathChar  = "[^\\x00-\\x20\"'`=:,;(\\[{<>|]"
		firstChar = "[^/\\x00-\\x20\"'`=:,;(\\[{<>|]"
	)

	before := regexp.MustCompile(`(?:^|` + delimiter + `)~?(?:/|/` + firstChar + pathChar + `*/)\.$`)
	if !before.MatchString(in[:start]) {
		return 0
	}

	rest := regexp.MustCompile(`^[A-Za-z0-9+/_-]+`).FindString(in[start:])
	if !strings.Contains(rest, "/") {
		return 0
	}

	digits := regexp.MustCompile(`[0-9]+`)

	for i, part := range strings.Split(rest, "/") {
		if part == "" {
			continue
		}

		if looksRandom(part) {
			return 0
		}

		for _, word := range regexp.MustCompile(`[-_~]`).Split(part, -1) {
			if word == "" || strings.Contains(word, "+") || len(digits.FindAllString(word, -1)) >= 3 && (i == 0 || len(word) > 16) {
				return 0
			}
		}
	}

	return len(rest)
}

// goldenURLPassword matches a URL's user name, its password that is a placeholder, and the host and
// port after it before a slash: group 1 is the host and port. goldenURLPathPart matches a part of the
// path after it: a placeholder, or a run of letters, digits and . _ ~ - (group 1).
var (
	goldenURLPassword = regexp.MustCompile(`//[A-Za-z0-9._~%+-]*:` + goldenPlaceholder + //nolint:gochecknoglobals
		`(@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?::[0-9]{1,5})?)/`)
	goldenURLPathPart = regexp.MustCompile(`^/(?:` + goldenPlaceholder + `|([A-Za-z0-9._~-]+))`) //nolint:gochecknoglobals
)

// goldenPlainURLWord reports whether a part of the path after a URL's placeholder password is kept:
// shorter than 32, with fewer than three runs of digits, and between its dots letters and digits
// joined by - _ or ~.
func goldenPlainURLWord(part string) bool {
	if len(part) >= 32 || len(regexp.MustCompile(`[0-9]+`).FindAllString(part, -1)) >= 3 {
		return false
	}

	word := regexp.MustCompile(`^[A-Za-z0-9]+(?:[-_~][A-Za-z0-9]+)*$`)
	for piece := range strings.SplitSeq(part, ".") {
		if !word.MatchString(piece) {
			return false
		}
	}

	return true
}

// urlHostAndPath covers, from start in what follows a URL's password that is a placeholder, the rest
// of the host and port and the first two parts of the path, each a placeholder or a plain word
// (goldenPlainURLWord), when one at least is.
func urlHostAndPath(in string, start int) int {
	for _, m := range goldenURLPassword.FindAllStringSubmatchIndex(in, -1) {
		host, end := m[2], m[3]

		parts := 0
		for ; parts < 2; parts++ {
			part := goldenURLPathPart.FindStringSubmatchIndex(in[end:])
			if part == nil || part[2] >= 0 && !goldenPlainURLWord(in[end+part[2]:end+part[3]]) {
				break
			}

			end += part[1]
		}

		if parts > 0 && host <= start && start < end {
			return end - start
		}
	}

	return 0
}

// goldenForgeHost reports whether host is a forge's: github.com, gitlab.com or bitbucket.org or a
// host under one, or a host of three labels at least whose first is git, gitlab, github, gitea or forgejo and that does
// not start with one of those three and a dot.
func goldenForgeHost(host string) bool {
	host = strings.ToLower(host)

	if regexp.MustCompile(`(?:^|\.)(?:github\.com|gitlab\.com|bitbucket\.org)$`).MatchString(host) {
		return true
	}

	if regexp.MustCompile(`^(?:github\.com|gitlab\.com|bitbucket\.org)\.`).MatchString(host) {
		return false
	}

	return regexp.MustCompile(`^(?:git|gitlab|github|gitea|forgejo)(?:\.[a-z0-9-]+){2,}$`).MatchString(host)
}

// gitObjectOfAForge covers a git object from start that a forge's URL names before it.
func gitObjectOfAForge(in string, start int) int {
	// Any URL that runs to start may name it, not only the first.
	url := regexp.MustCompile(`^//(?:[^/@\s]*@)?([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?::[0-9]+)?` + goldenForgePath +
		`(?:[0-9a-f]{7,64}\.\.\.?)?$`)
	forge := false

	for i := range start {
		if m := url.FindStringSubmatch(in[i:start]); m != nil && goldenForgeHost(m[1]) {
			forge = true

			break
		}
	}

	if !forge {
		return 0
	}

	if m := regexp.MustCompile(`^([0-9a-f]{7,64})(?:$|[^0-9a-f])`).FindStringSubmatch(in[start:]); m != nil {
		return len(m[1])
	}

	return 0
}

// forgeURLFromItsHost covers the end of a forge's host and the path after it up to a git object it
// names, where 1.0.0 took the words of the path with the object.
func forgeURLFromItsHost(in string, start int) int {
	host := regexp.MustCompile(`//(?:[^/@\s]*@)?([A-Za-z0-9.-]*\.)$`).FindStringSubmatch(in[:start])
	tail := regexp.MustCompile(`^([A-Za-z0-9-]+)((?::[0-9]+)?` + goldenForgePath + `[0-9a-f]{7,64})(?:$|[^0-9a-f])`).FindStringSubmatch(in[start:])

	if host == nil || tail == nil || !goldenForgeHost(host[1]+tail[1]) {
		return 0
	}

	return len(tail[1]) + len(tail[2])
}

var goldenExceptions = []goldenException{ //nolint:gochecknoglobals
	{"the host and path after a URL's password that is a placeholder already", nil, urlHostAndPath},
	{"a value masked upstream", anyKey, matchAfter(regexp.MustCompile(`^\s*$`),
		regexp.MustCompile(`^(?:\[REDACTED\]|\*{3,}|<(?:unset|empty|none|null|redacted|hidden|masked|not set|secret)>)(?:(?:\\r)?\\n|\s)*$`))},
	{"names of envs under a key that says so", goldenEnvNameListKey, matchAfter(regexp.MustCompile(`^\s*$`),
		regexp.MustCompile(`^[A-Z]+[0-9]*(?:_[A-Z0-9]+)+(?:,\s*[A-Z]+[0-9]*(?:_[A-Z0-9]+)+)*\s*$`))},
	{"the rest of an absolute path after a dot directory", anyKey, afterDotDirectory},
	{"a file name in an absolute path up to its extension", anyKey, matchAfter(
		regexp.MustCompile(`(?:^|[\s"'=:,;(\[{<>|])~?/`+goldenPathChars+`*\.$`),
		regexp.MustCompile(`^([A-Za-z0-9+_-]+\.[A-Za-z]{1,16})(?:$|[\s"'=:,;()\[\]{}<>|])`))},
	{"a git object a forge URL names", anyKey, gitObjectOfAForge},
	// 1.0.0 took the words of the path with the object where one of them was no word to it (-).
	{"a forge URL that names a git object", anyKey, forgeURLFromItsHost},
	// The owner before the name is kept with it; 1.0.0 took an owner that is a word, or the slash
	// before the name, with the name. An owner starts with a letter or a digit, after a slash with a
	// part of a path before it or after the colon of a host (goldenOwnerBefore).
	{"the name of a repository before .git", anyKey, matchAfter(regexp.MustCompile(goldenOwnerBefore+goldenOwner+`/$`),
		regexp.MustCompile(`^([^/\s:@]+)\.git(?:$|[/\s"'#?@)\]}>,;])`))},
	{"the owner and the name of a repository before .git", anyKey, matchAfter(regexp.MustCompile(goldenOwnerBefore+`$`),
		regexp.MustCompile(`^((?:`+goldenOwner+`/)+[^/\s:@]+)\.git(?:$|[/\s"'#?@)\]}>,;])`))},
	{"the slash and the name of a repository before .git", anyKey, matchAfter(regexp.MustCompile(goldenOwnerBefore+goldenOwner+`$`),
		regexp.MustCompile(`^(/[^/\s:@]+)\.git(?:$|[/\s"'#?@)\]}>,;])`))},
	{"a path to a file after an Authorization label", nil, matchAfter(regexp.MustCompile(`(?i)authorization[^A-Za-z0-9]*$`),
		regexp.MustCompile(`^((?:~|\.{0,2}/)[A-Za-z0-9._/-]*\.[A-Za-z]{1,10})(?:$|[\s"'])`))},
	// As the before of these rules reads it, within 128 bytes: a digit, ~ or \~, and base64url
	// characters ending in a letter or a digit glued to the prefix.
	{"a token prefix inside a compilation cache key of Xcode", nil, matchAfter(
		regexp.MustCompile(`(?:[0-9]~[A-Za-z0-9_-]{0,125}|[0-9]\\~[A-Za-z0-9_-]{0,124})[A-Za-z0-9]$`),
		regexp.MustCompile(`^(?:hf_|gh[pousr]_|github_pat_|gl[a-z]+-|npm_|bitpat_)[A-Za-z0-9_.-]+`))},
	// The fixes of 1.1.0, for what the migrations of its consumers found.
	{"the value of a cache hit env, whose key no name rule judges", func(key string) bool { return strings.HasPrefix(key, "BITRISE_CACHE_HIT__") },
		func(in string, start int) int { return len(in) - start }},
	{"names of envs, two or more, under a key that ends in ENV_KEYS or DOTENV_KEYS", goldenDotenvKey, matchAfter(regexp.MustCompile(`^\s*$`),
		regexp.MustCompile(`^[A-Z]+[0-9]*(?:_[A-Z0-9]+)*(?:,\s*[A-Z]+[0-9]*(?:_[A-Z0-9]+)*)+\s*$`))},
	// A label rule there takes a value of one word only; the Authorization header's scheme and
	// credential are two, and what follows them in a sentence more.
	{"an Authorization value that runs into prose in an env of free text", goldenFreeTextKey, matchAfter(
		regexp.MustCompile(`(?i)authorization["']?[ \t]*(?:=>|[:=])[ \t]*$`), regexp.MustCompile(`^([^\n]*)`))},
	{"the rest of a Gradle task path or a Bazel label after a label in it", nil, matchAfter(
		regexp.MustCompile(`(?:(?:^|[\s"'=(\[,]):(?:[A-Za-z0-9_-]+:)+|//(?:[A-Za-z0-9_.-]+/)*)[A-Za-z0-9_.-]*(?i:passw(?:or)?d|passphrase|secret|tokens?|credentials?):$`),
		regexp.MustCompile(`^([^\n]*)`))},
	{"the path inside a framework, after its name and the dot", nil, matchAfter(regexp.MustCompile(`[A-Za-z0-9_+-]\.$`),
		regexp.MustCompile(`^((?:xc)?framework/[A-Za-z0-9_/+-]*)`))},
	{"a shell variable as the password of a URL", nil, matchAfter(regexp.MustCompile(`://$`),
		regexp.MustCompile(`^((?:[^\s/@:]*:)?\$(?:`+envVarName+`|\{`+envVarName+`\}))@`))},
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
	used := make([]int, len(goldenExceptions))
	records := goldenRecords(t)
	found := map[string]bool{}
	checked := 0

	require.NotEmpty(t, records)

	// An input 1.0.0 leaves as it is has no record: a corpus line that changed would be missed
	// without this.
	inputs := goldenInputs(t)
	require.Equal(t, records[goldenManifestID].Sum, goldenInputsSum(inputs),
		"the inputs of the golden corpus are not the ones it was written from; write it again (see golden_inputs_test.go)")

	found[goldenManifestID] = true

	for _, in := range inputs {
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
		} else {
			for _, e := range why {
				used[e]++
			}
		}
	}

	for id := range records {
		if !found[id] {
			t.Errorf("the golden corpus has a record of %s, which is no input goldenInputs builds; write it again (see golden_inputs_test.go)", id)
		}
	}

	// Each exception is counted by its place in the list, so two with the same text are counted apart.
	for i, e := range goldenExceptions {
		if used[i] == 0 {
			t.Errorf("no input of the golden corpus needs exception %d, for %s", i, e.why)
		}
	}

	t.Logf("%d inputs; kept by exception, in order: %v", checked, used)
}

// keepsWhatVersion1Removed returns the first stretch of the input that the spans of 1.0.0 removed
// and the 1.0.1 output got leaves in clear, and not ok, or the exceptions (their places in
// goldenExceptions) that allowed what it left, each once. It is not ok either when the output is not
// the input with placeholders in place of some of it.
func keepsWhatVersion1Removed(in goldenInput, spans []goldenSpan, got string) (string, []int, bool) {
	removed, okOld := removedBytes(in.In, spans)
	forward, okForward := alignOutput(in.In, got, false)
	backward, okBackward := alignOutput(in.In, got, true)

	if !okOld || !okForward || !okBackward {
		return "output not aligned with the input", nil, false
	}

	// Kept text that stands more than once in the input may be the one or the other: both have to
	// pass.
	left, why, ok := keptOfRemoved(in, removed, forward)
	if !ok || slices.Equal(forward, backward) {
		return left, why, ok
	}

	left, more, ok := keptOfRemoved(in, removed, backward)
	why = append(why, more...)
	slices.Sort(why)

	return left, slices.Compact(why), ok
}

// keptOfRemoved is keepsWhatVersion1Removed for the output aligned as gotPieces.
func keptOfRemoved(in goldenInput, removed []bool, gotPieces []outputPiece) (string, []int, bool) {
	var why []int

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
				if e < 0 {
					return in.In[start:end], nil, false
				}

				if !slices.Contains(why, e) {
					why = append(why, e)
				}
			}

			start = end
		}
	}

	return "", why, true
}

// exceptionFor returns the place in goldenExceptions of the first exception that covers the input
// from start to end, or -1.
func exceptionFor(in goldenInput, start, end int) int {
	for i, e := range goldenExceptions {
		if e.envKey != nil && (in.Mode != "kv" || !e.envKey(in.Key)) {
			continue
		}

		if e.covers(in.In, start) >= end-start {
			return i
		}
	}

	return -1
}

// Kept text that stands twice in the input is checked where it stands first and where it stands
// last: aligned from the start alone, the SAME 1.0.0 removed would pass for the one it kept.
func TestAKeptPieceThatStandsTwiceIsCheckedAtBothPlaces(t *testing.T) {
	t.Parallel()

	const p = "<hmac@0123abcd>"

	in := goldenInput{Mode: "line", In: "x SAME z SAME w"}
	spans := []goldenSpan{{F: 9, T: 13, P: p}}

	forward, ok := alignOutput(in.In, "x "+p+"SAME"+p+" w", false)
	require.True(t, ok)
	require.Equal(t, 2, forward[2].from)

	backward, ok := alignOutput(in.In, "x "+p+"SAME"+p+" w", true)
	require.True(t, ok)
	require.Equal(t, 9, backward[2].from)

	left, _, ok := keepsWhatVersion1Removed(in, spans, "x "+p+"SAME"+p+" w")
	assert.False(t, ok)
	assert.Equal(t, "SAME", left)

	_, _, ok = keepsWhatVersion1Removed(in, spans, "x SAME z "+p+" w")
	assert.True(t, ok)
}
