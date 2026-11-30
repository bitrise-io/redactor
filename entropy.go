package redactor

import (
	"math"
	"regexp"
	"strings"
)

// Some secrets have no shape and no label: the API keys that are 32 or 40 hexadecimal digits, the
// random strings used as encryption keys and webhook secrets. In a log they can't be told from a commit
// hash or a checksum, so nothing looks for them there. In the value of an env they can be looked for,
// because the key says when a value is a hash or an id by nature.

const (
	// minHexSecret is the length of the shortest hexadecimal string taken for a secret: an MD5-sized key.
	minHexSecret = 32
	// minRandomSecret and minRandomEntropy are the length and the Shannon entropy, in bits per character,
	// from which a string of letters, digits and base64 punctuation is taken for a random one. Words
	// run together, in a path or an identifier, stay below it; 40 random base64 characters are near 5.
	minRandomSecret  = 40
	minRandomEntropy = 4.5
	// minDigitRuns is how many separate runs of digits such a string must have. A random one has them
	// scattered; a long name or a path has a year or a number in one or two places.
	minDigitRuns = 3
	// minSingleCaseRun is how long a run without a hyphen or a slash a string in one letter case must
	// have: a slug of short words and numbers (tfstate-prod-eu-west-1-a1b2-…) has the entropy of a
	// random string, and none of its runs is that long.
	minSingleCaseRun = 20
	// minPathSlashes is how many slashes make a token a path or the tail of a URL, of which only the
	// parts that look random on their own are taken.
	minPathSlashes = 2
)

// hashKey matches the keys whose values are hashes, ids or versions by nature: a commit, a checksum, a
// slug. The words that are never part of another word count wherever they stand (GITSHA, CHECKSUMS);
// the others, and the compounds CI systems make of them (SOURCEVERSION), only as a word of the key,
// or HASHICORP would name a hash. A certificate is no such word: a PEM block under it is left as a
// publicBlock, and anything else may be a .p12 with its private key.
var hashKey = regexp.MustCompile(`(?i)sha[0-9]*(?:[^a-z]|$)|sha(?:sum)?$|checksum|digest|thumbprint|fingerprint|` +
	`integrity|pubkey|known_hosts|udid|uuid|guid|` +
	`(?:^|[^a-z])(?:(?:git|source|build|content|file)?(?:commit|hash(?:es)?|version)(?:id|ish|sha|hash)?|signature|public|` +
	`md5|revision|rev|refs?|tags?|slug|ids?|etag|build_number|nonce|head|tree|oid|blob|parent|changeset|` +
	`sum|serial|vcs|identity|trace|traceparent|span|correlation|previous|upstream|baseline|` +
	`buildid|objectid|entry)s?(?:[^a-z]|$)`)

// commitKey matches the keys that end in a word a commit is often kept under although it names
// nothing (MERGE_BASE, SENTRY_RELEASE, BEFORE). Other things are kept under such words too, a keystore
// under RELEASE, so only a value that is nothing but a commit hash, a gitObject, is left to them.
var (
	commitKey = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:base|release|current|before|after)s?$`)
	gitObject = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
)

// encodedKey matches the keys that say their value is encoded, as a word of the key or at its end.
// What is encoded is a file, which may be a private one whatever else the key says:
// BUILD_CERTIFICATE_BASE64 is a certificate with its key. Only a key that also names a digest
// (digestKey) holds one: FILE_SHA256_BASE64.
var (
	encodedKey = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:base64|b64)(?:[^a-z]|$)|(?:base64|b64)$`)
	digestKey  = regexp.MustCompile(`(?i)sha[0-9]*(?:[^a-z]|$)|(?:^|[^a-z])md5|hash|checksum|digest|thumbprint|fingerprint|integrity`)
)

func isHashKey(key, value string) bool {
	named := camelBoundary.ReplaceAllString(key, "${1}_${2}")

	if encodedKey.MatchString(named) && !digestKey.MatchString(named) {
		return false
	}

	return hashKey.MatchString(named) || commitKey.MatchString(named) && gitObject.MatchString(strings.TrimSpace(value))
}

// A hash that says what it is stays: a digest in an image reference, an integrity value, a git object.
// hashLabelBefore matches the label at the end of what stands before a string: the name of a hash
// function, or a word for a hash or an id, as the key of a JSON field or of a tag. The words that
// are part of other words (id in android) count only as whole words, or as the last word of a
// camel-case one (traceId). commitLabelBefore matches the words commitKey has, in the same places:
// after one of them only a gitObject stays. hashLabelAtStart matches the label that is part of the
// string because it ends in one of its characters (sha512-...).
var (
	hashLabelBefore = regexp.MustCompile(`(?i)(?:(?:sha[0-9-]*|md5|blake[0-9a-z]*|crc32c?|(?:^|[^a-z])(?:h1|git))\s*(?:\([^)]*\))?\s*[:=-]\s*|` +
		`(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-[a-z0-9-]+)\s+|` +
		`(?:commit|sha|hash|checksum|shasum|digest|revision|version|uuid|` +
		`(?:^|[^a-z])(?:rev|ref|head|tree|oid|id|tag)|(?-i:[a-z0-9](?:Rev|Ref|Head|Tree|Oid|Id|Tag)))["']?\s*[:=]\s*["']?|` +
		`\bcommit\s+)$`)
	commitLabelBefore = regexp.MustCompile(`(?:(?:^|[^A-Za-z])(?i:base|release|current|before|after)|[a-z0-9](?:Base|Release|Current|Before|After))` +
		`["']?\s*[:=]\s*["']?$`)
	hashLabelAtStart = regexp.MustCompile(`(?i)^(?:sha(?:1|256|384|512)|md5)-`)
	// gitPathBefore matches the part of a URL that a git object follows, as on GitHub and GitLab:
	// /commit/<sha>, /blob/<sha>/README.md, /compare/<sha>...<sha>. After it only an object stays.
	gitPathBefore = regexp.MustCompile(`/(?:-/)?(?:commits?|tree|blob|compare|releases/tag)/(?:[0-9a-f]{7,64}\.\.\.?)?$`)
	gitObjectName = regexp.MustCompile(`^[0-9a-f]{7,64}$`)
)

// publicBlock matches a block that holds nothing secret, from its BEGIN line to its END line or, cut
// off, to the end of the string.
var publicBlock = regexp.MustCompile(`(?s)-----BEGIN (?:CERTIFICATE|PUBLIC KEY|RSA PUBLIC KEY|SSH2 PUBLIC KEY).*?(?:-----END [A-Z0-9 ]+-----|\z)`)

// labelWindow is how far back a hash label is looked for, and gitPathWindow the path of a URL before a
// git object, which may have another one in it (/compare/<sha>...).
const (
	labelWindow   = 48
	gitPathWindow = 96
)

// randomAt reports whether the token value[start:end] is to be taken for a secret: it looks random, is
// not a path (a token that starts with a slash, or one in an absolute path), and neither it nor what stands before it says it is a hash.
func randomAt(value string, start, end int) bool {
	token := value[start:end]
	if token[0] == '/' || !looksRandom(token) || inAbsolutePath(value, start) || hashLabelAtStart.MatchString(token) {
		return false
	}

	before := value[max(0, start-labelWindow):start]

	if hashLabelBefore.MatchString(before) || gitObjectName.MatchString(token) && gitPathBefore.MatchString(value[max(0, start-gitPathWindow):start]) {
		return false
	}

	return !gitObject.MatchString(token) || !commitLabelBefore.MatchString(before)
}

// inAbsolutePath reports whether the token at start is part of an absolute path: the word it is in
// begins with a slash, or with ~/, as /Users/ci/.cache/<hash>/Build and the parts after its dots do.
// A word that begins with two slashes is the rest of a URL, whose path may hold a token.
func inAbsolutePath(value string, start int) bool {
	from := start
	for from > 0 && !endsPathWord(value[from-1]) {
		from--
	}

	word := value[from:]

	return strings.HasPrefix(word, "~/") || strings.HasPrefix(word, "/") && !strings.HasPrefix(word, "//")
}

func endsPathWord(c byte) bool {
	return c <= ' ' || strings.IndexByte("\"'`=:,;([{<>|", c) >= 0
}

// gitRepository reports whether what follows a token at end makes its last part the name of a git
// repository: .git, at the end of the value or before a slash, a space or a quote. A repository
// name is no secret, though it may look like one (a hash).
func gitRepository(value string, end int) bool {
	rest := value[end:]
	if !strings.HasPrefix(rest, ".git") {
		return false
	}

	return len(rest) == len(".git") || strings.IndexByte("/ \t\r\n\"'`#?@)]}>,;", rest[len(".git")]) >= 0
}

// camelBoundary finds where a word of a camel-case key ends, so that buildHash reads as build_Hash.
var camelBoundary = regexp.MustCompile(`([a-z0-9])([A-Z])`)

// hexRun matches hexadecimal digits of one case that end a token and are long enough for a secret.
var hexRun = regexp.MustCompile(`(?:^|[^0-9a-fA-F])(?:[0-9a-f]{32,}|[0-9A-F]{32,})$`)

var uuidShape = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func redactRandom(key, value string, p placeholders, t *tracker) string {
	defer t.apply()

	spans := randomSpans(key, value)
	if len(spans) == 0 {
		return value
	}

	var b strings.Builder

	last := 0

	for _, sp := range spans {
		placeholder := p.of(value[sp.start:sp.end])
		t.add(sp.start, sp.end, len(placeholder), false)
		b.WriteString(value[last:sp.start])
		b.WriteString(placeholder)

		last = sp.end
	}

	b.WriteString(value[last:])

	return b.String()
}

// randomSpans are the strings in the value of an env that look random: long hexadecimal ones, and
// long ones of high entropy. It leaves the value of a key that names a hash or an id alone, and in any
// value a public block, a UUID and a hash that is labelled as one.
func randomSpans(key, value string) []span {
	if len(value) < minHexSecret || isHashKey(key, value) {
		return nil
	}

	var spans []span

	blocks := publicBlock.FindAllStringIndex(value, -1)

	for i := 0; i < len(value); {
		if len(blocks) > 0 && i >= blocks[0][0] {
			i, blocks = blocks[0][1], blocks[1:]

			continue
		}

		if !isBase64Char(value[i]) {
			i++

			continue
		}

		limit := len(value)
		if len(blocks) > 0 {
			limit = blocks[0][0]
		}

		end := randomTokenEnd(value[:limit], i)

		// The name of a repository is kept, and the rest of the token judged without it.
		check := end
		if gitRepository(value, end) {
			check = i + max(0, strings.LastIndexByte(value[i:end], '/'))
		}

		if check > i && randomAt(value, i, check) {
			spans = append(spans, randomParts(value, i, check)...)
		}

		i = end
	}

	return spans
}

// pathWord matches a part of a path or a URL that is a word or a number, with hyphens or underscores:
// builds, ios-app, v1, x86_64, Library. The parts of a base64 blob are none.
var pathWord = regexp.MustCompile(`^(?:[A-Z]?[a-z]+|[A-Z]+|[0-9]+|[a-z0-9]+)(?:[-_~][A-Za-z0-9]+)*$`)

// minPathWord is how long one of the words around a random part of a path must be at least. Base64
// has slashes too, and the few characters it may have between them are no sign of a path.
const minPathWord = 3

// randomParts returns what to replace of a token that looks random: in a path or the tail of a URL
// (github.com/org/repo/…/asset-<hash>), the parts between its slashes that look random on their own,
// when the path begins with a word, all the other parts are words, at least two of them, and one of
// them is minPathWord long. Otherwise, as in a base64 blob, it is the whole token: a few characters
// of base64 between two slashes pass for a word often enough, a word at its start seldom.
func randomParts(value string, start, end int) []span {
	whole := []span{{start: start, end: end}}
	if strings.Count(value[start:end], "/") < minPathSlashes || !beginsWithWord(value, start, end) {
		return whole
	}

	var parts []span

	words, longest := 0, 0

	for from := start; from < end; {
		to := strings.IndexByte(value[from:end], '/')
		if to < 0 {
			to = end
		} else {
			to += from
		}

		switch {
		case to == from, value[from:to] == "-":
		case randomAt(value, from, to):
			parts = append(parts, span{start: from, end: to})
		case pathWord.MatchString(value[from:to]):
			words++
			longest = max(longest, to-from)
		default:
			return whole
		}

		from = to + 1
	}

	if words < 2 || longest < minPathWord {
		return whole
	}

	// A path of words alone looks random only as a whole.
	return parts
}

// beginsWithWord reports whether the part of value[start:end] before its first slash is a word that
// does not look random.
func beginsWithWord(value string, start, end int) bool {
	first := start + strings.IndexByte(value[start:end], '/')

	return pathWord.MatchString(value[start:first]) && !randomAt(value, start, first)
}

// randomTokenEnd returns where the token that starts at i ends: its base64 characters and up to two
// of padding.
func randomTokenEnd(value string, i int) int {
	end := base64RunEnd(value, i)
	for padding := 0; padding < 2 && end < len(value) && value[end] == '='; padding++ {
		end++
	}

	return end
}

func looksRandom(token string) bool {
	if len(token) < minHexSecret || uuidShape.MatchString(token) {
		return false
	}

	t := tally(token)

	// Hexadecimal digits, of one case, with letters and digits both: a key, or a hash.
	if t.digits+t.hexLetters == len(token) {
		return t.digits > 0 && t.hexLetters > 0 && (t.lower == 0 || t.upper == 0)
	}

	// The same behind a prefix: 0x..., dop_v1_....
	if hexRun.MatchString(token) {
		return true
	}

	return len(token) >= minRandomSecret && t.digitRuns >= minDigitRuns && t.entropy >= minRandomEntropy &&
		(t.mixedCase() || longestRun(token) >= minSingleCaseRun)
}

func (t tokenTally) mixedCase() bool { return t.lower > 0 && t.upper > 0 }

func longestRun(token string) int {
	longest, run := 0, 0

	for i := range len(token) {
		if token[i] == '-' || token[i] == '/' {
			run = 0

			continue
		}

		run++
		longest = max(longest, run)
	}

	return longest
}

type tokenTally struct {
	digits, digitRuns, hexLetters, lower, upper int
	entropy                                     float64
}

func tally(token string) tokenTally {
	t := tokenTally{entropy: entropy(token)}

	for i := range len(token) {
		switch c := token[i]; {
		case isDigit(c):
			t.digits++

			if i == 0 || !isDigit(token[i-1]) {
				t.digitRuns++
			}
		case c >= 'a' && c <= 'z':
			t.lower++
		case c >= 'A' && c <= 'Z':
			t.upper++
		}

		if c := token[i] | 0x20; c >= 'a' && c <= 'f' {
			t.hexLetters++
		}
	}

	return t
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// entropy is the Shannon entropy of the characters of s, in bits per character.
func entropy(s string) float64 {
	counts := map[byte]int{}
	for i := range len(s) {
		counts[s[i]]++
	}

	bits := 0.0

	for _, n := range counts {
		share := float64(n) / float64(len(s))
		bits -= share * math.Log2(share)
	}

	return bits
}
