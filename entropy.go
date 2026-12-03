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
// nothing (MERGE_BASE, SENTRY_RELEASE, BEFORE), or in commit glued to the word before it
// (LASTCOMMIT, CODECOMMIT). Other things are kept under such words too, a keystore under RELEASE, so
// only a value that is nothing but a commit hash, a gitObject, is left to them.
var (
	commitKey = regexp.MustCompile(`(?i)(?:(?:^|[^a-z])(?:base|release|current|before|after)s?|commit)$`)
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
	// gitPathBefore matches the part of a URL that a git object follows, as on GitHub and GitLab: the
	// host of a forge, an owner and a repository, groups between them on GitLab, then /commit/<sha>,
	// /blob/<sha>/README.md or /compare/<sha>...<sha>. After it only an object stays.
	gitPathBefore = regexp.MustCompile(`^//(?:[^/@\s]*@)?` + urlHost + `(?::[0-9]+)?` +
		`(?:/[A-Za-z0-9_][A-Za-z0-9_.-]*){2,}/(?:-/)?` + gitObjectPath + `/(?:[0-9a-f]{7,64}\.\.\.?)?$`)
	// forgeURLBefore matches a URL of a forge up to the end of a token in it, where a - between two
	// slashes before a git object path is no part of a path to judge (/-/commit/ on GitLab).
	forgeURLBefore = regexp.MustCompile(`^//(?:[^/@\s]*@)?` + urlHost + `(?::[0-9]+)?/\S*$`)
	gitObjectAfter = regexp.MustCompile(`^` + gitObjectPath + `/`)
	gitObjectName  = regexp.MustCompile(`^[0-9a-f]{7,64}$`)
	// forgeGitObjectURL matches a forge URL whose path is only an owner, a repository, a git object path
	// and one object, each in a group after the host's, for gitObjectURLNames to judge.
	forgeGitObjectURL = regexp.MustCompile(`^//(?:[^/@\s]*@)?` + urlHost + `(?::[0-9]+)?` +
		`/([A-Za-z0-9][A-Za-z0-9._-]*)/([A-Za-z0-9][A-Za-z0-9._-]*)/(?:-/)?` + gitObjectPath + `/([A-Za-z0-9][A-Za-z0-9._-]*)$`)
)

// publicBlock matches a block that holds nothing secret, from its BEGIN line to its END line or, cut
// off, to the end of the string.
var publicBlock = regexp.MustCompile(`(?s)-----BEGIN (?:CERTIFICATE|PUBLIC KEY|RSA PUBLIC KEY|SSH2 PUBLIC KEY).*?(?:-----END [A-Z0-9 ]+-----|\z)`)

// urlHost matches the host of a URL, in a group of its own, for isForgeHost to judge, and
// gitObjectPath the segments of a forge URL that a git object follows.
const (
	urlHost       = `([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)`
	gitObjectPath = `(?:commits?|tree|blob|compare|releases/tag)`
)

// isForgeHost reports whether host is the host of a forge: a public one (github.com, gitlab.com,
// bitbucket.org) or a host under one (api.github.com), or one a company runs itself, whose first label is git, gitlab, github, gitea or
// forgejo before a domain of two labels at least that is no public forge's host with more after it
// (github.com.example.io). Any other host, legit.example.com too, is none.
func isForgeHost(host string) bool {
	host = strings.ToLower(host)

	for _, public := range []string{"github.com", "gitlab.com", "bitbucket.org"} {
		switch {
		case host == public, strings.HasSuffix(host, "."+public):
			return true
		case strings.HasPrefix(host, public+"."):
			return false
		}
	}

	first, domain, _ := strings.Cut(host, ".")

	switch first {
	case "git", "gitlab", "github", "gitea", "forgejo":
		return strings.Contains(domain, ".")
	}

	return false
}

// forgeURLAt reports whether re, which starts at two slashes and has the host of a URL in its first
// group, matches s from one of its // with the host of a forge, and accept, unless nil, takes the
// match: an earlier URL in s does not hide a later one (https://ci.example.com/?to=https://gitlab.com/…).
func forgeURLAt(re *regexp.Regexp, s string, accept func([]string) bool) bool {
	for i := strings.Index(s, "//"); i >= 0; {
		if m := re.FindStringSubmatch(s[i:]); m != nil && isForgeHost(m[1]) && (accept == nil || accept(m)) {
			return true
		}

		next := strings.Index(s[i+1:], "//")
		if next < 0 {
			break
		}

		i += 1 + next
	}

	return false
}

// labelWindow is how far back a hash label is looked for, and gitPathWindow the URL before a git
// object, which may have another one in it (/compare/<sha>...).
const (
	labelWindow   = 48
	gitPathWindow = 256
)

// randomAt reports whether the token value[start:end] is to be taken for a secret: it looks random, is
// not a path (a token that starts with a slash, or inAbsolutePath), and neither it nor what stands
// before it says it is a hash or a git object a forge URL names. The word that holds the token, up to
// a space or a delimiter (endsPathWord), begins at word.
func randomAt(value string, word, start, end int) bool {
	token := value[start:end]
	if token[0] == '/' || !looksRandom(token) || inAbsolutePath(value, word, start, end) || hashLabelAtStart.MatchString(token) {
		return false
	}

	before := value[max(0, start-labelWindow):start]

	if hashLabelBefore.MatchString(before) || gitObjectInURL(value, start, end) {
		return false
	}

	return !gitObject.MatchString(token) || !commitLabelBefore.MatchString(before)
}

// gitObjectInURL reports whether the token value[start:end] is a git object that a forge URL names
// (gitPathBefore).
func gitObjectInURL(value string, start, end int) bool {
	return gitObjectName.MatchString(value[start:end]) && forgeURLAt(gitPathBefore, value[max(0, start-gitPathWindow):start], nil)
}

// gitObjectURLNames reports whether a match of forgeGitObjectURL names an owner and a repository that
// are plain words (urlPathWord), as BitriseIO and iOS-App are, and a commit hash or a plain ref.
func gitObjectURLNames(m []string) bool {
	plain := func(s string) bool { return urlPathWord(s) == len(s) }

	return plain(m[2]) && plain(m[3]) && (gitObjectName.MatchString(m[4]) || plain(m[4]))
}

// inAbsolutePath reports whether the token value[start:end] is a part of an absolute path that holds
// no secret: the rest of the path after a dot directory, all of it plain words (plainDirectory), as
// in /Users/ci/.bitrise/cache/xcode-dd/da5d0fa3c274ad09/Build, or the end of a file name after a dot
// in it, up to its extension (/x/name26.2-<hash>.statcache, /x/.name-<hash>.json). Any other part of
// a path is judged as a token, a dot file's name without an extension too, as is the rest of a URL,
// which begins with two slashes. The path is the word that begins at word (wordStart).
func inAbsolutePath(value string, word, start, end int) bool {
	if start < 2 || value[start-1] != '.' {
		return false
	}

	path := value[word:]
	if !strings.HasPrefix(path, "~/") && (!strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//")) {
		return false
	}

	slash := strings.IndexByte(value[start:end], '/')
	if value[start-2] == '/' && slash >= 0 {
		return plainDirectory(value[start:end])
	}

	return slash < 0 && fileExtension.MatchString(value[end:])
}

// maxPlainID is how long a word between the hyphens or underscores of a part of a path after a dot
// directory may be with minDigitRuns runs of digits or more: the 16 hexadecimal digits Xcode names a
// derived data directory by.
const maxPlainID = 16

// plainPart matches a part of a path of letters and digits, words between hyphens, underscores or
// tildes: xcode-dd, DerivedSources, 67B8B120-57C2-487B-BDD5-76B154A0AA9D.
var plainPart = regexp.MustCompile(`^[A-Za-z0-9]+(?:[-_~][A-Za-z0-9]+)*$`)

// plainDirectory reports whether the token after the dot of a dot directory, its name and the parts
// of the path after it, is plain words (plainPart) that do not look random: in the name no word has
// minDigitRuns runs of digits, in the other parts none longer than maxPlainID. A random name of a
// directory, or a random part after it, is judged with the token.
func plainDirectory(token string) bool {
	for i, part := range strings.Split(token, "/") {
		if part == "" {
			continue
		}

		if !plainPart.MatchString(part) || looksRandom(part) {
			return false
		}

		for _, word := range strings.FieldsFunc(part, func(r rune) bool { return r == '-' || r == '_' || r == '~' }) {
			if tally(word).digitRuns >= minDigitRuns && (i == 0 || len(word) > maxPlainID) {
				return false
			}
		}
	}

	return true
}

// fileExtension matches the extension that ends a file name: a dot and letters, then the end of the
// path.
var fileExtension = regexp.MustCompile("^\\.[A-Za-z]{1,16}(?:$|[\\s\"'`=:,;()\\[\\]{}<>|])")

func endsPathWord(c byte) bool {
	return c <= ' ' || strings.IndexByte("\"'`=:,;([{<>|", c) >= 0
}

// wordStart returns where the word that holds value[at] begins: after the last space or delimiter
// (endsPathWord) before at.
func wordStart(value string, at int) int {
	for at > 0 && !endsPathWord(value[at-1]) {
		at--
	}

	return at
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

	// word is where the word the next token stands in begins (wordStart), found as i moves on, so that
	// the tokens of a long word do not each look back for its start.
	word := 0

	for i := 0; i < len(value); {
		if len(blocks) > 0 && i >= blocks[0][0] {
			i, blocks = blocks[0][1], blocks[1:]
			word = wordStart(value, i)

			continue
		}

		if !isBase64Char(value[i]) {
			if endsPathWord(value[i]) {
				word = i + 1
			}

			i++

			continue
		}

		limit := len(value)
		if len(blocks) > 0 {
			limit = blocks[0][0]
		}

		end := randomTokenEnd(value[:limit], i)
		spans = append(spans, tokenSpans(value, word, i, end)...)

		// The padding of a token, =, ends a word.
		if value[end-1] == '=' {
			word = end
		}

		i = end
	}

	return spans
}

// tokenSpans is what to replace of the token value[start:end]. The name of a repository before .git
// after an owner (repositoryOwner) is kept; the rest of the token is judged as it would be with the
// name, and also without it, as a random part may stand before the name. The word that holds the
// token begins at word.
func tokenSpans(value string, word, start, end int) []span {
	if inBundle(value, start, end) {
		return randomSegments(value, word, start, end)
	}

	switch random, repository := randomAt(value, word, start, end), gitRepository(value, end); {
	case random && repository && repositoryOwner(value, start, end):
		return withoutRepository(value, word, start, end, randomParts(value, word, start, end))
	case random:
		return randomParts(value, word, start, end)
	case repository:
		if name := start + strings.LastIndexByte(value[start:end], '/'); name > start && randomAt(value, word, start, name) {
			return randomParts(value, word, start, name)
		}
	}

	return nil
}

// bundleDirectory matches the start of a token that goes on into an Xcode framework after its name
// and the dot: OpenWrapSDK.xcframework/ios-arm64_x86_64-simulator/OpenWrapSDK.framework/…, as a
// file list of a pull request has them (BITRISE_GIT_CHANGED_FILES).
var bundleDirectory = regexp.MustCompile(`^(?:xc)?framework/`)

// inBundle reports whether the token value[start:end] is the path inside a framework, after its name
// and the dot (bundleDirectory). The words of such a path run together into what looks random.
func inBundle(value string, start, end int) bool {
	return start > 0 && value[start-1] == '.' && bundleDirectory.MatchString(value[start:end])
}

// randomSegments is what to replace of the token value[start:end] judged one part between its slashes
// at a time: the parts that look random on their own.
func randomSegments(value string, word, start, end int) []span {
	var spans []span

	for from := start; from < end; {
		to := strings.IndexByte(value[from:end], '/')
		if to < 0 {
			to = end
		} else {
			to += from
		}

		if to > from && randomAt(value, word, from, to) {
			spans = append(spans, span{start: from, end: to})
		}

		from = to + 1
	}

	return spans
}

// repositoryOwner reports whether the last part of the token value[start:end], after its last slash,
// has an owner before it: a letter or a digit, then letters, digits, underscores and hyphens, after a slash with a part of a
// path or a host before it, or after the colon of a host (ownerAfter), as in github.com/acme/<name>,
// x/acme/<name> and git@github.com:acme/<name>. A host (github.com/<name>) is no owner, and neither
// is a word after a label (key:acme/<name>) or at the start of a path (/acme/<name>).
func repositoryOwner(value string, start, end int) bool {
	slash := strings.LastIndexByte(value[start:end], '/')
	if slash < 0 {
		return false
	}

	ownerEnd := start + slash
	from := ownerEnd

	for from > 0 && isOwnerChar(value[from-1]) {
		from--
	}

	return from < ownerEnd && from > 0 && isAlphanumeric(value[from]) && ownerAfter(value, from-1)
}

func isAlphanumeric(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// ownerAfter reports whether the slash or the colon at value[at] may stand before an owner: a slash
// after a part of a path or a host, a colon after a host with a dot in it or an @ before it
// (git@github.com:, git@forge:).
func ownerAfter(value string, at int) bool {
	from := at
	for from > 0 && (isOwnerChar(value[from-1]) || value[from-1] == '.') {
		from--
	}

	switch {
	case from == at:
		return false
	case value[at] == '/':
		return true
	case value[at] == ':':
		return strings.Contains(value[from:at], ".") || from > 0 && value[from-1] == '@'
	}

	return false
}

func isOwnerChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-'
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
func randomParts(value string, word, start, end int) []span {
	whole := []span{{start: start, end: end}}
	if strings.Count(value[start:end], "/") < minPathSlashes || !beginsWithWord(value, word, start, end) {
		return whole
	}

	parts, shape, ok := pathParts(value, word, start, end)

	// A path whose parts are all words may still look random as a whole, and is taken whole then,
	// unless one of its parts is a git object the URL names, which is all that would look random in it.
	if !ok || parts == nil && !shape.gitObject || shape.words < 2 || shape.longest < minPathWord {
		return whole
	}

	return parts
}

// pathShape is what pathParts found in a path besides its random parts: how many words, how long the
// longest, and whether one is a git object a URL names.
type pathShape struct {
	words, longest int
	gitObject      bool
}

// once returns a func that reports what check does, calling it only the first time.
func once(check func() bool) func() bool {
	done, ok := false, false

	return func() bool {
		if !done {
			done, ok = true, check()
		}

		return ok
	}
}

// pathParts returns the parts of value[start:end] between its slashes that look random, and the shape
// of the others, which is not ok when one of them is neither random nor a word.
func pathParts(value string, word, start, end int) ([]span, pathShape, bool) {
	var (
		parts []span
		shape pathShape
	)

	url := value[max(0, start-gitPathWindow):end]

	// A - is no part to judge only before a git object path (/-/commit/, not /-/hooks/), in a forge
	// URL. A part that is no pathWord passes for one in a forge URL that names only an owner, a
	// repository and a git object (BitriseIO/iOS-App/commit/<sha>).
	forgeURL := once(func() bool { return forgeURLAt(forgeURLBefore, url, nil) })
	forgeName := once(func() bool { return forgeURLAt(forgeGitObjectURL, url, gitObjectURLNames) })

	for from := start; from < end; {
		to := strings.IndexByte(value[from:end], '/')
		if to < 0 {
			to = end
		} else {
			to += from
		}

		switch {
		case to == from, value[from:to] == "-" && gitObjectAfter.MatchString(value[min(to+1, end):end]) && forgeURL():
		case randomAt(value, word, from, to):
			parts = append(parts, span{start: from, end: to})
		case pathWord.MatchString(value[from:to]) || forgeName():
			shape.words++
			shape.longest = max(shape.longest, to-from)
			shape.gitObject = shape.gitObject || gitObjectInURL(value, from, to)
		default:
			return nil, shape, false
		}

		from = to + 1
	}

	return parts, shape, true
}

// withoutRepository is the parts of the token value[start:end] without its last segment, the name of
// a repository before .git, which is no secret though it may look like one (a hash). A part that held
// the name and more ends before the name, and what is left of it stays a part unless it does not look
// random as a whole and each of its segments is a word that does not either, as an owner is
// (acme/<hash>.git).
func withoutRepository(value string, word, start, end int, parts []span) []span {
	name := start + strings.LastIndexByte(value[start:end], '/') + 1

	kept := make([]span, 0, len(parts))

	for _, sp := range parts {
		switch {
		case sp.end < name:
			kept = append(kept, sp)
		case sp.start < name-1:
			if randomAt(value, word, sp.start, name-1) || !wordsAlone(value, word, sp.start, name-1) {
				kept = append(kept, span{start: sp.start, end: name - 1})
			}
		}
	}

	return kept
}

// wordsAlone reports whether each segment of value[start:end] between slashes is a word that does not
// look random.
func wordsAlone(value string, word, start, end int) bool {
	for from := start; from < end; {
		to := strings.IndexByte(value[from:end], '/')
		if to < 0 {
			to = end
		} else {
			to += from
		}

		if to > from && (!pathWord.MatchString(value[from:to]) || randomAt(value, word, from, to)) {
			return false
		}

		from = to + 1
	}

	return true
}

// beginsWithWord reports whether the part of value[start:end] before its first slash is a word that
// does not look random.
func beginsWithWord(value string, word, start, end int) bool {
	first := start + strings.IndexByte(value[start:end], '/')

	return pathWord.MatchString(value[start:first]) && !randomAt(value, word, start, first)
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
