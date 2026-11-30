//go:build ignore

// Anonymize turns build logs into the anonymized samples in this directory:
//
//	go run testdata/buildlogs/anonymize.go -out testdata/buildlogs log1.log log2.log.gz ...
//
// It keeps one block of lines in every five (-block, -every) and rewrites every line it keeps, so that the punctuation,
// the commonest compiler options, the mix of characters and, on the whole, the line lengths stay those
// of the input log while the names in it do not:
//
//   - A name (a file name, a path component, a host: identifiers joined by dots, hyphens and plus
//     signs) stays only if every word in it is in the list of toolchain words below and it is not a
//     combination of them, or a capitalised one on its own, that the toolchain does not use itself.
//     Otherwise all of it is replaced but an extension the toolchain knows: each word by random
//     letters, afresh at each occurrence, of a length taken from some other word of the log, with a
//     word left out or added now and then, and its digits and underscores kept or not at random.
//     Words are the parts of an identifier: `FooBarKit` is three.
//   - A name of several listed words joined by hyphens, dots or colons is replaced as well, unless
//     it is one of the tools' own (FROM-CACHE, bazel-out).
//   - The words of an option (-fmodule-map-file) are judged one by one. Target labels, URLs, what is
//     under a home directory, the paths of external repositories and Swift packages, and the path
//     components aquery's JSON prints one to a line are replaced whatever they are made of.
//   - The parts of a word the redaction rules look for (key, token, ...) are kept, so the samples
//     exercise those rules about as often as the original did.
//   - Every digit is replaced by a random one, and so is a letter after digits, except in the few
//     names that are spelled with digits (arm64, sha256, ...); a number is about as long as it was.
//     UUIDs and hexadecimal strings of eight or more digits are random too. A home directory and
//     Bazel's output base get one made-up name, the Xcode version in a path a made-up one of a fixed
//     form, and bytes outside ASCII become an x, as does a letter, a digit or a character outside
//     ASCII that is written as a \u escape.
//
// A line is therefore not as long as the one it was made from, only about as long, and never longer
// than the log store's limit.
package main

import (
	"bufio"
	"compress/gzip"
	crand "crypto/rand"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const (
	blockLines = 2000
	keepEvery  = 5
	// maxLine is where the log store cuts a line.
	maxLine = 65536
)

// keep is vocabulary of Bazel, Gradle, Xcode, React Native and ccache, of the Swift and Clang
// toolchains and of Apple platforms, and the few English words the tools' own messages are made of. Everything else is taken to name something.
const keep = `
id os io in is to of on or no if it st cc ar ld py
the and for with not was from are
swift swiftc swiftpkg swiftmodule swiftdoc swiftinterface swiftsourceinfo
bazel external rules deps dep bin lib src include out exec opt fastbuild dbg min
ios macos osx darwin iphone iphoneos iphonesimulator simulator sim arm apple xcode sdk sdkroot
developer usr toolchain toolchains xctoolchain platform platforms
module modules modulemap cppmap framework frameworks xcframework library
xcc xfrontend xclang xwrapped fmodule fmodules fobjc fdebug fno fstack fcolor isysroot iquote
wno wall werror wunused objc cpp hpp clang ast pcm arc
key keys token tokens secret secrets password passwd passphrase credential credentials account
accounts auth authorization
label path fragment ids parent arguments mnemonic action actions configuration target targets
environment variables inputs outputs output input direct transitive artifact artifacts primary
execution requirements template content substitutions value name file files dir
json zip png plist true false null
info warning error debug option options loading loaded analyzing configured invocation
gradle gradlew task tasks up date from cache no source skipped executed actionable build successful
failed daemon kotlin kotlinc java javac kapt ksp android aar apk aab jar dex lint test tests unit
release compile assemble bundle merge process generate resources manifest classes native jvm
npm npx yarn node metro react pod pods cocoapods podfile install installing installed using
xcodebuild xcrun codesign compiling linking signing archive export scheme workspace project
ccache hit hits miss misses stats direct preprocessed uncacheable size
basedir remote storage only nohashdir compilercheck launcher cmake compiler cxx config saved set via
step steps workflow bitrise cli version time total duration seconds sec ms done running run started
finished success exit code status command downloading downloaded uploading uploaded resolving
fetching cloning checking creating copying generating writing reading processing skipping
at by as an be this that will can has have been all new old line lines note see
`

// digitNames are the names that are spelled with digits, which stay as they are.
const digitNames = `arm64 arm64e armv7 x86 x86_64 i386 sha256 utf8 utf16 o0 o1 o2 o3 c99 c11 c17 gnu99 gnu11 gnu17`

// wholeNames are the identifiers of several kept words that are the toolchain's own and stay whole,
// each given as its words. Any other is taken for a name someone made up out of common words, and
// replaced.
const wholeNames = `
swift_deps rules_swift rules_cc rules_apple ios_sim exec_macos_xcode apple_sdk_platform
bazel_developer_dir bazel_xcode_developer_dir bazel_xcode_sdkroot bazel_swift_toolchain_path
path_fragment_id parent_id target_id configuration_id primary_output_id output_ids
direct_artifact_ids execution_platform execution_info environment_variables template_content
target_name module_name action_key phone_simulator phone_os os
ccache_basedir ccache_remote_storage ccache_remote_only ccache_nohashdir ccache_compilercheck
cmake_compiler_launcher cmake_cxx_compiler_launcher
`

// joinedNames are the names of several kept words joined by hyphens or dots that are the tools' own,
// each given as its kept words. Any other is replaced, like an identifier made of kept words.
const joinedNames = `
up-to-date from-cache no-source bazel-out module-modulemap info-plist react-native build-cache
bitrise-build-cache apple-ios apple-macos apple-ios-simulator apple-darwin
`

// triggers are the parts of a word the redaction rules react to. They stay, whatever the word.
var triggers = []string{"credential", "passphrase", "password", "passwd", "account", "secret", "token", "auth", "key"}

var (
	fragmentLabel = regexp.MustCompile(`^\s*"label": "([^/@"][^"]*)"`)
	nameRe        = regexp.MustCompile(`[A-Za-z0-9_.+-]+`)
	asideRe       = regexp.MustCompile(`/Users/[^/\s"']+|/_bazel_[^/\s"']+|_developer_dir_[0-9A-Za-z_]+|\\u[0-9a-fA-F]{4}|\\[nrtbf"\\/]|sha256@[0-9a-f]{8}|hmac@[0-9a-f]{8}|\[REDACTED\]|\x1b\[[0-9;]*[A-Za-z]|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	identifierRe  = regexp.MustCompile(`[A-Za-z0-9_]+`)
	lowerHex      = regexp.MustCompile(`^[0-9a-f]{8,}$`)
	upperHex      = regexp.MustCompile(`^[0-9A-F]{8,}$`)
)

// piece is a part of a name: text that stays, or one of the things that are replaced when the name
// is, or always.
type piece struct {
	text string
	// replace is set for a word that is always replaced, word for a kept word, single for a single
	// letter, digit for a run of digits and under for underscores.
	replace, word, trigger, single, digit, under bool
	capital                                      bool
}

type anonymizer struct {
	rng        *rand.Rand
	kept       map[string]bool
	digitNames map[string]bool
	whole      map[string]bool
	// capitalised are the capitalised single words that stay: directories of the toolchain and the SDKs.
	capitalised map[string]bool
	// messageWords are the capitalised words of Bazel's own output, which stay where they are not part
	// of a path: there they are the names of someone's files and directories.
	messageWords map[string]bool
	// fragments are the path components that stay when aquery prints one on a line of its own.
	fragments map[string]bool
	// inPath is whether the name being written is a component of a path.
	inPath bool
	// lengths holds lengths of words replaced earlier; a replacement takes its length from one of them.
	lengths [4096]int
	// candidates counts the identifiers of several kept words, to draw up the list of whole names from.
	candidates map[string]int
}

func newAnonymizer() *anonymizer {
	var seed [32]byte
	if _, err := crand.Read(seed[:]); err != nil {
		log.Fatal(err)
	}

	a := &anonymizer{
		rng: rand.New(rand.NewChaCha8(seed)), kept: map[string]bool{}, digitNames: map[string]bool{},
		whole: map[string]bool{}, candidates: map[string]int{},
	}

	for _, w := range strings.Fields(wholeNames) {
		a.whole[w] = true
	}

	for _, w := range strings.Fields(joinedNames) {
		a.whole[w] = true
	}

	a.capitalised = map[string]bool{}
	for _, w := range strings.Fields("Library Developer Platforms Frameworks Toolchains Info Xcc Xfrontend Xclang Xwrapped " +
		"Wno Wunused Wall Werror Swift Darwin Apple") {
		a.capitalised[w] = true
	}

	a.fragments = map[string]bool{}
	for _, w := range strings.Fields("external bazel-out bin usr lib include Library Developer Platforms Frameworks Modules " +
		"Toolchains Info.plist module.modulemap") {
		a.fragments[w] = true
	}

	a.messageWords = map[string]bool{}
	for _, w := range strings.Fields("Loading Analyzing Configuration Execution Environment Target Outputs Inputs Mnemonic " +
		"Debug Invocation Task Compiling Linking Running Building Installing Downloading Uploading Using Step " +
		"Signing Generating Copying Writing Creating Processing Resolving Fetching Cloning Checking Skipping Build Test " +
		"Note Warning Error Version Command Total Duration Done Finished Started Success Failed") {
		a.messageWords[w] = true
	}

	for i := range a.lengths {
		a.lengths[i] = 3 + a.rng.IntN(6)
	}

	for _, w := range strings.Fields(keep) {
		a.kept[w] = true
	}

	for _, w := range strings.Fields(digitNames) {
		a.digitNames[w] = true
	}

	return a
}

func (a *anonymizer) random(n int, alphabet string) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[a.rng.IntN(len(alphabet))]
	}

	return string(b)
}

// digits is a random number of about as many digits, without a leading zero if it has several.
func (a *anonymizer) digits(n int) string {
	if n >= 3 {
		n += []int{-1, 0, 0, 0, 1, 1, 2}[a.rng.IntN(7)]
	}

	d := a.random(n, "0123456789")
	if n > 1 && d[0] == '0' {
		d = a.random(1, "123456789") + d[1:]
	}

	return d
}

// invent makes up a pronounceable word that is not one of the kept ones. Its length is that of a word
// replaced earlier, whose place in the pool the length of the word replaced now takes.
func (a *anonymizer) invent(replaced int) string {
	const consonants, vowels = "bcdfghjlmnprstvwz", "aeiou"

	slot := a.rng.IntN(len(a.lengths))
	n := a.lengths[slot]
	a.lengths[slot] = replaced

	for {
		b := make([]byte, n)
		odd := a.rng.IntN(2)

		for i := range b {
			if (i+odd)%2 == 0 {
				b[i] = consonants[a.rng.IntN(len(consonants))]
			} else {
				b[i] = vowels[a.rng.IntN(len(vowels))]
			}
		}

		if w := string(b); !a.kept[w] && !hasTrigger(w) {
			return w
		}
	}
}

func hasTrigger(w string) bool {
	for _, t := range triggers {
		if strings.Contains(w, t) {
			return true
		}
	}

	return false
}

func isUpper(c byte) bool  { return c >= 'A' && c <= 'Z' }
func isLower(c byte) bool  { return c >= 'a' && c <= 'z' }
func isLetter(c byte) bool { return isUpper(c) || isLower(c) }

// word turns one word of an identifier into pieces, around the trigger in it if it has one.
func (a *anonymizer) word(w string, pieces []piece) []piece {
	lower := strings.ToLower(w)
	if len(w) == 1 {
		return append(pieces, piece{text: w, single: true})
	}

	for _, t := range triggers {
		if i := strings.Index(lower, t); i >= 0 {
			if i > 0 {
				pieces = append(pieces, piece{text: w[:i], replace: true, capital: isUpper(w[0])})
			}

			pieces = append(pieces, piece{text: w[i : i+len(t)], trigger: true})

			if rest := w[i+len(t):]; rest != "" {
				pieces = append(pieces, piece{text: rest, replace: true})
			}

			return pieces
		}
	}

	return append(pieces, piece{text: w, replace: !a.kept[lower], word: a.kept[lower], capital: isUpper(w[0])})
}

// letters splits a run of letters into its words: FooBARBaz is Foo, BAR and Baz.
func (a *anonymizer) letters(s string, pieces []piece) []piece {
	start := 0

	for i := 1; i < len(s); i++ {
		if isLower(s[i-1]) && isUpper(s[i]) || isUpper(s[i-1]) && isUpper(s[i]) && i+1 < len(s) && isLower(s[i+1]) {
			pieces = a.word(s[start:i], pieces)
			start = i
		}
	}

	return a.word(s[start:], pieces)
}

func (a *anonymizer) alnum(s string, pieces []piece) []piece {
	hasDigit := strings.ContainsAny(s, "0123456789")

	switch {
	case !hasDigit:
		return a.letters(s, pieces)
	case a.digitNames[strings.ToLower(s)]:
		return append(pieces, piece{text: s})
	case lowerHex.MatchString(s):
		return append(pieces, piece{text: a.random(len(s), "0123456789abcdef")})
	case upperHex.MatchString(s):
		return append(pieces, piece{text: a.random(len(s), "0123456789ABCDEF")})
	}

	for i := 0; i < len(s); {
		j := i
		for j < len(s) && isLetter(s[j]) == isLetter(s[i]) {
			j++
		}

		if isLetter(s[i]) {
			pieces = a.letters(s[i:j], pieces)
		} else {
			pieces = append(pieces, piece{text: s[i:j], digit: true})
		}

		i = j
	}

	return pieces
}

// identifier turns a run of letters, digits and underscores into pieces, and reports whether it is
// replaced on its own account: because one of its words is, or because it is made of several kept
// words and is not one of the whole names, as a name someone made up out of common words would be.
func (a *anonymizer) identifier(s string, pieces []piece) ([]piece, bool) {
	if a.digitNames[strings.ToLower(s)] {
		return append(pieces, piece{text: s}), false
	}

	first := len(pieces)

	for i := 0; i < len(s); {
		j := i
		for j < len(s) && (s[j] == '_') == (s[i] == '_') {
			j++
		}

		if s[i] == '_' {
			pieces = append(pieces, piece{text: s[i:j], under: true})
		} else {
			pieces = a.alnum(s[i:j], pieces)
		}

		i = j
	}

	var words []string

	mixed := false

	letters := 0

	for _, p := range pieces[first:] {
		mixed = mixed || p.replace

		switch {
		case p.word, p.trigger:
			words = append(words, strings.ToLower(p.text))
		case p.single:
			letters++
		}
	}

	if mixed || a.whole[strings.Join(words, "_")] {
		return pieces, mixed
	}

	// Kept words, triggers and single letters that the toolchain does not put together are a name
	// someone made up out of them (OAuthToken), and so is a capitalised word on its own (Actions)
	// unless it is one of the toolchain's directories.
	lone := len(words) == 1 && letters == 0
	if !lone && len(words)+letters > 1 || lone && isUpper(s[0]) && isLower(s[len(s)-1]) && !a.capitalised[s] && (a.inPath || !a.messageWords[s]) {
		a.candidates[s]++

		return pieces, true
	}

	return pieces, false
}

// render writes the pieces of a name. In a mixed name everything that could give its shape away is
// replaced or left out at random: its kept words, its single letters, its digits and its underscores.
func (a *anonymizer) render(b *strings.Builder, pieces []piece, mixed bool) {
	start := b.Len()

	for i, p := range pieces {
		switch {
		case p.replace || mixed && (p.word || p.single):
			// Now and then a word is left out, or another follows it, so that a name does not keep
			// its number of words either.
			words := []int{0, 1, 1, 1, 1, 1, 1, 2}[a.rng.IntN(8)]
			capital := p.capital || p.single && isUpper(p.text[0])

			// The first word of a name stays, so that no name is left empty.
			if b.Len() == start {
				words = max(words, 1)
			}

			for range words {
				w := a.invent(len(p.text))
				if capital {
					w = strings.ToUpper(w[:1]) + w[1:]
				}

				b.WriteString(w)
			}
		case p.digit && mixed:
			if a.rng.IntN(2) == 0 {
				b.WriteString(a.digits(1 + a.rng.IntN(2)))
			}
		case p.digit:
			b.WriteString(a.digits(len(p.text)))
		case p.under && mixed:
			if a.rng.IntN(4) > 0 {
				b.WriteString(p.text)
			}
		case p.single && i > 0 && pieces[i-1].digit:
			// A letter after digits is part of a number, like the ones in a build number; the one a
			// number may or may not end in is there half the time.
			if isUpper(p.text[0]) {
				b.WriteString(a.random(1, "ABCDEFGHJKLMNPRSTUVWXYZ"))
			} else if a.rng.IntN(2) == 0 {
				b.WriteString(a.random(1, "abcdefghjkmnprstuvwxyz"))
			}
		default:
			b.WriteString(p.text)
		}
	}
}

// name writes a run of identifiers joined by dots, hyphens and plus signs: a file name, a path
// component, a host. If any identifier in it is replaced they all are, except a last one that is a
// kept word, which is its extension. An option (-fmodule-map-file) is not a name: its words are
// judged one identifier at a time. forced names, the parts of a package's path, are always replaced.
func (a *anonymizer) name(b *strings.Builder, s string, forced bool) {
	type part struct {
		pieces []piece
		mixed  bool
	}

	var parts []part

	last := 0

	for _, m := range identifierRe.FindAllStringIndex(s, -1) {
		parts = append(parts, part{pieces: []piece{{text: s[last:m[0]]}}})
		pieces, mixed := a.identifier(s[m[0]:m[1]], nil)
		parts = append(parts, part{pieces: pieces, mixed: mixed})
		last = m[1]
	}

	parts = append(parts, part{pieces: []piece{{text: s[last:]}}})

	option := strings.HasPrefix(s, "-")
	mixed := forced

	var joined []string

	for _, p := range parts {
		mixed = mixed || p.mixed && !option

		for _, piece := range p.pieces {
			if piece.word || piece.trigger {
				joined = append(joined, strings.ToLower(piece.text))
			}
		}
	}

	if !option && len(joined) > 1 && !a.whole[strings.Join(joined, "-")] && !a.whole[strings.Join(joined, "_")] {
		mixed = true
	}

	// A forced name that is nothing but a word the rules look for (token.py, Key.swift) would stay as
	// it is; a made-up word goes in front of it.
	if mixed && len(parts) > 1 && triggerOnly(parts[1].pieces) {
		b.WriteString(a.invent(1 + a.rng.IntN(8)))

		if c := parts[1].pieces[0].text[0]; isLower(c) {
			b.WriteByte('_')
		}
	}

	for i, p := range parts {
		extension := i == len(parts)-2 && i > 1 && len(p.pieces) == 1 && p.pieces[0].word &&
			strings.HasSuffix(parts[i-1].pieces[0].text, ".")

		a.render(b, p.pieces, (mixed || p.mixed) && !extension)
	}
}

func triggerOnly(pieces []piece) bool {
	for _, p := range pieces {
		if !p.trigger {
			return false
		}
	}

	return len(pieces) > 0
}

// aside is what the pass over names must not touch: JSON escapes stay but those of a letter, a digit
// or a character outside ASCII, which become that of an x; a home directory and Bazel's output base,
// which is named after the user, get one made-up name, and the hash of a placeholder and a UUID become random ones.
func (a *anonymizer) aside(m string) string {
	switch {
	case strings.HasPrefix(m, "/Users/"):
		return "/Users/" + a.invent(len(m)-len("/Users/"))
	case strings.HasPrefix(m, "_developer_dir_"):
		// The directory is named after the Xcode version and build; a made-up one of a fixed form.
		return "_developer_dir_" + a.random(2, "123456789") + "_" + a.random(1, "0123456789") + "_" + a.random(1, "0123456789") +
			"_" + a.random(2, "123456789") + a.random(1, "ABCDEFGHJKLMNPRSTUVWXYZ") + a.random(3, "0123456789")
	case strings.HasPrefix(m, "/_bazel_"):
		return "/_bazel_" + a.invent(len(m)-len("/_bazel_"))
	case strings.HasPrefix(m, `\u`):
		// An escaped letter or digit spells a name as well as a plain one does.
		c, _ := strconv.ParseUint(m[2:], 16, 16)
		if b := byte(c); c < 0x80 && !isLetter(b) && (b < '0' || b > '9') {
			return m
		}

		return `\u0078`
	case m[0] == '\\':
		return m
	case strings.HasPrefix(m, "sha256@"):
		return "sha256@" + a.random(8, "0123456789abcdef")
	case strings.HasPrefix(m, "hmac@"):
		return "hmac@" + a.random(8, "0123456789abcdef")
	case m[0] == 0x1b, m == "[REDACTED]":
		return m
	}

	b := []byte(a.random(len(m), "0123456789abcdef"))
	for i := range b {
		if m[i] == '-' {
			b[i] = '-'
		}
	}

	return string(b)
}

// names writes a stretch of a line name by name. forced is whether it starts inside the path of a
// package, whose every name is replaced: from `swiftpkg_` or `external/` to the next space, comma,
// quote or bracket. It returns whether the stretch ends inside one.
func (a *anonymizer) names(b *strings.Builder, l string, forced bool) bool {
	last, previous := 0, ""

	for _, m := range nameRe.FindAllStringIndex(l, -1) {
		between, name := l[last:m[0]], l[m[0]:m[1]]
		if strings.ContainsAny(between, " ,\"]") {
			forced = false
		}

		// A package's path, what follows external/ (also in -Iexternal/), and a target label or a URL
		// (//a/b:c) are replaced whatever they are made of.
		forced = forced || strings.Contains(name, "swiftpkg_") || strings.HasSuffix(previous, "external") && between == "/" ||
			strings.HasSuffix(between, "//")
		previous = name

		// Names joined by a colon (a config, a selector, a task path) are someone's own.
		rest := l[m[1]:]
		colon := between == ":" && last > 0 || len(rest) > 1 && rest[0] == ':' && isLetter(rest[1])
		a.inPath = strings.HasSuffix(between, "/") || strings.HasPrefix(l[m[1]:], "/")

		b.WriteString(between)
		a.name(b, name, forced || colon)

		last = m[1]
	}

	if strings.ContainsAny(l[last:], " ,\"]") {
		forced = false
	}

	b.WriteString(l[last:])

	return forced
}

// line rewrites one line. continued is whether the line before it was cut at the store's limit, in
// which case this one starts in the middle of something and its first name is replaced as well.
func (a *anonymizer) line(l string, continued bool) string {
	var b strings.Builder

	last, forced := 0, continued

	// In aquery's JSON a path is spread over lines, one component each, so nothing on the line says
	// whose file it names. A label is replaced unless it is one of the toolchain's directories.
	if m := fragmentLabel.FindStringSubmatchIndex(l); m != nil && !a.fragments[l[m[2]:m[3]]] {
		b.WriteString(l[:m[2]])

		value, at := l[m[2]:m[3]], 0
		for _, n := range nameRe.FindAllStringIndex(value, -1) {
			b.WriteString(value[at:n[0]])
			a.name(&b, value[n[0]:n[1]], true)
			at = n[1]
		}

		b.WriteString(value[at:])

		last = m[3]
	}

	for _, m := range asideRe.FindAllStringIndex(l, -1) {
		if m[0] < last {
			continue
		}

		forced = a.names(&b, l[last:m[0]], forced)
		b.WriteString(a.aside(l[m[0]:m[1]]))
		last = m[1]

		// What is under a home directory is someone's own, but for the Library in it.
		if strings.HasPrefix(l[m[0]:], "/Users/") && !strings.HasPrefix(l[last:], "/Library/") {
			forced = true
		}
	}

	a.names(&b, l[last:], forced)

	out := []byte(b.String())
	for i, c := range out {
		if c >= 0x80 {
			out[i] = 'x'
		}
	}

	// A line near the store's limit must not grow past it and lose its end.
	limit := maxLine
	if len(l) >= maxLine-4096 {
		limit = len(l)
	}

	return string(out[:min(len(out), limit)])
}

func open(path string) io.Reader {
	fh, err := os.Open(path)
	if err != nil {
		log.Fatal(err)
	}

	buffered := bufio.NewReader(fh)
	if head, _ := buffered.Peek(2); len(head) == 2 && head[0] == 0x1f && head[1] == 0x8b {
		zr, err := gzip.NewReader(buffered)
		if err != nil {
			log.Fatal(err)
		}

		return zr
	}

	return buffered
}

func main() {
	out := flag.String("out", ".", "directory to write the samples to")
	prefix := flag.String("prefix", "sample", "what the samples are called: <prefix>-<n>.log.gz")
	block := flag.Int("block", blockLines, "lines in a block")
	every := flag.Int("every", keepEvery, "keep one block in this many")
	candidates := flag.Bool("candidates", false,
		"list the identifiers of several kept words that were replaced; this prints names of the ORIGINAL logs to stdout")
	flag.Parse()

	if *block < 1 || *every < 1 {
		log.Fatal("-block and -every must be 1 or more")
	}

	a := newAnonymizer()

	for n, path := range flag.Args() {
		sc := bufio.NewScanner(open(path))
		sc.Buffer(make([]byte, 1<<20), 64<<20)

		name := filepath.Join(*out, fmt.Sprintf("%s-%d.log.gz", *prefix, n+1))

		// Written under another name until it is whole, so that a failure leaves no half a sample.
		fh, err := os.Create(name + ".part")
		if err != nil {
			log.Fatal(err)
		}

		fail := func(err error) {
			fh.Close()
			os.Remove(fh.Name())
			log.Fatal(err)
		}

		zw, _ := gzip.NewWriterLevel(fh, gzip.BestCompression)
		w := bufio.NewWriter(zw)
		kept := 0

		continued := false

		for i := 0; sc.Scan(); i++ {
			in := sc.Text()
			if (i / *block)%*every == 0 {
				fmt.Fprintln(w, a.line(in, continued))

				kept++
			}

			continued = len(in) >= maxLine-1024
		}

		if err := sc.Err(); err != nil {
			fail(err)
		}

		if err := w.Flush(); err != nil {
			fail(err)
		}

		if err := zw.Close(); err != nil {
			fail(err)
		}

		if err := fh.Close(); err != nil {
			fail(err)
		}

		if err := os.Rename(fh.Name(), name); err != nil {
			fail(err)
		}

		fmt.Printf("%s: %d lines\n", name, kept)
	}

	if *candidates {
		for name, n := range a.candidates {
			fmt.Println(n, name)
		}
	}
}
