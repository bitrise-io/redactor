// Package redactor removes secrets from strings such as build log lines, command lines and
// environment variables. It masks the secret values declared to it and, by a set of signatures,
// values that look like secrets or are labelled as one.
//
// Redaction is always done through a Session. Build a Redactor once from a config with New, which
// returns an error for a config that is not valid, then create a short-lived Session per
// request/invocation with NewSession: seed it with the declared secret values and call its redaction
// methods. The Session is the only thing that holds secret values, and only for its own (scoped)
// lifetime — the Redactor holds none.
//
// Two redaction models are exposed on the Session:
//   - Env, name-keyed (RedactKeyValue): a `name` signature matching the env key replaces the whole
//     value; otherwise every `contents` signature is applied to the value, then base64 detection, and
//     what still looks random is replaced. An exempt env is not judged by its key nor by a random look.
//   - Free-form string (Redact): applies EVERY matching `contents` and `freeform` signature plus
//     base64 detection, so several distinct secrets in one string are each redacted.
//
// The README lists what is and is not redacted.
package redactor

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// RedactedMarker prefixes every placeholder. Output redacted before placeholders were keyed has
// LegacyRedactedMarker instead.
const (
	RedactedMarker       = "<hmac@"
	LegacyRedactedMarker = "<sha256@"
)

// secretEnvKeyListName is the env var Bitrise sets in a build to list, comma-separated, the env keys
// whose values are secrets.
const secretEnvKeyListName = "BITRISE_SECRET_ENV_KEY_LIST"

// Signature Part values decide how a rule spots a secret and where it applies. A secret is spotted
// either by a label (a name that identifies it) or by the value's shape (a recognizable pattern):
//   - `name`: spots a secret by its env KEY label (e.g. a key named API_TOKEN). RedactKeyValue only.
//   - `contents`: spots a secret in a value, by its shape (a JWT, an AKIA… key, a PEM block) or by a
//     label right before it (`token=…`) when the rule stops where the value ends. Applied in both paths.
//   - `freeform`: a label rule that takes the rest of the line, as a password with spaces in it needs.
//     Applied by Redact and, for command/script envs (isCommandEnv), by RedactKeyValue; the plain
//     env-value scan skips it, as it would eat trailing non-secret text (`-Dfoo=bar` after
//     `-Ddb.password=…` in GRADLE_OPTS).
const (
	PartName     = "name"
	PartContents = "contents"
	PartFreeform = "freeform"
)

// exemptKeySuffix matches non-secret key-name suffixes the `key` rule over-matches: cache/version lookup
// keys and public keys. The suffix must be whole words, or TRANSACTION_KEY would end in one.
var exemptKeySuffix = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:(?:cache(?:_primary)?|version|public|project|step|partition|sort|execution)_?key|` +
	`key[_.](?:alias|prefix|name|unique)|restore[-_]keys)$|^git_config_key_\d+$`)

// plainKeySuffix matches the end of a key whose value is a setting about a secret and not the secret:
// AUTH_TYPE, TOKEN_TTL, COOKIE_DOMAIN, a build flag or a dependency's version (AuthRequirementFlag,
// googlePlayServicesAuthVersion). Its name is no reason to replace its value.
var plainKeySuffix = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:type|method|domain|host|algorithm|rounds|name|secure|enabled|mode|timeout|` +
	`ttl|expiry|length|count|size|seconds|prefix|url|uri|path|file|dir|always_auth|flag|version)$`)

// secretURLKey matches a key whose URL is the secret itself, as a webhook's is: SLACK_WEBHOOK_URL,
// WEBHOOK_SECRET_URL. A token in the path of such a URL has no label to find it by.
var secretURLKey = regexp.MustCompile(`(?i)(?:secret|webhook).*(?:url|uri)$`)

func namesASetting(named string) bool {
	return plainKeySuffix.MatchString(named) && !secretURLKey.MatchString(named)
}

// switchValue matches a value that is a switch, and smallNumber one of up to four digits: a port, a
// count, a flag. Neither is taken for a secret, whatever the key; a longer number under a secret-like
// key is.
var (
	switchValue = regexp.MustCompile(`(?i)^(?:true|false|yes|no|on|off|none|null|nil)$`)
	smallNumber = regexp.MustCompile(`^[0-9]{1,4}$`)
)

// maskedValue matches a value something upstream has masked already: [REDACTED], ****, and a few
// words in angle brackets (<unset>), with escaped line ends after it, as a masked key file in JSON
// has them ([REDACTED]\n). Any other word in them may be a password.
var maskedValue = regexp.MustCompile(`^(?:\[REDACTED\]|\*{3,}|<(?:unset|empty|none|null|redacted|hidden|masked|not set|secret)>)(?:(?:\\r)?\\n)*$`)

// envNameList matches a value that is the names of other envs, each of words and an underscore at
// least (OTHER_ENV_NAME, NEXT_ONE), under a key that says its value is such a list, of the shapes
// build logs showed: DestinationKeys or SourceKeys, as a step that copies envs has them, or
// (envNameListKey) upper-case words before ENVS, ENV_NAMES, VARS or VARIABLES (EXPORTED_ENVS) of
// which none names a secret (secretWord: KEY_VARS). Under any other key, one that ends in
// KEYS too, such a value may be a password made of words.
//
// Under a key that ends in ENV_KEYS or DOTENV_KEYS (EXPO_UNSAFE_DOTENV_KEYS), whose words before
// that name no secret either, a list of two names or more may have names without an underscore
// (dotenvNameList: PORT,API_URL).
var (
	envNameList    = regexp.MustCompile(`^[A-Z]+[0-9]*(?:_(?:[A-Z]+[0-9]*|[0-9]+))+(?:,\s*[A-Z]+[0-9]*(?:_(?:[A-Z]+[0-9]*|[0-9]+))+)*$`)
	envNameListKey = regexp.MustCompile(`^[A-Z]+(?:_[A-Z]+)*_(?:ENVS|ENV_NAMES|VARS|VARIABLES)$`)
	dotenvKeysKey  = regexp.MustCompile(`^([A-Z]+(?:_[A-Z]+)*)_(?:DOT)?ENV_KEYS$`)
	dotenvNameList = regexp.MustCompile(`^[A-Z]+[0-9]*(?:_(?:[A-Z]+[0-9]*|[0-9]+))*(?:,\s*[A-Z]+[0-9]*(?:_(?:[A-Z]+[0-9]*|[0-9]+))*)+$`)
	secretWord     = regexp.MustCompile(`(?i)pass|pwd|secret|token|credential|auth|api|private|signing|access|crypt|license|ssh|gpg|pgp|cert|cookie|session|master|deploy|shared|server|service|client|account|storage|jwt|rsa|aes|hmac|sdk|key|pin`)
)

func isEnvNameList(key, value string) bool {
	if m := dotenvKeysKey.FindStringSubmatch(key); m != nil && !secretWord.MatchString(m[1]) {
		return envNameList.MatchString(value) || dotenvNameList.MatchString(value)
	}

	listKey := key == "DestinationKeys" || key == "SourceKeys" || envNameListKey.MatchString(key) && !secretWord.MatchString(key)

	return listKey && envNameList.MatchString(value)
}

// freeTextKeySuffix matches the end of a key whose value is free text too: a cache key or a version
// key, which a step builds from words, paths and checksums.
var freeTextKeySuffix = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:cache|version)_key$`)

// isFreeTextEnv reports whether an env holds prose or other free text, a commit message or release
// notes, where what follows a label may be the rest of a sentence (set the Authorization: Bearer
// <token>. Then …). A rule that is not precise takes a value of one word only in it.
func isFreeTextEnv(name string) bool {
	// A cache hit env goes through the contents signatures, whatever its key ends in.
	if strings.HasPrefix(name, cacheHitKeyPrefix) {
		return false
	}

	switch name {
	case "BITRISE_GIT_MESSAGE", "BITRISE_GIT_COMMIT_MESSAGES",
		"GIT_CLONE_COMMIT_MESSAGE_SUBJECT", "GIT_CLONE_COMMIT_MESSAGE_BODY",
		"RELEASE_NOTES", "ITERM_PROFILE", "BITRISE_JIRA_ACCOUNT_ID",
		"BITRISE_SECRET_FILTERING", "BITRISE_SECRET_ENVS_FILTERING", secretEnvKeyListName,
		"BUILDKITE_MESSAGE", "CI_COMMIT_MESSAGE", "CI_COMMIT_TITLE", "CI_COMMIT_DESCRIPTION":
		return true
	default:
		return freeTextKeySuffix.MatchString(name)
	}
}

// cacheHitKeyPrefix starts the key of the env a Bitrise cache step sets for each key it restored,
// to the checksum of what it restored, or to exact or partial.
const cacheHitKeyPrefix = "BITRISE_CACHE_HIT__"

// commandEnvSuffix matches the *_COMMAND / *_CMD / *_SCRIPT env-key naming convention.
var commandEnvSuffix = regexp.MustCompile(`(?i)(_command|_cmd|_script)$`)

// envVarName matches the name of an env a shell variable reference may stand for: upper-case words
// and digits joined by underscores, one at least (GITHUB_TOKEN). A password may start with a $
// ($Hunter2, ${pass}, $ABC), so a reference to any other name is taken for one.
const envVarName = `[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+`

// shellVarRef matches an inline value that is only a reference to an env, $NAME or ${NAME}
// (envVarName), optionally in double quotes and with a trailing line-continuation (`"$NAME" \`). Such
// a value holds no literal secret, so the rules that keep a label leave it as it is
// (`--api-key "$NAME"`). One that opens with a single quote is a literal to the shell, and no
// reference.
var shellVarRef = regexp.MustCompile(`^\s*(?:"["'\s]*)?\$(?:` + envVarName + `|\{` + envVarName + `\})["'\s\\]*$`)

// userInfoRef matches the password of a URL's user info that is only a reference to an env or a mask
// ([REDACTED], ****), with the
// host and the path after it and, after a quote glued to them, text without a digit, all without a
// query (${GITHUB_TOKEN}@github.com/".insteadOf "…"), as a label at the end of the user name
// (x-access-token:) finds it. userInfoBefore matches what stands before such a label: :// and the
// rest of the user name.
var (
	userInfoRef = regexp.MustCompile(`^(?:\$(?:` + envVarName + `|\{` + envVarName + `\})|\[REDACTED\]|\*{3,})@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*(?::[0-9]+)?` +
		`(?:/[^\s"'?#&=]*)?(?:["'][^\n0-9?#&=]*)?$`)
	userInfoBefore = regexp.MustCompile(`://[^\s/?#@:]*$`)
)

// refersToAnEnv reports whether rest, the value after a label that stands at s[at:] and is label, is
// only a reference to an env: after any label (shellVarRef), or as the password of a URL's user info
// when the label ends the user name (userInfoRef).
func refersToAnEnv(s string, at int, label, rest string) bool {
	return shellVarRef.MatchString(rest) ||
		strings.HasSuffix(label, ":") && userInfoRef.MatchString(rest) && userInfoBefore.MatchString(s[max(0, at-beforeWindow):at])
}

func isCommandEnv(name string) bool {
	switch strings.ToLower(name) {
	case "sudo_command", "ssh_original_command", "bash_execution_string", "content":
		return true
	default:
		return commandEnvSuffix.MatchString(name)
	}
}

// Config is a set of signatures, in the order they are applied.
type Config struct {
	// SkipSets are named lists of regexps that signatures share through their SkipSets. Each regexp is
	// matched at the start of a value, as if it began with ^.
	SkipSets map[string][]string `yaml:"skipSets,omitempty"`
	// Values are named regexp fragments that signatures share, such as what a label rule takes as
	// its value. ${value:name} in a signature's Regex stands for the fragment, in a group of its own,
	// and is replaced before the regexp is compiled.
	Values     map[string]string `yaml:"values,omitempty"`
	Signatures []Signature       `yaml:"signatures"`
}

// Signature is one rule: a regexp, the part of the input it is matched against and, optionally,
// what replaces a match.
type Signature struct {
	// CompiledRegex is Regex compiled, with the config's Values put in. It is set when the config is
	// loaded, or by New; when it is set already it is used and Regex is not looked at.
	CompiledRegex *regexp.Regexp `yaml:"-"`
	Name          string         `yaml:"name"`
	// Part is PartName, PartContents or PartFreeform.
	Part  string `yaml:"part"`
	Regex string `yaml:"regex"`
	// Replace is what a match becomes, with [REDACTED] standing for the placeholder and $1, $2, ...
	// for groups of the regexp. Empty, the whole match becomes the placeholder.
	Replace string `yaml:"replace,omitempty"`
	// Before is a regexp that what stands right before a match must end in for the match to count,
	// within beforeWindow bytes. It is a way to say "after one of these words" without the words being
	// part of the match, which lets Regex start at the rarer text and stay cheap. After a match that
	// does not count the search goes on where its label ends, so a label in its value is found; the
	// label is the first group, when Regex begins with it, and the first character otherwise. Regex
	// may not begin with ^, \b or \B, which belong in Before. Not for name rules.
	Before string `yaml:"before,omitempty"`
	// Skip is a regexp for values to leave alone although the signature matches. It is matched against
	// what follows the label, the first group, when the rule is freeform or its Replace starts with
	// `$1[REDACTED]`, and against the whole match otherwise. It is how a label rule says that `true`
	// or `--verbose` after its label is no secret. Not for name rules.
	Skip string `yaml:"skip,omitempty"`
	// Skips is Skip as a list of named entries, each with examples of what it leaves: a match is left
	// when any entry matches it. A signature has Skip or Skips, not both.
	Skips []SkipEntry `yaml:"skips,omitempty"`
	// SkipSets names sets of the config whose regexps are further values to leave alone, matched
	// against the same text as Skip.
	SkipSets []string `yaml:"skipSets,omitempty"`
	// Precise marks a contents signature that knows a secret by a shape of its own (a provider's
	// prefix, a JWT, a key block) and not by a label or a guess. In the envs that hold prose
	// (isFreeTextEnv), any other one takes a value of one word only, and only these are looked for in
	// base64.
	Precise bool `yaml:"precise,omitempty"`

	before   *regexp.Regexp
	skip     *regexp.Regexp
	skipSets *regexp.Regexp
	// labels finds the matches of a signature with a Before; nil runs the regexp as it is.
	labels *labelSearch

	// prefilter skips the regexp for strings that can't match it; nil runs the regexp always.
	prefilter *prefilter
	// match runs the regexp more cheaply; nil runs it as it is.
	match *matchPath
	// toEndOfLine is set when Regex takes a ${value:toEndOfLine}.
	toEndOfLine bool
	// oneWord is set on the copies of the rules that are not precise that an env of free text goes
	// through: a match whose value runs into prose (runsIntoProse) is left there.
	oneWord bool
}

// SkipEntry is one regexp of a signature's Skips: what it is for, the regexp, matched as Skip is, and
// lines it leaves alone, which the tests of the bundled config check.
type SkipEntry struct {
	Name     string   `yaml:"name"`
	Regex    string   `yaml:"regex"`
	Examples []string `yaml:"examples,omitempty"`
}

// Redactor is a config-bound factory for Sessions. It holds no secret values and performs no redaction
// itself; call NewSession to redact.
type Redactor struct {
	config *Config
	// freeText is the contents signatures an env of free text goes through, those that are not
	// precise marked oneWord.
	freeText []Signature
	// key is the placeholder key of the sessions that are not given one: random, so that their
	// placeholders can't be compared with any other process's.
	key []byte
}

// Format prints how many signatures the Redactor has and never its key, whatever the verb.
func (r *Redactor) Format(f fmt.State, _ rune) {
	if !r.made() {
		fmt.Fprint(f, "redactor.Redactor(not made by New)")

		return
	}

	fmt.Fprintf(f, "redactor.Redactor(%d signatures)", len(r.config.Signatures))
}

// New builds a Redactor from a signature config. config may be nil: a Redactor without signatures
// still masks the secrets declared to its sessions. The signatures are checked as LoadConfigYAML
// checks them, also when the config was built in code, and New returns an error for one that is not
// valid.
func New(config *Config) (*Redactor, error) {
	if config == nil {
		config = &Config{}
	}

	config = &Config{SkipSets: config.SkipSets, Values: config.Values, Signatures: slices.Clone(config.Signatures)}
	if err := config.compile(); err != nil {
		return nil, fmt.Errorf("redactor: %w", err)
	}

	key := make([]byte, sha256.Size)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("redactor: %w", err)
	}

	return &Redactor{config: config, freeText: freeTextSignatures(config.Signatures), key: key}, nil
}

// freeTextSignatures is the contents signatures, those that are not precise and keep a label marked
// oneWord. One without a Replace takes its label with the credential, which ends the match.
func freeTextSignatures(signatures []Signature) []Signature {
	var out []Signature

	for _, sig := range signatures {
		if sig.Part == PartContents {
			sig.oneWord = !sig.Precise && sig.Replace != ""
			out = append(out, sig)
		}
	}

	return out
}

// schemeWord matches the scheme of an Authorization credential and the space after it, which make
// one word with the credential.
var schemeWord = regexp.MustCompile(`^(?i:bearer|basic|token|negotiate|ntlm)(?:\\?\s)+`)

// proseWord matches a word of a sentence, or one in angle brackets that stands for a value, with
// punctuation after it: token., <token>.
var proseWord = regexp.MustCompile(`^(?:<[A-Za-z_ -]+>|[A-Z]?[a-z]+|[A-Z]+)[.,;:!?)]*$`)

// runsIntoProse reports whether the value a label rule would replace in free text is more than one
// word, a scheme and its credential counted as one, or is a scheme and a word of a sentence
// (Authorization: Bearer <token>. in a commit message).
func runsIntoProse(value string) bool {
	if scheme := schemeWord.FindString(value); scheme != "" {
		value = value[len(scheme):]
		if proseWord.MatchString(value) {
			return true
		}
	}

	return strings.ContainsAny(value, " \t\r\n")
}

// ExtractSecretValues returns the secret values of the environment of a Bitrise build: the values of
// the env keys BITRISE_SECRET_ENV_KEY_LIST names. It must run on the RAW envs, before the values are
// redacted.
func ExtractSecretValues(envs map[string]string) []string {
	filterEnvList, ok := envs[secretEnvKeyListName]
	if !ok {
		return nil
	}

	filterEnvKeys := strings.Split(filterEnvList, ",")

	var secretValues []string

	for _, key := range filterEnvKeys {
		if value, exists := envs[strings.TrimSpace(key)]; exists && value != "" {
			secretValues = append(secretValues, value)
		}
	}

	return secretValues
}

// placeholders makes the placeholder of a redacted value: the first 32 bits of an HMAC-SHA256 of it
// under the session's key.
type placeholders struct{ key []byte }

// macState is what making a placeholder needs, kept between calls: a keyed hash costs several
// allocations to set up.
type macState struct {
	mac hash.Hash
	key []byte
	sum [sha256.Size]byte
	out [len(RedactedMarker) + 9]byte
}

//nolint:gochecknoglobals // a pool is shared by design
var macPool = sync.Pool{New: func() any { return new(macState) }}

func (p placeholders) of(value string) string {
	st := macPool.Get().(*macState) //nolint:forcetypeassert // the pool only holds these
	if st.mac == nil || !bytes.Equal(st.key, p.key) {
		st.mac, st.key = hmac.New(sha256.New, p.key), p.key
	}

	_, _ = io.WriteString(st.mac, value)
	sum := st.mac.Sum(st.sum[:0])

	copy(st.out[:], RedactedMarker)
	hex.Encode(st.out[len(RedactedMarker):], sum[:4])
	st.out[len(st.out)-1] = '>'
	out := string(st.out[:])

	// The state goes back holding the key and nothing of the value.
	st.mac.Reset()
	st.sum = [sha256.Size]byte{}
	macPool.Put(st)

	return out
}

// secretReference matches a value that is only a reference to a secret kept elsewhere: an AWS ARN
// with all its fields, or sm://project/secret of Google Secret Manager.
var secretReference = regexp.MustCompile(`(?i)^\s*(?:arn:aws(?:-cn|-us-gov)?:[a-z0-9-]+:[a-z0-9-]*:(?:[0-9]{12}|aws)?:[!-~]+|` +
	`sm://[a-z0-9][a-z0-9._:-]*(?:/[!-.0-~]+)+)\s*$`)

// isExemptEnv reports whether an entry is not judged by its key or by the random look of its value:
// a plain one (isPlainEnv), a mask, or a list of the names of envs under a key that says so. Declared
// secrets and what the contents signatures find are still redacted in it.
func isExemptEnv(name, value string) bool {
	trimmed := strings.TrimSpace(value)

	return isPlainEnv(name, value) || maskedValue.MatchString(trimmed) || isEnvNameList(name, trimmed)
}

// isPlainEnv reports whether an entry has a key that names no secret, an empty value, a switch or a
// small number.
func isPlainEnv(name, value string) bool {
	trimmed := strings.TrimSpace(value)

	if value == "" || switchValue.MatchString(trimmed) || smallNumber.MatchString(trimmed) || strings.HasPrefix(name, cacheHitKeyPrefix) {
		return true
	}

	switch name {
	case "BITRISE_GIT_MESSAGE", "BITRISE_GIT_COMMIT_MESSAGES",
		"GIT_CLONE_COMMIT_MESSAGE_SUBJECT", "GIT_CLONE_COMMIT_MESSAGE_BODY",
		"RELEASE_NOTES", "ITERM_PROFILE", "BITRISE_JIRA_ACCOUNT_ID",
		"SSH_AUTH_SOCK", "DESKTOP_SESSION", "GDMSESSION", "PWD", "OLDPWD",
		"BITRISE_SECRET_FILTERING", "BITRISE_SECRET_ENVS_FILTERING", secretEnvKeyListName,
		"BUILDKITE_MESSAGE", "CI_COMMIT_MESSAGE", "CI_COMMIT_TITLE", "CI_COMMIT_DESCRIPTION":
		return true
	default:
		return exemptKeySuffix.MatchString(camelBoundary.ReplaceAllString(name, "${1}_${2}"))
	}
}

// scope is which of the signatures for values apply to a string.
type scope int

const (
	// scopeContents is every contents signature, for the value of an env.
	scopeContents scope = iota
	// scopeLine is every contents and every freeform signature, for a line.
	scopeLine
	// scopePrecise is the precise contents signatures, for base64 in the value of an env of free text.
	scopePrecise
	// scopeFreeText is the contents signatures, for the value of an env of free text, where those
	// that are not precise take one word (Redactor.freeText).
	scopeFreeText
)

func (sig *Signature) in(sc scope) bool {
	if sc == scopePrecise {
		return sig.Part == PartContents && sig.Precise
	}

	if sc == scopeFreeText {
		return sig.Part == PartContents
	}

	return sig.Part == PartContents || sig.Part == PartFreeform && sc == scopeLine
}

// nameSignature returns the name signature that matches the key, or nil: none does when the key ends
// as the name of a setting does (namesASetting).
func (r *Redactor) nameSignature(key string) *Signature {
	named := camelBoundary.ReplaceAllString(key, "${1}_${2}")
	if namesASetting(named) {
		return nil
	}

	for i := range r.config.Signatures {
		if s := &r.config.Signatures[i]; s.Part == PartName && s.matches(named) {
			return s
		}
	}

	return nil
}

// redactBySignatures redacts a single env value. A name signature matching the key replaces the whole
// value; otherwise the value goes through redactValue.
func (r *Redactor) redactBySignatures(matchValue, value, redactedString string, p placeholders) string {
	if s := r.nameSignature(matchValue); s != nil {
		if s.Replace != "" {
			return strings.Replace(s.Replace, "[REDACTED]", redactedString, 1)
		}

		return redactedString
	}

	return r.redactValue(value, p, nil)
}

func (r *Redactor) redactValue(value string, p placeholders, t *tracker) string {
	return r.redactBase64(r.redactSignatures(value, p, scopeContents, t), p, scopeLine, t)
}

func (r *Redactor) matchesName(key string) bool {
	return r.nameSignature(key) != nil
}

// redactContentSignatures applies EVERY matching `contents` and `freeform` signature to a free-form string.
func (r *Redactor) redactContentSignatures(s string, p placeholders, t *tracker) string {
	return r.redactSignatures(s, p, scopeLine, t)
}

func (r *Redactor) redactSignatures(s string, p placeholders, sc scope, t *tracker) string {
	l := newLine(s)
	defer l.release()

	signatures := r.config.Signatures
	if sc == scopeFreeText {
		signatures = r.freeText
	}

	for i := range signatures {
		sig := &signatures[i]
		if !sig.in(sc) {
			continue
		}

		if !l.mayMatch(sig) || !sig.matches(s) {
			continue
		}

		out := replaceAllMatches(sig, s, p, t)
		t.apply()

		if out != s {
			s = out
			l.reset(s)
		}
	}

	return s
}

// redactBase64 hashes base64 tokens whose decoded payload trips a signature of the scope, catching
// secrets packed into a base64 blob (e.g. headers in *_B64 env vars) that slip past the plaintext rules.
func (r *Redactor) redactBase64(value string, p placeholders, sc scope, t *tracker) string {
	defer t.apply()

	if !hasBase64Run(value) {
		return value
	}

	var b strings.Builder

	last := 0

	for from := 0; from < len(value); {
		start, end, found := nextBase64Candidate(value, from)
		if !found {
			break
		}

		from = end

		for _, sp := range r.base64Secrets(value, start, end, p, sc) {
			placeholder := p.of(value[sp.start:sp.end])
			t.add(sp.start, sp.end, len(placeholder), false)
			b.WriteString(value[last:sp.start])
			b.WriteString(placeholder)

			last = sp.end
		}
	}

	if last == 0 {
		return value
	}

	b.WriteString(value[last:])

	return b.String()
}

// base64Secrets returns the parts of a candidate to redact: all of it if it decodes to a secret; else
// the candidate without its first run, its last, or both, as a wrapped blob may follow or precede a
// long word that is none of it; else those of its whitespace-separated runs that do on their own.
func (r *Redactor) base64Secrets(value string, start, end int, p placeholders, sc scope) []span {
	if r.isBase64Secret(value[start:end], p, sc) {
		return []span{{start: start, end: end}}
	}

	var runs []span

	for i := start; i < end; {
		if isRegexpSpace(value[i]) {
			i++

			continue
		}

		runEnd := base64RunEnd(value, i)
		for runEnd < end && value[runEnd] == '=' {
			runEnd++
		}

		runs = append(runs, span{start: i, end: runEnd})
		i = runEnd
	}

	if n := len(runs); n >= 3 {
		for _, inner := range []span{{runs[1].start, end}, {start, runs[n-2].end}, {runs[1].start, runs[n-2].end}} {
			if r.isBase64Secret(value[inner.start:inner.end], p, sc) {
				return []span{inner}
			}
		}
	}

	if len(runs) < 2 {
		return nil
	}

	var spans []span

	for _, run := range runs {
		if r.isBase64Secret(value[run.start:run.end], p, sc) {
			spans = append(spans, run)
		}
	}

	return spans
}

func (r *Redactor) isBase64Secret(token string, p placeholders, sc scope) bool {
	if !plausiblyBase64(token) {
		return false
	}

	decoded, ok := decodeBase64(token)

	return ok && r.anySignatureRedacts(decoded, p, sc)
}

// anySignatureRedacts reports whether a signature of the scope would replace something in the decoded
// string: a match its conditions say to leave, or one that is redacted already, is no secret. It does
// not recurse into base64.
func (r *Redactor) anySignatureRedacts(s string, p placeholders, sc scope) bool {
	l := newLine(s)
	defer l.release()

	for i := range r.config.Signatures {
		sig := &r.config.Signatures[i]
		if sig.in(sc) && l.mayMatch(sig) && sig.matches(s) && replaceAllMatches(sig, s, p, nil) != s {
			return true
		}
	}

	return false
}

// decodeBase64 succeeds only when the result is valid, mostly-printable UTF-8, rejecting the
// high-entropy bytes that ordinary base64-looking tokens (hashes, IDs) decode to.
func decodeBase64(s string) (string, bool) {
	s = strings.Join(strings.Fields(s), "")
	if len(s) < 20 {
		return "", false
	}

	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		decoded, err := enc.DecodeString(s)
		if err == nil && isMostlyPrintable(decoded) {
			return string(decoded), true
		}
	}

	return "", false
}

func isMostlyPrintable(b []byte) bool {
	if len(b) == 0 || !utf8.Valid(b) {
		return false
	}

	total, printable := 0, 0

	for _, r := range string(b) {
		total++

		if r == '\n' || r == '\r' || r == '\t' || unicode.IsPrint(r) {
			printable++
		}
	}

	return printable*10 >= total*9
}
