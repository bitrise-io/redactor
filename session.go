package redactor

import (
	"fmt"
	"sort"
	"strings"
	"sync"
)

// Session is the scoped unit of redaction. It holds the declared secret values for one request or
// invocation (and only for its own lifetime) and exposes every redaction operation. Create one per
// request/invocation and let it go out of scope when done; nothing else holds on to its secrets.
//
// A Session is safe for concurrent use: secrets can be added (e.g. as they stream in) while redaction
// runs on another goroutine. Create it with NewSession; the methods of the zero value panic.
type Session struct {
	r  *Redactor
	mu sync.RWMutex

	// secrets is the set of raw declared secret values to mask.
	secrets map[string]struct{}
	// index finds the secrets in a string. It is replaced, never changed, as redaction uses it after
	// releasing the lock. stale is set when secrets were added since it was built.
	index *secretIndex
	stale bool

	placeholders placeholders
}

// SessionOption configures a Session.
type SessionOption func(*Session)

// WithKey sets the key of the session's placeholders. Sessions with the same key give a value the
// same placeholder, in any process; a session without a key, or with an empty one, shares a random
// key with the other sessions of its Redactor. The key need not be secret, but whoever knows it can
// check a guess of a redacted value against its placeholder. Bitrise uses the slug of the workspace a
// build belongs to.
func WithKey(key string) SessionOption {
	return func(s *Session) {
		// An empty key would be one key for everyone who forgot to set theirs.
		if key != "" {
			s.placeholders = placeholders{key: []byte(key)}
		}
	}
}

// Format prints how many secrets the session holds and never the secrets, whatever the verb.
func (s *Session) Format(f fmt.State, _ rune) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	fmt.Fprintf(f, "redactor.Session(%d secrets)", len(s.secrets))
}

// mustBeMade panics on a Session that NewSession did not make, or whose Redactor New did not make:
// it has no signatures and no key, and going on would redact less than the caller asked for.
func (s *Session) mustBeMade() {
	if s == nil || !s.r.made() {
		panic("redactor: a Session must come from Redactor.NewSession; the zero Session is not usable")
	}
}

// made reports whether New made the Redactor: the zero one has no config and no key.
func (r *Redactor) made() bool {
	return r != nil && r.config != nil && len(r.key) > 0
}

// NewSession creates an empty Session bound to the Redactor's config. It panics on a Redactor that
// New did not make.
func (r *Redactor) NewSession(options ...SessionOption) *Session {
	if !r.made() {
		panic("redactor: a Redactor must come from New; the zero Redactor is not usable")
	}

	s := &Session{r: r, secrets: map[string]struct{}{}, placeholders: placeholders{key: r.key}}
	for _, option := range options {
		option(s)
	}

	return s
}

// Placeholder returns what the session replaces a redacted value with.
func (s *Session) Placeholder(value string) string {
	s.mustBeMade()

	return s.placeholders.of(value)
}

// AddSecrets registers declared secret values to mask. Empty values and duplicates are ignored. Safe to
// call incrementally as secrets are discovered mid-stream; subsequent redaction calls use the full set.
func (s *Session) AddSecrets(secrets ...string) {
	s.mustBeMade()

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, secret := range secrets {
		if _, ok := s.secrets[secret]; secret == "" || ok {
			continue
		}

		s.secrets[secret] = struct{}{}
		// The index is rebuilt by the next redaction, not here, so adding secrets one call at a time
		// costs one rebuild and not one per call.
		s.stale = true
	}
}

// AddSecretsFromEnvs registers the secret values named in BITRISE_SECRET_ENV_KEY_LIST. Run on RAW envs.
func (s *Session) AddSecretsFromEnvs(envs map[string]string) {
	s.AddSecrets(ExtractSecretValues(envs)...)
}

// RedactKeyValue redacts a single env entry: signature redaction (a name rule matching the key
// replaces the whole value; otherwise every contents rule is applied to the value), then base64, then
// what looks random in the value is replaced unless the key names a hash or an id, and the declared
// secret values are masked as Redact masks them. Loop it to redact an env map. Four kinds of entry
// are the exception. A reference to a secret kept elsewhere (arn:…, sm://…) only loses declared
// secrets. One that holds free text (isFreeTextEnv: a commit message, release notes) goes through the
// contents rules, of which those that are not precise take a value of one word only, and base64 of
// what the precise ones find; nothing looks for random strings in it. Any other exempt one (isExemptEnv) goes through the contents rules and base64, as under a key no
// name rule matches, and nothing looks for random strings in it. A command/script-bearing one
// (isCommandEnv) that no name rule matches is redacted as Redact does it.
func (s *Session) RedactKeyValue(key, value string) string {
	s.mustBeMade()

	key = strings.TrimSpace(key)
	runs := s.declaredRuns(value)
	masked := mask(value, runs, s.placeholders)

	// A value that is all placeholders was redacted before, by this session or by whoever sent it, and
	// a reference names a secret without being one. A reference a declared secret breaks is no longer
	// one, so it is redacted in full now rather than on the next pass.
	if alreadyRedacted.MatchString(value) || secretReference.MatchString(value) && secretReference.MatchString(masked) {
		return masked
	}

	exempt := isExemptEnv(key, masked)
	if !exempt && s.r.matchesName(key) {
		return s.r.redactBySignatures(key, value, wholeValue(value, s.placeholders), s.placeholders)
	}

	// A value that is all declared secrets, and spaces, is their placeholders. Anything else next to
	// them goes through the passes, as a rule may take it with what it took of a secret
	// (say password=hunter2( with say password=hunter2 declared).
	if len(runs) > 0 && onlyPlaceholders.MatchString(masked) {
		return masked
	}

	switch {
	case isFreeTextEnv(key):
		return s.redactTracked(value, runs, func(str string, t *tracker) string {
			return s.r.redactBase64(s.r.redactSignatures(str, s.placeholders, scopeFreeText, t), s.placeholders, scopePrecise, t)
		})
	case exempt:
		return s.redactTracked(value, runs, func(str string, t *tracker) string {
			return s.r.redactValue(str, s.placeholders, t)
		})
	case isCommandEnv(key):
		return s.redactLine(value, runs)
	default:
		return s.redactTracked(value, runs, func(str string, t *tracker) string {
			return redactRandom(key, s.r.redactValue(str, s.placeholders, t), s.placeholders, t)
		})
	}
}

// RedactBySecretValues masks only the declared secret values in s, applying no signature rules — safe
// for free-form strings like command lines (and their slices, looped) that signature redaction would mangle.
func (s *Session) RedactBySecretValues(str string) string {
	s.mustBeMade()

	return s.redactBySecretValues(str)
}

// Redact redacts a free-form string: EVERY matching `contents` and `freeform` signature, base64 and
// declared secret values, so several distinct secrets in one string are each redacted. It
// has no key to go by, so it applies no name rule and does not look for random-looking strings. It
// sees one string at a time: a secret split over two calls is not found, so pass whole lines.
func (s *Session) Redact(str string) string {
	s.mustBeMade()

	return s.redactLine(str, s.declaredRuns(str))
}

// redactLine is Redact of str, in which the declared secrets stand at runs.
func (s *Session) redactLine(str string, runs []span) string {
	return s.redactTracked(str, runs, func(str string, t *tracker) string {
		return s.r.redactBase64(s.r.redactContentSignatures(str, s.placeholders, t), s.placeholders, scopeLine, t)
	})
}

// redactTracked runs the passes on str, in which the declared secrets stand at runs. The passes see
// str first as if no secret was declared, so that a placeholder of a declared secret does not change
// what they take around it. The declared secrets are masked after them, each together with any
// placeholder that took the place of part of it, and the passes run once more on the result, as
// redacting it again would.
func (s *Session) redactTracked(str string, runs []span, passes func(string, *tracker) string) string {
	if len(runs) > 0 {
		t := &tracker{runs: runs}
		str = maskKeeping(passes(str, t), t.regions(), s.placeholders, placeholdersOf(str))
	}

	return passes(str, nil)
}

// redactBySecretValues masks every occurrence of every declared secret, but for what of it is inside a placeholder
// already in str.
func (s *Session) redactBySecretValues(str string) string {
	return mask(str, s.declaredRuns(str), s.placeholders)
}

// declaredRuns are where the declared secrets stand in str, but for what is inside a placeholder already in it. It
// works on the union of match ranges rather than one secret at a time, so overlapping secrets (a
// substring of another, or a partial overlap) can't fragment each other and leak a tail: each
// contiguous covered run, secrets that touch included, is one run. Order-independent.
func (s *Session) declaredRuns(str string) []span {
	spans := s.secretIndex().find(str)
	if len(spans) == 0 {
		return nil
	}

	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}

		return spans[i].end > spans[j].end
	})

	return mergeTouching(spans)
}

func mergeTouching(spans []span) []span {
	runs := spans[:1]

	for _, sp := range spans[1:] {
		if last := &runs[len(runs)-1]; sp.start <= last.end {
			last.end = max(last.end, sp.end)

			continue
		}

		runs = append(runs, sp)
	}

	return runs
}

// mask replaces each of the runs, sorted and apart, with the placeholder of what it covers: for a
// declared secret on its own this is exactly Placeholder(secret).
func mask(str string, runs []span, p placeholders) string {
	return maskKeeping(str, runs, p, nil)
}

// maskKeeping is mask with the placeholders in kept left whole inside a run, and what is between
// them masked on its own. A template that copies a declared secret stretches its run over all it put
// in, which may hold a placeholder that was in the string before.
func maskKeeping(str string, runs []span, p placeholders, kept map[string]bool) string {
	if len(runs) == 0 {
		return str
	}

	var b strings.Builder

	cursor := 0

	for _, run := range runs {
		b.WriteString(str[cursor:run.start])
		cursor = run.start

		if len(kept) > 0 {
			for _, at := range anyPlaceholder.FindAllStringIndex(str[run.start:run.end], -1) {
				if placeholder := str[run.start+at[0] : run.start+at[1]]; kept[placeholder] {
					if cursor < run.start+at[0] {
						b.WriteString(p.of(str[cursor : run.start+at[0]]))
					}

					b.WriteString(placeholder)

					cursor = run.start + at[1]
				}
			}
		}

		if cursor < run.end || cursor == run.start {
			b.WriteString(p.of(str[cursor:run.end]))
		}

		cursor = run.end
	}

	b.WriteString(str[cursor:])

	return b.String()
}

// placeholdersOf is the set of the placeholders in str.
func placeholdersOf(str string) map[string]bool {
	if !hasPlaceholderMarker(str) {
		return nil
	}

	set := map[string]bool{}
	for _, at := range anyPlaceholder.FindAllStringIndex(str, -1) {
		set[str[at[0]:at[1]]] = true
	}

	return set
}

// tracker follows the runs of declared secrets through the passes that put placeholders in a string.
type tracker struct {
	runs  []span
	edits []edit
}

// edit is a part of a pass's input that a placeholder took the place of, how long what took its place
// is, and whether that may have a copy of some of the part in it, as a template that puts a group
// elsewhere than where it stood makes.
type edit struct {
	start, end, size int
	copies           bool
}

func (t *tracker) add(start, end, size int, copies bool) {
	if t != nil {
		t.edits = append(t.edits, edit{start: start, end: end, size: size, copies: copies})
	}
}

// apply moves the runs to where the edits of the last pass, apart and in order, put them. A run one
// edit took all of is gone, as it is redacted already, unless that edit copies; a run an edit took
// part of, or all of when it copies, reaches over what that edit put in.
func (t *tracker) apply() {
	if t == nil || len(t.edits) == 0 {
		return
	}

	// shift[i] is how much longer the edits before edit i made the string.
	shift := make([]int, len(t.edits)+1)
	for i, e := range t.edits {
		shift[i+1] = shift[i] + e.size - (e.end - e.start)
	}

	runs := t.runs[:0]

	for _, run := range t.runs {
		// The edits that end before the run, an empty one at its start counted.
		first := sort.Search(len(t.edits), func(i int) bool { return t.edits[i].end > run.start })

		start := run.start + shift[first]
		if first < len(t.edits) && t.edits[first].start <= run.start {
			if run.end <= t.edits[first].end && !t.edits[first].copies {
				continue
			}

			start = t.edits[first].start + shift[first]
		}

		// The edits that end at the run's end at the latest, an empty one there not counted.
		last := sort.Search(len(t.edits), func(i int) bool { return t.edits[i].start >= run.end || t.edits[i].end > run.end })

		end := run.end + shift[last]
		if last < len(t.edits) && t.edits[last].start < run.end {
			end = t.edits[last].start + shift[last] + t.edits[last].size
		}

		runs = append(runs, span{start: start, end: end})
	}

	t.runs, t.edits = runs, t.edits[:0]
}

func (t *tracker) regions() []span {
	if len(t.runs) == 0 {
		return nil
	}

	return mergeTouching(t.runs)
}

func (s *Session) secretIndex() *secretIndex {
	s.mu.RLock()
	index, stale := s.index, s.stale
	s.mu.RUnlock()

	if !stale {
		return index
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.stale {
		s.index, s.stale = newSecretIndex(s.secrets), false
	}

	return s.index
}
