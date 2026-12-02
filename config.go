package redactor

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

//go:embed configs/redactor.yaml
var defaultConfigYAML []byte

// DefaultConfig returns the signature set bundled with the library (configs/redactor.yaml).
func DefaultConfig() (*Config, error) {
	return parseConfig(defaultConfigYAML)
}

// LoadConfigYAML reads a signature config from a YAML file. It fails on anything that would leave a
// rule out without saying so: a field or a part it does not know, a missing regexp, a regexp that
// matches the empty string, a ${value:name} the config has no value for, a condition that would be
// ignored or would switch its rule off, or no signatures at all.
func LoadConfigYAML(path string) (*Config, error) {
	configData, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file %s: %w", path, err)
	}

	cfg, err := parseConfig(configData)
	if err != nil {
		return nil, fmt.Errorf("failed to parse config file %s: %w", path, err)
	}

	return cfg, nil
}

func parseConfig(data []byte) (*Config, error) {
	var cfg Config

	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)

	if err := decoder.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("failed to unmarshal config: %w", err)
	}

	if err := decoder.Decode(&Config{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("config has more than one YAML document")
	}

	if len(cfg.Signatures) == 0 {
		return nil, errors.New("config has no signatures")
	}

	if err := cfg.compile(); err != nil {
		return nil, fmt.Errorf("failed to process signatures: %w", err)
	}

	return &cfg, nil
}

func (c *Config) compile() error {
	if err := checkValues(c.Values); err != nil {
		return err
	}

	for i := range c.Signatures {
		if err := c.Signatures[i].compile(c.SkipSets, c.Values); err != nil {
			return err
		}
	}

	return nil
}

const valuePrefix = "${value:"

var valueReference = regexp.MustCompile(`\$\{value:([A-Za-z0-9_]+)\}`)

// checkValues fails on a value fragment that refers to another value, that does not compile on its
// own, that matches the empty string, which would let a label rule take nothing for a value, or that
// has a capturing group, which would renumber the $1 and $2 of the rules that use it.
func checkValues(values map[string]string) error {
	for _, name := range slices.Sorted(maps.Keys(values)) {
		fragment := values[name]

		if strings.Contains(fragment, valuePrefix) {
			return fmt.Errorf("value %q: a value cannot refer to another one: %s", name, fragment)
		}

		re, err := regexp.Compile("^(?:" + fragment + ")")
		if err != nil {
			return fmt.Errorf("value %q: failed to compile %s: %w", name, fragment, err)
		}

		if re.MatchString("") {
			return fmt.Errorf("value %q: %s matches the empty string", name, fragment)
		}

		if re.NumSubexp() > 0 {
			return fmt.Errorf("value %q: %s has a capturing group; use (?:...)", name, fragment)
		}
	}

	return nil
}

// literalAt reports whether the byte of the regexp at i is read as a literal character, escaped by a
// backslash or inside a character class, and not as an operator.
func literalAt(regex string, i int) bool {
	inClass := false

	for j := 0; j < i; j++ {
		switch {
		case regex[j] == '\\':
			if j++; j == i {
				return true
			}
		case !inClass && regex[j] == '[':
			inClass, j = true, classStart(regex, j)-1
		case inClass && strings.HasPrefix(regex[j:i], "[:"):
			// [:alpha:] ends at its own ], not the class.
			if end := strings.Index(regex[j:i], ":]"); end >= 0 {
				j += end + 1
			}
		case inClass && regex[j] == ']':
			inClass = false
		}
	}

	return inClass
}

// classStart returns where the characters of the class opened at j begin: after the [, a ^ that
// negates it, and a ] right after either, which is one of its characters and not its end.
func classStart(regex string, j int) int {
	j++
	if j < len(regex) && regex[j] == '^' {
		j++
	}

	if j < len(regex) && regex[j] == ']' {
		j++
	}

	return j
}

// expandValues replaces each ${value:name} in a regexp with the named fragment of the config, in a
// group of its own.
func expandValues(regex string, values map[string]string) (string, error) {
	for _, ref := range valueReference.FindAllStringIndex(regex, -1) {
		if literalAt(regex, ref[0]) {
			return "", fmt.Errorf("%s is escaped or in a character class, where it would not stand for its value",
				regex[ref[0]:ref[1]])
		}
	}

	var unknown string

	expanded := valueReference.ReplaceAllStringFunc(regex, func(ref string) string {
		name := valueReference.FindStringSubmatch(ref)[1]

		fragment, ok := values[name]
		if !ok {
			unknown = name

			return ref
		}

		return "(?:" + fragment + ")"
	})

	if unknown != "" {
		return "", fmt.Errorf("no value %q", unknown)
	}

	if strings.Contains(expanded, valuePrefix) {
		return "", errors.New("a " + valuePrefix + " that is not ${value:name}")
	}

	return expanded, nil
}

// matchesNothing reports whether a regexp can match no text at all, at the start of a string or between
// two words: it would put a placeholder there.
func matchesNothing(re *regexp.Regexp) bool {
	for _, probe := range []string{"", "a", "a b", "a.b", " "} {
		for _, m := range re.FindAllStringIndex(probe, -1) {
			if m[0] == m[1] {
				return true
			}
		}
	}

	return false
}

// checkPart fails on an unknown part, and on a precise rule that is not a contents one.
func (sig *Signature) checkPart() error {
	if sig.Part != PartContents && sig.Part != PartName && sig.Part != PartFreeform {
		return fmt.Errorf("signature %q: unknown part %q", sig.Name, sig.Part)
	}

	if sig.Precise && sig.Part != PartContents {
		return fmt.Errorf("signature %q: only a contents rule can be precise", sig.Name)
	}

	return nil
}

func (sig *Signature) compile(skipSets map[string][]string, values map[string]string) error {
	if err := sig.checkPart(); err != nil {
		return err
	}

	sig.toEndOfLine = strings.Contains(sig.Regex, valuePrefix+"toEndOfLine}")

	if sig.CompiledRegex == nil {
		if sig.Regex == "" {
			return fmt.Errorf("signature %q: no regex", sig.Name)
		}

		expanded, err := expandValues(sig.Regex, values)
		if err != nil {
			return fmt.Errorf("signature %q: %w", sig.Name, err)
		}

		compiled, err := regexp.Compile(expanded)
		if err != nil {
			return fmt.Errorf("failed to compile regex %s: %w", sig.Regex, err)
		}

		sig.CompiledRegex = compiled
	}

	if matchesNothing(sig.CompiledRegex) {
		return fmt.Errorf("signature %q: regex %s matches the empty string", sig.Name, sig.CompiledRegex)
	}

	if err := sig.checkReplace(); err != nil {
		return err
	}

	if err := sig.compileConditions(skipSets); err != nil {
		return err
	}

	sig.prefilter = newPrefilter(sig.CompiledRegex)
	sig.match = newMatchPath(sig.CompiledRegex)

	return nil
}

// groupReference matches what Regexp.Expand reads as a group in a template: ${name} and $name. A $
// before anything else is a dollar sign.
var groupReference = regexp.MustCompile(`\$(?:\{(\w*)\}|(\w+))`)

// checkReplace rejects a replacement that would put the match back or drop text without saying so:
// it must have the placeholder in it, and may only refer to groups of the regexp, never to the whole
// match nor to groups that make up all of it. A name rule replaces a value its regexp did not match,
// so it has no groups to refer to.
func (sig *Signature) checkReplace() error {
	if sig.Replace == "" {
		return nil
	}

	if !strings.Contains(sig.Replace, "[REDACTED]") {
		return fmt.Errorf("signature %q: replace %q has no [REDACTED] in it", sig.Name, sig.Replace)
	}

	kept := map[int]bool{}

	// $$ is a dollar sign: it ends the name of a group before it, and what follows it is no group.
	for _, ref := range groupReference.FindAllStringSubmatch(strings.ReplaceAll(sig.Replace, "$$", "\x00"), -1) {
		group := ref[1] + ref[2]

		number, err := strconv.Atoi(group)
		if err != nil && group != "" {
			number = sig.CompiledRegex.SubexpIndex(group)
		}

		if sig.Part == PartName || number < 1 || number > sig.CompiledRegex.NumSubexp() {
			return fmt.Errorf("signature %q: replace %q refers to %q, which is not a group of the regex", sig.Name, sig.Replace, ref[0])
		}

		kept[number] = true
	}

	if tree, err := syntax.Parse(sig.CompiledRegex.String(), syntax.Perl); err == nil && len(kept) > 0 && madeOfGroups(tree, kept) {
		return fmt.Errorf("signature %q: replace %q refers to groups that make up the whole regex %s, so it would put the match back",
			sig.Name, sig.Replace, sig.CompiledRegex)
	}

	return nil
}

// madeOfGroups reports whether all that re matches is in the groups numbered in kept: re is one of
// them, or a sequence or a choice of parts that are. It reads the syntax only, so a regexp it clears
// may still be covered by its groups in some other way.
func madeOfGroups(re *syntax.Regexp, kept map[int]bool) bool {
	switch re.Op { //nolint:exhaustive // any other node matches text that is in no group
	case syntax.OpCapture:
		return kept[re.Cap] || madeOfGroups(re.Sub[0], kept)
	case syntax.OpConcat, syntax.OpAlternate:
		return !slices.ContainsFunc(re.Sub, func(sub *syntax.Regexp) bool { return !madeOfGroups(sub, kept) })
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText,
		syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return true
	}

	return false
}

// compileConditions compiles Before, anchored to the end of what it is matched against, Skip and
// the skip sets. It fails on a condition that would be ignored, as on a name rule, or that would
// switch its rule off: a Skip or a skip set regexp that matches whatever the value (skipsAnything).
func (sig *Signature) compileConditions(skipSets map[string][]string) error {
	var err error

	// A signature compiled before may have had conditions it has no more.
	sig.before, sig.skip, sig.skipSets, sig.labels = nil, nil, nil, nil

	if sig.Part == PartName && (sig.Before != "" || sig.Skip != "" || len(sig.Skips) > 0 || len(sig.SkipSets) > 0) {
		return fmt.Errorf("signature %q: a name rule has no before, skip, skips or skipSets", sig.Name)
	}

	if sig.Before != "" {
		if sig.before, err = regexp.Compile("(?:" + sig.Before + ")$"); err != nil {
			return fmt.Errorf("failed to compile before %s: %w", sig.Before, err)
		}

		if tree, err := syntax.Parse(sig.CompiledRegex.String(), syntax.Perl); err == nil && leadsWithAssertion(tree) {
			return fmt.Errorf("signature %q: regex %s begins with an assertion, which its before has to make instead",
				sig.Name, sig.CompiledRegex)
		}

		sig.labels = newLabelSearch(sig.CompiledRegex)
	}

	if err = sig.compileSkip(); err != nil {
		return err
	}

	sig.skipSets, err = compileSkipSets(sig.Name, sig.SkipSets, skipSets)

	return err
}

// compileSkip compiles Skip, or Skips, and fails on one that matches any value.
func (sig *Signature) compileSkip() error {
	skip, err := sig.skipExpression()
	if err != nil || skip == "" {
		return err
	}

	if sig.skip, err = regexp.Compile(skip); err != nil {
		return fmt.Errorf("failed to compile skip %s: %w", skip, err)
	}

	if skipsAnything(sig.skip) {
		return fmt.Errorf("signature %q: skip %s matches any value", sig.Name, skip)
	}

	return nil
}

// skipExpression is the signature's Skip, or its Skips as one regexp, each entry in a group of its
// own. It fails on both, and on an entry without a name or a regexp, or one that does not compile or
// matches any value.
func (sig *Signature) skipExpression() (string, error) {
	if len(sig.Skips) == 0 {
		return sig.Skip, nil
	}

	if sig.Skip != "" {
		return "", fmt.Errorf("signature %q: has both skip and skips", sig.Name)
	}

	alternatives := make([]string, 0, len(sig.Skips))

	for _, entry := range sig.Skips {
		if entry.Name == "" || entry.Regex == "" {
			return "", fmt.Errorf("signature %q: a skips entry needs a name and a regex", sig.Name)
		}

		compiled, err := regexp.Compile(entry.Regex)
		if err != nil {
			return "", fmt.Errorf("failed to compile skips entry %q %s: %w", entry.Name, entry.Regex, err)
		}

		if skipsAnything(compiled) {
			return "", fmt.Errorf("signature %q: skips entry %q matches any value", sig.Name, entry.Name)
		}

		alternatives = append(alternatives, "(?:"+entry.Regex+")")
	}

	return strings.Join(alternatives, "|"), nil
}

// skipsAnything reports whether a regexp for values to leave alone matches the empty string and each
// of a few values that have nothing in common, as one with an optional part and no anchor does (x*).
// One that matches the empty string alone, to leave an empty value alone (^\s*$), is fine.
func skipsAnything(re *regexp.Regexp) bool {
	return !slices.ContainsFunc([]string{"", "a", "Z", "0", "-", " x ", "hunter2"}, func(value string) bool {
		return !re.MatchString(value)
	})
}

func compileSkipSets(signature string, names []string, skipSets map[string][]string) (*regexp.Regexp, error) {
	var alternatives []string

	for _, name := range names {
		set, ok := skipSets[name]
		if !ok || len(set) == 0 {
			return nil, fmt.Errorf("signature %q: no skip set %q", signature, name)
		}

		for _, expr := range set {
			compiled, err := regexp.Compile("^(?:" + expr + ")")
			if err != nil {
				return nil, fmt.Errorf("failed to compile %s of skip set %q: %w", expr, name, err)
			}

			if skipsAnything(compiled) {
				return nil, fmt.Errorf("signature %q: %s of skip set %q matches any value", signature, expr, name)
			}

			// In a group of its own, so that a flag set in one regexp does not hold for the next.
			alternatives = append(alternatives, "(?:"+expr+")")
		}
	}

	if len(alternatives) == 0 {
		return nil, nil //nolint:nilnil // no sets, no regexp
	}

	// One anchored group: the regexp package then stops at the first byte that cannot match, where a
	// list of ^a|^b alternatives makes it scan the whole value.
	compiled, err := regexp.Compile("^(?:" + strings.Join(alternatives, "|") + ")")
	if err != nil {
		return nil, fmt.Errorf("signature %q: failed to compile its skip sets: %w", signature, err)
	}

	return compiled, nil
}
