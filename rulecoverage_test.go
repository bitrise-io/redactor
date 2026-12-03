// nolint: testpackage
package redactor

import (
	"encoding/base64"
	"maps"
	"regexp/syntax"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A rule that no test needs can be deleted, or broken by a typo, without a test failing. The tests
// below take the bundled config apart one piece at a time, a signature or an entry of a skip set, and
// ask for an input that comes out differently without the piece.

// redundantSignatures names the signatures no example needs, because other rules redact all they
// match, and says which. Such a rule is a candidate for deletion.
var redundantSignatures = map[string]string{} //nolint:gochecknoglobals

// redundantSkipEntries does the same for the entries of the skip sets, by set and name in
// skipSetExamples.
var redundantSkipEntries = map[string]string{} //nolint:gochecknoglobals

// neutralKey is an env key no name rule matches and that names no hash.
const neutralKey = "BUILD_LOG"

// redactedWith is all a session makes of an example of a signature: as an env key for a name rule, as
// a line and, for a contents rule, as an env value too.
func redactedWith(s *Session, part, example string) []string {
	switch part {
	case PartName:
		return []string{s.RedactKeyValue(example, "plainvalue")}
	case PartContents:
		return []string{s.Redact(example), s.RedactKeyValue(neutralKey, example)}
	default:
		return []string{s.Redact(example)}
	}
}

func TestEverySignatureRedactsAnExampleNoOtherRuleDoes(t *testing.T) {
	t.Parallel()

	cfg, err := DefaultConfig()
	require.NoError(t, err)

	full := mustNew(t, cfg).NewSession(WithKey("coverage"))

	for name := range redundantSignatures {
		require.True(t, slices.ContainsFunc(cfg.Signatures, func(sig Signature) bool { return sig.Name == name }),
			"redundantSignatures names %q, which is no signature", name)
	}

	for i, sig := range cfg.Signatures {
		t.Run(sig.Name, func(t *testing.T) {
			t.Parallel()

			rest := slices.Delete(slices.Clone(cfg.Signatures), i, i+1)
			without := mustNew(t, &Config{SkipSets: cfg.SkipSets, Signatures: rest}).NewSession(WithKey("coverage"))

			needed := slices.ContainsFunc(examplesFor(t, sig.Name), func(example string) bool {
				return !slices.Equal(redactedWith(full, sig.Part, example), redactedWith(without, sig.Part, example))
			})

			if reason, redundant := redundantSignatures[sig.Name]; redundant {
				require.False(t, needed, "an example needs the signature now: take it out of redundantSignatures (%s)", reason)

				return
			}

			require.True(t, needed, "every example in signatureExamples is redacted the same without this signature: "+
				"add one only it redacts, or list it in redundantSignatures if there is none")
		})
	}
}

// skipEntryExamples is an entry of a skip set, by a name that says what it is for, and lines that
// are left alone because of it and for no other reason.
type skipEntryExamples struct {
	entry string
	keeps []string
}

// skipSetExamples has the entries of every skip set in the order of the config.
var skipSetExamples = map[string][]skipEntryExamples{ //nolint:gochecknoglobals
	"placeholder": {
		{"a keyword or a small number", []string{"password: true", "client_secret: null", "DB_PASSWORD=8080", "api_token: undefined"}},
		{"a CI expression", []string{"password: ${{ secrets.DB_PASSWORD }}", "token: ${{secrets.NPM_TOKEN_2}}", "api_key: ${{ secrets.MAPS_KEY }}"}},
		{"an empty value", []string{`token=""`, "password: ''", `{"api_key": ""}`}},
	},
	"masked": {
		{"a mask", []string{
			"security unlock-keychain -p [REDACTED] login.keychain-db",
			"docker login -u ci -p **** registry.example.com",
			"STORE_PASSWORD:[REDACTED] BUILD_NUMBER:6810 CI:true",
		}},
		{"a word in angle brackets", []string{"- secret_access_key: <unset>", "security unlock-keychain -p <unset> login.keychain-db"}},
	},
	"neighbour": {
		{"the next entries of an env dump", []string{"DEPLOY_TOKEN: BUILD_STATUS:0 CI:true", "STORE_PASSWORD: BUILD_STATUS:0 CI:true"}},
	},
	"code": {
		{"the rest of a selector", []string{
			"warning: 'load(id:token:done:)' is deprecated",
			"Test case 'FormTests/rejectsShort(password:)' passed on 'Clone 2 of iPhone 17'",
		}},
		{"an attribute", []string{"    onRenew(useToken: @escaping (String) -> Void)", "func retry(password: @escaping () -> String)"}},
		{"a type or nil", []string{"  12 |     var password: Data", "e: Form.kt:21:9 'fun submitOld(password: String, attempt: Int)' is deprecated"}},
		{"an optional", []string{"password: Optional(nil)", "secret = Optional(stored)"}},
		{"try or await and a call", []string{"  60 |         let password = try vault.load(key: Keys.savedPassword),"}},
		{"try or await alone", []string{"  16 |         let token = try! fetch()", "let apiKey = await client.key()"}},
		{"a closure", []string{"password: { session.password }", "token: { session.token }"}},
		{"a type in brackets", []string{"  44 |     var searchTokens: [SearchToken]", "+ (void)applicationDidRegisterWithDeviceToken:(NSData *)deviceToken;"}},
	},
	"code_password": {
		{"a member and a parenthesis", []string{
			"store.password = Keys.shared.saved)",
			"    #3 0x1f in Reader.open(password: Swift.String) -> () at /src/Reader/Open.swift:12",
		}},
		{"a call", []string{"password = load(key: saved)", "let secret = reset()"}},
		{"a subscript", []string{`  61 |             var clientSecret = params["clientSecret"] as? String`}},
		{"a member of self", []string{"password = self.password", "secret: self.stored"}},
		{"the last argument", []string{"client.login(password: password)", "Vault(secret: secret) {"}},
		{"newValue", []string{"password = newValue", "secret = newValue ?? fallback"}},
		{"a Gradle task", []string{
			"./gradlew feature:resetpassword:impl:compileDebugKotlin",
			"./gradlew feature:resetpassword:compileDebugKotlin FROM-CACHE",
			"password: testPassword",
		}},
	},
	"code_token": {
		{"an identifier", []string{"  19 |         session.refreshToken = newValue", "  52 |         store.accessToken = credentials.accessToken"}},
		// A task path that starts with a colon has no label in it (the before of the rules); one given
		// without it, as ./gradlew takes it, does.
		{"selector labels or a Gradle task under modules", []string{"./gradlew core:credentials:impl:lint", "./gradlew lib:tokens:data:compileDebugKotlin", "credentials: admin:test"}},
		{"the label again", []string{"  27 |         let upload = Uploader(token: token, retries: retries)", "    api_key: value"}},
		{"a bare Gradle task", []string{"./gradlew feature:tokens:lint", "./gradlew app:credentials:dependencies"}},
		{"a fetch credentials mode", []string{`fetch(url, {"credentials":"omit"})`, "credentials: same-origin"}},
		{"a Maven coordinate", []string{"implementation androidx.credentials:credentials:1.5.0"}},
	},
	"prose": {
		{"a word that goes on about passwords", []string{"The passphrase is cached", "the password is required"}},
		{"punctuation", []string{"the password is (hidden)", "Enter password -- then press return"}},
	},
	"plain_word": {
		{"a plain word", []string{"shows the password screen after a lockout", "The password Disclaimer is shown"}},
	},
	"substitution": {
		{"a command substitution", []string{"deploy --token $(cat token.txt) --verbose", "password: $(pass show db/ci)"}},
	},
	"option": {
		{"the next option", []string{"deploy --token --verbose", "bazel build --google_default_credentials --jobs=16"}},
		{"a bare hyphen", []string{"upload --token - < token.txt"}},
	},
}

// neverMatches is a regexp for no string at all.
const neverMatches = `[^\s\S]`

func TestEverySkipSetEntryKeepsAnExampleNoOtherDoes(t *testing.T) {
	t.Parallel()

	cfg, err := DefaultConfig()
	require.NoError(t, err)

	full := mustNew(t, cfg).NewSession(WithKey("coverage"))

	require.ElementsMatch(t, slices.Collect(maps.Keys(cfg.SkipSets)), slices.Collect(maps.Keys(skipSetExamples)),
		"skipSetExamples has other sets than the config")

	known := map[string]bool{}

	for set, entries := range cfg.SkipSets {
		examples := skipSetExamples[set]
		require.Len(t, examples, len(entries), "skipSetExamples[%q] has to have the entries of the set, in its order", set)

		for i, entry := range entries {
			name := set + ": " + examples[i].entry
			known[name] = true

			t.Run(name, func(t *testing.T) {
				t.Parallel()

				sets := maps.Clone(cfg.SkipSets)
				sets[set] = slices.Replace(slices.Clone(entries), i, i+1, neverMatches)
				without := mustNew(t, &Config{SkipSets: sets, Signatures: cfg.Signatures}).NewSession(WithKey("coverage"))

				if reason, redundant := redundantSkipEntries[name]; redundant {
					for _, line := range examples[i].keeps {
						require.Equal(t, line, without.Redact(line), "the entry is needed now: take it out of redundantSkipEntries (%s)", reason)
					}

					return
				}

				require.NotEmpty(t, examples[i].keeps, "no example for %s", entry)

				for _, line := range examples[i].keeps {
					assert.Equal(t, line, full.Redact(line), "the config is to leave this alone")
					assert.NotEqual(t, line, without.Redact(line), "kept without %s too: no example of what only it keeps", entry)
				}
			})
		}
	}

	for name := range redundantSkipEntries {
		require.True(t, known[name], "redundantSkipEntries names %q, which is no entry of skipSetExamples", name)
	}
}

// endsAtEnd reports whether every match of re ends where the text does.
func endsAtEnd(re *syntax.Regexp) bool {
	switch re.Op { //nolint:exhaustive // any other node can match before the end
	case syntax.OpEndText:
		return true
	case syntax.OpCapture:
		return endsAtEnd(re.Sub[0])
	case syntax.OpConcat:
		return endsAtEnd(re.Sub[len(re.Sub)-1])
	case syntax.OpAlternate:
		return !slices.ContainsFunc(re.Sub, func(sub *syntax.Regexp) bool { return !endsAtEnd(sub) })
	}

	return false
}

// An entry that says how a value starts and not how it ends keeps whatever follows: a secret after
// a word of code (`password: [Admin] hunter2`).
func TestBundledSkipSetEntriesRunToTheEndOfTheValue(t *testing.T) {
	t.Parallel()

	cfg, err := DefaultConfig()
	require.NoError(t, err)

	for set, entries := range cfg.SkipSets {
		for _, entry := range entries {
			tree, err := syntax.Parse(entry, syntax.Perl)
			require.NoError(t, err)
			assert.True(t, endsAtEnd(tree), "%s of skip set %q does not end in $", entry, set)
		}
	}
}

// Each entry of a signature's skips leaves its examples, and is the only entry that does: without it
// they are redacted, without any other one they are still left. The rule still redacts its own
// examples (signatureExamples), so no entry switches it off.
func TestEverySkipsEntryLeavesItsExamplesAndNoOtherDoes(t *testing.T) {
	t.Parallel()

	cfg, err := DefaultConfig()
	require.NoError(t, err)

	full := mustNew(t, cfg).NewSession(WithKey("coverage"))
	found := false

	for i, sig := range cfg.Signatures {
		for j, entry := range sig.Skips {
			found = true

			t.Run(sig.Name+": "+entry.Name, func(t *testing.T) {
				t.Parallel()

				require.NotEmpty(t, entry.Examples, "a skips entry of the bundled config needs examples")

				without := func(k int) *Session {
					sigs := slices.Clone(cfg.Signatures)
					sigs[i].Skips = slices.Clone(sigs[i].Skips)
					sigs[i].Skips[k].Regex = neverMatches

					return mustNew(t, &Config{SkipSets: cfg.SkipSets, Values: cfg.Values, Signatures: sigs}).NewSession(WithKey("coverage"))
				}

				own := without(j)

				for _, example := range entry.Examples {
					assert.Equal(t, example, full.Redact(example), "the config is to leave this alone")
					assert.NotEqual(t, example, own.Redact(example), "left without %q too", entry.Name)

					for k, other := range sig.Skips {
						if k != j {
							assert.Equal(t, example, without(k).Redact(example), "needs %q too", other.Name)
						}
					}
				}
			})
		}

		if len(sig.Skips) > 0 {
			for _, example := range examplesFor(t, sig.Name) {
				assert.NotEqual(t, example, full.Redact(example), "%s: its skips leave its own example", sig.Name)
			}
		}
	}

	require.True(t, found, "no signature of the bundled config has skips")
}

// In an env of free text only the precise rules look into base64, so the example of each precise rule
// is still redacted there when it is base64 encoded, as it is under any other key.
func TestFreeTextEnvsRedactThePreciseRulesInBase64(t *testing.T) {
	t.Parallel()

	cfg, err := DefaultConfig()
	require.NoError(t, err)

	s := mustNew(t, cfg).NewSession(WithKey("coverage"))

	for _, sig := range cfg.Signatures {
		if !sig.Precise {
			continue
		}

		for _, example := range examplesFor(t, sig.Name) {
			encoded := base64.StdEncoding.EncodeToString([]byte("creds " + example))
			if !s.r.isBase64Secret(encoded, s.placeholders, scopeLine) {
				continue // nothing finds it in base64 under any key
			}

			got := s.RedactKeyValue("GIT_CLONE_COMMIT_MESSAGE_BODY", "notes "+encoded+" end")
			assert.NotContains(t, got, encoded, "%s: %q", sig.Name, example)
		}
	}
}
