// nolint: testpackage
package redactor

import (
	"regexp"
	"strings"
	"testing"
)

// FuzzRedactMatchesTheReference holds Redact, RedactBySecretValues and RedactKeyValue to the reference
// on whatever line, key and secrets the fuzzer comes up with: `go test -fuzz FuzzRedactMatchesTheReference`.
// On a line with no placeholder in it, it also holds Redact and RedactKeyValue with the secrets
// declared to leave no part of the line in clear that they do not leave in clear with none declared
// (hidesAtLeast). Redact changes nothing when run again, unless a declared secret has < or > in it or
// is nothing but delimiters (onlyDelimiters) or
// the output has a placeholder after a password or a secret label with a digit or a double quote after
// it on its line (maskedWithMore) or text glued to a placeholder that is taken with it again
// (gluedToPlaceholder), and no method loses a placeholder of the line.
func FuzzRedactMatchesTheReference(f *testing.F) {
	f.Add("deploy --api-key=abc123 https://user:pass@example.com", "API_TOKEN", "abc123", "pass")
	f.Add("Authorization: Bearer abc.def.ghi", "content", "abc", "bc.d")
	f.Add("aaaa abab", "", "aa", "ab")
	f.Add("<hmac@12345678>> 8>", "", ">", "8>")
	f.Add("fix: token: handle expiry of https://ci:pw123@example.com", "RELEASE_NOTES", "", "")

	cfg, err := DefaultConfig()
	if err != nil {
		f.Fatal(err)
	}

	r := mustNew(f, cfg)

	f.Add("db_password: foo horse battery staple", "", "foo", "")
	f.Add("we say password=hunter2 here", "SCRIPT", "say password=hunter2", "")
	f.Add("HUNTER_TWO", "KEY_VARS", "", "")
	f.Add("HUNTER_TWO, OTHER_ONE", "PIN_ENVS", "", "")

	addSeedsOf110(f)

	// A declared secret with a ( glued to it, which a rule takes as it does with nothing declared.
	f.Add(`say password=hunter2(`, "0", "say password=hunter2", "0")

	// The documented URL user-info exception: another rule hashes what ends the user info first.
	f.Add(`://&keY=#&@`, "0", "0", "0")
	f.Add(`://&keY=/&@`, "0", "0", "0")
	f.Add(`://@&keY=#&@`, "0", "0", "0")
	f.Add(`:/\/&keY=#&@`, "0", "0", "0")
	f.Add(`://&keY= #&@`, "0", "0", " ")

	// The documented exception for a & or a quote glued to a quoted word after a password label.
	f.Add(`pAsswd ''&`, "", "0", "0")
	f.Add(`pAsswd ''"&`, "", "0", "0")
	f.Add(`pAsswd ''"1`, "", "0", "0")

	// The documented exception for text glued to a placeholder after a label with a list or a map.
	f.Add(`token:{}0`, "0", "", "1")
	f.Add(`token:{}!`, "0", "0", "0")
	f.Add(`token:{}<`, "0", "0", "0")

	// Quotes and separators left around the placeholder of a declared space, which the next pass may pair or take.
	f.Add(`&keY= "0"""&"0`, "0", " ", "1")
	f.Add(`&keY="" "0"0&0"`, "0", "1", " ")
	f.Add(`&keY= ";"0&"`, "0", "1", " ")
	f.Add("&keY= \";'0\"0\f0\"", "0", "1", " ")
	f.Add(`&keY= ";'0"0(&"`, "0", "1", " ")
	f.Add(`&keY= ";'0"0'&"`, "0", "1", " ")
	f.Add(`&keY= ";'0"0&"`, "0", "1", " ")
	f.Add(`&keY= 1"10"&"`, "0", " ", "0")
	f.Add(`&keY= #"10""`, "0", " ", "1")
	f.Add(`&keY= 0"0""'0`, "0", " ", "1")

	// A declared secret masked next to a placeholder that was in the line, which stays whole.
	f.Add("pw=<hmac@0123abcd>suffix user=alice", "", "alice", "")
	f.Add("password=<hmac@0123abcd>alice", "", "alice", "")

	f.Fuzz(func(t *testing.T, line, key, secret1, secret2 string) {
		session := r.NewSession(WithKey("fuzz"))
		session.AddSecrets(secret1, secret2)

		got := session.Redact(line)
		if want := session.refRedact(line); got != want {
			t.Fatalf("Redact(%q) = %q, the reference gives %q", line, got, want)
		}

		none, clean := r.NewSession(WithKey("fuzz")), !anyPlaceholder.MatchString(line)

		if part, ok := hidesAtLeast(got, none.Redact(line)); clean && !ok {
			t.Fatalf("Redact(%q) with %q and %q declared leaves %q in clear", line, secret1, secret2, part)
		}

		secrets := []string{}

		for _, s := range []string{secret1, secret2} {
			if s != "" {
				secrets = append(secrets, s)
			}
		}

		if got, want := session.RedactBySecretValues(line), refBySecretValues(secrets, line, session.placeholders); got != want {
			t.Fatalf("RedactBySecretValues(%q) = %q, the reference gives %q", line, got, want)
		}

		got = session.RedactKeyValue(key, line)
		if want := session.refKeyValue(key, line); got != want {
			t.Fatalf("RedactKeyValue(%q, %q) = %q, the reference gives %q", key, line, got, want)
		}

		if part, ok := hidesAtLeast(got, none.RedactKeyValue(key, line)); clean && !ok {
			t.Fatalf("RedactKeyValue(%q, %q) with %q and %q declared leaves %q in clear", key, line, secret1, secret2, part)
		}

		// A declared secret with an end of a placeholder in it finds the rest of itself next to the
		// placeholder it became, which is masked again. One of nothing but delimiters (a space) breaks
		// a quoted value up, and what is kept around its placeholder may pair with other quotes the
		// second time (1.0.1's own).
		if redactsOnceWith(secret1, secret2) {
			redactsOnce(t, session, line)
		}

		keepsPlaceholders(t, line, map[string]string{
			"Redact":               session.Redact(line),
			"RedactBySecretValues": session.RedactBySecretValues(line),
			"RedactKeyValue":       got,
		})
	})
}

// maskedWithMore matches a placeholder after a password or a secret label with a digit or a double quote
// after it on its line. Redacted again, the placeholder is a mask with more of the secret after it, and
// that is redacted, as in 1.0.0: password: <hmac@…> # note 2.
var maskedWithMore = regexp.MustCompile(`(?i)(?:passw(?:or)?d|passphrase|secret)[^\n]*<(?:hmac|sha256)@[0-9a-f]{8}>[ \t]+[^\n]*[0-9"]`) //nolint:gochecknoglobals

// gluedToPlaceholder reports whether the redacted line once has a placeholder with text glued to it
// that a rule takes with it when redacted again, as in 1.0.0: the next entry of an env dump after a
// provider token (<hmac@…>CI:true); quotes or closing brackets glued to a quoted value after a label,
// placeholders before it too, with more of a word after them, an escape too (token:""0"0 becomes token:<hmac@…>"0, token:""0)0
// token:<hmac@…>)0, token="a"b"\nc token=<hmac@…>"\nc, token='abc')\nx token=<hmac@…>)\nx); a &
// or a ; with more after it glued to a quoted word after a space, quotes or closing brackets between
// them too (password <hmac@…>&, pAsswd <hmac@…>"&, --token <hmac@…>;x); and, when line has a list
// or a map after a label, anything but a space, a quote, , ; & or the start of a placeholder glued to
// a placeholder after a label (token:{}0 becomes token:<hmac@…>0, token:{}!, token:{}<).
func gluedToPlaceholder(line, once string) bool {
	return gluedEnvEntry.MatchString(once) || gluedAfterQuote.MatchString(once) || gluedSeparator.MatchString(once) ||
		listAfterLabel.MatchString(line) && gluedAfterList.MatchString(once)
}

var (
	gluedEnvEntry   = regexp.MustCompile(`<(?:hmac|sha256)@[0-9a-f]{8}>[A-Z][A-Z0-9_]*:`)                                                                                      //nolint:gochecknoglobals
	gluedAfterQuote = regexp.MustCompile(`[:=\s][ \t]*(?:<(?:hmac|sha256)@[0-9a-f]{8}>)*<(?:hmac|sha256)@[0-9a-f]{8}>[)\]}"'` + "`" + `]+(?:\\.|[^\s,;&"'` + "`" + `)\]}\\])`) //nolint:gochecknoglobals
	gluedSeparator  = regexp.MustCompile(`(?:^|\s)<(?:hmac|sha256)@[0-9a-f]{8}>[)\]}"'` + "`" + `]*(?:&|;\S)`)                                                                 //nolint:gochecknoglobals
	gluedAfterList  = regexp.MustCompile(`[:=][ \t]*<(?:hmac|sha256)@[0-9a-f]{8}>(?:[^\s"'` + "`" + `,;&<]|<(?:$|[^hs]|h(?:$|[^m])|s(?:$|[^h])))`)                             //nolint:gochecknoglobals
	listAfterLabel  = regexp.MustCompile(`[:=][ \t]*[\[{]`)                                                                                                                    //nolint:gochecknoglobals
)

// blockedUserInfo matches the start of a URL whose user info holds a character that ends it for the
// URL credentials rule (/ ? # " ' < >, placeholders left out). Another rule may hash that character
// first (://&key=#&@, ://&key=/&@), and the placeholder it becomes no longer ends the user info, which is redacted
// again, as in 1.0.0. Its slashes may be escaped, as the rule's are (:/\/).
var (
	blockedUserInfo = regexp.MustCompile(`:(?:\\*/){2}[^/\s?#"'<>]*[/?#"'<>]\S*@`) //nolint:gochecknoglobals
	urlScheme       = regexp.MustCompile(`:((?:\\*/){2})`)                         //nolint:gochecknoglobals
)

// redactsOnce fails when the redacted line changes when redacted again, unless it is maskedWithMore or
// gluedToPlaceholder;
// in a line with a blockedUserInfo the URLs are broken up first.
func redactsOnce(t *testing.T, session *Session, line string) {
	t.Helper()

	// The rest of such a line is still checked, with no URL in it to take again. A declared secret
	// in the user info (a space) is a placeholder there.
	if blockedUserInfo.MatchString(anyPlaceholder.ReplaceAllString(session.RedactBySecretValues(line), "P")) {
		line = urlScheme.ReplaceAllString(line, ": $1")
	}

	if once := session.Redact(line); !maskedWithMore.MatchString(once) && !gluedToPlaceholder(line, once) &&
		session.Redact(once) != once {
		t.Fatalf("Redact(%q) = %q changes when redacted again: %q", line, once, session.Redact(once))
	}
}

// redactsOnceWith reports whether redacting again is to change nothing with these secrets declared:
// none has < or > in it or is nothing but delimiters (onlyDelimiters).
func redactsOnceWith(secrets ...string) bool {
	for _, s := range secrets {
		if strings.ContainsAny(s, "<>") || onlyDelimiters(s) {
			return false
		}
	}

	return true
}

// onlyDelimiters reports whether a declared secret is not empty and nothing but spaces, quotes and
// brackets.
func onlyDelimiters(secret string) bool {
	return secret != "" && strings.Trim(secret, " \t\r\n\v\f\"'`()[]{}") == ""
}

// keepsPlaceholders fails when a placeholder of the input is missing from an output: no pass may
// remove, change or hash again a placeholder it was given.
func keepsPlaceholders(t *testing.T, input string, outputs map[string]string) {
	t.Helper()

	want := map[string]int{}
	for _, p := range anyPlaceholder.FindAllString(input, -1) {
		want[p]++
	}

	for method, out := range outputs {
		have := map[string]int{}
		for _, p := range anyPlaceholder.FindAllString(out, -1) {
			have[p]++
		}

		for p, n := range want {
			if have[p] < n {
				t.Fatalf("%s(%q) = %q loses the placeholder %s", method, input, out, p)
			}
		}
	}
}

// addSeedsOf110 adds the shapes of 1.1.0: a cache hit, a dotenv list, a commit message, a framework
// path, a Gradle task path, a Bazel label and a reference to an env as a URL's password.
func addSeedsOf110(f *testing.F) {
	f.Add(rep("9a8b7c6d", 8)+" token=abc", "BITRISE_CACHE_HIT__key", "", "")
	f.Add("PORT,API_URL", "EXPO_UNSAFE_DOTENV_KEYS", "", "")
	f.Add("set the Authorization: Bearer <token>. --correlation-key abc ghp_"+rep("a1B2", 9), "GIT_CLONE_COMMIT_MESSAGE_BODY", "abc", "")
	f.Add("Pods/A/A.xcframework/ios-arm64_x86_64-simulator/A.framework/A", "BITRISE_GIT_CHANGED_FILES", "", "")
	f.Add("./gradlew :feature:secret:test //feature/password:lib --password=hunter2", "", "hunter2", "")
	f.Add(`url."https://x-access-token:${GITHUB_TOKEN}@github.com/".insteadOf "https://github.com/" user:$Hunter2@x`, "", "", "")
}
