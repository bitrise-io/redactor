# redactor

A Go library that removes secrets from strings: build log lines, command lines and environment
variables. It is best effort: declared secrets are masked wherever they appear, exactly as declared,
and everything else is a list of known shapes and labels, which misses secrets it has no rule for
and deletes ordinary text that looks like one. Bitrise uses it in its build-cache and
build-analytics services, on the build data those services store.

It masks two kinds of things:

- **Declared secrets**: values the caller knows are secret, such as the secret environment variables
  of a build. Every occurrence of one is masked, wherever it appears.
- **Things that look like secrets**: a set of *signatures* (`configs/redactor.yaml`) recognizes values
  by their shape (a JWT, an `AKIA…` key, a private key block, credentials in a URL, provider tokens),
  by the name of the variable that holds them (`API_TOKEN`), or by a label in front of them
  (`--password=…`).

```go
r, err := redactor.New(cfg)
if err != nil {
    return err
}
session := r.NewSession(redactor.WithKey("k"))
session.AddSecrets("hunter2")
session.Redact(`deploy --user ci --password hunter2 https://ci:pw123@example.com`)
// deploy --user ci --password <hmac@0cd9cde6> https://<hmac@7e002575>@example.com

session.RedactBySecretValues(`deploy --user ci --password hunter2 https://ci:pw123@example.com`)
// deploy --user ci --password <hmac@0cd9cde6> https://ci:pw123@example.com
```

`go get github.com/bitrise-io/redactor` (Go 1.25 or later).

Without `WithKey`, placeholders can only be compared within one `Redactor` in one process; see
[What a placeholder reveals](#what-a-placeholder-reveals).

## Usage

Build a `Redactor` once from a config, then create a short-lived `Session` per request or
invocation, seed it with the declared secret values, and call its redaction methods:

```go
import redactor "github.com/bitrise-io/redactor"

cfg, err := redactor.DefaultConfig()  // bundled signature set (or redactor.LoadConfigYAML(path))
if err != nil {
    return err                        // never go on without the signatures
}
r, err := redactor.New(cfg)           // factory: holds config, no secrets
if err != nil {
    return err                        // a config built in code that is not valid
}

sess := r.NewSession(redactor.WithKey(workspace)) // scoped to one request/invocation
sess.AddSecrets(secretValues...)     // or, in a Bitrise build, sess.AddSecretsFromEnvs(envs)

for k, v := range envs {             // env map: loop the per-entry method
    envs[k] = sess.RedactKeyValue(k, v)
}
line = sess.Redact(rawLogLine)       // free-form string: every matching signature
cmd  = sess.RedactBySecretValues(rawCommand) // declared secret values only (loop for slices)
// sess goes out of scope at the end of the request/invocation — its secrets are not retained.
```

### Choosing a method

Three redaction methods, one per shape of input. Loop them over maps and slices yourself.

| You have… | Use | What it does |
| --- | --- | --- |
| An **env key + value** | `RedactKeyValue(key, value)` | Declared secrets, then a `name` signature on the key (replaces the whole value), or else every `contents` signature on the value, base64, and what still looks random. Envs that hold a command (`SUDO_COMMAND`, `content`, `*_COMMAND`, `*_CMD`, `*_SCRIPT`) are redacted as a line instead, unless the key also has a secret-like name. Envs of free text (commit messages, release notes) are judged as exempt ones, but a label rule there takes a value of one word only. |
| A **free-form string** (log or command line) | `Redact(s)` | Every matching `contents` and `freeform` signature, plus base64, so several secrets on one line are each redacted. Not env-keyed. |
| A **string signatures would mangle** | `RedactBySecretValues(s)` | Masks only the declared secret values; never touches anything else. |
| A **known secret value** | `Placeholder(secret)` | The placeholder the session's methods replace that value with. |

Always seed the session from the **raw** envs, before anything is redacted (`AddSecretsFromEnvs`).
`AddSecretsFromEnvs` is for the environment of a Bitrise build, where `BITRISE_SECRET_ENV_KEY_LIST`
lists, comma-separated, the keys whose values are secrets. Elsewhere it adds nothing; use
`AddSecrets`.

Declared secrets never leave more of a line in clear. `Redact` runs the signatures and base64 on the
line as it is, then masks the declared secrets, then runs the signatures and base64 once more, so
that redacting it again changes nothing. `RedactKeyValue` does the same with the passes of an env
value. Only the env model looks for random strings: it has a key to say when one is a hash.

### Why a session

- **Secrets live only as long as the work.** Raw secrets must be in memory while redacting, and Go
  strings can't be reliably zeroed; the session bounds that, and the `Redactor` holds none. (A
  process-wide pool reuses scratch buffers that held lower-cased copies of redacted strings; nothing
  reads their old contents.) Nothing bleeds between unrelated invocations.
- **Streaming.** Some producers (e.g. Bazel BEP) deliver the secret list mid-stream. `AddSecrets` is
  safe to call incrementally and concurrently with redaction; re-redact items from their raw value.
- **No call runs without the secrets by accident.** A session given none still applies the signatures.

## What it does and does not redact

Read this before relying on it. A redactor of this kind lowers the chance that a secret ends up in
stored output; it cannot guarantee it. Below are the categories; the exact behaviour lives in the
files under [Where the exact behaviour lives](#where-the-exact-behaviour-lives).

### Always redacted

- **Declared secrets**, every exact occurrence, overlapping ones included. Not any transformation
  of one (base64, hex, URL-encoded, escaped, other letter case, reversed, with ANSI codes or line
  breaks in between), not a multi-line secret printed line by line, re-indented or with other line
  endings, and not a secret split over two calls: pass whole lines. There is no minimum length: a
  one-character secret makes the output unreadable and shows where the character was, so set a
  minimum yourself if users supply secrets. Secrets declared late do not reach back: redact the raw
  value again.
- **Values with a shape of their own**: JWTs, cloud and provider tokens, credentials in a URL, and
  private key blocks, whole (without an `END` line, from `BEGIN` to the end of the string; body lines
  that arrive one string at a time are not).
- **A value after a label** (`token=`, `api_key:`, `"password":`, `--client-secret `): the label is
  followed by `:`, `=` or `=>`, or is a command line option followed by a space. The value is a
  quoted string or one word, and after `:`, `=` or `=>` also ends at `,`, `;` or `&`
  (`?token=…&user=ci` keeps its other parameters); the rest of the line stays. A label may end in up
  to three environment, region or version suffixes (`NPM_TOKEN_RO=`, `API_KEY_PROD:`).
- **A password or a secret takes more**: after `:` or `=` an unquoted one runs to the end of the line
  (`db_password: my pass phrase`); in prose it is taken after `is`, `was` or an arrow, and after a
  bare space when it is not a plain word (`with password hunter2`).
- **An env value under a secret-like key**, whole: a word of the key is `key`, `token`, `secret`,
  `password`, `passwd`, `passphrase`, `passcode`, `credential`, `auth`, `bearer`, `hmac`, `salt` or
  `cookie`, or it ends in `pass`, `pwd`, `dsn` or `session`. So is a URL under a key that names a
  webhook or a secret (`SLACK_WEBHOOK_URL`).
- **What looks random in an env value** (only there: in a log line it can't be told from a hash): 32+
  hexadecimal digits, or 40+ characters with a random look, unless the key names a hash or an id
  (`GITHUB_SHA`, `TRACE_ID`), a key that ends in `commit` holds only a git object (`LASTCOMMIT`),
  or the value says so (`sha256:…`). The look is a guess: it takes about
  95% of 44-character base64, 65% of 56-character base32 and 32% of 40-character lower-case letters
  and digits, and the tail of some URLs and paths with a hash or a long number in them.
- **Base64**: a run of 20+ characters that decodes to printable text a `contents` or `freeform`
  signature would redact. Not declared secrets in base64, shorter runs, base64 glued to other
  base64-like characters, binary or doubly encoded payloads, or an env key and value
  (`API_TOKEN hunter2`).

### Kept readable on purpose

- **Ordinary words and settings.** `key` and `account` are labels only when qualified (`api_key`,
  `account_id`) or, for `key`, in a URL query (`Press any key to continue` stays). A label or key
  that names a setting is no secret (`token_type`, `TOKEN_URL`, `AUTH_TYPE`, `PASSWORD_FILE`,
  `AuthRequirementFlag`, `googlePlayServicesAuthVersion`).
- **Source code** that compilers quote (`token: token)`, `func login(password: String)`) and Gradle
  task names. The price: an unquoted, letters-only value shaped like an identifier (`token: fooBar`).
- **A word of a Gradle task path or a Bazel label**, alone or in a longer name
  (`:feature:secret:test`, `:feature:client-secret:test`, `//feature/password:lib`,
  `//tools/api_token:upload`, `@repo//auth/token:lib`) is no label for a password, a secret, a token
  or a credential; a label after the task or the target still is (`:app:test --password=…`).
- **Values already masked** (`[REDACTED]`, `****`, `<unset>`), also as a URL's user name or
  password and in quotes with escaped line ends after the mask (`"[REDACTED]\n"`), and empty
  entries of an env dump (`DEPLOY_TOKEN: BUILD_STATUS:0 CI:true`).
- **References to an env** whose name is upper-case words joined by underscores (`--token
  "$DEPLOY_TOKEN"`, `Bearer ${NPM_AUTH_TOKEN}`), also as a URL's password
  (`https://x-access-token:${GITHUB_TOKEN}@github.com/`), and command substitutions
  (`$(cat token.txt)`). A password may start with a `$`: one that names no such env (`$Hunter2`,
  `${pass}`, `$ABC`) is redacted, and so is a reference in single quotes, a literal to the shell
  (`--password '$ecret123'`).
- **Hashes, ids and paths in env values**: a UUID, an absolute path of plain words, a git object a
  forge URL names (`https://github.com/acme/app/commit/<sha>`), a repository name before `.git`, the
  path inside a framework after its name (`Acme.xcframework/ios-arm64_x86_64-simulator/Acme`, as
  `BITRISE_GIT_CHANGED_FILES` has it), and the words of a path or URL around a random part (only
  that part is replaced).
- **A path to a file after `Authorization`** (`~/.netrc`), and **a provider token prefix inside an
  Xcode compilation cache key**.
- **A reference to a secret kept elsewhere**: an env value that is a whole AWS ARN or
  `sm://<project>/<secret>` loses only a declared secret.
- **Exempt envs** (`isExemptEnv`): no key rules and no random look; declared secrets, `contents`
  signatures and base64 still apply. Switches (`true`, `off`), numbers of up to four digits (a
  four-digit PIN too), values masked upstream, lists of env names (`DestinationKeys=OTHER_ENV`, and
  under a key ending in `ENV_KEYS` or `DOTENV_KEYS` two names or more, with or without an underscore:
  `EXPO_UNSAFE_DOTENV_KEYS=PORT,API_URL`), the checksum a cache step sets
  (`BITRISE_CACHE_HIT__<cache key>`), a few keys that only look secret (`SSH_AUTH_SOCK`, `PWD`), and
  keys ending like `cache_key`, `public_key`, `restore_keys`.
- **Envs of free text** (`isFreeTextEnv`): commit messages and release notes (`BITRISE_GIT_MESSAGE`,
  `GIT_CLONE_COMMIT_MESSAGE_BODY`, `RELEASE_NOTES`, `BUILDKITE_MESSAGE`, `CI_COMMIT_MESSAGE`,
  `CI_COMMIT_TITLE`, `CI_COMMIT_DESCRIPTION`), `ITERM_PROFILE`, `BITRISE_JIRA_ACCOUNT_ID`, the
  secret filtering settings and keys ending in `cache_key` or `version_key`. Declared secrets and the
  `contents` signatures apply, but a label rule takes a value of one word only: a value that runs
  into the sentence after it (`set the Authorization: Bearer <token>. Then …`, a quoted phrase), or a
  scheme with a word of a sentence (`Bearer token.`), is left. `token: abc123` and
  `Authorization: Bearer abc123…` are still redacted. Base64 is looked into for what the `precise`
  signatures (provider tokens, JWTs, key blocks, URL credentials) find; nothing looks random there.

### Placeholders already in the input

- `<hmac@…>` of any key and `<sha256@…>` of earlier versions are never removed, changed or hashed
  again (`Test_APlaceholderIsNeverRedactedAgain`), so an env map an older client redacted keeps them.
- Where a rule would replace a placeholder with other text, each run of the other text gets its own
  placeholder (`token=<sha256@…>suffix` becomes `token=<sha256@…><hmac@…>`). The delimiters next to
  a placeholder stay in clear (spaces, quotes, brackets, and a comma or a semicolon after a closing
  quote or bracket), and so does a run of separators alone between two placeholders. A quote that
  would pair differently on the next pass may be taken
  (`Test_Redact_AQuoteBeforeAPlaceholderPairsTheSameTheNextTime`). A value of nothing but
  placeholders and delimiters is left as it is.
- In a URL whose password is a placeholder, the host and the first two plain path parts stay
  (`https://x-access-token:<hmac@…>@github.com/acme/app.git`); the rest, query and fragment go.
- After a password or a secret a placeholder is a mask: what follows is redacted when glued to it or
  when it has a digit or a double quote (`--password=<hmac@…> --retries 3`), and kept otherwise
  (`password=<hmac@…> --verbose`).

### Redacting twice

Redacting an output again changes nothing, except in these cases, which `FuzzRedactMatchesTheReference`
in `fuzz_test.go` skips (`maskedWithMore`, `gluedToPlaceholder`, `blockedUserInfo`,
`redactsOnceWith`). Six of them 1.0.0 has too:

1. After a password or a secret label, a placeholder with a digit or a double quote after it on its
   line is a mask with more of the secret after it (`password: "abc" # note 2`).
2. A declared secret with `<` or `>` in it may find the rest of itself next to its placeholder.
3. In a URL's user info, a `/`, `?`, `#`, quote, `<` or `>` that another rule hashed first no longer
   ends it, and the URL credentials rule takes it the second time (`://&key=#&@`).
4. A `&`, or a `;` with more after it, glued to a quoted word after a space (`password ''&`).
5. After a label, what the first pass left glued to its placeholder: the next env dump entry after a
   provider token (`password: AKIA…CI:true`), or quotes or closing brackets glued to a closing quote
   with more after them (`token:""0"0`).
6. What is glued to the closing bracket of a list or map after a label, other than a space, a quote,
   `,`, `;`, `&` or a placeholder (`token:{}0`).

One is 1.0.1's own:

7. A declared secret of nothing but spaces, quotes or brackets breaks a quoted value up, and the
   quotes kept around its placeholder may pair with other quotes the second time.

### Never less than 1.0.0

On the golden corpus (`testdata/v1golden`, built by `golden_inputs_test.go`), this version removes
at least what 1.0.0 removed (`TestRedactsAtLeastWhatVersion1Did` in `golden_test.go`), except these
fixes, each an entry of `keptByDesign` or `goldenExceptions`:

- delimiters next to a placeholder, and separators between two placeholders;
- the host and first path parts after a URL password that is a placeholder already;
- values masked upstream, and lists of env names under a key that says so;
- absolute paths: the rest after a dot directory, a file name up to its extension;
- git objects and repository names in forge URLs, and before `.git`;
- a path to a file after `Authorization`, and a token prefix inside an Xcode compilation cache key;
- 1.1.0: the value of a cache hit env, lists of env names under `ENV_KEYS` and `DOTENV_KEYS`, an
  Authorization value that runs into prose in an env of free text, a Gradle task path or a Bazel
  label after a label in it, the path inside a framework, and a reference to an env as a URL's
  password.

### Known gaps

- A secret with no shape and no label in a log line (a hexadecimal API key, a UUID used as a token,
  a random encryption key), or in an env under a key that says nothing when it is shorter than 40
  characters and not hexadecimal (a 32-character Segment write key). Declare it.
- A password in prose not after the word (`hunter2 is the password`), or a plain word after a bare
  space (`with password hunter`); an unquoted, letters-only value shaped like an identifier.
- A value after a token, key or credential label with only a space or a tab between
  (`api_key ABC123`). The value is one word, so a secret after a word of code or a mask
  (`token: [Admin] hunter2`), in a command substitution (`--password $(echo hunter2)`) or after an
  option that takes no value (`--token --pin=hunter2`) is kept; one with `,`, `;` or `&` in it loses
  only its start.
- A label with a suffix that names no environment, region or version (`API_KEY_LIVE=…`) in a log line.
- In an env of free text, a secret of more than one word after a label (`password: "my pass phrase"`)
  or after an Authorization scheme with more after it on its line. Declare it.
- A password or a secret label in a Gradle task path after a module that starts with `:`
  (`:app:password=hunter2`) or in a Bazel label (`//pkg/secret=hunter2`).
- A webhook URL in a log line or under a key that says nothing, unless a signature knows its shape
  (Slack's and Microsoft Teams' do).
- A `-u`, `--user` or `--proxy-user` in the middle of a curl command: only the first and the last are
  redacted.
- An env key no name rule matches although it usually holds a secret (`PRIVATE_P12`, `SIGNING_PEM`,
  `KEYSTORE`), and a random string under a key with a hash or id word (`APP_VERSION_UNLOCK`).
- What is kept on purpose even if it is a secret: upper-case words joined by underscores under a key
  such as `DestinationKeys`, plain words with a short id after a dot directory in an absolute path,
  the first two plain path parts after a URL's placeholder password (`…@github.com/acme/hunter2`),
  and in an exempt env a secret with no shape and no label, a secret its key names, or a password
  after a bare space.
- Provider rules match the token formats of when they were written; a newer format may have no rule.
- `ssh://git@…` is redacted as URL credentials although a bare SSH user name is no secret.

### Where the exact behaviour lives

- `configs/redactor.yaml`: every signature, the shared `values` fragments and the `skipSets`.
- `redactor.go`, `entropy.go`: env keys (`isExemptEnv`, `isCommandEnv`, `namesASetting`) and the
  random look (`isHashKey`, `looksRandom`, `randomSpans`).
- `redactor_test.go`: a named table test per behaviour, e.g. `Test_Redact_LabelledValues`,
  `Test_Redact_CodeAndMaskedValuesAreLeftAlone`, `Test_RedactKeyValue_NameRules`,
  `Test_RedactKeyValue_Exemptions`, `Test_RedactKeyValue_RandomLookingValues`.
- `golden_test.go`, `golden_inputs_test.go`: the comparison with 1.0.0 and its exceptions.
- `fuzz_test.go`: the idempotence exceptions it skips, and `f.Add` seeds for past findings.
- `equivalence_test.go`: a reference implementation the library must match.

## What a placeholder reveals

A redacted value becomes `<hmac@1a2b3c4d>`: the first 32 bits of an HMAC-SHA256 of the value under
the session's key (`WithKey`). The same key gives a value the same placeholder, in one build or
across builds, so a reader can tell two redacted values are the same without seeing either.
Different keys give unrelated placeholders; without a key a session uses a random one that lasts as
long as its `Redactor`. With 32 bits, unrelated values start to share a placeholder once there are
tens of thousands of them.

Only what the placeholder replaces is hashed, so a secret has one placeholder wherever it is found:
`Placeholder(secret)`. A label, an env key and one pair of quotes around a value are not hashed
(`token="abc"`, `token=abc` and the declared secret `abc` agree). What a rule replaces is hashed
whole: `ci:pw123` of URL credentials, `Bearer abc` of an `Authorization` header, a base64 blob.

Bitrise uses the slug of a build's workspace as the key: placeholders are stable within a workspace
and say nothing across workspaces. A slug is not a secret: whoever knows the key and can guess a
value can check the guess, so a low-entropy value (a PIN, a short or common password) can be
recovered from its placeholder. Use a key that readers of the output do not have if that matters to
you. Either way a placeholder is a tag for telling values apart, not protection: treat redacted
output as sensitive.

Versions before the key wrote `<sha256@…>` placeholders, with a constant where the key now is, so
the same value had the same placeholder for everyone.

## API

- `New(config *Config) (*Redactor, error)`, `DefaultConfig() (*Config, error)`,
  `LoadConfigYAML(path string) (*Config, error)`
- `ExtractSecretValues(envs map[string]string) []string`
- `RedactedMarker` (`<hmac@`), `LegacyRedactedMarker` (`<sha256@`)
- `(*Redactor).NewSession(options ...SessionOption) *Session`, with `WithKey(key string)`
- On a `Session`: `AddSecrets(secrets ...string)`, `AddSecretsFromEnvs(envs map[string]string)`,
  `RedactKeyValue(key, value string) string`, `RedactBySecretValues(s string) string`,
  `Redact(s string) string`, `Placeholder(value string) string`

A `Session` has to come from `NewSession`, and a `Redactor` from `New`: the methods of a zero
`Session{}` and `NewSession` on a zero `Redactor{}` panic and say so.

Declared-secret redaction masks the union of match ranges, so overlapping secrets can't fragment
each other and leak a tail, and the order secrets were added does not matter. Secrets that touch are
masked by one placeholder.

### Config and custom signatures

Each signature in `configs/redactor.yaml` has a `part`:

- `name`: matches the **env key**; the whole value is replaced. `RedactKeyValue` only.
- `contents`: matches a value by its shape, or by a label right in front of it when the rule stops
  at the end of the value. Used by `Redact` and `RedactKeyValue`.
- `freeform`: a label rule that takes the rest of the line, or a value after a bare space (password
  and secret rules). Used by `Redact`, and by `RedactKeyValue` only for envs that hold a command.

A signature may also have:

- `before`: a regexp the text right in front of a match has to end in (`key=` is a label only after
  `api`, `signing`, …). After a rejected match the search goes on where its label (the first group)
  ends, so a label in its value is still found. Its `regex` may not begin with `^`, `\b` or `\B`.
- `precise`: true for a `contents` rule that knows a secret by a shape of its own (a provider's
  prefix, a JWT, a key block) and not by a label. In an env of free text any other rule takes a value
  of one word only, and only precise rules are looked for in base64.
- `skip`, `skipSets`: regexps for values to leave alone though the rule matches (`true`, a small
  number, another option). `skipSets` at the top of the config names shared lists, each entry matched
  at the start of a value. The bundled entries all end in `$`: an entry that says only how a value
  starts keeps whatever follows it.
- `skips`: `skip` as a list of named entries, `{name, regex, examples}`; a match is left when any entry
  matches it. The tests of the bundled config check that each entry leaves its examples and no other
  entry does. A signature has `skip` or `skips`, not both.
- `${value:name}` in `regex`: a fragment from `values` at the top of the config (`bounded`,
  `shellWord`, `argument`, `toEndOfLine`, `envSuffix`), put in as `(?:…)` before compiling. A
  fragment may not have a capturing group, match the empty string or refer to another value.
- `replace`: must contain `[REDACTED]` and may refer only to groups of the regexp, never the whole
  match. `$$` is a dollar sign.

A config is checked when loaded, and one built in code by `New`: an unknown field or `part`, a
`regex` that is missing or matches the empty string, no signatures, a `replace` that puts the match
back, a condition on a `name` rule, a skip or a `skips` entry that matches any value, both `skip`
and `skips`, and `precise` on a rule that is not `contents` are errors (the
`Test_LoadConfigYAML_Rejects…` tests). `New` with a nil config, or one built in code with no
signatures, masks declared secrets only, so check the loader's error and never pass its config on
unchecked.

### Coming from a version before keyed placeholders

- `RedactedMarker` is now `<hmac@`; the old `<sha256@` is `LegacyRedactedMarker`. Look for both.
- `HashSecretValue` and `RedactorSeed` are gone: use `Placeholder(value)` on the session.
- `New(config *Config) (*Redactor, error)` replaces `New(logger, config) *Redactor` (no zap). Loading
  a config is strict. A zero `Session{}` panics, where `AddSecrets` used to set it up.
- A placeholder hashes the value alone, no longer its label or env key, so placeholders of values a
  signature found differ from stored ones.
- More is redacted: random-looking env values in one letter case (a certificate key no longer
  exempts them); `contents` signatures in exempt envs; labels with an environment, region or version
  suffix; keys with `passcode` or `bearer`; an unquoted value through a quoted part glued to it
  (`token=abc"def"`); `'$name'` in single quotes; secret references that are not a whole ARN or
  `sm://<project>/<secret>`.
- Less is redacted: a closing bracket after a quoted value (`{"token":"abc"}`), the rest of a string
  after a value in escaped quotes, an empty quoted value (`token=""`), a slug in one letter case, and
  the words of a path or a URL around a random part of it.

## Performance

Each signature has a *prefilter* derived from its regexp (`prefilter.go`): literals every match must
contain. Most lines fail it and skip the regexp; it can cost time but never a match. Base64
candidates are found by a hand-written scanner (`base64scan.go`). The tests hold both to a
reference that runs every regexp on every string (`equivalence_test.go`, plus 30,000 seeded random
regexps in `prefilter_random_test.go` and `matchpath_random_test.go`). `go test -bench Redact`
measures each corpus against the reference. A line that holds a declared secret costs about 1.4× a
line without one (an env value about 1.3×; `BenchmarkRedactDeclaredSecrets`,
`BenchmarkRedactKeyValueDeclaredSecrets`).

## Security

A way to get a secret past the library is a vulnerability; see [SECURITY.md](SECURITY.md) for how
to report one.

## Development

```
make test   # go test -race ./..., then go test ./... for the timing checks and the full comparison
make lint   # golangci-lint v2.6.2
make check  # fmt + test + lint
```

`go test -short ./...` skips the slow comparisons with the reference and takes a few seconds. CI also
fuzzes `FuzzRedactMatchesTheReference` for 3 minutes on every push; add a failing input it prints as
an `f.Add` seed in `fuzz_test.go`.

A new signature needs an example only it redacts in `signatureExamples` (`equivalence_test.go`), and
a new skip set entry lines only it keeps in `skipSetExamples`: `rulecoverage_test.go` fails for a
piece of the config nothing needs. Against that, `testdata/ordinary` holds 5,246 log lines and 1,255
env values with nothing secret in them, and the tests fail when redaction changes more of them than
a ceiling allows.
