# redactor

A Go library that removes secrets from strings: build log lines, command lines and environment
variables. It is best effort: declared secrets are masked wherever they appear, exactly as declared,
and everything else is a list of known shapes and labels, which misses secrets it has no rule for
and deletes ordinary text that looks like one. Bitrise uses it in its build-cache and build-analytics services, on the build data
those services store.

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

## What it does and does not redact

Read this before relying on it. A redactor of this kind lowers the chance that a secret ends up
in stored output; it cannot guarantee it.

| | Redacted | Not redacted |
| --- | --- | --- |
| A declared secret | Every exact occurrence, overlapping ones included | Any transformation of it: base64, hex, URL-encoded, JSON- or shell-escaped, other letter case, reversed, with other characters (ANSI codes, line breaks) in between |
| A multi-line declared secret | When the string holds all of it, unchanged | Printed line by line, re-indented or with different line endings |
| A secret split over two calls | | Each call sees one string. Pass whole lines |
| An undeclared secret | When a signature matches it by shape or by a label in front of it; in the value of an env also when it looks random (see below) | Anything else. In a log line a secret with no shape and no label, such as a 32-digit hexadecimal API key, cannot be told from a hash and is kept |
| Base64 | A run of 20+ base64 characters that decodes to printable text a `contents` or `freeform` signature would redact | Declared secrets in base64; shorter runs; base64 with other base64-like characters directly before or after it; binary or doubly encoded payloads; an env key and value (`API_TOKEN hunter2`), as name rules match keys and not text |
| A private key block | Whole; if its `END` line is missing, everything from its `BEGIN` line to the end of the string, whatever follows | Its body lines when they arrive one string at a time |
| A secret inside an ordinary env value | When a signature matches its shape or the label in front of it (`GRADLE_OPTS=-Dsigning.password=…`), when it looks random, or when the env key has a secret-like name (the whole value is then replaced) | A value with no shape, no label and nothing random about it: a short password under a key that says nothing |

Other behaviour worth knowing:

- **A label takes its value and no more.** `token=`, `api_key:`, `"password":`, `--client-secret `:
  a label counts when `:`, `=` or `=>` follows it, or when it is in the name of a command line option
  followed by a space. The value is a quoted string, in quotes that may be escaped as JSON in a
  string has them (`\"abc\"`), or runs to the next space outside quotes
  (`--password abc" tail"` loses `abc" tail"`), and after `:`, `=` or `=>` also to the next `,`, `;` or
  `&`, so that `?token=…&user=ci` keeps its other
  parameters; a value with one of those in it loses only its start (`token=abc,def` keeps `,def`).
  A closing bracket right after a quoted value closes what the value stands in and stays:
  `{"token":"abc"}` keeps its `}`, and `login(token="abc")` its `)`. An empty quoted value
  (`token=""`) is left as it is.
  The rest of the line stays: `gradle -Psigning.key=… assembleRelease --stacktrace` keeps its tasks.
  Label and value are on one line: `token=` at the end of a line takes nothing from the next, and
  an option takes its value from the next line only after a backslash that continues the command. `key` and
  `account` are labels only when qualified (`api_key`, `signing.key`, `account_id`) or, for `key`, in
  a URL query (`?key=…`, `&key=…`); on their own they are ordinary words, and `Press any key to
  continue`, `key: …` and `--key …` are left alone. A token, key, password,
  secret, credential or `_pat` label may end in up to three suffixes that name an environment, a
  region or a version (`NPM_TOKEN_RO=`, `API_KEY_PROD:`, `DB_PASSWORD_STAGING=`, `CLIENT_SECRET_EU=`,
  `access_token_v2=`); with any other suffix it names a setting and is no label (`token_type`,
  `TOKEN_URL`, `key_type`, `password_length`, `secret_name`, `KEY_ID`). `_test` names an
  environment too, so `token_test: passed` loses `passed`.
- **A password or a secret takes more.** After `:` or `=` an unquoted one runs to the end of the
  line, as it may have spaces in it (`db_password: my pass phrase`). In prose a password is taken
  after `is`, `was` or an arrow (`the password is hunter`), and after a bare space when it does not
  read as a plain word (`with password hunter2`, `app specific password abcd-efgh-ijkl-mnop`);
  `the password screen` keeps its noun, and `with password hunter` keeps the password.
- **A value that reads as source code is left alone.** Compilers quote the code they complain
  about, so `token: token)`, `session.accessToken = newValue`, `func login(password: String)` and
  the selector `load(id:token:done:)` are not values. Neither is the task of a Gradle
  module with such a name (`> Task :core:credentials:preBuild`); under a module named after a
  password or a secret only a task with Gradle's verb-and-noun shape is recognised, so
  `:feature:password:lint` still loses its task. The code has to be all of the value: one word
  after a token, a key or a credential, the rest of the line after a password or a secret. What
  follows it on that line may have no digit and no double quote in it, so `password: [Admin] hunter2`,
  `password: vault.get(hunter2)` and `password=self.Hunter2!` lose their values; the message around
  a quoted selector and the file and line of a stack frame are the exceptions. The price: an
  unquoted value made of letters only that looks like an identifier (`token: fooBar`,
  `password: vault.get()`) is kept. After a password or a secret that includes a camel-case word
  that begins with a Gradle verb (`password: testPassword`, `password: checkMate`), and after a
  token, a key or a credential a Gradle task word behind a colon (`credentials: admin:test`).
- **A value that is already masked is left alone**: `[REDACTED]`, `****`, `<unset>`, when nothing
  is glued to it. So is the entry of an env dump that follows a label with no value of its own: an
  upper-case `NAME:` with nothing, a keyword or a number of up to four digits after it
  (`DEPLOY_TOKEN: BUILD_STATUS:0 CI:true`), and after it more of them, as in 1.0.0. Any name with a
  mask or a path after it is taken for a value (`API_KEY: TOOL_HOME:/opt/tool/share`,
  `password: SECRET_X:****`), and so are lower-case names (`password: letmein:1234`,
  `token: ab_cd:true`). After a password or a secret, which take the rest of the line, a mask is left
  when what follows it has no digit and no double quote in it, or is the rest of an env dump
  (`PASSWORD:[REDACTED] BUILD_NUMBER:6810 CI:true`); `<unset>` when nothing follows it.
- **A provider token is not taken inside a compilation cache key of Xcode.** The GitHub, GitLab,
  npm, Hugging Face and Bitrise (`bitpat_…`) tokens are not taken when their prefix is glued to a
  letter or a digit of such a key: a digit, `~` (or `\~`) and base64url characters (letters, digits,
  `_`, `-`) up to the prefix, within 128 bytes (`SwiftCachingUpload 0~7yPI…hf_…==`). Anywhere else
  they are taken, as in 1.0.0: after an escape (`\n`, `\u003c`, `\x22`, `\x1b[0K`, `%2F`, `=3D`),
  after a letter or a digit outside such a key (`0xghp_…`), and after anything else. A Hugging Face
  token is `hf_` and 30 letters and digits or more, as in 1.0.0. A `github_pat_` token is now
  matched by a signature of its own, named `GitHub fine-grained token` (it was `GitHub token`).
- **A path to a file after an `Authorization` label is kept**: one that starts with `/`, `~/`, `./`
  or `../`, has a directory named by a word in it (`~` counts), and ends in a file name with letters
  after its dot (`grep -F -- authorization= /root/.bazelrc`, `~/.netrc`). `./secret.token` and
  `/Zx9Qk2mP.aB3dE5` are as short as a token and are taken.
- **A value that is a shell variable reference is left alone.** `--token "$TOKEN"`,
  `Authorization: Bearer $TOKEN` and `--token $(cat token.txt)` hold no secret and are kept readable.
  So is a literal password that looks like a reference (`--password $Up3rSecret`). In single
  quotes the shell reads a literal, and so does the redactor: `--password '$ecret123'` loses its
  value.
- **Env keys are judged by their name.** A key has its whole value replaced when a word in it is
  `key`, `token`, `secret`, `password`, `passwd`, `passphrase`, `passcode`, `credential`, `auth`,
  `bearer`, `hmac`, `salt` or `cookie`, or when it ends in `pass`, `pwd`, `dsn` or `session`. `MONKEY` and `TOKENIZER_PATH` are
  not such keys; `API_KEY_STAGING`, `DB_PASS` and `FASTLANE_SESSION` are. A key that ends as the name
  of a setting does is not one either, whatever comes before: `AUTH_TYPE`, `TOKEN_TTL`,
  `COOKIE_DOMAIN`, `PASSWORD_FILE` and any other key whose last word is `type`, `method`, `domain`,
  `host`, `algorithm`, `rounds`, `name`, `secure`, `enabled`, `mode`, `timeout`, `ttl`, `expiry`,
  `length`, `count`, `size`, `seconds`, `prefix`, `url`, `uri`, `path`, `file`, `dir` or
  `always_auth`. Its value still goes through the rules for values, which take a secret with a
  shape or a random look from it and nothing else. A URL is the exception when the key names a
  webhook or a secret (`SLACK_WEBHOOK_URL`, `WEBHOOK_SECRET_URL`): the token of such a URL is in
  its path, with no label, so the whole value is replaced. `TOKEN_URL` is kept.
- **In an env value, what looks random is taken for a secret.** Many secrets have neither a shape
  nor a label: API keys of 32 or 40 hexadecimal digits, the random strings used as encryption keys
  and webhook secrets. In a log line nothing tells them from a commit hash, so they are left alone
  there. In the value of an env the key helps, so a hexadecimal string of 32 or more digits and a
  string of 40 or more letters, digits and base64 punctuation with the look of a random one (high
  entropy, digits in three places or more, in one letter case or in both; in one letter case also a
  run of 20 or more without a hyphen or a slash, which a slug such as `tfstate-prod-eu-west-1-a1b2-…`
  does not have) are replaced, unless the key names
  a hash or an id (`BITRISE_GIT_COMMIT`, `GITHUB_SHA`, `buildHash`, `IMAGE_DIGEST`, `TRACE_ID`,
  anything with `commit`, `sha`, `hash`, `checksum`, `digest`, `revision`, `ref`, `tag`, `version`,
  `slug`, `uuid`, `id`, `head` or `fingerprint` among others), or the value says so
  itself (`sha256:…`, `"sha":"…"`, `ssh-ed25519 …`, a certificate block). Most of these count as a
  word of the key and not as part of one: `HASHICORP_UNSEAL` names no hash and `CONVERSION_SEED` no
  version, while `BUILD_SOURCEVERSION` and `COMMITISH` are known compounds. A key that names a
  certificate names no hash: a PEM certificate under it is kept as the block it is, and anything
  else may be a `.p12` with its private key (`MACOS_CERTIFICATE`). A key that ends in `base`,
  `release`, `current`, `before` or `after` (`MERGE_BASE`, `SENTRY_RELEASE`) keeps a value that is
  nothing but a commit hash, 40 or 64 hexadecimal digits, and no other. A key that says its value
  is encoded (`…_BASE64`, `…_B64`) names no hash, whatever else is in it: `BUILD_CERTIFICATE_BASE64`
  holds a private key. A UUID is never taken for a secret, nor is a word that starts with one slash
  or with `~/` (an absolute path), nor in such a path the rest of it after a dot directory when all
  of it is plain words (`/Users/ci/.bitrise/cache/xcode-dd/<16 hex>/Build/Products/Debug-iphonesimulator`):
  each part letters and digits between `-`, `_` or `~` that does not look random, no word of the
  dot directory's name with digits in three places, and no word of another part longer than 16
  with them; else the parts that look random on their own are replaced, as in a relative path
  below, or the whole of it as in 1.0.0 (a random dot directory name, a short one too). Nor is the
  end of a file name after a dot in an absolute path, up to an extension of letters
  (`simdevice19.4-<hash>.statcache`); after any other dot a part is judged as any token
  (`/api/v1.0/hooks/<random>` loses `0/hooks/<random>`); a dot file's name is judged as any token
  unless it ends in an extension. Nor is a git object that the URL of a forge names (`github.com`,
  `gitlab.com`, `bitbucket.org` and hosts under them (`api.github.com`), or a host of three labels or more whose first is `git`, `gitlab`,
  `github`, `gitea` or `forgejo` and that does not start with one of those three: `git.example.com`,
  `gitlab.example.com`, not `github.com.example.io` or `legit.example.com`), after an owner and a
  repository and `/commit/`, `/commits/`, `/tree/`, `/blob/`, `/compare/` or `/releases/tag/`
  (`https://github.com/acme/app/commit/<sha>`), on GitLab after `/-/` too; any other `/-/` path
  (`/-/hooks/<token>`) is judged whole. An owner or a repository that is no lowercase word
  (`BitriseIO/iOS-App`) is kept only when the path is nothing but them, such a segment and the
  object (a hash or a plain ref), and neither has digits in three places; on any other host it is judged as any token. Nor is
  the name of a repository right before `.git` after an owner, a word starting with a letter or a
  digit after a slash with a part of a path or a host before it, or after the colon of a host with
  a dot in it or an `@` before it (`github.com/acme/<hash>.git`, `git@github.com:acme/<hash>.git`);
  without one (`github.com/<hash>.git`, `pw=<hash>.git`, `key:acme/<hash>.git`, `/acme/<hash>.git`)
  it is judged as any token. The rest of what 1.0.0 took
  of such a token is still taken (`https://h.example.<hmac@…>/repo.git`), and credentials, declared
  secrets and token shapes in such a URL are taken as anywhere else. In a relative path or the tail of a URL with two slashes or more, when it begins with a word and
  its other parts are words, two at least, only the parts that look random on their own are replaced
  (`https://github.com/org/repo/releases/download/v1/<hmac@…>`); when none does, one that looks
  random as a whole is replaced whole, unless the only part that would look random is such a git
  object; a base64 blob, which begins with
  what looks random, is replaced whole, even with a few letters between two of its slashes. So a commit hash under a
  key that does not say what it is gets redacted, and a random token shorter than these lengths
  does not. The exception to the encoded keys is one that names a digest too
  (`FILE_SHA256_BASE64`, `CONTENT_MD5_B64`), which holds a digest. The look is a guess: of random
  strings it takes about 95% of 44-character base64, 65% of 56-character base32 and 32% of
  40-character lower-case letters and digits, and it takes the tail of some URLs and paths with a
  hash or a long number in them.
- **Some environment variables are exempt**: they are not judged by their key, and nothing looks
  for random strings in them. Otherwise they are redacted as the value of an env under a key no
  name rule matches: a declared secret, and whatever a `contents` signature finds, in plain text or
  in base64. That is a secret with a shape of its own (a JWT, credentials in a URL, a provider
  token), a value after a label (`token: abc123`, `--api-key …`), the credential of an
  `Authorization` header and a password given to a command (`curl -u`, `docker login -p`). The
  `freeform` signatures do not run on them, as on no env value but a command. A value that is a single reference to a secret kept elsewhere loses only a declared
  secret: it points to a secret and is not one. It has to have the shape of one,
  `arn:aws:<service>:<region>:<account>:<resource>` (also `aws-cn`, `aws-us-gov`) or
  `sm://<project>/<secret>`; `arn:hunter2` and `sm://hunter2` are values like any other, and so is a
  reference whose shape a declared secret breaks (its account, service, region or project, say). Exempt are a
  value that is a switch (`true`, `false`, `yes`, `no`, `on`, `off`, `none`, `null`, `nil`); a
  number of up to four digits (`BUILD_NUMBER=4521`, `MAX_TOKENS=4096` and `LINT_PASS=1` are kept, and
  so is a four-digit PIN such as `STORE_PASSWORD=1234`; `KEYSTORE_PASSWORD=123456` is replaced); a
  value something upstream has masked (`[REDACTED]`, `****`, and `<unset>`, `<empty>`, `<none>`,
  `<null>`, `<redacted>`, `<hidden>`, `<masked>`, `<not set>`, `<secret>`; any other word in angle
  brackets may be a password); the names of other envs, upper-case words joined by underscores with
  digits only at the end of a word (`DestinationKeys=OTHER_ENV_NAME`, `COPY_ENVS=A_B, C_D`), under
  `DestinationKeys` or `SourceKeys`, or a key of upper-case words that ends in `_ENVS`,
  `_ENV_NAMES`, `_VARS` or `_VARIABLES` after another word and has none of `pass`, `pwd`, `secret`,
  `token`, `credential`, `auth`, `api`, `private`, `signing`, `access`, `crypt`, `license`, `ssh`,
  `gpg`, `pgp`, `cert`, `cookie`, `session`, `master`, `deploy`, `shared`, `server`, `service`,
  `client`, `account`, `storage`, `jwt`, `rsa`, `aes`, `hmac`, `sdk`, `key` (`keystore` too) or `pin`
  in it (`KEY_VARS=HUNTER_TWO` is replaced, and so are a key that ends in
  `KEYS` or `NAMES` otherwise, `APP_KEYS=MY_SUPER_SECRET_PASSWORD`, `KEY_NAMES=…`,
  `MASTER_KEYS=PROD_PASS_2024`, and `DB_PASSWORD=SUPER_SECRET_2024`); the commit messages and release notes Bitrise puts in a
  build's environment (`BITRISE_GIT_MESSAGE`, `BITRISE_GIT_COMMIT_MESSAGES`,
  `GIT_CLONE_COMMIT_MESSAGE_SUBJECT`, `GIT_CLONE_COMMIT_MESSAGE_BODY`, `RELEASE_NOTES`); a few keys
  whose names only look secret (`ITERM_PROFILE`, `BITRISE_JIRA_ACCOUNT_ID`, `SSH_AUTH_SOCK`,
  `DESKTOP_SESSION`, `GDMSESSION`, `PWD`, `OLDPWD`, the secret-filtering switches); and keys whose
  last words are `cache_key`, `cache_primary_key`, `version_key`, `public_key`, `project_key`,
  `step_key`, `partition_key`, `sort_key`, `execution_key`, `key_alias`, `key_prefix`, `key_name`,
  `key_unique` or `restore_keys`, and `GIT_CONFIG_KEY_<n>`. So a commit message keeps a commit hash,
  a random string with no shape and no label, and `password is required`; it loses a GitHub token
  pasted into it, `password: hunter2`, an `Authorization: Bearer …` header and the password of a
  `curl -u` or a `docker login -p` command. Prose that reads like a label loses a word too:
  `token: handle expiry` loses `handle`. The list is fixed, in `isExemptEnv`.
- **An env that holds a command is redacted as a line, not as a value.** `SUDO_COMMAND`, `content`
  (the script of a Bitrise script step) and keys ending in `_COMMAND`, `_CMD` or `_SCRIPT` go through
  what `Redact` does, unless the key also has a secret-like name.
- **There is no minimum length for a declared secret.** A one-character secret is masked at every
  occurrence, which makes the output unreadable and tells a reader where the character was. Callers
  that accept secrets from users should decide on a minimum themselves.
- **Secrets declared late do not reach back.** A string redacted before a secret was added stays as
  it was; redact it again from its raw value.

### What a placeholder reveals

A redacted value becomes `<hmac@1a2b3c4d>`: the first 32 bits of an HMAC-SHA256 of the value under
the session's key (`WithKey`). Sessions with the same key give a value the same placeholder, which
is the point: a reader can tell that two redacted values are the same one, in one build or across
builds, without seeing either. Sessions with different keys give unrelated placeholders, so nothing
can be matched across them. A session without a key uses a random one that lasts as long as its
`Redactor`.

What is hashed is what the placeholder replaces, and nothing of what stays around it: so a secret
has one placeholder wherever it is found, and it is `Placeholder(secret)`. A declared secret is
hashed as declared. After a label (`password=`, `--token `, `"api_key":`) the value is hashed
without the label; under an env key with a secret-like name the whole value is hashed without the
key; a secret with a shape of its own (a JWT, a provider token) is its whole match, and so is a
random-looking string. A value in one pair of matching quotes, escaped ones included, is hashed
without them, so `token="abc"`, `token=abc`, `\"token\":\"abc\"` and the declared secret `abc`
agree; the quotes are replaced with the value (`token="abc"` becomes `token=<hmac@…>`) but not
hashed. What
a rule keeps around its placeholder is not hashed, but what it replaces is, whole: the credentials
of a URL are the user name and the password (`ci:pw123`), the credential of an `Authorization`
header is its scheme and its value (`Bearer abc`), and a base64 blob that decodes to a secret is the
encoded text. With 32 bits, unrelated values start to share a placeholder once there are tens of
thousands of them.

A placeholder in the input, `<hmac@…>` of any key or `<sha256@…>` of earlier versions, is never
removed, changed or hashed again: not by a signature, a name rule, base64, the random look or a
declared secret. Where a rule would replace a placeholder together with other text, the placeholder
stays as it is and every run of that other text gets a placeholder of its own. Left out of a run are
the spaces, quotes (escaped ones, `\"`, too) and brackets at its ends, and a comma or a semicolon
right after a closing quote or bracket, but for a quote at its end that closes one opened in the
run (`0"0"` stays whole, or the next pass would pair its quote with what follows), and for a quote at
its start that, left in clear, would pair with another quote the next time a rule reads the line:
one that a quote in a run closes, when another like it follows on the line
(`password: "x"y<hmac@…>z)"a b"` becomes `password: <hmac@…><hmac@…><hmac@…>)"<hmac@…>"`, and the
quote before `<sha256@…>` in `"token":"<sha256@…>\t"keep me"` gets a placeholder of its own), or
one closed past what the rule took, when the run after it has text (`<hmac@…>"keep me"`). It is
taken too when the quote in a run that closes it is the last of its kind on the line, or the next
pass reads it as open and takes the rest of the line (`token="ab"cd<hmac@…> next` becomes
`token=<hmac@…><hmac@…> next`), but for a password or a secret that runs to the end of the line
(`toEndOfLine`): there the quote stays, as what a rule reads after it the next time is the rest of
the line, which the first pass took too (`password="keep me"abc<hmac@…>x tail`); between two
placeholders a run of nothing but those, `,;:=&#`, backslashes and escaped line breaks (`\n`) is
left too. Anything else is redacted, `#=`, `:` or `\n` after the last placeholder included, as
they may be part of a password (`password=<sha256@…>\nasty` becomes `password=<sha256@…><hmac@…>`). So `token=<sha256@…>suffix`
becomes `token=<sha256@…><hmac@…>`, an `API_TOKEN` of `foo <sha256@…> bar` becomes
`<hmac@…> <sha256@…> <hmac@…>`, a `SIGNING_KEY` of `"<sha256@…>", "abc"` becomes
`"<sha256@…>", "<hmac@…>"`, and an env value, or what a rule would replace (after a label, in the
credentials of a URL, as the credential of an `Authorization` header), that is nothing but
placeholders and spaces, quotes, brackets, backslashes, `,` and `;` is left as it is. An env map an older client
redacted keeps its placeholders when it is redacted again on arrival, and redacting an output again
changes nothing, with six exceptions that 1.0.0 has too: after a password or a secret label, a
placeholder with a digit or a double quote after it on its line is a mask with more of the secret
after it, which is redacted (below); a declared secret with `<` or `>` in it may find the rest of
itself next to the placeholder it became; in the user info of a URL, a `/`, `?`, `#`, a quote,
`<` or `>` that another rule hashed first no longer ends it for the URL credentials rule, which
takes it the second time (`://&key=#&@`); a `&`, or a `;` with more after it, glued to a quoted
word after a space ends it the first time but not the second, when the word is a placeholder
(`password ''&` becomes `password <hmac@…>&`, then `password <hmac@…><hmac@…>`;
`--token 'ab';x` and `pAsswd ''"&`, with a quote between, likewise); and after a label, what the first pass left glued to the
placeholder it made is taken the second time: the next entry of an env dump after a provider token
(`password: AKIA…CI:true` becomes `password: <hmac@…>CI:true`, then
`password: <hmac@…><hmac@…>`), and quotes or closing brackets glued to the closing quote of a
quoted value, with more of a word or an escape after them, which end the value the first time
(`token:""0"0` becomes `token:<hmac@…>"0`, then `token:<hmac@…>"<hmac@…>`; `token:""0)0`,
`token:"a"]b`, `token="a"b"\nc`, `token="token":"\t`, and `token='abc')\nx="keep me"`, which
becomes `token=<hmac@…>)\nx="keep me"`, then `token=<hmac@…>)<hmac@…>`); and what is glued to the closing bracket of a list or a map after a label,
but a space, a quote, `,`, `;`, `&` or a placeholder (`token:{}0` becomes `token:<hmac@…>0`, then
`token:<hmac@…><hmac@…>`; `token:{}!`, `token:{}<`). One more is 1.0.1's own: a declared secret of nothing but spaces, quotes or brackets breaks a
quoted value up, and the quotes kept around its placeholder may pair with other quotes the second
time (`&keY= ";'0"0&"` with a space declared becomes `&keY=<hmac@…>";'<hmac@…>&"`, then the `&` is
taken), where 1.0.0 hashed the declared secret's placeholder with the rest. The text around a placeholder that a rule takes is the same as it was in 1.0.0; of
it only the characters above are left in clear, and the rest is no longer one placeholder with the
placeholder it was next to. One more match is left in part: the end of a URL's user name, its
password when that is a placeholder already, the host and port after it, and the first two parts of
the path, after two slashes (`https://x-access-token:<hmac@…>@github.com/acme/app.git`), which a
token label in the user name would otherwise take with the host and path. A part of the path stays
when it is a placeholder or a plain word: letters and digits joined by `.`, `-`, `_` or `~`
(`BitriseIO`, `app.git`), shorter than 32, with fewer than three runs of digits; it ends at any
other character (`%`, `\`,
`:`). The rest of the path, as a webhook's token after `/services/…`, and a query or a fragment
after it are redacted as 1.0.0 did, around the placeholders in them (`…@github.com/a?token=abc`
becomes `…@github.com/a<hmac@…>`). Without a path, or without a first part of it to keep, the host
is redacted too, as it may be the rest of a password with an `@` in it. After a password or a secret, whose value runs to the end of the line, a
placeholder in the input is treated as a mask: what follows it is redacted when something is glued
to it or it has a digit or a double quote in it (`deploy --password=<hmac@…> --retries 3` becomes
`deploy --password=<hmac@…> <hmac@…>`), and kept with words that have neither
(`password=<hmac@…> --verbose`). As the quotes of a value go with it, `password: "abc" # note 2`
becomes `password: <hmac@…> # note 2` and, redacted again, `password: <hmac@…> <hmac@…>`. A
placeholder `Redact` puts in place of a declared secret is no mask to the signatures' first pass,
which sees the line as it is, so with `foo` declared `db_password: foo horse battery staple` loses
all of its value to one placeholder, as it does with nothing declared. The second pass, after the
declared secrets are masked, sees their placeholders as any redacting again would: with `note`
declared `password: "abc" # note` becomes `password: <hmac@…> # <hmac@…>`.

Bitrise uses the slug of a build's workspace as the key: placeholders are stable within a workspace
and say nothing across workspaces. A slug is not a secret, and that sets the limit of what a
placeholder hides. Whoever knows the key and can guess a value can check the guess, so a low-entropy
value (a PIN, a short or common password) can be recovered from its placeholder by someone who has
both. Use a key that readers of the output do not have if that matters to you. Either way a
placeholder is a tag for telling values apart, not protection: treat redacted output as sensitive.

Versions before the key wrote `<sha256@…>` placeholders, a hash with a constant where the key now
is, so the same value had the same placeholder for everyone.

## Model

Redaction is done through a **`Session`**. Build a `Redactor` once from a config, then create a
short-lived `Session` per request/invocation, seed it with the declared secret values, and call its
redaction methods:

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

### Why a session (and not passing secrets per call, or a shared stateful redactor)

- **One home for secret values, scoped to a request/invocation.** Value-based redaction has to hold the
  raw secrets in memory while it runs — there's no way to `strings.ReplaceAll` without them, and Go
  strings can't be reliably zeroed. The session bounds that to its own lifetime; the `Redactor` factory
  holds none. (A process-wide pool does reuse scratch buffers that held lower-cased copies of
  redacted strings; nothing reads their old contents.)
- **Avoids a long-lived stateful redactor.** A shared redactor that accumulates secrets across
  invocations retains every secret it has ever seen and can bleed secrets between unrelated invocations
  unless it's carefully reset. A per-invocation session is discarded (GC'd) when the work finishes, so
  reset is automatic.
- **Supports streaming re-redaction.** Some producers (e.g. Bazel BEP) deliver the secret list mid-stream
  — items arrive both before and after it. You add secrets to the session as they're discovered and
  (re-)redact items from their raw value against the current set. `AddSecrets` is safe to call
  incrementally and concurrently with redaction.
- **One place to supply secrets.** Redaction only exists on a session, so there is no stateless call
  that silently runs without the secret values. A session that was given none still applies the
  signatures.

## Choosing a method

The interface is intentionally minimal — three redaction methods, one per shape of input. Callers loop
them over maps and slices themselves; there are no collection convenience wrappers.

| You have… | Use | Notes |
| --- | --- | --- |
| An **env key + value** (loop it for a map) | `RedactKeyValue(key, value)` | Declared secrets, then a name signature on the key (which replaces the whole value), or else every contents signature on the value, base64, and what still looks random. An exempt entry goes through the contents signatures and base64 only. Command/script-bearing keys (`SUDO_COMMAND`, `content`, `*_COMMAND`/`*_SCRIPT`…) are redacted as free-form instead, so inline CLI-flag secrets are caught. |
| A **free-form string** (log/command line) | `Redact(s)` | Applies **every** matching `contents` and `freeform` signature + base64, so several distinct secrets in one string are each redacted. |
| A **command / free-form string** signatures would mangle (loop it for a slice) | `RedactBySecretValues(s)` | Masks only the declared secret values; never touches anything else. |
| A **known secret value** to get the placeholder of | `Placeholder(secret)` | What the session's redaction methods replace that value with. |

Always seed the session from the **raw** envs, before anything is redacted (`AddSecretsFromEnvs`).

## Two redaction models

- **Env, name-keyed** (`RedactKeyValue`): a `name` signature matching the env KEY replaces the whole
  value. Otherwise **every** `contents` signature is applied to the value, then base64 detection,
  and last what still looks random in the value is replaced.
- **Free-form content string** (`Redact`): applies **every** matching `contents` **and `freeform`**
  signature in turn plus base64 detection, so several distinct secrets on one log/command line are each
  redacted. Not env-keyed.

Both share the declared-secret pass and the base64 detector. `Redact` masks the declared secrets
after the signatures and base64 have run on the line as it is, so that declaring a secret never
leaves more of a line in clear: a declared secret a signature took part of is masked together with
that signature's placeholder, and the signatures and base64 run once more on the result, so that
redacting it again changes nothing. `RedactKeyValue` does the same with the passes of an env value:
the contents signatures, base64 and the random look on the value as it is, then the declared secrets,
then those passes once more. A name rule replaces the whole value whether a declared secret is in it
or not, and a value that is nothing but declared secrets and spaces becomes their placeholders
(anything else next to them, `say password=hunter2(` with `say password=hunter2` declared, goes
through the passes, which take the `(` with the password). Only the env
model looks for random strings: it has a key to say when one is a hash.

### Signature `part` values

A rule spots a secret either by a **label** (a name that identifies it) or by the **value's shape** (a
recognizable pattern like a JWT or an `AKIA…` key):

- `name` — spots a secret by its **env key** (e.g. a key named `API_TOKEN`). Env-keyed path only.
- `contents` — spots a secret in a value: by its **shape**, or by a label right in front of it when
  the rule stops at the end of the value. Applied in **both** paths.
- `freeform` — a label rule that takes the **rest of the line**, or a value after a bare space: the
  four rules for a password or a secret that may have spaces in it, or that prose names. Applied by
  `Redact`, and by `RedactKeyValue` only for the envs
  that hold a command (`SUDO_COMMAND`, `content`, `*_COMMAND`/`*_SCRIPT`…), as it would eat the
  trailing non-secret text of an ordinary env value.

A signature may also say what must stand `before` a match: a regexp the text right in front of it
has to end in. `key=` is a label only after one of `api`, `signing`, `access`, … and saying so in
`before` lets the regexp itself start at `key`, which keeps it fast. After a match that `before`
rejects the search goes on where its label ends, the first group of the regexp, so a label in its
value is found: `cache_key: api_key=…` loses its value. A regexp that does not begin with its first
group is searched again one character on, which reads a long rejected match once for every match
inside it. The regexp of such a rule may not begin with `^`, `\b` or `\B`: what must stand in
front of a match is for `before` to say. And it may say what to `skip`:
a regexp for values to leave alone though the rule matches, such as `true`, a small number or
another option after a label. Rules that skip the same things share them: `skipSets` at the top of
the config names lists of regexps, each matched at the start of a value, and a signature lists the
sets it uses in its own `skipSets`. The bundled ones all end in `$`: an entry that says how a value
starts and not how it ends keeps whatever follows it.

Rules that take the same kind of value share it the same way: `values` at the top of the config
names regexp fragments, and `${value:name}` in a signature's `regex` stands for the fragment of
that name. It is put in, in a group of its own (`(?:…)`), before the regexp is compiled, so the
regexp works as if the fragment were written out in it; only `regex` is read for it. The bundled
config has four: `bounded` (a value after `:` or `=`, which ends at a space, `,`, `;` or `&`),
`shellWord` (a word after an option, which ends at a space), `argument` (a password given to a
command) and `toEndOfLine` (a password or a secret that takes the rest of the line), and one that is
no value: `envSuffix`, the suffix a label may have (`_PROD`). A name that is
not in `values`, a `${value:` that is not `${value:name}`, one that is escaped (`\${value:name}`)
or inside a character class, and a fragment that refers to another value, does not compile on its
own, can match the empty string or has a capturing group (which would renumber the `$1` and `$2` of
the rules that use it; write `(?:…)`) are errors.

Declared-secret redaction masks the **union of match ranges**: overlapping secrets (one a substring of
another, a partial overlap, or a secret that overlaps its own repetition) can't fragment each other and
leak a tail, and the result is independent of the order secrets were added. Secrets that touch are masked
by one placeholder. A secret on its own becomes `Placeholder(secret)`.

## API

Package functions:

- `New(config *Config) (*Redactor, error)`
- `DefaultConfig() (*Config, error)` / `LoadConfigYAML(path string) (*Config, error)`
- `ExtractSecretValues(envs map[string]string) []string`
- `RedactedMarker`, `LegacyRedactedMarker` constants

`(*Redactor).NewSession(options ...SessionOption) *Session`, with `WithKey(key string)` — everything else
is on the session. A `Session` has to come from `NewSession`, and a `Redactor` from `New`: the
methods of a zero `Session{}` and `NewSession` on a zero `Redactor{}` panic and say so, rather
than redact without signatures or a key.

- `AddSecrets(secrets ...string)` / `AddSecretsFromEnvs(envs map[string]string)`
- `RedactKeyValue(key, value string) string`
- `RedactBySecretValues(s string) string`
- `Redact(s string) string`
- `Placeholder(value string) string`

A config is checked when it is loaded, and one built in code is checked by `New`, which returns the
error. An unknown field or `part`, a signature
without a `regex` or with one that matches the empty string, and a config with no signatures are
errors, so a typo cannot quietly leave a rule out. So is a `replace` that would put the match back:
it must contain `[REDACTED]` and may refer only to groups of its regexp, never to the whole match.
`$$` in it is a dollar sign.
And so is a condition that would do nothing or too much: a `before`, `skip` or `skipSets` on a
`name` rule, which has no use for them, a `before` on a regexp that begins with `^`, `\b` or `\B`,
and a `skip` or skip set regexp that matches any value, as one that can match nothing and is not
anchored does (`x*`; `^\s*$`, for an empty value, is fine).
`New` with a nil config, or with one built in code that has no signatures, gives a `Redactor`
that masks declared secrets only, so check the error of the loader, as above, and never pass its
config on unchecked.

### Coming from a version before keyed placeholders

- `RedactedMarker` is now `<hmac@`; the old value, `<sha256@`, is `LegacyRedactedMarker`. Code that
  looks for redacted values in stored output has to look for both.
- `HashSecretValue` and `RedactorSeed` are gone: a placeholder depends on the session's key, so ask
  the session for it with `Placeholder(value)`.
- `New` takes no logger and returns an error: `New(config *Config) (*Redactor, error)` in place of
  `New(logger, config) *Redactor`. The library no longer depends on zap.
- Loading a config is strict: an unknown field or `part`, a regexp that matches the empty string and
  the other errors listed above fail `LoadConfigYAML`. `New` checks a config built in code the same
  way and returns the error for one that is not valid. `New(nil)` returns a `Redactor` with no
  signatures, which masks declared secrets only.
- A zero `Session{}` panics, where `AddSecrets` used to set it up on first use; so does
  `NewSession` on a zero `Redactor{}`. Make sessions with `NewSession` on a `Redactor` from `New`.
- A placeholder is a hash of the value it replaces alone, where it used to include the label or the
  env key it was found by, so the placeholders of values found by a signature change once more and
  no longer match the ones stored before. Code that compares new placeholders with stored ones has
  to expect them to differ.
- More is redacted:
  - `RedactKeyValue` replaces what looks random in a value, in one letter case too (40 lower-case
    letters and digits, upper-case base32); a key that names a certificate (`MACOS_CERTIFICATE`,
    `*_CERT`) no longer keeps its value from that check.
  - An exempt env goes through every `contents` signature: a value after a label, a command's
    password, an `Authorization` header and a provider token are taken from a commit message too.
  - A label may end in an environment, region or version suffix (`API_KEY_PROD=`, `token_test:`).
  - Env keys with `passcode` or `bearer` in them have their whole value replaced.
  - An unquoted value goes on through a quoted part glued to it (`token=abc"def"`).
  - In single quotes `'$name'` is a literal, which is redacted, and no reference to a variable.
  - A value is a reference to a secret kept elsewhere, which keeps it, only with the whole shape of
    an AWS ARN or of `sm://<project>/<secret>`; `arn:hunter2` is redacted.
- Less is redacted: a closing bracket after a quoted value (`{"token":"abc"}` keeps its `}`), the
  rest of a string after a value in escaped quotes (`\"abc\",\"user\":\"ci\"`), an empty quoted value
  (`token=""`), a slug in one letter case (`tfstate-prod-eu-west-1-a1b2-…`), and the words of a path
  or a URL around a random part of it.

`AddSecretsFromEnvs` is for the environment of a Bitrise build, where `BITRISE_SECRET_ENV_KEY_LIST`
lists, comma-separated, the keys whose values are secrets. Elsewhere it adds nothing; use `AddSecrets`.

## Performance

Most lines match no signature, so each signature carries a *prefilter* derived from its regexp: the literals
and runs of characters every match must contain (`prefilter.go`). A line that fails it skips the
regexp; a signature without a usable prefilter runs on every line. The prefilter only holds conditions every match meets, so it can cost time and never a match: a line
is skipped only if the regexp could not match it. Base64 candidates are found by a hand-written scanner
(`base64scan.go`) with the same matches as the regexp that describes them.

None of this may change the output, and the tests hold it to that. `equivalence_test.go` keeps a reference
implementation that runs every regexp on every string and compares the two on the examples of every
signature, on generated lines and on the log samples in `testdata/buildlogs`.
`prefilter_random_test.go` and `matchpath_random_test.go` do the same for 30,000 random regexps (seeded,
so every run checks the same ones), and `FuzzRedactMatchesTheReference` is a fuzz target for it.
`go test -bench Redact` measures each corpus against the reference.

A line that holds a declared secret runs the signatures and base64 twice, before and after the
secret is masked, and costs about 1.4× a line without one (an env value about 1.3×; measured by
`BenchmarkRedactDeclaredSecrets` and `BenchmarkRedactKeyValueDeclaredSecrets`).

A new signature needs an example in `signatureExamples` there, so that the test can check its prefilter
never rejects a line the regexp matches. One of its examples has to be redacted by no other rule, and
a new entry of a skip set needs lines in `skipSetExamples` that only it keeps: `rulecoverage_test.go`
takes the config apart one rule and one entry at a time and fails for a piece nothing needs.

## Known gaps in the bundled signatures

- A secret with no shape and no label in a log line: a hexadecimal API key (Datadog, Netbox, a Slack
  signing secret), a UUID used as a token (Nomad), a random encryption key. Declare it.
- A random token shorter than 40 characters that is not hexadecimal, in an env value under a key
  that says nothing (a 32-character Segment write key).
- A password in prose that is not after the word (`hunter2 is the password`), or that is a plain
  word after a bare space (`with password hunter`).
- An unquoted value after a label that is letters only and shaped like an identifier.
- A value after a token, key or credential label with only a space or a tab between them
  (`api_key ABC123`, `X-Api-Key abc123`); with `:` or `=` (`X-Api-Key: abc123`) it is taken.
- A webhook URL in a log line, or in an env whose key says nothing, unless a signature knows the
  provider's shape (Slack's and Microsoft Teams' do).
- After a token, a key or a credential the value is one word, so a secret that follows a word of
  code or a mask on the same line is kept (`token: [Admin] hunter2`). So is one inside a command
  substitution (`--password $(echo hunter2)`) or as the value of the option after an option that
  takes none (`--token --pin=hunter2`).
- A credential option in the middle of a curl command: the first and the last `-u`, `--user` or
  `--proxy-user` are redacted, so `curl -u a:pw1 --next -u c:pw2 --next -u e:pw3` keeps `c:pw2`.
- An env key no name rule matches although it usually holds a secret: `PRIVATE_P12`,
  `SIGNING_PEM`, `KEYSTORE` on its own. Its value is only redacted when it looks random or has a
  shape; declare it.
- An env value of upper-case words joined by underscores under a key such as `DestinationKeys` is
  taken for the names of other envs and kept, even if it is a password. So is the rest of an
  absolute path after a dot directory when it is plain words, with a short id in it
  (`/.cache/<16 hex>/…`), and the first two parts of the path after a URL's placeholder password
  when they are plain words (`…@github.com/acme/hunter2`).
- A random string under a key that has a word for a hash or an id among its words
  (`APP_VERSION_UNLOCK`, `USER_ID_SEED`).
- In an exempt env (`RELEASE_NOTES`, a `*_CACHE_KEY`) a secret with no shape and no label, such as
  a random string, is kept: nothing looks for random strings there. So is a secret its key names
  (a `*_CACHE_KEY` value is no key), and a password after a bare space, which only the `freeform`
  rules take.
- A value with `,`, `;` or `&` in it after a token, key or credential label loses only what stands
  before that character.
- A label with a suffix that names no environment, region or version (`API_KEY_LIVE=…`,
  `DB_PASSWORD_MAIN=…`) is no label in a log line. As the key of an env it is judged by the name rules.
- Most provider rules come from a general-purpose secret scanner
  ([deepfence/SecretScanner](https://github.com/deepfence/SecretScanner), MIT; see [NOTICE](NOTICE)) and match the token formats of
  when they were written; a provider's newer format may have no rule. Additions are welcome.
- `ssh://git@…` is redacted as URL credentials although a bare SSH user name is no secret; a
  single-token `https://<token>@host` is one, and the rule can't tell them apart.

## Security

A way to get a secret past the library is a vulnerability; see [SECURITY.md](SECURITY.md) for how
to report one.

## Development

```
make test   # go test -race ./..., then go test ./... for the timing checks and the full comparison
make lint   # golangci-lint v2.6.2
make check  # fmt + test + lint
```

`go test -short ./...` skips the slow comparisons with the reference and takes a few seconds.

Two kinds of test hold the rules from both sides. A new rule needs an example of what only it
redacts in `signatureExamples`, and the regression tests list secrets that must not survive. Against that,
`testdata/ordinary` holds 5,246 log lines and 1,255 env values with nothing secret in them, and the
tests fail when redaction changes more of them than a ceiling allows.
