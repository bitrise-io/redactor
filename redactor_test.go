package redactor_test

import (
	"bufio"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	redactor "github.com/bitrise-io/redactor"
)

const placeholderShape = `<hmac@[0-9a-f]{8}>`

var redactedMarker = regexp.MustCompile(`^` + placeholderShape + `$`)

const exampleJWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
	"eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ." +
	"SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

// mustNew is redactor.New for a config the test expects to be valid.
func mustNew(t *testing.T, cfg *redactor.Config) *redactor.Redactor {
	t.Helper()

	r, err := redactor.New(cfg)
	require.NoError(t, err)

	return r
}

func newRedactor(t *testing.T) *redactor.Redactor {
	t.Helper()

	cfg, err := redactor.DefaultConfig()
	require.NoError(t, err)

	return mustNew(t, cfg)
}

// newSession returns a fresh empty session (no declared secrets). Its sessions share a key, so that
// tests can compare the output of two of them.
func newSession(t *testing.T) *redactor.Session {
	t.Helper()

	return newRedactor(t).NewSession(redactor.WithKey("test"))
}

func Test_Session_TheZeroSessionPanicsWithAClearMessage(t *testing.T) {
	t.Parallel()

	const message = "redactor: a Session must come from Redactor.NewSession; the zero Session is not usable"

	for name, use := range map[string]func(s *redactor.Session){
		"Redact":               func(s *redactor.Session) { s.Redact("token=abc123") },
		"RedactKeyValue":       func(s *redactor.Session) { s.RedactKeyValue("API_TOKEN", "abc123") },
		"RedactBySecretValues": func(s *redactor.Session) { s.RedactBySecretValues("abc123") },
		"AddSecrets":           func(s *redactor.Session) { s.AddSecrets("abc123") },
		"AddSecretsFromEnvs": func(s *redactor.Session) {
			s.AddSecretsFromEnvs(map[string]string{"BITRISE_SECRET_ENV_KEY_LIST": "A", "A": "x"})
		},
		"Placeholder": func(s *redactor.Session) { s.Placeholder("abc123") },
	} {
		assert.PanicsWithValue(t, message, func() { use(&redactor.Session{}) }, name)
		assert.PanicsWithValue(t, message, func() { use(nil) }, name)
		assert.NotPanics(t, func() { use(newSession(t)) }, name)
	}

	assert.Equal(t, "redactor.Session(0 secrets)", fmt.Sprintf("%v", &redactor.Session{}))
}

func Test_Placeholder(t *testing.T) {
	t.Parallel()

	r := newRedactor(t)
	s := r.NewSession(redactor.WithKey("workspace-1"))

	h := s.Placeholder("hello")
	assert.Regexp(t, redactedMarker, h)
	assert.NotEqual(t, s.Placeholder("a"), s.Placeholder("b"))
	assert.True(t, strings.HasPrefix(h, redactor.RedactedMarker))
	assert.Regexp(t, redactedMarker, s.Placeholder(""), "empty input still yields a valid placeholder")

	// The key alone decides the placeholder of a value, so that it is the same in every process that
	// uses the key; this one must not change, or placeholders stop matching the ones already stored.
	assert.Equal(t, "<hmac@01b7a773>", h)
	assert.Equal(t, h, newRedactor(t).NewSession(redactor.WithKey("workspace-1")).Placeholder("hello"))
	assert.NotEqual(t, h, r.NewSession(redactor.WithKey("workspace-2")).Placeholder("hello"))

	// An empty key is no key: it must not be one key shared by every caller that left it out.
	assert.NotEqual(t, r.NewSession(redactor.WithKey("")).Placeholder("hello"), newRedactor(t).NewSession(redactor.WithKey("")).Placeholder("hello"))
	assert.NotContains(t, fmt.Sprintf("%v %+v", r, r), "[", "the Redactor's key is not printed")

	// Without a key, the sessions of one Redactor agree with each other and with no other Redactor.
	unkeyed, sameRedactor, otherRedactor := r.NewSession(), r.NewSession(), newRedactor(t).NewSession()
	assert.Equal(t, unkeyed.Placeholder("hello"), sameRedactor.Placeholder("hello"))
	assert.NotEqual(t, unkeyed.Placeholder("hello"), otherRedactor.Placeholder("hello"))
}

func Test_ExtractSecretValues(t *testing.T) {
	t.Parallel()

	t.Run("no list", func(t *testing.T) {
		t.Parallel()
		assert.Nil(t, redactor.ExtractSecretValues(map[string]string{"FOO": "bar"}))
	})

	t.Run("nil map", func(t *testing.T) {
		t.Parallel()
		assert.Nil(t, redactor.ExtractSecretValues(nil))
	})

	t.Run("resolves values, skips missing and empty", func(t *testing.T) {
		t.Parallel()

		envs := map[string]string{
			"BITRISE_SECRET_ENV_KEY_LIST": "FOO,BAR,MISSING,EMPTY",
			"FOO":                         "foo-secret",
			"BAR":                         "bar-secret",
			"EMPTY":                       "",
		}
		assert.ElementsMatch(t, []string{"foo-secret", "bar-secret"}, redactor.ExtractSecretValues(envs))
	})
}

// Test_Session_AddSecretsFromEnvs covers the end-to-end secret-list flow: a value named via
// BITRISE_SECRET_ENV_KEY_LIST is masked wherever it appears — including inline in an unrelated env
// value — while non-secret text around it survives.
func Test_Session_AddSecretsFromEnvs(t *testing.T) {
	t.Parallel()

	const secret = "super-s3cr3t-value"

	envs := map[string]string{
		"BITRISE_SECRET_ENV_KEY_LIST": "API_PASSWORD",
		"API_PASSWORD":                secret,
		"GRADLE_OPTS":                 "-Dauth.token=" + secret + " -Dfoo=bar",
	}

	s := newSession(t)
	s.AddSecretsFromEnvs(envs)

	assert.NotContains(t, s.RedactKeyValue("API_PASSWORD", secret), secret, "declared secret masked in its own env")

	opts := s.RedactKeyValue("GRADLE_OPTS", envs["GRADLE_OPTS"])
	assert.NotContains(t, opts, secret, "declared secret masked inline in another value")
	assert.Contains(t, opts, "-Dfoo=bar", "non-secret flag preserved")
}

func Test_RedactKeyValue_NameRules(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	const value = "qZ7vK2mR9wX4nB8tLc6Yhe1Df3Gj5Hk0As2Wd4F"

	redacted := []struct{ name, key string }{
		{"token substring", "GITHUB_TOKEN"},
		{"token lowercase", "gitHubToken"},
		{"key suffix", "SECRET_ACCESS_KEY"},
		{"key suffix lowercase", "secret_access_key"},
		{"api key suffix", "GITHUB_API_KEY"},
		{"key suffix generic", "SUPPORT_CHAT_KEY"},
		{"secret and key", "S3_SECRET_KEY"},
		{"secret substring", "CLIENT_SECRET"},
		{"secret prefix", "GATEWAY_API_SECRET"},
		{"secret id", "SECRET_ID"},
		{"password", "DB_PASSWORD"},
		{"passwd", "MYSQL_PASSWD"},
		{"passwd prefixed", "MY_PASSWD"},
		{"passphrase", "SSH_PASSPHRASE"},
		{"password camelcase", "artifactoryPassword"},
		{"credential singular", "AWS_CREDENTIAL"},
		{"credential singular alt", "GCP_CREDENTIAL"},
		{"credentials plural", "GOOGLE_APPLICATION_CREDENTIALS"},
		{"credentials plural alt", "DB_CREDENTIALS"},
		{"pat suffix", "SERVICE_API_PAT"},
		{"pat suffix alt", "GITHUB_PAT"},
		{"pat exact", "PAT"},
		{"bitrise pat", "BITRISE_PAT"},
	}
	for _, tc := range redacted {
		t.Run("redacted/"+tc.name, func(t *testing.T) {
			t.Parallel()

			got := s.RedactKeyValue(tc.key, value)
			assert.Regexp(t, redactedMarker, got, "key %q should be fully redacted", tc.key)
			assert.NotContains(t, got, value)
		})
	}

	intact := []struct{ name, key, value string }{
		{"compiler flags", "OTHER_SWIFT_FLAGS", "-Onone -DDEBUG"},
		{"build dir", "DERIVED_DATA_DIR", "/tmp/dd"},
		{"scheme", "XCODE_SCHEME", "MyApp"},
		{"path not pat", "PATH", "/usr/bin:/bin"},
		{"compat not pat", "COMPAT_LEVEL", "9"},
		{"empty key non-secret value", "", "grpcs://cache.example.com"},
	}
	for _, tc := range intact {
		t.Run("intact/"+tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.value, s.RedactKeyValue(tc.key, tc.value))
		})
	}
}

func Test_RedactKeyValue_ContentRules(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	t.Run("bare JWT", func(t *testing.T) {
		t.Parallel()

		got := s.RedactKeyValue("", exampleJWT)
		assert.Regexp(t, redactedMarker, got)
		assert.NotContains(t, got, exampleJWT)
	})

	t.Run("authorization bearer keeps prefix", func(t *testing.T) {
		t.Parallel()

		got := s.RedactKeyValue("", "Authorization=Bearer "+exampleJWT)
		assert.Contains(t, got, "Authorization=")
		assert.NotContains(t, got, exampleJWT)
	})

	t.Run("url credentials keep host", func(t *testing.T) {
		t.Parallel()

		got := s.RedactKeyValue("", "mongodb://user:password@db.internal:27017")
		assert.NotContains(t, got, "user:password")
		assert.Contains(t, got, "@db.internal:27017")
		assert.Contains(t, got, "mongodb://")
	})

	t.Run("aws access key id", func(t *testing.T) {
		t.Parallel()
		assert.NotContains(t, s.RedactKeyValue("", "AKIAIOSFODNN7EXAMPLE"), "AKIAIOSFODNN7EXAMPLE")
	})
}

// Test_RedactKeyValue_SignedURLTokens: these tokens live in ordinary, non-secret-named env values, so
// they must be caught by a `contents` rule in the env-keyed path (the freeform rules are skipped there).
func Test_RedactKeyValue_SignedURLTokens(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	cases := []struct{ name, key, value, keep, gone string }{
		{
			"firebase download token",
			"FIREBASE_SERVICE_ACCOUNT_SOURCE",
			"https://firebasestorage.googleapis.com/v0/b/app/o/sa.json?alt=media&token=abcd1234-5678-90ab-cdef-1234567890ab",
			"token=", "abcd1234-5678-90ab-cdef-1234567890ab",
		},
		{
			"aws sigv4 presigned signature",
			"ARTIFACT_URL",
			"https://bucket.s3.amazonaws.com/key?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Expires=900&X-Amz-Signature=4d2c1f9a8b7e6d5c4b3a29180706f5e4d3c2b1a09f8e7d6c5b4a3928170605f4e",
			"X-Amz-Signature=", "4d2c1f9a8b7e6d5c4b3a29180706f5e4d3c2b1a09f8e7d6c5b4a3928170605f4e",
		},
		{
			"gcs x-goog-signature",
			"GCS_URL",
			"https://storage.googleapis.com/bucket/obj?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Signature=7f6e5d4c3b2a1908f7e6d5c4b3a2910887",
			"X-Goog-Signature=", "7f6e5d4c3b2a1908f7e6d5c4b3a2910887",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := s.RedactKeyValue(tc.key, tc.value)
			assert.NotContains(t, got, tc.gone, "capability token must be redacted")
			assert.Contains(t, got, tc.keep, "the param name and URL structure are kept")
			assert.Regexp(t, `<hmac@[0-9a-f]{8}>`, got)
		})
	}

	t.Run("free-form Redact catches it too", func(t *testing.T) {
		t.Parallel()

		url := "downloading https://firebasestorage.googleapis.com/v0/b/app/o/x?alt=media&token=zzzz1234-5678-90ab-cdef-000011112222"
		got := newSession(t).Redact(url)
		assert.NotContains(t, got, "zzzz1234-5678-90ab-cdef-000011112222")
		assert.Contains(t, got, "downloading")
	})

	t.Run("inline build flag is untouched (no query anchor)", func(t *testing.T) {
		t.Parallel()

		// `token=` here follows a `.`, not a `?`/`&`, so it is the label rule that takes the value, and
		// only the value.
		got := s.RedactKeyValue("GRADLE_OPTS", "-Dauth.token=plainbuildflagvalue1234 -Dfoo=bar")
		assert.Regexp(t, `^-Dauth\.token=<hmac@[0-9a-f]{8}> -Dfoo=bar$`, got)
	})

	t.Run("plain URL without signature params is kept", func(t *testing.T) {
		t.Parallel()

		v := "https://storage.googleapis.com/bucket/object.json?alt=media"
		assert.Equal(t, v, s.RedactKeyValue("SOME_URL", v))
	})
}

func Test_RedactKeyValue_MultiLinePrivateKeys(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	const canary = "fQXhLEfvY+I+8DAh"

	body := "MIGTAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBHkwdwIBAQQg" + canary + "\n" +
		"dlwi83XnGhDkilGbCvrRZAs5mP2gCgYIKoZIzj0DAQehRANCAAQszyhVY1Z7yF+W"
	escaped := strings.ReplaceAll(body, "\n", `\n`)

	cases := []struct{ name, value string }{
		{"plain PEM", "-----BEGIN PRIVATE KEY-----\n" + body + "\n-----END PRIVATE KEY-----"},
		{"RSA", "-----BEGIN RSA PRIVATE KEY-----\n" + body + "\n-----END RSA PRIVATE KEY-----"},
		{"encrypted", "-----BEGIN ENCRYPTED PRIVATE KEY-----\n" + body + "\n-----END ENCRYPTED PRIVATE KEY-----"},
		{"PGP private key block", "-----BEGIN PGP PRIVATE KEY BLOCK-----\n" + body + "\n-----END PGP PRIVATE KEY BLOCK-----"},
		{"PGP message", "-----BEGIN PGP MESSAGE-----\n" + body + "\n-----END PGP MESSAGE-----"},
		{
			"GCP service account JSON escaped newlines",
			`{"type":"service_account","private_key":"-----BEGIN PRIVATE KEY-----\n` +
				escaped + `\n-----END PRIVATE KEY-----\n","client_email":"sa@p.iam.gserviceaccount.com"}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := s.RedactKeyValue("data", tc.value)
			assert.NotContains(t, got, canary, "key body leaked")
			assert.NotContains(t, got, "BEGIN", "BEGIN marker leaked")
			assert.NotContains(t, got, "END PRIVATE KEY", "END PRIVATE KEY marker leaked")
		})
	}
}

func Test_RedactKeyValue_OrphanedPrivateKeyBody(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	const canary = "fQXhLEfvY+I+8DAh"

	body := "MIGTAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBHkwdwIBAQQg" + canary + "\n" +
		"dlwi83XnGhDkilGbCvrRZAs5mP2gCgYIKoZIzj0DAQehRANCAAQszyhVY1Z7yF+W"

	cases := []struct{ name, value string }{
		{"begin already redacted", "<sha256@deadbeef>\n" + body + "\n-----END PRIVATE KEY-----"},
		{"begin stripped", body + "\n-----END RSA PRIVATE KEY-----"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := s.RedactKeyValue("data", tc.value)
			assert.NotContains(t, got, canary)
			assert.NotContains(t, got, "END PRIVATE KEY")
		})
	}
}

func Test_RedactKeyValue_Base64(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	const key = "CUSTOM_HEADERS_B64" // neutral key so only the base64 path fires

	t.Run("single line secret payload", func(t *testing.T) {
		t.Parallel()

		secret := base64.StdEncoding.EncodeToString([]byte(`{"x-gateway-secret":"gw-aaaaaaaaaaaaaaaaaaaaaaaa"}`))
		got := s.RedactKeyValue(key, secret)
		assert.Regexp(t, redactedMarker, got)
		assert.NotContains(t, got, secret)
	})

	t.Run("MIME line-wrapped payload", func(t *testing.T) {
		t.Parallel()

		raw := base64.StdEncoding.EncodeToString([]byte(`{"authorization-token":"Bearer aaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`))
		wrapped := raw[:24] + "\n" + raw[24:]
		got := s.RedactKeyValue(key, wrapped)
		assert.NotContains(t, got, raw[:24])
		assert.NotContains(t, got, raw[24:])
	})

	t.Run("non-secret base64 kept", func(t *testing.T) {
		t.Parallel()

		// Base64 of harmless text matches no signature. It still looks random, and as an env value
		// that is enough.
		benign := base64.StdEncoding.EncodeToString([]byte("the quick brown fox jumps over the lazy dog repeatedly"))
		assert.Regexp(t, redactedMarker, s.RedactKeyValue(key, benign))
		assert.Equal(t, "echo "+benign, s.Redact("echo "+benign))
	})

	t.Run("a hash under a key that names one is kept", func(t *testing.T) {
		t.Parallel()

		hexDigest := "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
		assert.Equal(t, hexDigest, s.RedactKeyValue("buildHash", hexDigest))
	})
}

func Test_RedactKeyValue_SecretValues(t *testing.T) {
	t.Parallel()

	const secret = "s3cr3t-value-not-matching-any-signature"

	s := newSession(t)
	s.AddSecrets(secret)

	// A value that is exactly a declared secret, and one that embeds it, are both masked.
	assert.Equal(t, s.Placeholder(secret), s.RedactKeyValue("APP_DEPLOY_TARGET", secret))

	embedded := s.RedactKeyValue("OTHER_SWIFT_FLAGS", "-DBACKEND="+secret+" -Onone")
	assert.NotContains(t, embedded, secret)
	assert.Contains(t, embedded, s.Placeholder(secret))
	assert.Contains(t, embedded, "-Onone")

	assert.Equal(t, "MyApp", s.RedactKeyValue("XCODE_SCHEME", "MyApp"), "non-secret value untouched")
}

func Test_RedactKeyValue_SecretValueFirstNoFragment(t *testing.T) {
	t.Parallel()

	// A declared secret with a non-base64 tail must be redacted whole, not fragmented by the broad pass.
	const secret = "AKIAIOSFODNN7EXAMPLE.local" //nolint:gosec // test fixture, not a real credential

	s := newSession(t)
	s.AddSecrets(secret)

	got := s.RedactKeyValue("CUSTOM", secret)
	assert.Equal(t, s.Placeholder(secret), got)
	assert.NotContains(t, got, ".local")
}

func Test_RedactKeyValue_Exemptions(t *testing.T) {
	t.Parallel()

	const highEntropy = "qZ7vK2mR9wX4nB8tLc6Yhe1Df3Gj5Hk0As2Wd4F"

	exempt := map[string]string{
		"APPETIZE_IOS_PUBLIC_KEY":          highEntropy,
		"ESLINT_CACHE_KEY":                 highEntropy,
		"BINARY_CACHE_KEY":                 "bc-9912",
		"BUNDLE_VERSION_KEY":               highEntropy,
		"APP_VERSION_KEY":                  "CFBundleShortVersionString",
		"ARN_SM_PASSPHRASE":                "arn:aws:secretsmanager:eu-west-1:123456789012:secret:x",
		"DATABASE_PASSWORD":                "sm://example-project/db-dsn",
		"EMPTY_SECRET":                     "",
		"BITRISE_GIT_MESSAGE":              "fix: rotate the api_token in config",
		"GIT_CLONE_COMMIT_MESSAGE_SUBJECT": "add secret handling",
		"RELEASE_NOTES":                    "new password reset flow",
		"BITRISE_JIRA_ACCOUNT_ID":          "0123456789abcdef01234567",
		"BITRISE_SECRET_FILTERING":         "true",
		"BITRISE_SECRET_ENVS_FILTERING":    "true",
		"BITRISE_SECRET_ENV_KEY_LIST":      "GITHUB_TOKEN,SSH_RSA_PRIVATE_KEY,DOCKER_PASSWORD",
	}

	s := newSession(t)
	for name, value := range exempt {
		assert.Equal(t, value, s.RedactKeyValue(name, value), "exempt key %q must be preserved", name)
	}
}

// An exempt env is not judged by its key or by how random its value looks, and is otherwise redacted
// as the value of an env under a key no name rule matches: by every contents rule, labels included,
// and in base64. An env of free text is redacted less (Test_RedactKeyValue_FreeTextEnvs).
func Test_RedactKeyValue_ExemptEnvsLoseAllButWhatOnlyLooksRandom(t *testing.T) {
	t.Parallel()

	const (
		commit = "0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d"
		random = "kJ8sQ2mZ7xT4vB9nR1cW6yH3fD5gL0pAoEiUuY+/M4a="
	)

	s := newSession(t)
	githubToken := "ghp_" + strings.Repeat("a1B2", 9)
	chargebee := "live_" + strings.Repeat("aB3dE6gH", 4)
	encoded := base64.StdEncoding.EncodeToString([]byte("remote https://ci:pw123@example.com/repo.git"))

	for _, key := range []string{"PWD", "APPETIZE_IOS_PUBLIC_KEY", "BITRISE_CACHE_HIT__gradle"} {
		for value, want := range map[string]string{
			"fix: drop " + githubToken + " from the config":         "fix: drop " + s.Placeholder(githubToken) + " from the config",
			"revert the test token " + exampleJWT:                   "revert the test token " + s.Placeholder(exampleJWT),
			"clone https://ci:pw123@example.com/repo.git":           "clone https://" + s.Placeholder("ci:pw123") + "@example.com/repo.git",
			"notes " + encoded + " end":                             "notes " + s.Placeholder(encoded) + " end",
			"run curl -u ci:hunter2 https://example.com":            "run curl -u " + s.Placeholder("ci:hunter2") + " https://example.com",
			"Authorization: Bearer abcdef1234567890abcdef":          "Authorization: " + s.Placeholder("Bearer abcdef1234567890abcdef"),
			"docker login -u ci -p hunter2 registry.example.com":    "docker login -u ci -p " + s.Placeholder("hunter2") + " registry.example.com",
			"token: abc123def456":                                   "token: " + s.Placeholder("abc123def456"),
			"fix: token: handle expiry":                             "fix: token: " + s.Placeholder("handle") + " expiry",
			"docs: run with --api-key abc123def456 or api_key=abc1": "docs: run with --api-key " + s.Placeholder("abc123def456") + " or api_key=" + s.Placeholder("abc1"),
			"bump " + chargebee:                                     "bump " + s.Placeholder(chargebee),
		} {
			assert.Equal(t, want, s.RedactKeyValue(key, value), key)
		}

		for _, value := range []string{
			"password is required",
			"revert " + commit,
			"seed " + random,
			"bump test_abcdefghijklmnopqrstuvwxyzabcd",
			"true",
			"4521",
		} {
			assert.Equal(t, value, s.RedactKeyValue(key, value), key)
		}
	}

	// Under a key that is not exempt the same values are judged in full.
	assert.NotContains(t, s.RedactKeyValue("BUILD_NOTES", "token: abc123def456"), "abc123def456")
	assert.NotContains(t, s.RedactKeyValue("BUILD_NOTES", "seed "+random), random)

	// A reference to a secret kept elsewhere is no secret, however long its path.
	for _, reference := range []string{
		"arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/db-password",
		"arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/payments/service/database/credentials/main-AbCdEf",
		"sm://projects/example/secrets/signing-key/versions/latest",
	} {
		assert.Equal(t, reference, s.RedactKeyValue("DB_PASSWORD", reference))
	}
}

func Test_RedactKeyValue_DeclaredSecretInExemptKey(t *testing.T) {
	t.Parallel()

	// Exemption skips only the signature pass; a declared-secret value is still masked.
	s := newSession(t)
	s.AddSecrets("topsecretvalue")
	assert.NotContains(t, s.RedactKeyValue("BITRISE_SECRET_ENV_KEY_LIST", "topsecretvalue,OTHER"), "topsecretvalue")
}

func Test_RedactBySecretValues(t *testing.T) {
	t.Parallel()

	const secret = "declared-secret-value"

	s := newSession(t)
	s.AddSecrets(secret)

	cmd := "fastlane deploy --token=" + secret + " --lane beta"
	got := s.RedactBySecretValues(cmd)
	assert.NotContains(t, got, secret)
	assert.Contains(t, got, "--lane beta")
	assert.Contains(t, got, s.Placeholder(secret))

	// No declared secrets: a token-shaped value survives (no signatures in this method).
	const undeclared = "ghp_" + "undeclaredtokenshapedvalue0123456789" //nolint:gosec // test fixture, not a real credential
	assert.Equal(t, undeclared, newSession(t).RedactBySecretValues(undeclared))
	assert.Empty(t, s.RedactBySecretValues(""))

	// Gradle task paths: signature-like names (":…token-api…") must NOT be redacted here — this method
	// masks declared values only, so undeclared task paths pass through untouched.
	const task = ":feature-authentication:token-api:testStagingUnitTest"
	assert.Equal(t, task, newSession(t).RedactBySecretValues(task), "task path kept without declared secrets")

	// A declared substring is masked wherever it appears, leaving the rest of the path intact.
	withSecret := newSession(t)
	withSecret.AddSecrets("token-api")
	got = withSecret.RedactBySecretValues(task)
	assert.NotContains(t, got, "token-api")
	assert.Contains(t, got, ":feature-authentication:")
	assert.Contains(t, got, ":testStagingUnitTest")
}

// Test_RedactKeyValue_CommandEnvs: command/script-bearing envs get the free-form inline rules; ordinary
// envs keep the conservative value scan.
func Test_RedactKeyValue_CommandEnvs(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	t.Run("SUDO_COMMAND redacts an inline CLI secret flag", func(t *testing.T) {
		t.Parallel()

		const val = "05d048e7a8b1c2d3e4f5a6b7c8d9e0f1"

		got := s.RedactKeyValue("SUDO_COMMAND", "/opt/tool --intro-secret="+val)
		assert.NotContains(t, got, val, "inline --intro-secret= value must be redacted in a command env")
		assert.Contains(t, got, "--intro-secret=", "the keyword prefix is preserved")
	})

	t.Run("content script redacts an inline secret, keeps other lines", func(t *testing.T) {
		t.Parallel()

		got := s.RedactKeyValue("content", "#!/bin/bash\nexport API_KEY=live-key-do-not-leak\necho done")
		assert.NotContains(t, got, "live-key-do-not-leak", "inline secret in a script body must be redacted")
		assert.Contains(t, got, "echo done", "non-secret lines of the script are preserved")
	})

	t.Run("command-env match is case-insensitive", func(t *testing.T) {
		t.Parallel()

		got := s.RedactKeyValue("Sudo_Command", "/opt/tool --token=aq2w3e4r5t6y")
		assert.NotContains(t, got, "aq2w3e4r5t6y", "a mis-cased command env must still be free-form scanned")
	})

	t.Run("_COMMAND-suffixed env is treated as free-form", func(t *testing.T) {
		t.Parallel()

		got := s.RedactKeyValue("BUILD_COMMAND", "deploy --token=aq2w3e4r5t6y")
		assert.NotContains(t, got, "aq2w3e4r5t6y", "inline token in a *_COMMAND env must be redacted")
	})

	t.Run("contents rules still apply to a command env", func(t *testing.T) {
		t.Parallel()

		got := s.RedactKeyValue("SSH_ORIGINAL_COMMAND", "run --bes_header=Authorization=Bearer "+exampleJWT)
		assert.NotContains(t, got, exampleJWT, "a JWT in a command env is caught by the contents rule")
	})

	t.Run("ordinary env is NOT treated as free-form", func(t *testing.T) {
		t.Parallel()

		// The label rules that stop at the end of the value apply; the ones that take the rest of a
		// line do not.
		got := s.RedactKeyValue("GRADLE_OPTS", "-Dsigning.password=my pass phrase -Dfoo=bar")
		assert.Regexp(t, `^-Dsigning\.password=<hmac@[0-9a-f]{8}> pass phrase -Dfoo=bar$`, got)
	})

	t.Run("value that is a bare shell variable reference is left intact", func(t *testing.T) {
		t.Parallel()

		// `DD-API-KEY:$DD_API_KEY` holds no literal secret (the value lives in the referenced var), so
		// the greedy keyword rule must not eat the line.
		got := s.RedactKeyValue("content", "-H \"DD-API-KEY:$DD_API_KEY\" \\")
		assert.Contains(t, got, "$DD_API_KEY", "a bare $VAR reference value is preserved, not over-redacted")
		assert.NotContains(t, got, "<hmac@", "nothing is hashed when the value is only a variable reference")
	})

	t.Run("a literal value after the same keyword is still redacted", func(t *testing.T) {
		t.Parallel()

		got := s.RedactKeyValue("content", "-H \"DD-API-KEY:abcd1234deadbeef\"")
		assert.NotContains(t, got, "abcd1234deadbeef", "a literal (non-$VAR) value must still be redacted")
	})
}

// Test_RedactKeyValue_RepositoryURL covers a repository URL field: the URL-credentials
// `contents` rule strips embedded git credentials while the host/path survive, and (unlike Redact) the
// greedy freeform rules don't run, so a query-string URL isn't over-redacted.
func Test_RedactKeyValue_RepositoryURL(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	t.Run("embedded git credentials are stripped, host and path kept", func(t *testing.T) {
		t.Parallel()

		got := s.RedactKeyValue("repositoryUrl", "https://x-access-token:ghp_supersecrettoken@github.com/acme/app.git")
		assert.NotContains(t, got, "ghp_supersecrettoken", "the embedded token must be redacted")
		assert.NotContains(t, got, "x-access-token", "the userinfo must be redacted")
		assert.Regexp(t, `^https://<hmac@[0-9a-f]{8}>@github\.com/acme/app\.git$`, got,
			"only the userinfo is replaced; host and path are preserved")
	})

	t.Run("credential-free URL is untouched", func(t *testing.T) {
		t.Parallel()

		const url = "https://github.com/acme/app.git"
		assert.Equal(t, url, s.RedactKeyValue("repositoryUrl", url), "a URL with no embedded creds is left as-is")
	})
}

// Test_Redact_FreeformScope locks in the split between the two models: the greedy inline keyword rules
// apply to free-form strings (Redact) but NOT to the env-keyed value scan (RedactKeyValue), where a
// declared secret is still masked but trailing non-secret flags are preserved.
func Test_Redact_FreeformScope(t *testing.T) {
	t.Parallel()

	const secret = "super-s3cr3t-value"

	t.Run("env value keeps trailing flags", func(t *testing.T) {
		t.Parallel()

		s := newSession(t)
		s.AddSecrets(secret)
		got := s.RedactKeyValue("GRADLE_OPTS", "-Dauth.token="+secret+" -Dfoo=bar")
		assert.NotContains(t, got, secret, "declared secret masked")
		assert.Contains(t, got, "-Dfoo=bar", "inline rule must not eat trailing non-secret flags in an env value")
	})

	t.Run("free-form string applies the inline rule", func(t *testing.T) {
		t.Parallel()

		got := newSession(t).Redact("-Dauth.token=undeclared-inline-secret -Dfoo=bar")
		assert.NotContains(t, got, "undeclared-inline-secret", "inline token rule fires on free-form content")
		assert.Contains(t, got, "-Dauth.token=")
	})
}

func Test_Redact_ContentString(t *testing.T) {
	t.Parallel()

	t.Run("multiple distinct secrets in one string", func(t *testing.T) {
		t.Parallel()

		pem := "-----BEGIN PRIVATE KEY-----\nMIGTAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBHkwdwIBAQQgfQXhLEfvY\n-----END PRIVATE KEY-----"
		line := "auth=Bearer " + exampleJWT + " ; pem " + pem + " ; echo done"

		got := newSession(t).Redact(line)
		assert.NotContains(t, got, exampleJWT, "JWT redacted")
		assert.NotContains(t, got, "fQXhLEfvY", "private key body redacted")
		assert.NotContains(t, got, "BEGIN PRIVATE KEY")
		assert.Contains(t, got, "echo done", "non-secret text preserved")
	})

	t.Run("declared secret values", func(t *testing.T) {
		t.Parallel()

		const secret = "declared-value-in-log"

		s := newSession(t)
		s.AddSecrets(secret)
		got := s.Redact("deploying with " + secret + " now")
		assert.NotContains(t, got, secret)
		assert.Contains(t, got, "deploying with")
		assert.Contains(t, got, "now")
	})

	t.Run("empty string", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, newSession(t).Redact(""))
	})

	t.Run("plain content untouched", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "just a normal log line", newSession(t).Redact("just a normal log line"))
	})
}

// Test_Redact_InlineKeywords covers the inline keyword=value rules (the free-form counterpart of the
// env name rules) used to scrub command lines: a value is redacted when its keyword is immediately
// followed by a separator, and prose/paths that merely contain the substring are left intact.
func Test_Redact_InlineKeywords(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	const value = "s3cr3t-v4lue-do-not-leak"

	redacted := []string{
		"GATEWAY_API_SECRET", "CLIENT_SECRET", "SECRET_ID",
		"ARTIFACTORY_PASSWORD", "artifactoryPassword", "MY_PASSWD",
		"SSH_PASSPHRASE", "DB_CREDENTIALS", "GCP_CREDENTIAL",
		"BITRISE_PAT", "SERVICE_API_PAT",
		"GITHUB_TOKEN", "API_KEY", "AWS_ACCOUNT_ID",
	}
	for _, name := range redacted {
		t.Run("redacted/"+name, func(t *testing.T) {
			t.Parallel()

			got := s.Redact(name + "=" + value)
			assert.NotContains(t, got, value, "secret value leaked for %s", name)
			assert.Regexp(t, `<hmac@[0-9a-f]{8}>`, got)
		})
	}

	// Merely containing the substring, with no separator right after the keyword, must not redact.
	kept := []string{
		"SECRETS_DIR=/var/run/secrets",
		"PASSWORD_POLICY_DOC=https://example.com/policy",
		"PATH=/usr/bin",
	}
	for _, notSecret := range kept {
		t.Run("kept/"+notSecret, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, notSecret, s.Redact(notSecret))
		})
	}
}

// Test_Redact_CommandLine covers Bazel-style command-line scrubbing: secret
// values behind a signalling flag are redacted while the surrounding flags are preserved.
func Test_Redact_CommandLine(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	t.Run("authorization header, case-insensitive", func(t *testing.T) {
		t.Parallel()

		got := s.Redact("--bes_header='authorization=Bearer " + exampleJWT + "'")
		assert.NotContains(t, got, exampleJWT)
		// The JWT rule has redacted the token by the time the header rule sees it, which then leaves
		// the header as it is.
		assert.Equal(t, "--bes_header='authorization=Bearer "+s.Placeholder(exampleJWT)+"'", got)
	})

	flags := []string{"--aws_access_token", "--aws_access_key", "--aws_account_id"}
	for _, flag := range flags {
		t.Run("flag"+flag, func(t *testing.T) {
			t.Parallel()

			got := s.Redact(flag + "=aq2w3e4r4t5t5")
			assert.NotContains(t, got, "aq2w3e4r4t5t5", "secret value leaked")
			assert.Contains(t, got, flag+"=", "flag name kept")
		})
	}

	t.Run("surrounding flags preserved", func(t *testing.T) {
		t.Parallel()

		line := "--enable_platform_specific_config --bes_header='Authorization=Bearer " + exampleJWT +
			"' --bes_backend=grpc://localhost:9000"
		got := s.Redact(line)
		assert.NotContains(t, got, exampleJWT)
		assert.Contains(t, got, "--enable_platform_specific_config")
		assert.Contains(t, got, "--bes_backend=grpc://localhost:9000")
	})

	t.Run("url credentials in a flag", func(t *testing.T) {
		t.Parallel()

		got := s.Redact("--mongo-uri=mongodb://user:s3cr3tpw@db.internal:27017")
		assert.NotContains(t, got, "user:s3cr3tpw")
		assert.Contains(t, got, "@db.internal:27017")
	})
}

// Test_Redact_BazelCommandLineArgs covers a Bazel command line redacted one argument at a time. It
// exercises the label rules on shapeless secrets: values no shape gives away, only the label in
// front of them.
func Test_Redact_BazelCommandLineArgs(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	// Only the label (token=/password=/key=/secret=/credential=/_pat=) marks these values as secrets.
	secretArgs := []struct{ name, arg, secret string }{
		{"token", "--remote_header=x-cache-token=tok_abc123shapeless", "tok_abc123shapeless"},
		{"password", "--define=db_password=hunter2plaintext", "hunter2plaintext"},
		{"api key", "--remote_cache_header=x-api-key=k9x2m4q7shapeless", "k9x2m4q7shapeless"},
		{"secret", "--define=client_secret=cs_9f8shapeless", "cs_9f8shapeless"},
		{"credential", "--repo_env=GH_CREDENTIAL=ghc_shapelessvalue", "ghc_shapelessvalue"},
		{"pat", "--define=bitrise_pat=pat_shapelesstoken", "pat_shapelesstoken"},
	}
	for _, tc := range secretArgs {
		t.Run("redacted/"+tc.name, func(t *testing.T) {
			t.Parallel()

			got := s.Redact(tc.arg)
			assert.NotContains(t, got, tc.secret, "shapeless secret leaked")
			assert.Regexp(t, `<hmac@[0-9a-f]{8}>`, got)
		})
	}

	// Ordinary flags with no secret-signalling keyword are left untouched.
	keptArgs := []string{
		"--jobs=8",
		"--compilation_mode=opt",
		"--bes_backend=grpc://cache.example.com:443",
		"//src/app:all",
	}
	for _, arg := range keptArgs {
		t.Run("kept/"+arg, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, arg, s.Redact(arg))
		})
	}

	t.Run("every line of a string is redacted on its own", func(t *testing.T) {
		t.Parallel()

		// A password takes the rest of its line and no more (`.` doesn't cross newlines), so the lines
		// after it keep what they hold and lose their own secrets.
		line := "--remote_header=x-cache-token=tok_abc123shapeless\n" +
			"--define=db_password=hunter2plaintext\n" +
			"--jobs=8"
		got := s.Redact(line)
		assert.NotContains(t, got, "tok_abc123shapeless", "token secret leaked")
		assert.NotContains(t, got, "hunter2plaintext", "password secret leaked")
		assert.Contains(t, got, "--jobs=8", "a line with no inline secret is untouched")
	})
}

// Test_Session_StreamingReRedaction covers a stream: an item is redacted before the secret
// list is known, then re-redacted from its RAW value once the secret is added.
func Test_Session_StreamingReRedaction(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	const secret = "opaque-deploy-secret-value" //nolint:gosec // test fixture, not a real credential

	rawItem := "running deploy with " + secret

	// Before the secret is known: nothing to mask yet.
	assert.Equal(t, rawItem, s.RedactBySecretValues(rawItem))

	// The secret list arrives mid-stream.
	s.AddSecrets(secret)

	// Re-redacting the RAW item now masks it.
	got := s.RedactBySecretValues(rawItem)
	assert.NotContains(t, got, secret)
	assert.Contains(t, got, s.Placeholder(secret))
}

// Test_Session_ConcurrentAddAndRedact exercises the mutex: adding secrets while redacting must be safe
// (run with -race).
func Test_Session_ConcurrentAddAndRedact(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	var wg sync.WaitGroup

	wg.Add(2)

	go func() {
		defer wg.Done()

		for i := range 100 {
			s.AddSecrets(fmt.Sprintf("secret-%d", i))
		}
	}()

	go func() {
		defer wg.Done()

		for range 100 {
			_ = s.RedactBySecretValues("line with secret-42 in it")
		}
	}()

	wg.Wait()
	assert.Contains(t, s.RedactBySecretValues("secret-42"), redactor.RedactedMarker)
}

// Test_Session_OverlappingSecrets covers the union-of-ranges redaction: overlapping declared secrets must
// not fragment each other and leak a tail, regardless of the order they were added.
func Test_Session_OverlappingSecrets(t *testing.T) {
	t.Parallel()

	t.Run("substring, both add orders", func(t *testing.T) {
		t.Parallel()

		const input = "my password123 here"

		for _, order := range [][]string{{"pass", "password123"}, {"password123", "pass"}} {
			s := newSession(t)
			s.AddSecrets(order...)
			got := s.RedactBySecretValues(input)
			assert.NotContains(t, got, "password123", "order %v", order)
			assert.NotContains(t, got, "word123", "tail must not leak, order %v", order)
			assert.Contains(t, got, "my ")
			assert.Contains(t, got, " here")
		}
	})

	t.Run("partial overlap", func(t *testing.T) {
		t.Parallel()

		// Neither is a substring of the other; they overlap in "abcdefgh".
		s := newSession(t)
		s.AddSecrets("abcdef", "cdefgh")
		got := s.RedactBySecretValues("x abcdefgh y")
		assert.NotContains(t, got, "abcdef")
		assert.NotContains(t, got, "cdefgh")
		assert.NotContains(t, got, "gh", "no secret fragment leaks")
		assert.Contains(t, got, "x ")
		assert.Contains(t, got, " y")
	})

	t.Run("disjoint secrets keep the text between them", func(t *testing.T) {
		t.Parallel()

		s := newSession(t)
		s.AddSecrets("aaaa", "bbbb")
		got := s.RedactBySecretValues("aaaa middle bbbb")
		assert.NotContains(t, got, "aaaa")
		assert.NotContains(t, got, "bbbb")
		assert.Contains(t, got, " middle ", "non-secret text between disjoint secrets is preserved")
	})

	t.Run("deterministic regardless of add order", func(t *testing.T) {
		t.Parallel()

		const input = "prefix abcdefgh suffix password123 tail"

		a := newSession(t)
		a.AddSecrets("abcdef", "cdefgh", "pass", "password123")

		b := newSession(t)
		b.AddSecrets("password123", "pass", "cdefgh", "abcdef")

		assert.Equal(t, a.RedactBySecretValues(input), b.RedactBySecretValues(input))
	})

	t.Run("lone secret placeholder unchanged", func(t *testing.T) {
		t.Parallel()

		s := newSession(t)
		s.AddSecrets("foo")
		assert.Equal(t, s.Placeholder("foo")+" bar", s.RedactBySecretValues("foo bar"))
	})
}

func Test_Sessions_AreIndependent(t *testing.T) {
	t.Parallel()

	r := newRedactor(t)
	a := r.NewSession()
	b := r.NewSession()

	a.AddSecrets("only-in-a")

	assert.Contains(t, a.RedactBySecretValues("x only-in-a y"), redactor.RedactedMarker)
	assert.Equal(t, "x only-in-a y", b.RedactBySecretValues("x only-in-a y"), "secrets don't leak between sessions")
}

// --- config loading ---

func Test_DefaultConfig(t *testing.T) {
	t.Parallel()

	cfg, err := redactor.DefaultConfig()
	require.NoError(t, err)
	require.NotEmpty(t, cfg.Signatures)

	for _, sig := range cfg.Signatures {
		assert.NotNil(t, sig.CompiledRegex, "signature %q must be compiled", sig.Name)
		assert.Contains(t, []string{"name", "contents", "freeform"}, sig.Part, "signature %q has unexpected part %q", sig.Name, sig.Part)
	}
}

func writeConfig(t *testing.T, body string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "redactor.yaml")
	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))

	return path
}

func Test_LoadConfigYAML_Valid(t *testing.T) {
	t.Parallel()

	path := writeConfig(t, `signatures:
  - part: name
    regex: '(?i)token'
    name: Token
  - part: contents
    regex: 'AKIA[A-Z0-9]{16}'
    name: AWS
`)

	cfg, err := redactor.LoadConfigYAML(path)
	require.NoError(t, err)
	require.Len(t, cfg.Signatures, 2)
	assert.NotNil(t, cfg.Signatures[0].CompiledRegex)
}

func Test_LoadConfigYAML_RejectsWhatWouldLeaveARuleOut(t *testing.T) {
	t.Parallel()

	rule := func(fields string) string { return "signatures:\n  - name: Rule\n    " + fields + "\n" }

	for name, config := range map[string]string{
		"misspelled part":              rule("part: content\n    regex: 'abc'"),
		"file-scanning part":           rule("part: filename\n    regex: 'abc'"),
		"no regex":                     rule("part: contents"),
		"misspelled field":             rule("part: contents\n    regex: 'abc'\n    replce: 'x'"),
		"matches empty string":         rule("part: contents\n    regex: 'a*'"),
		"matches between words":        rule("part: contents\n    regex: '\\b|secret\\d+'"),
		"replace without placeholder":  rule("part: contents\n    regex: '(a)bc'\n    replace: '$1'"),
		"replace with the whole match": rule("part: contents\n    regex: '(a)bc'\n    replace: '[REDACTED]${0}'"),
		"replace with a missing group": rule("part: contents\n    regex: '(a)bc'\n    replace: '$1REDACTED [REDACTED]'"),
		"replace of a name rule":       rule("part: name\n    regex: '(a)bc'\n    replace: '$1[REDACTED]'"),
		"unknown skip set":             rule("part: contents\n    regex: 'abc'\n    skipSets: [nope]"),
		"skip and skips":               rule("part: contents\n    regex: 'abc'\n    skip: 'x'\n    skips: [{name: y, regex: 'y'}]"),
		"skips entry without a regex":  rule("part: contents\n    regex: 'abc'\n    skips: [{name: y}]"),
		"skips entry without a name":   rule("part: contents\n    regex: 'abc'\n    skips: [{regex: 'y'}]"),
		"skips entry that skips all":   rule("part: contents\n    regex: 'abc'\n    skips: [{name: y, regex: 'x*'}]"),
		"skips of a name rule":         rule("part: name\n    regex: 'abc'\n    skips: [{name: y, regex: 'y'}]"),
		"a precise name rule":          rule("part: name\n    regex: 'abc'\n    precise: true"),
		"a precise freeform rule":      rule("part: freeform\n    regex: 'abc'\n    precise: true"),
		"empty skip set":               "skipSets:\n  none: []\n" + rule("part: contents\n    regex: 'abc'\n    skipSets: [none]"),
		"skip set that does not parse": "skipSets:\n  bad: ['(']\n" + rule("part: contents\n    regex: 'abc'\n    skipSets: [bad]"),
		"second document":              rule("part: contents\n    regex: 'abc'") + "---\nsignatures: []\n",
		"misspelled top level":         "signature:\n  - name: Rule\n    part: contents\n    regex: 'abc'\n",
		"no signatures":                "signatures: []\n",
		"empty file":                   "",
	} {
		_, err := redactor.LoadConfigYAML(writeConfig(t, config))
		require.Error(t, err, name)
	}
}

func Test_LoadConfigYAML_ValuesArePutIntoTheRegex(t *testing.T) {
	t.Parallel()

	cfg, err := redactor.LoadConfigYAML(writeConfig(t, "values:\n  word: '[a-z]+|\"[^\"]*\"'\n"+
		"signatures:\n  - name: Rule\n    part: contents\n    regex: '(pin=)${value:word}'\n    replace: '$1[REDACTED]'\n"))
	require.NoError(t, err)

	require.Equal(t, `(pin=)(?:[a-z]+|"[^"]*")`, cfg.Signatures[0].CompiledRegex.String())
	require.Equal(t, "(pin=)${value:word}", cfg.Signatures[0].Regex)

	s := mustNew(t, cfg).NewSession()
	require.Regexp(t, `^pin=`+placeholderShape+`9$`, s.Redact("pin=abc9"))
}

func Test_LoadConfigYAML_RejectsAValueThatIsNotThere(t *testing.T) {
	t.Parallel()

	rule := func(regex string) string {
		return "signatures:\n  - name: Rule\n    part: contents\n    regex: '" + regex + "'\n"
	}

	for name, config := range map[string]string{
		"unknown name":                "values:\n  word: '[a-z]+'\n" + rule("pin=${value:number}"),
		"no values at all":            rule("pin=${value:word}"),
		"no closing brace":            "values:\n  word: '[a-z]+'\n" + rule("pin=${value:word"),
		"no name":                     "values:\n  word: '[a-z]+'\n" + rule("pin=${value:}"),
		"a name with a hyphen":        "values:\n  a-b: '[a-z]+'\n" + rule("pin=${value:a-b}"),
		"a value that refers to one":  "values:\n  word: '[a-z]+'\n  pair: '${value:word}'\n" + rule("pin=${value:pair}"),
		"a value that does not parse": "values:\n  word: '[a-z'\n" + rule("pin=abc"),
		"a value that can be empty":   "values:\n  word: '[a-z]*'\n" + rule("pin=abc"),
		"a value that can be nothing": "values:\n  word: 'x|'\n" + rule("pin=${value:word}"),
		"a value with a group":        "values:\n  word: '([a-z]+)'\n" + rule("(pin=)${value:word}"),
		// The value x keeps these compiling once it is put in: only the check of where it stands fails them.
		"an escaped reference":         "values:\n  word: 'x'\n" + rule(`(pin=\${value:word}`),
		"a reference in a class":       "values:\n  word: 'x'\n" + rule("pin=[${value:word}]"),
		"a reference in a later class": "values:\n  word: 'x'\n" + rule(`pin=[\]a][^]${value:word}]`),
	} {
		_, err := redactor.LoadConfigYAML(writeConfig(t, config))
		require.Error(t, err, name)
	}

	_, err := redactor.LoadConfigYAML(writeConfig(t, "values:\n  word: '[a-z]+'\n  pair: '${value:word}'\n"+rule("pin=${value:pair}")))
	require.ErrorContains(t, err, `value "pair": a value cannot refer to another one`)

	_, err = redactor.LoadConfigYAML(writeConfig(t, "values:\n  word: '[a-z]+'\n"+rule(`[\\][a-z]${value:word}`)))
	require.NoError(t, err, "a reference after a class and an escaped backslash stands for its value")
}

func Test_New_PutsValuesIntoAConfigBuiltInCode(t *testing.T) {
	t.Parallel()

	sig := redactor.Signature{Name: "Rule", Part: "contents", Regex: "(pin=)${value:digits}", Replace: "$1[REDACTED]"}
	cfg := &redactor.Config{Values: map[string]string{"digits": "[0-9]{6}"}, Signatures: []redactor.Signature{sig}}

	s := mustNew(t, cfg).NewSession()
	require.Regexp(t, `^pin=`+placeholderShape+` pin=abc$`, s.Redact("pin=123456 pin=abc"))
	require.Equal(t, "(pin=)${value:digits}", cfg.Signatures[0].Regex, "the config passed in is not changed")
	require.Nil(t, cfg.Signatures[0].CompiledRegex, "the config passed in is not changed")

	_, err := redactor.New(&redactor.Config{Signatures: []redactor.Signature{sig}})
	require.ErrorContains(t, err, `no value "digits"`)
}

// A custom rule never breaks up a placeholder: not by matching part of it, nor with a template that
// reorders its groups. The regexps with \b take the path that searches each match again.
func Test_Redact_ACustomRuleKeepsPlaceholdersWhole(t *testing.T) {
	t.Parallel()

	for _, marker := range []string{"hmac", "sha256"} {
		placeholder := "<" + marker + "@12345678>"

		for _, re := range []string{"[0-9]{8}", `\b[0-9]{8}`} {
			s := mustNew(t, &redactor.Config{Signatures: []redactor.Signature{{Name: "Digits", Part: "contents", Regex: re}}}).NewSession()

			require.Equal(t, "value "+placeholder, s.Redact("value "+placeholder), re)
			require.Regexp(t, `^value `+placeholderShape+` `+placeholder+` `+placeholderShape+`$`,
				s.Redact("value 87654321 "+placeholder+" 11112222"), re)
		}

		placeholder = "<" + marker + "@0123abcd>"

		for _, re := range []string{`pw=(\S+) user=(\S+)`, `\bpw=(\S+) user=(\S+)`} {
			sig := redactor.Signature{Name: "Reordered", Part: "contents", Regex: re, Replace: "user=$2 pw=[REDACTED]"}
			s := mustNew(t, &redactor.Config{Signatures: []redactor.Signature{sig}}).NewSession()

			got := s.Redact("pw=" + placeholder + "suffix user=alice")
			require.Contains(t, got, placeholder, re)
			require.True(t, strings.HasPrefix(got, "user=alice pw="), re)
			require.NotContains(t, got, "suffix", re)
			require.Regexp(t, `^user=alice pw=`+placeholderShape+`$`, s.Redact("pw=abc user=alice"), re)

			declared := mustNew(t, &redactor.Config{Signatures: []redactor.Signature{sig}}).NewSession()
			declared.AddSecrets("alice")

			got = declared.Redact("pw=" + placeholder + "suffix user=alice")
			require.Contains(t, got, placeholder, re)
			require.NotContains(t, got, "alice", re)
			require.NotContains(t, got, "suffix", re)
			require.Equal(t, got, declared.Redact(got), re)
		}
	}
}

func Test_LoadConfigYAML_SkipSetsAreMatchedAtTheStartOfAValue(t *testing.T) {
	t.Parallel()

	cfg, err := redactor.LoadConfigYAML(writeConfig(t, "skipSets:\n  words: ['off$', 'none']\n"+
		"signatures:\n  - name: Rule\n    part: contents\n    regex: '(pin=)\\S+'\n    replace: '$1[REDACTED]'\n    skipSets: [words]\n"))
	require.NoError(t, err)

	s := mustNew(t, cfg).NewSession()

	require.Equal(t, "pin=off", s.Redact("pin=off"))
	require.Equal(t, "pin=nonesuch", s.Redact("pin=nonesuch"))
	require.NotContains(t, s.Redact("pin=office"), "office")
	require.NotContains(t, s.Redact("pin=xnone"), "xnone")
}

func Test_New_PreparesAConfigBuiltInCode(t *testing.T) {
	t.Parallel()

	cfg := &redactor.Config{Signatures: []redactor.Signature{{Name: "Rule", Part: "contents", Regex: "abc[0-9]+"}}}

	s := mustNew(t, cfg).NewSession()

	assert.Equal(t, "x "+s.Placeholder("abc123")+" y", s.Redact("x abc123 y"))

	for _, invalid := range []redactor.Signature{
		{Part: "contents", Regex: "("},
		{Part: "content", CompiledRegex: regexp.MustCompile("abc")},
		{Part: "contents", CompiledRegex: regexp.MustCompile("a*")},
	} {
		r, err := redactor.New(&redactor.Config{Signatures: []redactor.Signature{invalid}})
		require.Error(t, err)
		assert.Nil(t, r)
	}
}

func Test_Session_FormattingDoesNotPrintSecrets(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	s.AddSecrets("hunter2")

	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		assert.Equal(t, "redactor.Session(1 secrets)", fmt.Sprintf(verb, s))
	}
}

func Test_LoadConfigYAML_MissingFile(t *testing.T) {
	t.Parallel()

	_, err := redactor.LoadConfigYAML(filepath.Join(t.TempDir(), "does-not-exist.yaml"))
	require.Error(t, err)
}

func Test_LoadConfigYAML_InvalidYAML(t *testing.T) {
	t.Parallel()

	_, err := redactor.LoadConfigYAML(writeConfig(t, "signatures: : : not yaml"))
	require.Error(t, err)
}

func Test_LoadConfigYAML_InvalidRegex(t *testing.T) {
	t.Parallel()

	path := writeConfig(t, `signatures:
  - part: contents
    regex: '([unclosed'
    name: Bad
`)

	_, err := redactor.LoadConfigYAML(path)
	require.Error(t, err)
}

// --- provider content signatures (positive matches; guards against dead regexes) ---

func Test_ContentSignatures_ProviderTokens(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	cases := []struct{ name, token string }{
		{"google_oauth_ya29", "ya29.a0Ab_cd-EF123456789012345678901234567890"},
		{"outlook_webhook", "https://outlook.office.com/webhook/12345678-90ab-cdef-1234-567890abcdef@tenant"},
		{"google_api_key_aiza", "AIza" + "SyA1234567890abcdefghijklmnopqrstuv"},
		{"stripe_sk_live", "sk_" + "live_0123456789abcdefghijklmn"},
		{"slack_token", "xox" + "b-123456789012-123456789012-123456789012-abcdef0123456789abcdef0123456789"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Redact has no key to go by and takes nothing for its random look, so only the token's
			// own signature can have replaced it.
			got := s.Redact(tc.token)
			assert.Regexp(t, `^<hmac@[0-9a-f]{8}>`, got)
			assert.NotContains(t, got, tc.token[:len(tc.token)-len("tenant")])
		})
	}
}

func Test_Redact_EverySecretOnALine(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	lines := map[string][]string{
		"deploy --api-key=FIRSTSECRET123 --signing-key=SECONDSECRET456":        {"FIRSTSECRET123", "SECONDSECRET456"},
		"password=FIRSTSECRET123 # ask ops for the password: see wiki":         {"FIRSTSECRET123"},
		`curl -H "X-Api-Key: FIRSTSECRET123" -H "DD-API-KEY:$DD_API_KEY"`:      {"FIRSTSECRET123"},
		`{"password":"FIRSTSECRET123","apiKey":"SECONDSECRET456"}`:             {"FIRSTSECRET123", "SECONDSECRET456"},
		"Authorization: Basic ZGVwbG95OnMzY3IzdC1wQHNzdzByZA==":                {"ZGVwbG95OnMzY3IzdC1wQHNzdzByZA"},
		"Authorization: token ghp_FIRSTSECRET123abcdefghijklmnopqrstu":         {"FIRSTSECRET123"},
		"Authorization: Bearer abcDEF123+tailSECRET/moreSECRET~x":              {"tailSECRET", "moreSECRET"},
		`{"Authorization": "Bearer FIRSTSECRET123abcdefghijklmnop"}`:           {"FIRSTSECRET123"},
		"git clone https://x:pa.ss.FIRSTSECRET123@github.com/o/r.git":          {"FIRSTSECRET123"},
		"https://deploy:pa.ss.FIRSTSECRET123@localhost:8080/repo":              {"FIRSTSECRET123"},
		"https://ghp.FIRSTSECRET123@github.com/o/r.git":                        {"FIRSTSECRET123"},
		"pushing with ghp_FIRSTSECRET123abcdefghijklmnopqrstuvwxyz":            {"FIRSTSECRET123"},
		"export CI_JOB=glpat-FIRSTSECRET123abcdefgh":                           {"FIRSTSECRET123"},
		"//registry.npmjs.org/:_auth npm_FIRSTSECRET123abcdefghijklmnopqrstuv": {"FIRSTSECRET123"},
	}

	for line, secrets := range lines {
		got := s.Redact(line)
		for _, secret := range secrets {
			assert.NotContains(t, got, secret, "in %q", line)
		}
	}

	// A URL with an @ in its query has no credentials.
	assert.Equal(t, "GET https://example.com/users?email=a@b.com", s.Redact("GET https://example.com/users?email=a@b.com"))
}

func Test_RedactKeyValue_SecretNamedKeyHidesTheWholeValue(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	envs := map[string]string{
		"SLACK_WEBHOOK_SECRET": "https://bot@hooks.example.com/services/T000/B000/PATHSECRETxyz123",
		"DOWNLOAD_TOKEN":       "https://st.example.com/f?token=AAAAAAAAAAAAAAAAAAAA&other=PATHSECRETxyz123",
		"GITHUB_TOKEN":         "Authorization: token PATHSECRETxyz123",
	}

	for key, value := range envs {
		assert.Regexp(t, redactedMarker, s.RedactKeyValue(key, value), key)
	}
}

func Test_ExtractSecretValues_KeyListWithSpaces(t *testing.T) {
	t.Parallel()

	envs := map[string]string{"BITRISE_SECRET_ENV_KEY_LIST": "A, B,C\n", "A": "value-a", "B": "value-b", "C": "value-c"}

	assert.ElementsMatch(t, []string{"value-a", "value-b", "value-c"}, redactor.ExtractSecretValues(envs))
}

func Test_RedactBySecretValues_SecretThatOverlapsItself(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	s.AddSecrets("abcabc", "zz")

	assert.Regexp(t, `^x<hmac@[0-9a-f]{8}>y<hmac@[0-9a-f]{8}>$`, s.RedactBySecretValues("xabcabcabcyzzz"))
}

func Test_New_NilConfigMasksDeclaredSecrets(t *testing.T) {
	t.Parallel()

	r, err := redactor.New(nil)
	require.NoError(t, err)

	s := r.NewSession()
	s.AddSecrets("hunter2")

	assert.NotContains(t, s.Redact("login hunter2 ok"), "hunter2")
}

func Test_Redact_HeaderURLAndLabelForms(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	s.AddSecrets("ci-deploy-user")

	lines := map[string][]string{
		"deploy --authorization=tok3nAbc123 --api-key s3cr3tValue9": {"tok3nAbc123", "s3cr3tValue9"},
		"Authorization: Mk0x7Qz passwd Mk1x7Qz":                     {"Mk0x7Qz", "Mk1x7Qz"},
		"Authorization: AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE0000000000/20261125/us-east-1/s3/aws4_request, " +
			"SignedHeaders=host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7": {"AKIDEXAMPLE", "5d672d79"},
		`Authorization: OAuth oauth_consumer_key="xvz1evFS4wEEPTGEFPHBog", oauth_signature="tnnArxj06cWHq44gCs1OSKk"`: {"xvz1evFS4wEEPTGEFPHBog", "tnnArxj06cWHq44gCs1OSKk"},
		"headers: map[Accept:[*/*] Authorization:[Bearer opaqueTok3nValue123]]":                                       {"opaqueTok3nValue123"},
		`{"Authorization":["Bearer opaqueTok3nValue123"]}`:                                                            {"opaqueTok3nValue123"},
		`{"msg":"req headers {\"Authorization\":\"Bearer opaqueTok3nValue123\"}"}`:                                    {"opaqueTok3nValue123"},
		`Authorization: Bearer "opaqueTok3nValue123"`:                                                                 {"opaqueTok3nValue123"},
		"git clone https://ci-deploy-user:hunter2xyz@git.example.com/org/repo.git":                                    {"hunter2xyz"},
		"https://bob:p@ssw0rdTail@github.com/org/repo.git":                                                            {"ssw0rdTail"},
		`{"url":"https:\/\/bob:hunter2xyz@example.com\/x"}`:                                                           {"hunter2xyz"},
		`{"body":"{\"password\":\"abc123secret\"}"}`:                                                                  {"abc123secret"},
		"/usr/local/bin/some-long-tool-name cGFzc3dvcmQ9YWJjMTIzc2VjcmV0LWFuZC1tb3Jl":                                 {"cGFzc3dvcmQ9YWJjMTIzc2VjcmV0"},
		"0123456789abcdef0123456789abcdef01234567 cGFzc3dvcmQ9YWJjMTIzc2VjcmV0LWFuZC1tb3Jl":                           {"cGFzc3dvcmQ9YWJjMTIzc2VjcmV0"},
		"x sk_" + "live_a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1 y":                                               {"a1a1a1a1"},
		"sshpass -p abc123secret ssh host":                                                                            {"abc123secret"},
		"Authorization: Bearer\nabc123secret":                                                                         {"abc123secret"},
		"SSH_KEY: -----BEGIN OPENSSH PRIVATE KEY-----\nMIIEabc123secret\nMzEfYyji":                                    {"abc123secret", "MzEfYyji"},
		`ssh://user:Zqp\!abc123secret@host/`:                                                                          {"abc123secret"},
		`git clone https://user:pa\abc123secret@host/repo.git`:                                                        {"abc123secret"},
		`'Authorization' => "Bearer abc123secret"`:                                                                    {"abc123secret"},
		`curl -H Authorization:\ Bearer\ abc123secret https://x`:                                                      {"abc123secret"},
		`{\\\"password\\\":\\\"abc123secret\\\"}`:                                                                     {"abc123secret"},
		"sshpass -v -p abc123secret ssh host":                                                                         {"abc123secret"},
		`sshpass -p "pa\"abc123secret" ssh "host"`:                                                                    {"abc123secret"},
		"$ base64 /home/ci/.config/deploy-settings\nIyBkZXBsb3kgc2V0dGluZ3MgdjIgMjAyNgpkYl9wYXNzd29y\n" +
			"ZD1UcjB1YjRkb3ImMy1ob3JzZS1iYXR0ZXJ5LXN0YXBsZS05\nOQojIGVuZCBvZiBzZXR0aW5ncyBmaWxlCg==": {"ZD1UcjB1YjRkb3ImMy1ob3JzZS1iYXR0ZXJ5"},
		"Authorization: tok_live_9f8e7d\nAuthorization: Bearer abc123secret":        {"tok_live_9f8e7d", "abc123secret"},
		"Authorization: tok_live_9f8e7d\r\nProxy-Authorization: Basic abc123secret": {"tok_live_9f8e7d", "abc123secret"},
		"-----BEGIN RSA PRIVATE KEY-----\nMIIEabc123secret":                         {"abc123secret"},
	}

	for line, secrets := range lines {
		got := s.Redact(line)
		for _, secret := range secrets {
			assert.NotContains(t, got, secret, "in %q", line)
		}
	}

	envs := map[string]string{
		"CONN":               "user=bob;password=abc123secret",
		"CONN_DOUBLE_QUOTED": `user=bob;password="abc123secret"`,
		"CONN_SINGLE_QUOTED": "user=bob;password='abc,123secret'",
		"CONN_MIXED_CASE":    "User=bob;Password=abc123secret",
		"CONN_LIST":          "user=a;password=x,user=b;password=abc123secret",
		"VAULT_TOKEN_CMD":    "abc123secret",
		"DB_PASSWORD_SCRIPT": "abc123secret",
		"API_TOKEN":          "arn:aws:foo abc123secret",
		"API_TOKEN_NBSP":     "arn:x\u00a0abc123secret",
	}

	for key, value := range envs {
		assert.NotContains(t, s.RedactKeyValue(key, value), "abc123secret", key)
	}

	assert.NotContains(t, s.RedactKeyValue("API_KEY\n", "abc123secret"), "abc123secret")
	assert.Equal(t, "task-proj-something-long-kebab-case-name", s.Redact("task-proj-something-long-kebab-case-name"))
	assert.Equal(t, "arn:aws:secretsmanager:eu-west-1:123456789012:secret:db", s.RedactKeyValue("DB_PASSWORD", "arn:aws:secretsmanager:eu-west-1:123456789012:secret:db"))
}

// An older client redacts with the earlier placeholder format before it sends its data, and what
// receives the data redacts it again. Nothing that is already a placeholder may change on the way.
func Test_AlreadyRedactedInputIsLeftAsItIs(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	s.AddSecrets("hunter2")

	const legacy, keyed = "<sha256@1a2b3c4d>", "<hmac@5e6f7a8b>"

	for _, placeholder := range []string{legacy, keyed} {
		envs := map[string]string{
			"API_TOKEN":         placeholder,
			"DB_PASSWORD":       ` "` + placeholder + `" `,
			"GIT_REPOSITORY":    "https://" + placeholder + "@github.com/acme/app.git",
			"GIT_CLONE_URL":     "https://x-access-token:" + placeholder + "@github.com/acme/app.git",
			"APP_DEPLOY_TARGET": placeholder,
			"SUDO_COMMAND":      "/usr/bin/deploy --token " + placeholder,
			"content":           "curl -H 'Authorization: " + placeholder + "' https://example.com",
		}
		for key, value := range envs {
			assert.Equal(t, value, s.RedactKeyValue(key, value), key)
		}

		lines := []string{
			"deploy --password=" + placeholder,
			"deploy --password " + placeholder,
			`{"apiKey":"` + placeholder + `"}`,
			"Authorization: " + placeholder,
			"git clone https://" + placeholder + "@github.com/acme/app.git",
			"git clone https://x-access-token:" + placeholder + "@github.com/acme/app.git dir",
			"https://gitlab-ci-token:" + placeholder + "@gitlab.com/a/b.git",
			"token: " + placeholder + ", " + placeholder,
			"plain text with " + placeholder + " in it",
		}
		for _, line := range lines {
			assert.Equal(t, line, s.Redact(line))
			assert.Equal(t, line, s.RedactBySecretValues(line))
		}
	}

	t.Run("a secret next to a placeholder is still redacted", func(t *testing.T) {
		t.Parallel()

		for _, line := range []string{
			"deploy --password=" + legacy + " --token=abc123secret",
			"deploy --token=abc123secret --password=" + legacy,
			"git clone https://" + legacy + ":abc123secret@github.com/acme/app.git",
			"login " + legacy + " hunter2",
		} {
			got := s.Redact(line)
			assert.NotContains(t, got, "abc123secret", line)
			assert.NotContains(t, got, "hunter2", line)
		}

		assert.NotContains(t, s.RedactKeyValue("API_TOKEN", legacy+"abc123secret"), "abc123secret")
		assert.NotContains(t, s.RedactKeyValue("NOTES", "see https://ci:abc123secret@example.com and "+legacy), "abc123secret")
	})

	t.Run("redacting twice changes nothing", func(t *testing.T) {
		t.Parallel()

		for _, line := range []string{
			"deploy --user ci --password hunter2 https://ci:pw123@example.com",
			"Authorization: Bearer abc.def.ghi",
			`{"password":"abc123secret","url":"https://u:p@example.com/x"}`,
			"AKIAIOSFODNN7EXAMPLE and hunter2 and nothing else",
		} {
			once := s.Redact(line)
			assert.Equal(t, once, s.Redact(once), line)
		}

		for key, value := range map[string]string{"API_TOKEN": "abc123secret", "NOTES": "hunter2", "REPO": "https://u:p@example.com/x"} {
			once := s.RedactKeyValue(key, value)
			assert.Equal(t, once, s.RedactKeyValue(key, once), key)
		}
	})

	t.Run("with a scheme, a user name or an option before it", func(t *testing.T) {
		t.Parallel()

		for _, line := range []string{
			"Authorization: Bearer " + legacy,
			"authorization: token " + legacy,
			"git clone https://ci-bot:" + legacy + "@github.com/acme/app.git",
			"postgres://app:" + legacy + "@db.internal:5432/app",
			"sshpass -p " + legacy + " ssh host",
		} {
			assert.Equal(t, line, s.Redact(line))
		}
	})

	t.Run("a declared secret is not looked for inside a placeholder", func(t *testing.T) {
		t.Parallel()

		digits := newSession(t)
		digits.AddSecrets("1234")

		assert.Equal(t, "uploaded by <sha256@a1234b5c>", digits.RedactBySecretValues("uploaded by <sha256@a1234b5c>"))
		assert.NotContains(t, digits.RedactBySecretValues("pin 1234 by <sha256@a1234b5c>"), "pin 1234")
	})

	t.Run("a forged placeholder does not carry a secret through", func(t *testing.T) {
		t.Parallel()

		cfg := &redactor.Config{Signatures: []redactor.Signature{{
			Name: "Swapped", Part: redactor.PartContents, Regex: `pw=(\S+) user=(\S+)`, Replace: "user=$2 pw=[REDACTED]",
		}}}

		got := mustNew(t, cfg).NewSession().Redact("pw=abc123secret user=<hmac@00000000>")
		assert.NotContains(t, got, "abc123secret")
	})

	t.Run("another session's placeholders are kept too", func(t *testing.T) {
		t.Parallel()

		other := newRedactor(t).NewSession(redactor.WithKey("another workspace"))
		line := other.Redact("deploy --password abc123secret")

		assert.Equal(t, line, s.Redact(line))
	})
}

// Test_CloudProviderCredentials covers the credentials of the large cloud providers and of GitHub, in a
// line and as the value of an env whose key says nothing.
func Test_CloudProviderCredentials(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	r := strings.Repeat

	serviceAccount := `{"type": "service_account","project_id": "acme","private_key_id": "0123456789abcdef",` +
		`"private_key": "-----BEGIN PRIVATE KEY-----\\nMIIEabc123secret` + r("MIIEvQIBADANBgkqhkiG9w0B", 8) +
		`\\n-----END PRIVATE KEY-----\\n","client_email": "ci@acme.iam.gserviceaccount.com"}`

	for name, c := range map[string][2]string{
		"aws access key id":        {"using AKIAIOSFODNN7EXAMPLE now", "AKIAIOSFODNN7"},
		"aws secret access key":    {"aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "wJalrXUtnFEMI"},
		"aws sts credentials json": {`"SessionToken": "IQoJb3JpZ2luX2Vj` + r("Ab1+", 60) + `",`, "IQoJb3JpZ2luX2Vj"},
		"azure client secret":      {"az login --service-principal -u app -p abc8Q~defghijklmnopqrstuvwxyz-_.~0123456 --tenant t", "abc8Q~defgh"},
		"azure storage connection": {"DefaultEndpointsProtocol=https;AccountName=acme;AccountKey=" + r("Ab1+Cd2/", 11) + "==;EndpointSuffix=core.windows.net", "Ab1+Cd2/Ab1+"},
		"azure service bus":        {"Endpoint=sb://acme.servicebus.windows.net/;SharedAccessKeyName=root;SharedAccessKey=" + r("Ab1+Cd2/", 5) + "abc=", "Ab1+Cd2/Ab1+"},
		"azure sas url":            {"https://acme.blob.core.windows.net/c/f?sv=2022-11-02&sig=" + r("aB1%2F", 8) + "&se=2026", "aB1%2FaB1"},
		"cloudflare user token":    {"wrangler deploy with cfut_" + r("aB1c", 12), "cfut_aB1c"},
		"cloudflare account token": {"cfat_" + r("aB1c", 12), "cfat_aB1c"},
		"cloudflare global key":    {"X-Auth-Key: cfk_" + r("aB1c", 12), "cfk_aB1c"},
		"cloudflare access secret": {"CF-Access-Client-Secret: cfast_" + r("aB1c", 12), "cfast_aB1c"},
		"cloudflare origin ca key": {"key v1.0-" + r("0123456789abcdef", 2)[:24] + "-" + r("0123456789abcdef", 10)[:146], "0123456789abcdef0123456789abcdef"},
		"gcp service account key":  {serviceAccount, "MIIEabc123secret"},
		"gcp refresh token":        {"got 1//0" + r("aB1c-", 12) + " back", "1//0aB1c"},
		"gcp api key":              {"key AIza" + "SyA1234567890abcdefghijklmnopqrstuv", "SyA1234567890"},
		"gcp access token":         {"ya29.a0Ab_cd-EF123456789", "a0Ab_cd"},
		"github classic token":     {"ghp_" + r("a1B2", 9), "ghp_a1B2"},
		"github fine-grained":      {"github_pat_" + r("a1B2_", 16), "github_pat_a1B2"},
		"github app installation":  {"ghs_" + r("a1B2", 9), "ghs_a1B2"},
	} {
		assert.NotContains(t, s.Redact(c[0]), c[1], name)
		assert.NotContains(t, s.RedactKeyValue("NOTES", c[0]), c[1], name)
	}

	// A version number is not a Cloudflare key, and a path is not a refresh token.
	for _, line := range []string{"upgraded to v1.0-rc1 from v0.9", "see http://example.com/1//0/index.html"} {
		assert.Equal(t, line, s.Redact(line))
	}
}

// credentialDocument is a credential as a tool writes or prints it, and the secrets in it.
type credentialDocument struct {
	text    string
	secrets []string
}

func cloudCredentialDocuments() map[string]credentialDocument {
	r := strings.Repeat
	pem := "-----BEGIN PRIVATE KEY-----\\nMIIEpemSECRETbody" + r("MIIEvQIBADANBgkqhkiG9w0B", 8) + "\\n-----END PRIVATE KEY-----\\n"
	awsSecret := "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" //nolint:gosec // the example key of the AWS documentation
	awsSession := "IQoJb3JpZ2luX2Vj" + r("Ab1+", 60)
	azureSecret := "abc8Q~defghijklmnopqrstuvwxyz-_.~0123456"
	storageKey := r("Ab1+Cd2/", 11) + "=="
	cloudflare := "cfut_" + r("aB1c", 12)
	github := "ghp_" + r("a1B2", 9)
	githubApp := "ghs_" + r("a1B2", 9)
	refresh := "1//0" + r("aB1c-", 12)

	return map[string]credentialDocument{
		"gcp service account key file": {
			text: "{\n  \"type\": \"service_account\",\n  \"project_id\": \"acme-prod\",\n" +
				"  \"private_key_id\": \"0123456789abcdef0123456789abcdef01234567\",\n" +
				"  \"private_key\": \"" + pem + "\",\n" +
				"  \"client_email\": \"ci@acme-prod.iam.gserviceaccount.com\",\n  \"client_id\": \"123456789012345678901\"\n}",
			secrets: []string{"MIIEpemSECRETbody"},
		},
		"gcp authorized user file": {
			text: "{\n  \"client_id\": \"123456-abc.apps.googleusercontent.com\",\n  \"client_secret\": \"GOCSPX-" + r("a1B2", 7) + "\",\n" +
				"  \"refresh_token\": \"" + refresh + "\",\n  \"type\": \"authorized_user\"\n}",
			secrets: []string{"GOCSPX-a1B2a1B2", refresh[:20]},
		},
		"aws credentials file": {
			text: "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = " + awsSecret + "\n" +
				"aws_session_token = " + awsSession + "\n",
			secrets: []string{"AKIAIOSFODNN7EXAMPLE", awsSecret, awsSession[:40]},
		},
		"aws sts assume-role output": {
			text: "{\n    \"Credentials\": {\n        \"AccessKeyId\": \"ASIAIOSFODNN7EXAMPLE\",\n" +
				"        \"SecretAccessKey\": \"" + awsSecret + "\",\n        \"SessionToken\": \"" + awsSession + "\",\n" +
				"        \"Expiration\": \"2026-11-26T12:00:00Z\"\n    }\n}",
			secrets: []string{"ASIAIOSFODNN7EXAMPLE", awsSecret, awsSession[:40]},
		},
		"aws exports": {
			text: "export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nexport AWS_SECRET_ACCESS_KEY=" + awsSecret + "\n" +
				"export AWS_SESSION_TOKEN=" + awsSession,
			secrets: []string{"AKIAIOSFODNN7EXAMPLE", awsSecret, awsSession[:40]},
		},
		"azure service principal output": {
			text: "{\n  \"appId\": \"11111111-2222-3333-4444-555555555555\",\n  \"displayName\": \"ci\",\n" +
				"  \"password\": \"" + azureSecret + "\",\n  \"tenant\": \"66666666-7777-8888-9999-000000000000\"\n}",
			secrets: []string{azureSecret},
		},
		"azure credentials json": {
			text: "{\n  \"clientId\": \"11111111-2222-3333-4444-555555555555\",\n  \"clientSecret\": \"" + azureSecret + "\",\n" +
				"  \"subscriptionId\": \"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\",\n  \"tenantId\": \"66666666-7777-8888-9999-000000000000\"\n}",
			secrets: []string{azureSecret},
		},
		"azure login command": {
			text:    "az login --service-principal -u 11111111-2222-3333-4444-555555555555 -p " + azureSecret + " --tenant acme.onmicrosoft.com",
			secrets: []string{azureSecret},
		},
		"azure storage connection string": {
			text:    "DefaultEndpointsProtocol=https;AccountName=acme;AccountKey=" + storageKey + ";EndpointSuffix=core.windows.net",
			secrets: []string{storageKey[:40]},
		},
		"cloudflare api calls": {
			text: "curl -H \"Authorization: Bearer " + cloudflare + "\" https://api.cloudflare.com/client/v4/zones\n" +
				"export CLOUDFLARE_API_TOKEN=" + cloudflare + "\nCLOUDFLARE_API_TOKEN=" + cloudflare + " wrangler deploy",
			secrets: []string{cloudflare},
		},
		"github token uses": {
			text: "git clone https://x-access-token:" + githubApp + "@github.com/acme/app.git\n" +
				"curl -H \"Authorization: token " + github + "\" https://api.github.com/user\n" +
				"echo " + github + " | gh auth login --with-token\n//npm.pkg.github.com/:_authToken=" + github,
			secrets: []string{github, githubApp},
		},
		"github app private key": {
			text: "-----BEGIN RSA PRIVATE KEY-----\nMIIEpemSECRETbody" + r("MIIEvQIBADANBgkqhkiG9w0B", 2) + "\n" +
				r("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj", 1) + "\n-----END RSA PRIVATE KEY-----",
			secrets: []string{"MIIEpemSECRETbody", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj"},
		},
	}
}

// Test_CloudCredentialDocuments redacts each document every way it may arrive: whole, compacted to one
// line, base64-encoded, and as an env value under a name that gives it away and under one that does not.
func Test_CloudCredentialDocuments(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for name, doc := range cloudCredentialDocuments() {
		compact := strings.NewReplacer("\n        ", "", "\n    ", "", "\n  ", "", "\n", " ").Replace(doc.text)
		encoded := base64.StdEncoding.EncodeToString([]byte(doc.text))

		outputs := map[string]string{
			"whole":               s.Redact(doc.text),
			"one line":            s.Redact(compact),
			"env, neutral key":    s.RedactKeyValue("NOTES", doc.text),
			"env, compact":        s.RedactKeyValue("NOTES", compact),
			"env, telling key":    s.RedactKeyValue("DEPLOY_CREDENTIALS", doc.text),
			"script":              s.RedactKeyValue("content", "cat > creds <<EOF\n"+doc.text+"\nEOF"),
			"base64 on a line":    s.Redact("echo " + encoded + " | base64 -d > creds"),
			"base64 env, neutral": s.RedactKeyValue("NOTES_B64", encoded),
		}

		for how, out := range outputs {
			for _, secret := range doc.secrets {
				assert.NotContains(t, out, secret, "%s, %s", name, how)
			}

			assert.NotContains(t, out, encoded[:60], "%s, %s", name, how)
		}
	}
}

// Test_CloudCredentialDocuments_LineByLine redacts each document one line at a time, as a log arrives.
// A private key that spans lines is the one thing this cannot cover: its body lines are not checked.
func Test_CloudCredentialDocuments_LineByLine(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for name, doc := range cloudCredentialDocuments() {
		if name == "github app private key" {
			continue
		}

		var out []string
		for line := range strings.SplitSeq(doc.text, "\n") {
			out = append(out, s.Redact(line))
		}

		for _, secret := range doc.secrets {
			assert.NotContains(t, strings.Join(out, "\n"), secret, name)
		}
	}
}

// Test_Redact_OrdinaryTextIsLeftAlone holds the rules to what they must not touch: prose and build
// output that only happen to have a word or a shape a rule looks for.
func Test_Redact_OrdinaryTextIsLeftAlone(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	hex := func(n int) string { return strings.Repeat("0a1b2c3d4e5f6789", 8)[:n] }

	for _, line := range []string{
		"Press any key to continue",
		"Compiling TokenStore.swift (in target 'App' from project 'App')",
		`{"key": "requires-darwin", "value": ""}`,
		"Account balance check: ok, 3 retries",
		"The monkey jumped: 3 times",
		"error: missing token in header, see docs",
		"--define key=value",
		"Resolving dependency key for package 7",
		"secret santa list is ready",
		`{"id":"a1fb2c","ts":"1732527600000"}`,
		`{"url":"github.com/a/b","sha":"` + hex(40) + `"}`,
		"sonar-scanner: analysing revision " + hex(40),
		"restore cache-key-" + hex(32),
		"TASK" + hex(32),
		"checksum: " + hex(64) + hex(64),
		"out=/Users/vagrant/git/app/build/intermediates/javac/release/classes/com/example/app/feature/login/ui/LoginActivity",
		"commit " + hex(40) + " checked out",
		"eyes.eyeball.x",
	} {
		assert.Equal(t, line, s.Redact(line))
	}
}

// Test_Redact_LabelledValues holds the label rules to what they take: the value, and for a password
// or a secret the rest of the line when the value is not quoted.
func Test_Redact_LabelledValues(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	ph := placeholderShape

	for line, want := range map[string]string{
		"gradle -Psigning.key=abc123SECRET assembleRelease --stacktrace":                  `^gradle -Psigning\.key=` + ph + ` assembleRelease --stacktrace$`,
		"deploy --api-key abc123SECRET --region eu":                                       `^deploy --api-key ` + ph + ` --region eu$`,
		`curl -H "X-Auth-Token: abc123SECRET" https://example.com/api`:                    `^curl -H "X-Auth-Token: ` + ph + `" https://example\.com/api$`,
		`{"password":"abc123SECRET","user":"ci"}`:                                         `^\{"password":` + ph + `,"user":"ci"\}$`,
		`{"apiKey":"abc123SECRET","accountId":"12","user":"ci"}`:                          `^\{"apiKey":` + ph + `,"accountId":` + ph + `,"user":"ci"\}$`,
		"export CLIENT_SECRET=abc123SECRET; ./run.sh":                                     `^export CLIENT_SECRET=` + ph + `$`,
		"db_password: my pass phrase":                                                     `^db_password: ` + ph + `$`,
		`db_password: "my pass phrase" # rotate monthly`:                                  `^db_password: ` + ph + ` # rotate monthly$`,
		"Logging in with password abc123SECRET now":                                       `^Logging in with password ` + ph + ` now$`,
		"the passphrase is abc123SECRET":                                                  `^the passphrase is ` + ph + `$`,
		"login --token abc123SECRET --password abc456SECRET --verbose":                    `^login --token ` + ph + ` --password ` + ph + ` --verbose$`,
		"deploy --token \"$DEPLOY_TOKEN\" --region eu":                                    `^deploy --token "\$DEPLOY_TOKEN" --region eu$`,
		"jarsigner -keystore a.jks -storepass abc123SECRET -keypass abc456SECRET app.apk": `^jarsigner -keystore a\.jks -storepass ` + ph + ` -keypass ` + ph + ` app\.apk$`,
		"docker login -u ci -p abc123SECRET registry.example.com":                         `^docker login -u ci -p ` + ph + ` registry\.example\.com$`,
		"curl -u ci:abc123SECRET https://example.com":                                     `^curl -u ` + ph + ` https://example\.com$`,
		"app:abc123SECRET@tcp(db.internal:3306)/app?parseTime=true":                       `^app:` + ph + `@tcp\(db\.internal:3306\)/app\?parseTime=true$`,
	} {
		got := s.Redact(line)
		assert.Regexp(t, want, got, line)
		assert.NotContains(t, got, "abc123SECRET", line)
		assert.NotContains(t, got, "abc456SECRET", line)
	}

	// What an older client redacted stays as it is, with what follows it.
	for _, line := range []string{
		"deploy --password=<sha256@8605e25c> --verbose",
		"deploy --token <sha256@8605e25c> --region eu",
		`{"apiKey":"<sha256@8605e25c>","user":"bob"}`,
		"client_secret=<sha256@8605e25c>&grant_type=client_credentials",
	} {
		assert.Equal(t, line, s.Redact(line))
	}
}

func Test_Redact_ProviderTokensWithoutALabel(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	r := strings.Repeat

	for name, line := range map[string]string{
		"tailscale auth key":    "tailscale up --authkey tskey-auth-kAbC12CNTRL-" + r("aB3dE6gH", 4),
		"tailscale api key":     "tskey-api-kAbC12CNTRL-" + r("aB3dE6gH", 4),
		"launchdarkly sdk key":  "ld client sdk-1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d",
		"stripe webhook secret": "whsec_" + r("aB3dE6gH", 4),
		"grafana token":         "glsa_" + r("aB3dE6gH", 4) + "_1a2b3c4d",
		"new relic key":         "NRAK-" + r("AB3DE6GH", 3) + "ABC",
		"hubspot token":         "pat-na1-1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d",
		"openai legacy key":     "sk-" + r("aB3dE", 4) + "T3BlbkFJ" + r("aB3dE", 4),
		"chargebee key":         "chargebee live_" + r("aB3dE6gH", 4),
		"aws session token":     "creds IQoJb3JpZ2luX2Vj" + r("Ab1+", 40),
	} {
		assert.NotContains(t, s.Redact(line), "aB3dE6gH", name)
		assert.NotContains(t, s.Redact(line), "1a2b3c4d-5e6f", name)
		assert.NotContains(t, s.Redact(line), "Ab1+Ab1+", name)
		assert.NotContains(t, s.Redact(line), "AB3DE6GH", name)
	}
}

// Test_RedactKeyValue_RandomLookingValues covers the secrets that have neither a shape nor a label:
// in the value of an env they are taken for what they look like, unless the key says they are a hash.
// A random value in one letter case, lower-case letters and digits or upper-case base32, is taken
// as a mixed-case one is; a commit hash its label names and a UUID are not.
func Test_RedactKeyValue_RandomLookingValuesInOneLetterCase(t *testing.T) {
	t.Parallel()

	const (
		lower  = "q7m2x9k4w1z8p3t6r5v0n9b2c7d4f1g8h3j6l5s0"
		base32 = "JBSWY3DPEHPK3PXP4ZRT7YQ2MN5LKV6WX3QH2C7D4E5F6G7HJK2LM3NQ"
		commit = "53ab081f0cf42d42f768c10fef9c0e178e87a0b6"
		uuid   = "1a2b3c4d-5e6f-4a8b-9c0d-1e2f3a4b5c6d"
	)

	s := newSession(t)

	for _, key := range []string{"BUILD_LOG", "SIGNING_SEED"} {
		assert.Equal(t, s.Placeholder(lower), s.RedactKeyValue(key, lower), key)
		assert.Equal(t, "seed "+s.Placeholder(base32), s.RedactKeyValue(key, "seed "+base32), key)
		assert.Equal(t, uuid, s.RedactKeyValue(key, uuid), key)
		assert.Equal(t, "commit "+commit, s.RedactKeyValue(key, "commit "+commit), key)
	}

	assert.Equal(t, commit, s.RedactKeyValue("BITRISE_GIT_COMMIT", commit))
	assert.Equal(t, lower, s.Redact(lower), "a log line is not searched for random strings")
}

func Test_RedactKeyValue_RandomLookingValues(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	hex := func(n int) string { return strings.Repeat("0a1b2c3d4e5f6789", 8)[:n] }
	random := "kJ8sQ2mZ7xT4vB9nR1cW6yH3fD5gL0pAoEiUuY+/M4a="

	for key, value := range map[string]string{
		"DD_API":              hex(32),
		"DATADOG_APP":         hex(40),
		"NETBOX":              hex(40),
		"SLACK_SIGNING":       hex(32),
		"GITHUB_OAUTH_CLIENT": "client " + hex(40) + " loaded",
		"ENCRYPTION":          hex(64),
		"JWT_HS256":           random,
		"SEGMENT_WRITE":       "kJ8sQ2mZ7xT4vB9nR1cW6yH3fD5gL0pAoEiUuY12",
		"gradleEnterpriseX":   random,
	} {
		got := s.RedactKeyValue(key, value)
		assert.NotContains(t, got, hex(32), key)
		assert.NotContains(t, got, random[:20], key)
		assert.NotContains(t, got, "kJ8sQ2mZ7xT4vB9n", key)
	}

	for key, value := range map[string]string{
		"BITRISE_GIT_COMMIT":            hex(40),
		"GIT_CLONE_COMMIT_HASH":         hex(40),
		"GITHUB_SHA":                    hex(40),
		"CI_COMMIT_SHA":                 hex(40),
		"COMMIT_SHA":                    hex(40),
		"buildHash":                     hex(64),
		"configurationCacheFingerprint": hex(64),
		"IMAGE_DIGEST":                  "sha256:" + hex(64),
		"BITRISE_BUILD_SLUG":            "1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d",
		"BITRISE_APP_SLUG":              hex(16),
		"GRADLE_VERSION":                "8.10.2",
		"TRACE_ID":                      hex(32),
		"DOCKER_IMAGE":                  "registry.example.com/app@sha256:" + hex(64),
		"NPM_INTEGRITY":                 "sha512-" + random,
		"REQUEST_UUID_LIST":             "1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d,2a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d",
		"JAVA_HOME":                     "/Library/Java/JavaVirtualMachines/temurin-17.jdk/Contents/Home",
		"PATH":                          "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/Users/vagrant/.bitrise/tools:/opt/homebrew/bin",
		"BITRISE_SOURCE_DIR":            "/Users/vagrant/git/apps/MyVeryLongApplicationName2024/ios/SomeDeeplyNestedModule42",
		"GRADLE_OPTS":                   "-Xmx4g -XX:MaxMetaspaceSize=1g -Dorg.gradle.daemon=false -Dkotlin.compiler.execution.strategy=in-process",
		"XCODE_SCHEME":                  "MyVeryLongApplicationSchemeNameForStaging2024Release",
	} {
		assert.Equal(t, value, s.RedactKeyValue(key, value), key)
	}

	// In a line there is no key to say what a long string is, so it is left alone there.
	line := "resolved " + hex(40) + " and " + random
	assert.Equal(t, line, s.Redact(line))
}

// Test_Redact_SampleLogsStayReadable fails when the rules start taking ordinary build output: the
// sample logs hold no secrets, so every line redaction changes is a line it should not have.
func Test_Redact_SampleLogsStayReadable(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	files, err := filepath.Glob("testdata/buildlogs/*.gz")
	require.NoError(t, err)
	require.NotEmpty(t, files)

	for _, file := range files {
		fh, err := os.Open(file)
		require.NoError(t, err)

		zr, err := gzip.NewReader(fh)
		require.NoError(t, err)

		sc := bufio.NewScanner(zr)
		sc.Buffer(make([]byte, 1<<20), 64<<20)

		lines, changed := 0, 0

		for sc.Scan() {
			lines++

			if l := sc.Text(); s.Redact(l) != l {
				changed++
			}
		}

		require.NoError(t, sc.Err())
		require.NoError(t, fh.Close())
		assert.LessOrEqual(t, 1000*changed, 5*lines, "%s: %d of %d lines changed", file, changed, lines)
	}
}

// mobileCases are the ways the tools of a mobile build are given a secret: on a command line, in a
// config file a step prints, in an env. Each has the secret it must not show.
func mobileCases() map[string][2]string {
	r := strings.Repeat

	return map[string][2]string{
		// iOS
		"security unlock-keychain":     {"security unlock-keychain -p abc123SECRET ~/Library/Keychains/build.keychain-db", "abc123SECRET"},
		"security create-keychain":     {"security create-keychain -p abc123SECRET build.keychain", "abc123SECRET"},
		"security import p12":          {"security import cert.p12 -k build.keychain -P abc123SECRET -T /usr/bin/codesign", "abc123SECRET"},
		"security partition list":      {"security set-key-partition-list -S apple-tool:,apple: -s -k abc123SECRET build.keychain", "abc123SECRET"},
		"altool app-specific password": {"xcrun altool --upload-app -f App.ipa -u dev@example.com -p abcd-efgh-ijkl-mnop", "abcd-efgh-ijkl-mnop"},
		"notarytool password":          {"xcrun notarytool submit App.zip --apple-id dev@example.com --password abcd-efgh-ijkl-mnop --team-id ABCDE12345", "abcd-efgh-ijkl-mnop"},
		"app-specific password alone":  {"using app specific password abcd-efgh-ijkl-mnop for upload", "abcd-efgh-ijkl-mnop"},
		"openssl pkcs12 passin":        {"openssl pkcs12 -in cert.p12 -nodes -passin pass:abc123SECRET -out cert.pem", "abc123SECRET"},
		"openssl passout":              {"openssl pkcs12 -export -out cert.p12 -passout pass:abc123SECRET", "abc123SECRET"},
		"fastlane match basic auth":    {"MATCH_GIT_BASIC_AUTHORIZATION=" + "ZGV2OmFiYzEyM1NFQ1JFVA==", "ZGV2OmFiYzEyM1NFQ1JFVA"},
		"netrc":                        {"machine api.github.com login ci password abc123SECRET", "abc123SECRET"},
		"plist key and string":         {"<key>CodePushDeploymentKey</key><string>abc123SECRETabc123SECRET</string>", "abc123SECRET"},
		"plist api key":                {"\t<key>API_KEY</key>\n\t<string>abc123SECRETabc123SECRET</string>", "abc123SECRET"},
		"cocoapods token url":          {"pod repo add private https://abc123SECRET@github.com/acme/specs.git", "abc123SECRET"},
		// Android and Gradle
		"gradle injected store pass": {"./gradlew assembleRelease -Pandroid.injected.signing.store.password=abc123SECRET -Pandroid.injected.signing.key.alias=release", "abc123SECRET"},
		"groovy signing config":      {`        storePassword "abc123SECRET"`, "abc123SECRET"},
		"groovy key password":        {`        keyPassword 'abc123SECRET'`, "abc123SECRET"},
		"kotlin signing config":      {`        storePassword = "abc123SECRET"`, "abc123SECRET"},
		"gradle.properties publish":  {"gradle.publish.key=abc123SECRET", "abc123SECRET"},
		"gradle.properties secret":   {"gradle.publish.secret=abc123SECRET", "abc123SECRET"},
		"gradle signing password":    {"signing.password=abc123SECRET", "abc123SECRET"},
		"gradle proxy password":      {"systemProp.https.proxyPassword=abc123SECRET", "abc123SECRET"},
		"maven publish password":     {"ORG_GRADLE_PROJECT_mavenCentralPassword=abc123SECRET ./gradlew publish", "abc123SECRET"},
		"apksigner":                  {"apksigner sign --ks release.jks --ks-pass pass:abc123SECRET --key-pass pass:abc456SECRET app.apk", "abc123SECRET"},
		"keytool":                    {"keytool -list -v -keystore release.jks -storepass abc123SECRET", "abc123SECRET"},
		"android string resource":    {`    <string name="mapbox_access_token">abc123SECRETabc123SECRET</string>`, "abc123SECRET"},
		"android manifest meta-data": {`<meta-data android:name="com.example.API_KEY" android:value="abc123SECRETabc123SECRET" />`, "abc123SECRET"},
		"mapbox secret token":        {"MAPBOX_DOWNLOADS=sk.eyJ1IjoiYWNtZSIsImEiOiJjabc123SECRET" + r("a1B2", 6) + "." + r("c3D4", 6), "abc123SECRET"},
		"sentry auth token":          {"sentry-cli login with sntrys_" + r("abc123SECRETa1B2", 4), "abc123SECRET"},
		"sentry properties":          {"auth.token=abc123SECRETabc123SECRET", "abc123SECRET"},
		// React Native and JavaScript tooling
		"npmrc auth token":   {"//registry.npmjs.org/:_authToken=abc123SECRET", "abc123SECRET"},
		"npmrc legacy auth":  {"_auth=" + "ZGV2OmFiYzEyM1NFQ1JFVA==", "ZGV2OmFiYzEyM1NFQ1JFVA"},
		"yarnrc auth token":  {`npmAuthToken: "abc123SECRET"`, "abc123SECRET"},
		"appcenter login":    {"appcenter login --token abc123SECRETabc123SECRETabc123SECRET", "abc123SECRET"},
		"code push key flag": {"appcenter codepush release-react -a acme/app --deployment-key abc123SECRET", "abc123SECRET"},
		"expo token env":     {"EXPO_TOKEN=abc123SECRET npx eas build", "abc123SECRET"},
		"dotenv line":        {"SEGMENT_WRITE_KEY=abc123SECRET", "abc123SECRET"},
		// ccache
		"ccache http storage":     {"remote_storage = http://ci:abc123SECRET@cache.example.com/ccache", "abc123SECRET"},
		"ccache bearer token":     {"CCACHE_REMOTE_STORAGE=https://cache.example.com|bearer-token=abc123SECRET|read-only=true", "abc123SECRET"},
		"ccache redis storage":    {"secondary_storage = redis://default:abc123SECRET@redis.example.com:6379", "abc123SECRET"},
		"ccache header attribute": {"remote_storage = http://cache.example.com|header=Authorization=Bearer abc123SECRETabc123", "abc123SECRET"},
		// Bazel
		"bazel remote header":     {"bazel build //... --remote_header=authorization=Bearer abc123SECRETabc123 --remote_cache=grpcs://cache.example.com", "abc123SECRET"},
		"bazel api key header":    {"build --remote_header=x-buildbuddy-api-key=abc123SECRET", "abc123SECRET"},
		"bazel bes header":        {"--bes_header=x-api-key=abc123SECRET --bes_backend=grpcs://bes.example.com", "abc123SECRET"},
		"bazel cache url":         {"--remote_cache=https://ci:abc123SECRET@cache.example.com", "abc123SECRET"},
		"bazel action env":        {"--action_env=GITHUB_TOKEN=abc123SECRET --repo_env=NPM_TOKEN=abc456SECRET", "abc123SECRET"},
		"bazel define":            {"--define=API_KEY=abc123SECRET --define=version=1.2.3", "abc123SECRET"},
		"bazelrc downloader auth": {"common --downloader_config=cfg --repo_env=ARTIFACTORY_PASSWORD=abc123SECRET", "abc123SECRET"},
	}
}

func Test_Redact_MobileBuildTools(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for name, c := range mobileCases() {
		assert.NotContains(t, s.Redact(c[0]), c[1], name)
	}
}

// Test_Redact_ValueForms holds the label rules to the forms a value is written in: other assignment
// operators, shell quoting, lists and maps, a scheme word, a suffix on the label.
func Test_Redact_ValueForms(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for _, line := range []string{
		"API_TOKEN := Zq7mXw3pLk9vTr4n",
		"NPM_TOKEN ?= Zq7mXw3pLk9vTr4n",
		`api_key := "Zq7mXw3pLk9vTr4n"`,
		"if token == Zq7mXw3pLk9vTr4n then",
		`+ mysql --password='Zq7mXw3p'\''Lk9vTr4n' -h db`,
		`+ deploy --token 'Zq7mXw3p'\''Lk9vTr4n' prod`,
		`+ export API_TOKEN=$'Zq7mXw3p\nLk9vTr4n'`,
		`token="Zq7mXw3p""Lk9vTr4n"`,
		"mysql --password Zq7mXw3p,Lk9vTr4n -h db",
		"deploy --api-key Zq7mXw3p;Lk9vTr4n",
		`{"tokens":["Zq7mXw3pLk9vTr4n","Lk9vTr4nZq7mXw3p"]}`,
		`{"token":{"value":"Zq7mXw3pLk9vTr4n"}}`,
		`api_key = ["Zq7mXw3pLk9vTr4n"]`,
		"mvn sonar:sonar -Dsonar.login=36b3216fdaeeb975729fae9Zq7mXw3p12aabfe22"[:0] + "mvn sonar:sonar -Dsonar.login=" + strings.Repeat("0a1b2c3d", 5),
		"token_value=Zq7mXw3pLk9vTr4n",
		"tokens[0]=Zq7mXw3pLk9vTr4n",
		`"tokenValue":"Zq7mXw3pLk9vTr4n"`,
		"Ocp-Apim-Subscription-Key: Zq7mXw3pLk9vTr4n",
		"FCM_SERVER_KEY=Zq7mXw3pLk9vTr4n",
		"jwt_key=Zq7mXw3pLk9vTr4n",
		"keytool -importkeystore -destkeypass Zq7mXw3pLk9vTr4n -srckeypass Lk9vTr4nZq7mXw3p",
		"bob:Zq7mXw3p@Lk9vTr4n@tcp(db:3306)/app",
		`curl -u "bob:Zq7mXw3p Lk9vTr4n" https://example.com`,
		"podman login -u ci -p Zq7mXw3pLk9vTr4n registry.example.com",
		"aws configure set aws_secret_access_key Zq7mXw3pLk9vTr4nZq7mXw3pLk9vTr4nZq7mXw3p",
		"npm config set //registry.npmjs.org/:_authToken Zq7mXw3pLk9vTr4n",
		"The password is: Zq7mXw3pLk9vTr4n",
		"password -> Zq7mXw3pLk9vTr4n",
		"X-Auth-Token: Bearer Zq7mXw3pLk9vTr4n",
		"whsec_Zq7mXw3p+Lk9vTr4n/Zq7mXw3pLk9vTr4n=",
	} {
		got := s.Redact(line)
		assert.NotContains(t, got, "Zq7mXw3p", line)
		assert.NotContains(t, got, "Lk9vTr4n", line)
		assert.NotContains(t, got, "0a1b2c3d0a1b2c3d", line)
	}

	for key, redacted := range map[string]bool{
		"tokenValue": true, "masterKey": true, "deployKey": true, "storageAccountKey": true, "MASTERKEY": true,
		"buildNumber": false, "PWD": false, "OLDPWD": false, "GIT_ASKPASS": false, "COMPASS": false,
	} {
		got := s.RedactKeyValue(key, "plain-value")
		assert.Equal(t, redacted, got != "plain-value", key)
	}

	for key, value := range map[string]string{
		"DEPLOYER":            "0x" + strings.Repeat("0a1b2c3d", 8),
		"DIGITALOCEAN_ACCESS": "dop_v1_" + strings.Repeat("0a1b2c3d", 8),
	} {
		assert.NotContains(t, s.RedactKeyValue(key, value), "0a1b2c3d0a1b2c3d", key)
	}
}

// Test_Redact_QuotesDoNotEndAValue: a quote around the name of an option, or inside a value, is no
// reason to stop; only the quote that closes the string a value stands in is left where it is.
func Test_Redact_QuotesDoNotEndAValue(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	ph := placeholderShape

	for _, line := range []string{
		`exec: "deploy" "--password" "Zq7mXw3pLk9vTr4n"`,
		`deploy '--password' 'Zq7mXw3pLk9vTr4n'`,
		`["deploy","--token","Zq7mXw3pLk9vTr4n"]`,
		`[deploy, --token, Zq7mXw3pLk9vTr4n]`,
		`args: ["--api-key", "Zq7mXw3pLk9vTr4n", "--region", "eu"]`,
		`"docker" "login" "-u" "ci" "-p" "Zq7mXw3pLk9vTr4n"`,
		`"jarsigner" "-storepass" "Zq7mXw3pLk9vTr4n" "app.apk"`,
		`"security" "unlock-keychain" "-p" "Zq7mXw3pLk9vTr4n" "build.keychain"`,
		`deploy --token Zq7mXw3p"Lk9vTr4n --region eu`,
		`deploy --token Zq7mXw3p'Lk9vTr4n`,
		`token=Zq7mXw3p"Lk9vTr4n`,
		`api_key: Zq7mXw3p'Lk9vTr4n'x`,
	} {
		got := s.Redact(line)
		assert.NotContains(t, got, "Zq7mXw3p", line)
		assert.NotContains(t, got, "Lk9vTr4n", line)
	}

	// The quote that closes the string around a value stays, and so does what follows it.
	for line, want := range map[string]string{
		`curl -H "X-Auth-Token: abc123SECRET" https://example.com/api`: `^curl -H "X-Auth-Token: ` + ph + `" https://example\.com/api$`,
		`args: ["--api-key", "abc123SECRET", "--region", "eu"]`:        `^args: \["--api-key", ` + ph + `, "--region", "eu"\]$`,
		`sh -c 'deploy --token abc123SECRET' && echo done`:             `^sh -c 'deploy --token ` + ph + `' && echo done$`,
	} {
		assert.Regexp(t, want, s.Redact(line), line)
	}
}

// A shell word that starts unquoted goes on through a quoted part glued to it, spaces in the quotes
// included, and ends where a space outside quotes does. A quote followed by a comma or a closing
// bracket closes the string the value stands in, as in JSON.
func Test_Redact_AnUnquotedValueGoesOnThroughQuotes(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	ph := placeholderShape

	for line, want := range map[string]string{
		`docker login -u ci -p abc" TAIL99" registry.example.com`: `^docker login -u ci -p ` + ph + ` registry\.example\.com$`,
		`curl -u ci:abc' TAIL99' https://example.com`:             `^curl -u ` + ph + ` https://example\.com$`,
		`deploy --token abc" TAIL99"x --region eu`:                `^deploy --token ` + ph + ` --region eu$`,
		`deploy --api-key abc' TAIL99' --region eu`:               `^deploy --api-key ` + ph + ` --region eu$`,
		`token=abc" TAIL99",user=ci`:                              `^token=` + ph + `,user=ci$`,
		`api_key: abc'; TAIL99' next`:                             `^api_key: ` + ph + ` next$`,
		"token=abc\" TAIL99\nnext\" line":                         `^token=` + ph + `" TAIL99\nnext" line$`,
		`["--token=abc","--verbose"]`:                             `^\["--token=` + ph + `","--verbose"\]$`,
		`{"msg":"password changed","user":"ci"}`:                  `^\{"msg":"password changed","user":"ci"\}$`,
	} {
		assert.Regexp(t, want, s.Redact(line), line)
		assert.Regexp(t, want, s.RedactKeyValue("BUILD_LOG", line), line)
	}
}

// Test_RedactKeyValue_OrdinaryEnvsAreLeftAlone holds the key-name rules, the label rules and the
// random-looking-value rule to the envs of a build machine that hold nothing secret.
func Test_RedactKeyValue_OrdinaryEnvsAreLeftAlone(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	sha := strings.Repeat("0a1b2c3d", 5)
	sha256 := strings.Repeat("0a1b2c3d", 8)

	for key, value := range map[string]string{
		"PWD":                                "/Users/vagrant/git",
		"OLDPWD":                             "/Users/vagrant",
		"GIT_ASKPASS":                        "/usr/local/bin/askpass",
		"BYPASS":                             "true",
		"BITRISE_TEST_RESULT_DIR":            "/var/folders/6q/wgy6jtp12w5gzgm9lzcglpqw0000gn/T/test_results2163349517",
		"METRO_CACHE_DIR":                    "/var/folders/6q/wgy6jtp12w5gzgm9lzcglpqw0000gn/T/metro-cache-2G7k9QxP1",
		"S3_ARTIFACT":                        "s3://bucket/builds/" + sha + "/ExampleApp.ipa",
		"NX_BASE":                            sha,
		"NX_HEAD":                            sha,
		"SENTRY_RELEASE":                     sha,
		"npm_package_gitHead":                sha,
		"BUILD_SOURCEVERSION":                sha,
		"GITSHA":                             sha,
		"CHECKSUMS":                          sha256,
		"MERGE_BASE":                         sha,
		"buildCacheKey":                      sha256[:32],
		"configurationCacheKey":              sha256,
		"CERT_THUMBPRINT":                    strings.ToUpper(sha),
		"DEVICE_UDID":                        "00008030-" + strings.ToUpper(sha[:16]),
		"EXPANDED_CODE_SIGN_IDENTITY":        strings.ToUpper(sha),
		"SSH_KNOWN_HOSTS":                    "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
		"CUSTOM_CA_CERT":                     "-----BEGIN CERTIFICATE-----\nMIIDdzCCAl+gAwIBAgIEAgAAuTANBgkqhkiG9w0BAQUFADBaMQswCQYDVQQGEwJJ\n-----END CERTIFICATE-----",
		"DD_TAGS":                            "env:ci,git.commit.sha:" + sha,
		"OTEL_RESOURCE_ATTRIBUTES":           "service.name=ci,vcs.commit=" + sha,
		"GITHUB_EVENT_HEAD":                  `{"ref":"main","sha":"` + sha + `"}`,
		"IMAGE_DIGEST_LINE":                  "sha256: " + sha256,
		"GOSUM":                              "h1:kJ8sQ2mZ7xT4vB9nR1cW6yH3fD5gL0pAoEiUuY+/M4a=",
		"GIT_CONFIG_KEY_0":                   "safe.directory",
		"is_key_unique":                      "true",
		"CACHE_KEY_PREFIX":                   "gradle-v2",
		"RESTORE_KEYS":                       "gradle-v2-",
		"android.injected.signing.key.alias": "upload",
		"AUTH_TYPE":                          "oidc",
		"AUTH_URL":                           "https://login.example.com/oauth2",
		"POSTGRES_HOST_AUTH_METHOD":          "trust",
		"NPM_CONFIG_ALWAYS_AUTH":             "true",
		"SALT_ROUNDS":                        "10",
		"HMAC_ALGORITHM":                     "sha256",
		"COOKIE_DOMAIN":                      "example.com",
		"TOKEN_EXPIRY_SECONDS":               "3600",
		"MYSQL_ALLOW_EMPTY_PASSWORD":         "yes",
		"LLM_CONFIG":                         `{"model":"m","max_tokens":4096,"stream":true}`,
		"CORS_CONFIG":                        `{"origin":"*","credentials":true}`,
		"BAZEL_BUILD_OPTS":                   "--google_default_credentials --remote_timeout=120",
	} {
		assert.Equal(t, value, s.RedactKeyValue(key, value), key)
	}
}

// Test_Redact_OrdinaryToolOutputIsLeftAlone: what build tools print about passwords, tokens and keys
// when there is none in the line.
func Test_Redact_OrdinaryToolOutputIsLeftAlone(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for _, line := range []string{
		"Keychain password is not set, using an empty password",
		"Keystore was tampered with, or password was incorrect",
		"remote: Support for password authentication was removed on August 13, 2021.",
		"WARNING! Your password will be stored unencrypted in /root/.docker/config.json.",
		"sudo: a password is required",
		`FATAL:  password authentication failed for user "ci"`,
		"password too short is rejected",
		"docker login -u ci-bot --password-stdin ghcr.io",
		"security set-key-partition-list -S apple-tool:,apple: -s build.keychain",
		"envman add --key BITRISE_IPA_PATH --value /tmp/App.ipa",
		"bazel build //... --google_default_credentials --remote_timeout=120",
		"kubectl get secret api-token -o yaml",
		"secret/api-token configured",
		"brew install git-secrets gnupg",
		"✓ test_deleteSecretRefreshSessionWhenMapItemThenMigrateProfile() (0.140 seconds)",
		`{"enabled":true,"secret":false}`,
		"(using password: YES)",
		"  token: ${{ secrets.GITHUB_TOKEN }}",
		"overwrite_key=1",
		`{"model":"m","max_tokens":4096}`,
	} {
		assert.Equal(t, line, s.Redact(line))
	}
}

// ordinaryEntry is one entry of the corpora in testdata/ordinary: a log line, or an env key and value.
type ordinaryEntry struct {
	Cat string `json:"cat"`
	K   string `json:"k"`
	V   string `json:"v"`
}

func ordinaryEntries(t *testing.T, file string) []ordinaryEntry {
	t.Helper()

	fh, err := os.Open(filepath.Join("testdata", "ordinary", file))
	require.NoError(t, err)

	defer fh.Close()

	var entries []ordinaryEntry

	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 1<<20), 16<<20)

	for sc.Scan() {
		var entry ordinaryEntry

		require.NoError(t, json.Unmarshal(sc.Bytes(), &entry))

		entries = append(entries, entry)
	}

	require.NoError(t, sc.Err())
	require.NotEmpty(t, entries)

	return entries
}

// requireMostlyUnchanged fails when redact changes more than the ceiling, in thousandths, of the
// entries, and says which kinds of entry it changed most.
func requireMostlyUnchanged(t *testing.T, entries []ordinaryEntry, ceiling int, redact func(ordinaryEntry) string) {
	t.Helper()

	changed, byKind := 0, map[string]int{}

	for _, entry := range entries {
		if redact(entry) != entry.V {
			changed++
			byKind[entry.Cat]++
		}
	}

	t.Logf("%d of %d changed (%.1f%%)", changed, len(entries), 100*float64(changed)/float64(len(entries)))
	assert.LessOrEqual(t, 1000*changed, ceiling*len(entries), "changed by kind: %v", byKind)
}

// Test_OrdinaryLogLinesStayReadable and Test_OrdinaryEnvValuesStayReadable hold redaction to a ceiling
// on what it takes from build output and environments that hold no secret. Lower a ceiling when the
// rules get better; raising one needs a reason.
func Test_OrdinaryLogLinesStayReadable(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	requireMostlyUnchanged(t, ordinaryEntries(t, "lines.jsonl"), 30, func(e ordinaryEntry) string { return s.Redact(e.V) })
}

func Test_OrdinaryEnvValuesStayReadable(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	requireMostlyUnchanged(t, ordinaryEntries(t, "env.jsonl"), 60, func(e ordinaryEntry) string { return s.RedactKeyValue(e.K, e.V) })
}

// The shapes below are what the label rules changed most often in anonymized build logs without a secret in sight.
func Test_Redact_CodeAndMaskedValuesAreLeftAlone(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for _, line := range leftAloneAfterALabel() {
		assert.Equal(t, line, s.Redact(line))
	}
}

func leftAloneAfterALabel() []string {
	return []string{
		"- api_token: [REDACTED]",
		"- keystore_password: [REDACTED]",
		`$ uploader "--token" "[REDACTED]" "--appKey" "[REDACTED]"`,
		"map[ACCESS_TOKEN:[REDACTED] API_URL:[REDACTED] ANDROID_HOME:/opt/android-sdk]",
		"SIGNING_PASSWORD:[REDACTED] SOURCE_DIR:/workspace/src STACK:linux",
		"security unlock-keychain -p [REDACTED] /Users/ci/Library/Keychains/login.keychain-db",
		"Authorization: Bearer [REDACTED]",
		"- password: ********",
		"- secret_access_key: <unset>",
		"STORE_PASSWORD: unset",
		"DEPLOY_TOKEN: BUILD_STATUS:0 CI:true",
		"> Task :core:credentials:preBuild UP-TO-DATE",
		"> Task :feature:resetpassword:compileDebugKotlin FROM-CACHE",
		"> Task :feature:resetpassword:impl:processDebugManifest",
		"> Task :lib:authorization:generateDebugRFile",
		"> Task :feature:tokens:lint",
		"  19 |         session.refreshToken = newValue",
		"  27 |         let upload = Uploader(token: token, retries: retries)",
		"  31 |     func update(branch: String, token: String) async throws {",
		"  44 |     var searchTokens: [SearchToken]",
		"  52 |         store.accessToken = credentials.accessToken",
		"  60 |         let password = try vault.load(key: Keys.savedPassword),",
		"  61 |             var clientSecret = params[\"clientSecret\"] as? String",
		"warning: 'load(id:token:queue:done:)' is deprecated: Use load(id:token:queue:) async instead",
		"note: add '@MainActor' to make instance method 'open(page:onToken:)' part of global actor 'MainActor'",
		"+ (void)applicationDidRegisterWithDeviceToken:(NSData *)deviceToken;",
		"Test case 'FormTests/rejectsShort(password:)' passed on 'Clone 1 of iPhone 17'",
		"OrderReply(orderId: \"o-1\", clientSecret: nil, displayName: nil)",
		"    onRenew(useToken: @escaping (String) -> Void)",
		"e: Form.kt:21:9 'fun submitOld(password: String, attempt: Int)' is deprecated",
		"The password disclaimer is shown before the form",
		"shows the password screen after a lockout",
		"Test test_theSaveButtonStaysDisabledUntilEveryFieldIsValid2 passed",
		"$ uploader --token <unset> --api-key <unset>",
		"Authorization: ****",
		"Authorization: Bearer ****",
		"security unlock-keychain -p <unset> login.keychain-db",
		"npm config set //registry.example.com/:_authToken [REDACTED]",
		"aws configure set aws_secret_access_key [REDACTED]",
		"> Task :core:credentials:impl:lint",
		"> Task :lib:authorization:impl:bundleLibRuntimeToDirDebug",
		"> Task :app:authorization:classes",
		"  12 |     var password: Data",
		"  14 |         if password == nil {",
		"  16 |         let token = try! fetch()",
		`fetch(url, {"credentials":"omit"})`,
		"implementation androidx.credentials:credentials:1.5.0",
		"no password is set.",
		"The passphrase is cached",
		"Authorization: Bearer $API_TOKEN",
		"Authorization: $API_TOKEN",
		`curl -H "Authorization: Bearer ${API_TOKEN}" https://example.com`,
		`curl -H 'Authorization: token "$GITHUB_TOKEN"' https://example.com`,
		"deploy --token $(cat token.txt) --verbose",
		"export API_KEY=$(vault read -field=key secret/ci)",
		"password: $(pass show db/ci)",
		"token=",
		"token_type: bearer",
		`{"token_endpoint":"https://auth.example.com/oauth/token"}`,
		"    #4 0x51c2 in Reader.open(password: Swift.String) -> () at /Users/ci/src/Reader/Open.swift:212",
		"STORE_PASSWORD:[REDACTED] BUILD_NUMBER:6810 CI:true",
		"STORE_PASSWORD: BUILD_STATUS:0 CI:true",
		"bazel build --google_default_credentials --remote_timeout=120 --jobs=16",
		"password: ${{ secrets.DB_PASSWORD_2 }}",
		"password: $(aws ssm get-parameter --name /app/db --region eu-west-1)",
		"password: testPassword",
		"password: checkMate",
		"credentials: admin:test",
	}
}

// A label takes a value from its own line only.
func Test_Redact_ALabelDoesNotReachIntoTheNextLine(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for _, text := range []string{
		"token=\necho next line",
		"Password: \necho next line\n",
		"api_key:\t\n  retries: 12345",
		"client_secret = \r\nnextValue99",
		"_auth=\nregistry=https://registry.example.com",
		"Generating keychain password\n==> Installing dependencies",
		"Checking client secret\n==> Downloading archive",
		"Fetching token\n=== BUILD TARGET App ===",
		"Token\n=====",
		"Enter the password\nhunter2 is not it",
		"Checking authorization\n==> Downloading archive",
		"Proxy-Authorization\n=====",
		"Authorization:\nContent-Type: application/json",
	} {
		assert.Equal(t, text, s.Redact(text))
		assert.Equal(t, text, s.RedactKeyValue("content", text))
	}

	assert.Regexp(t, `^password: <hmac@[0-9a-f]{8}>\nline two" tail$`, s.Redact("password: \"abc\nline two\" tail"))
	assert.Regexp(t, `^token: <hmac@[0-9a-f]{8}>\necho 'done'$`, s.Redact("token: 'abc\necho 'done'"))
	assert.Regexp(t, `^token: <hmac@[0-9a-f]{8}> next$`, s.Redact(`token: "abc def" next`))
}

// A bare key is a label in a URL query only; elsewhere it names cache keys and key files.
func Test_Redact_AKeyInAURLQuery(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	assert.Regexp(t, `^curl https://maps\.example\.com/x\?key=<hmac@[0-9a-f]{8}>&z=12$`,
		s.Redact("curl https://maps.example.com/x?key=abc123def456ghi789&z=12"))
	assert.Regexp(t, `^GET /x\?a=1&key=<hmac@[0-9a-f]{8}>$`, s.Redact("GET /x?a=1&key=abc123def456"))
	assert.Regexp(t, `^https://maps\.example\.com/x\?key=<hmac@[0-9a-f]{8}>$`, s.RedactKeyValue("MAPS_URL", "https://maps.example.com/x?key=abc123def456"))

	for _, line := range []string{"key: abc123def456ghi789", "--key abc123def456ghi789", "restore key=gradle-v2", "/x?monkey=abc123"} {
		assert.Equal(t, line, s.Redact(line))
	}
}

// The URL of a webhook, or one named a secret, is the secret: its token sits in the path, with no label.
func Test_RedactKeyValue_SecretURLs(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	hook := "https://ci.example.com/hook/abc123def456"
	for _, key := range []string{"SECRET_URL", "WEBHOOK_SECRET_URL", "SLACK_WEBHOOK_URL", "TEAMS_WEBHOOK", "discordWebhookUri"} {
		assert.Equal(t, s.Placeholder(hook), s.RedactKeyValue(key, hook), key)
	}

	for key, value := range map[string]string{
		"TOKEN_URL": "https://auth.example.com/token", "API_TOKEN_NAME": "release-bot", "SECRET_PREFIX": "prod_",
		"WEBHOOK_ENABLED": "true", "WEBHOOK_NAME": "release-notes",
	} {
		assert.Equal(t, value, s.RedactKeyValue(key, value), key)
	}
}

// A token keeps being one with a suffix as env names have it.
func Test_Redact_ATokenLabelMayHaveASuffix(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for _, label := range []string{"NPM_TOKEN_RO=", "access_token_v2=", "export GITHUB_TOKEN_2=", "DEPLOY_TOKEN_EU_WEST: ", "token-V2: ", "TOKEN_PROD="} {
		assert.Regexp(t, "^"+regexp.QuoteMeta(label)+`<hmac@[0-9a-f]{8}>$`, s.Redact(label+"abc123def456"))
	}

	for _, line := range []string{"token_type: bearer", "tokens_used: 15234", "TOKEN_EXPIRY_SECONDS=upload", "token_endpoint: https://auth.example.com/token",
		"TOKEN_TYPE=bearer", "TOKEN_URL=https://auth.example.com/t", "TOKEN_TTL=3600s", "TOKEN_ID=abc123",
	} {
		assert.Equal(t, line, s.Redact(line))
	}
}

func Test_Redact_KeyPasswordSecretAndCredentialLabelsMayHaveASuffix(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for _, label := range []string{
		"API_KEY_PROD: ", "signing_key_v2=", "DB_PASSWORD_STAGING=", "db_passphrase_old: ", "CLIENT_SECRET_EU=",
		"client_secret_id_dev: ", "AWS_SECRET_KEY_US_EAST=", "GCP_CREDENTIALS_QA=", "GITHUB_PAT_CI: ",
	} {
		for _, got := range []string{s.Redact(label + "abc123def"), s.RedactKeyValue("BUILD_LOG", label+"abc123def")} {
			assert.Regexp(t, "^"+regexp.QuoteMeta(label)+placeholderShape+`$`, got, label)
		}
	}

	for _, line := range []string{
		"key_type: rsa4096x", "password_length: 12345", "secret_name: prod-db-1", "KEY_ID=abc123def", "PASSWORD_URL=https://vault.example.com/p1",
		"api_key_prefix: abc123def", "DB_PASSWORD_FILE=/run/secrets/db1", "credentials_path: /tmp/c1.json",
	} {
		assert.Equal(t, line, s.Redact(line))
		assert.Equal(t, line, s.RedactKeyValue("BUILD_LOG", line))
	}
}

func Test_Redact_ValuesThatLookLikeCodeButAreNot(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for line, secret := range map[string]string{
		"- api_token: a1b2c3d4e5f6a7b8":                                                "a1b2c3d4e5f6a7b8",
		"password: hunter":                                                             "hunter",
		"password=Tr0ub4dor&3":                                                         "Tr0ub4dor",
		"let token = \"k3y-9f8e7d6c5b4a\"":                                             "k3y-9f8e7d6c5b4a",
		"client.login(token: \"9f8e7d6c5b4a3210\")":                                    "9f8e7d6c5b4a3210",
		"TOKEN: supersecretvalue":                                                      "supersecretvalue",
		"with password hunter2 for the keychain":                                       "hunter2",
		"the password is hunter":                                                       "hunter",
		"app specific password abcd-efgh-ijkl-mnop set":                                "abcd-efgh-ijkl-mnop",
		"security unlock-keychain -p s3cr3tpw login":                                   "s3cr3tpw",
		`Token: Optional("9f8e7d6c5b4a3210ffee")`:                                      "9f8e7d6c5b4a3210ffee",
		`password: Optional("hunter2")`:                                                "hunter2",
		"password=Pass(word)99":                                                        "word)99",
		"GITHUB_TOKEN: NPM_TOKEN:abc123secretXYZ789":                                   "abc123secretXYZ789",
		"PASSWORD: DB_PASSWORD:hunter2":                                                "hunter2",
		"password: ADMIN:hunter2":                                                      "hunter2",
		"curl -u [REDACTED]:s3cretRuntime99 https://example.com":                       "s3cretRuntime99",
		"docker login -u bob -p [REDACTED]s3cret99":                                    "s3cret99",
		"password: ***hunter2":                                                         "hunter2",
		"api_key=***1234abcd5678":                                                      "1234abcd5678",
		"credentials=admin:hunter":                                                     "hunter",
		"token=xoxb:abcdef":                                                            "abcdef",
		"password: admin:superSecret!":                                                 "superSecret",
		"Authorization: Bearer abc123def456[REDACTED]":                                 "abc123def456",
		"password: @dmin#2024":                                                         "dmin#2024",
		"api_key=aBcDeFgHiJkLmNoPqRsT":                                                 "aBcDeFgHiJkLmNoPqRsT",
		"key: test_ouox4i5z4zqduflhyhirwc44kxypgxba":                                   "ouox4i5z4zqduflhyhirwc44kxypgxba",
		"credentials=admin:AdminPass":                                                  "AdminPass",
		"password: admin:superSecret":                                                  "superSecret",
		"with password PqgbtguA":                                                       "PqgbtguA",
		"Authorization:xTEZirbR":                                                       "xTEZirbR",
		`password: Optional(\"hunter2\")`:                                              "hunter2",
		"password: Optional(s3cr3tValue99)":                                            "s3cr3tValue99",
		`password = self.cfg.pw ?? "hunter2"`:                                          "hunter2",
		`password: ENV["DB_PASSWORD"] || "fallback123"`:                                "fallback123",
		`password: nil, pin: "8271"`:                                                   "8271",
		"password=)yDYAROp7nu2":                                                        "yDYAROp7nu2",
		"--token -L065oBhDkv_B7mrXX6a5JHxIBQzDsy4":                                     "L065oBhDkv_B7mrXX6a5JHxIBQzDsy4",
		"the password is @sI9M^DHI2T8bzFM":                                             "sI9M^DHI2T8bzFM",
		"the password is Tr0ub4dor&3":                                                  "&3",
		"with password Tr0u,b4dor":                                                     "b4dor",
		"token: [REDACTED]-9f8a7b6c5d4e":                                               "9f8a7b6c5d4e",
		"--token [REDACTED]tail9x8y7":                                                  "tail9x8y7",
		"credentials: [REDACTED]:s3cr3tpass":                                           "s3cr3tpass",
		"credentials=svc-user:12345.67890":                                             "12345.67890",
		"password: <hidden> (was: hunter2)":                                            "hunter2",
		"echo -n eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJjaUBleGFtcGxlLmNvbSJ9 | openssl dgst": "eyJpc3MiOiJjaUBleGFtcGxlLmNvbSJ9",
		"Authorization: Bearer abc123":                                                 "abc123",
		"Authorization: Bearer $TOKEN-abc123":                                          "abc123",
		"Authorization: $1$abc123def":                                                  "abc123def",
		"--token $abc(123secret)":                                                      "123secret",
		"password=self.Hunter2!":                                                       "Hunter2",
		"password: vault.get(hunter2)":                                                 "hunter2",
		"password: [Admin] hunter2":                                                    "hunter2",
		"password: @home hunter2":                                                      "hunter2",
		"password: {user} hunter2":                                                     "hunter2",
		"password=String, hunter2":                                                     "hunter2",
		"password: ABC: hunter2":                                                       "hunter2",
		"password=secret)x9":                                                           "x9",
		"password: BUILD_STATUS:0 hunter2":                                             "hunter2",
		"password: [REDACTED] hunter2":                                                 "hunter2",
		"password: **** hunter2":                                                       "hunter2",
		"password: ${{ secrets.DB }} hunter2":                                          "hunter2",
		"password: $(cat pw.txt) hunter2":                                              "hunter2",
		"password: Optional(nil) hunter2":                                              "hunter2",
		"password: try vault.load(k) hunter2":                                          "hunter2",
		"password: newValue hunter2":                                                   "hunter2",
		"password: Keys.shared.saved) hunter2":                                         "hunter2",
		"password: reset() hunter2":                                                    "hunter2",
		"password: load(key: hunter2)":                                                 "hunter2",
		`password: env["DB"] hunter2`:                                                  "hunter2",
		"password: (NSData *)hunter2":                                                  "hunter2",
		"password: Swift.String) at hunter2":                                           "hunter2",
		"client_secret=String, hunter2":                                                "hunter2",
		"--token -abcDEFghiJKL==":                                                      "abcDEFghiJKL",
		"--token $(pw)x9y8z7":                                                          "x9y8z7",
	} {
		assert.NotContains(t, s.Redact(line), secret, line)
	}
}

// A match the rule's `before` rejects (`key` after cache or primary) must not take the label that
// follows inside it out of the search, however many rejected labels come first.
func Test_Redact_ARejectedLabelDoesNotHideTheOneInItsValue(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	nested := base64.StdEncoding.EncodeToString([]byte(`{"cacheKey": {"apiKey": "FIRSTSECRET123"}}`))

	for _, line := range []string{
		`{"cacheKey": {"apiKey": "FIRSTSECRET123"}}`,
		"primary_key: api_key=FIRSTSECRET123",
		"sort_key=partition_key=signing_key=FIRSTSECRET123",
	} {
		assert.NotContains(t, s.Redact(line), "FIRSTSECRET123", line)
	}

	assert.Regexp(t, `^primary_key: api_key=<hmac@[0-9a-f]{8}>$`, s.Redact("primary_key: api_key=FIRSTSECRET123"))
	assert.Regexp(t, `^x--token --client-secret <hmac@[0-9a-f]{8}>$`, s.Redact("x--token --client-secret FIRSTSECRET123"))
	assert.Regexp(t, `^config <hmac@[0-9a-f]{8}>$`, s.Redact("config "+nested), "base64 of it")
	assert.Equal(t, "cache_key: primary_key=abc123def", s.Redact("cache_key: primary_key=abc123def"))

	for _, labels := range []int{60, 5000} {
		rejected := strings.Repeat("key=[", labels)

		got := s.Redact(rejected + "api_key=SECRETVALUE1")

		assert.True(t, strings.HasPrefix(got, rejected), labels)
		assert.Regexp(t, `^api_key=<hmac@[0-9a-f]{8}>$`, strings.TrimPrefix(got, rejected), labels)
		assert.Equal(t, rejected+"cache_key=abc123def", s.Redact(rejected+"cache_key=abc123def"), labels)
	}
}

// Where the search goes on after a match `before` rejects: after its label when the regexp begins
// with one, one character on when it does not.
func Test_LoadConfigYAML_BeforeRejectsAMatchAndNotWhatFollowsIt(t *testing.T) {
	t.Parallel()

	for regex, lines := range map[string]map[string]string{
		`(id=)\S+`: {"id=xid=v": `^id=xid=<hmac@[0-9a-f]{8}>$`, "id=id=v xid=w": `^id=id=v xid=<hmac@[0-9a-f]{8}>$`, "xid=a xid=b": `^xid=<hmac@[0-9a-f]{8}> xid=<hmac@[0-9a-f]{8}>$`},
		`id=\S+`:   {"id=xid=v": `^id=x<hmac@[0-9a-f]{8}>$`, "id=id=v xid=w": `^id=id=v x<hmac@[0-9a-f]{8}>$`, "xid=a xid=b": `^x<hmac@[0-9a-f]{8}> x<hmac@[0-9a-f]{8}>$`},
	} {
		replace := ""
		if strings.HasPrefix(regex, "(") {
			replace = "    replace: '$1[REDACTED]'\n"
		}

		cfg, err := redactor.LoadConfigYAML(writeConfig(t, "signatures:\n  - name: Rule\n    part: contents\n    regex: '"+regex+"'\n"+replace+"    before: 'x'\n"))
		require.NoError(t, err)

		s := mustNew(t, cfg).NewSession()

		for line, want := range lines {
			assert.Regexp(t, want, s.Redact(line), "%s on %s", regex, line)
		}
	}

	// The stated limit: a match that starts inside a rejected label is not found.
	cfg, err := redactor.LoadConfigYAML(writeConfig(t, "signatures:\n  - name: Rule\n    part: contents\n    regex: '(i?d=)\\S+'\n    replace: '$1[REDACTED]'\n    before: 'i'\n"))
	require.NoError(t, err)
	require.Equal(t, "id=v", mustNew(t, cfg).NewSession().Redact("id=v"))
}

func Test_RedactKeyValue_ExemptSuffixesAreWholeWords(t *testing.T) {
	t.Parallel()

	const highEntropy = "qZ7vK2mR9wX4nB8tLc6Yhe1Df3Gj5Hk0As2Wd4F"

	s := newSession(t)

	for _, key := range []string{"TRANSACTION_KEY", "COSMOS_PRIMARY_KEY", "DEPLOY_ACTION_KEY", "resortKey", "MICROSTEP_KEY"} {
		assert.Regexp(t, redactedMarker, s.RedactKeyValue(key, highEntropy), key)
	}

	// MONKEY_NAME has no name rule to redact it, and no exemption from the look of its value either.
	hex := strings.Repeat("0a1b2c3d", 5)
	assert.Equal(t, s.Placeholder(hex), s.RedactKeyValue("MONKEY_NAME", hex))

	for _, key := range []string{"CACHE_PRIMARY_KEY", "STATE_CACHE_KEY", "sonar.projectKey", "executionKey", "SORT_KEY", "RESTORE_KEYS"} {
		assert.Equal(t, highEntropy, s.RedactKeyValue(key, highEntropy), key)
	}
}

// The words a commit hash is kept under (base, release, before) are also in the names of encoded
// keystores and service account files, which must not pass for hashes.
func Test_RedactKeyValue_EncodedFilesAreNotHashes(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	sha := strings.Repeat("0a1b2c3d", 5)
	random := "kJ8sQ2mZ7xT4vB9nR1cW6yH3fD5gL0pAoEiUuY+/M4a="

	for key, value := range map[string]string{
		"KEYSTORE_BASE64":          random,
		"GOOGLE_PLAY_JSON_BASE64":  random,
		"RELEASE_KEYSTORE":         random,
		"KEYSTORE_RELEASE":         random,
		"BUILD_CERTIFICATE_BASE64": random,
		"IOS_DIST_CERT_B64":        random,
		"PROFILE_BASE":             random,
		"RELEASE_UPLOAD":           sha,
		"CURRENT":                  "deploy " + sha,
	} {
		assert.Regexp(t, `^(?:deploy )?<hmac@[0-9a-f]{8}>$`, s.RedactKeyValue(key, value), key)
	}

	for _, key := range []string{"BASE_SHA", "RELEASE_COMMIT", "SENTRY_RELEASE", "MERGE_BASE", "GITHUB_EVENT_BEFORE", "after", "CURRENT"} {
		assert.Equal(t, sha, s.RedactKeyValue(key, sha), key)
	}

	// An encoding is named with or without a separator, and a key that names a digest too holds one.
	for _, key := range []string{"CERTIFICATEBASE64", "DISTCERTB64", "certificateBase64", "PUBLIC_CERT_B64"} {
		assert.Equal(t, s.Placeholder(random), s.RedactKeyValue(key, random), key)
	}

	for _, key := range []string{"FILE_SHA256_BASE64", "CONTENT_MD5_B64", "ARTIFACT_CHECKSUM_BASE64", "bundleHashB64", "SHA256BASE64"} {
		assert.Equal(t, random, s.RedactKeyValue(key, random), key)
	}
}

func Test_RedactKeyValue_HashLabelsAreWholeWords(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	sha := strings.Repeat("0a1b2c3d", 5)

	for _, value := range []string{`{"android":"%s"}`, `{"firebase":"%s"}`, "sid=%s", "digit: %s", "href=%s", "auth1: %s"} {
		value = fmt.Sprintf(value, sha)
		assert.NotContains(t, s.RedactKeyValue("APP_CONFIG", value), sha, value)
	}

	for _, value := range []string{`{"id":"%s"}`, `{"commitSha":"%s"}`, "base=%s", "git: %s", "build.ref=%s", "h1:%s"} {
		value = fmt.Sprintf(value, sha)
		assert.Equal(t, value, s.RedactKeyValue("APP_CONFIG", value))
	}

	// The last word of a camel-case label counts as a word; capitals alone make no word boundary.
	for _, hex := range []string{sha, sha[:32]} {
		for _, value := range []string{`{"traceId":"%s"}`, `{"buildId": "%s"}`, "requestId=%s", `{"parentRef":"%s"}`, `"gitHead":"%s"`, "imageTag=%s"} {
			value = fmt.Sprintf(value, hex)
			assert.Equal(t, value, s.RedactKeyValue("APP_CONFIG", value))
		}

		for _, value := range []string{`{"VALID":"%s"}`, `{"ANDROID":"%s"}`, `{"paid":"%s"}`, "Grid=%s", "THREAD=%s"} {
			value = fmt.Sprintf(value, hex)
			assert.NotContains(t, s.RedactKeyValue("APP_CONFIG", value), hex, value)
		}
	}
}

// The words a commit is kept under although they name nothing (base, release, before) keep a commit
// hash after them in a value, as they do in a key, and nothing else that looks random.
func Test_RedactKeyValue_CommitLabelsKeepOnlyACommit(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	sha := strings.Repeat("0a1b2c3d", 5)

	for _, label := range []string{"base=", "api_base=", `"mergeBase":"`, `"before": "`, "release: ", "AFTER="} {
		for _, random := range []string{sha[:32], strings.ToUpper(sha), "qZ7vK2mR9wX4nB8tLc6Yhe1Df3Gj5Hk0As2Wd4F9"} {
			assert.Equal(t, label+s.Placeholder(random), s.RedactKeyValue("APP_CONFIG", label+random), label+random)
		}

		for _, commit := range []string{sha, strings.Repeat("0a1b2c3d", 8)} {
			assert.Equal(t, label+commit, s.RedactKeyValue("APP_CONFIG", label+commit))
		}
	}

	assert.NotContains(t, s.RedactKeyValue("APP_CONFIG", "database="+sha), sha)
}

func Test_Redact_AValueWithADeclaredPartIsTakenWhole(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	s.AddSecrets("knownPart")

	for _, line := range []string{
		"<key>API_KEY</key><string>knownPartTAIL99</string>",
		`<string name="maps_api_key">knownPartTAIL99</string>`,
	} {
		out := s.Redact(line)
		assert.NotContains(t, out, "TAIL99", line)
		assert.NotContains(t, out, "knownPart", line)
		assert.Contains(t, out, "</string>", line)
	}
}

func Test_RedactKeyValue_SmallNumbers(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for key, value := range map[string]string{
		"KEYSTORE_PASSWORD": "123456",
		"API_KEY":           "987654",
		"keyPassword":       " 00000 ",
		"UNLOCK_SECRET":     "31337",
	} {
		assert.Regexp(t, redactedMarker, s.RedactKeyValue(key, value), key)
	}

	for key, value := range map[string]string{
		"TOKEN_TTL":         "3600",
		"BUILD_NUMBER":      "4521",
		"MAX_TOKENS":        "4096",
		"LINT_PASS":         "1",
		"STORE_PASSWORD":    "1234",
		"USE_TOKEN":         "true",
		"CACHE_KEY":         "18342",
		"KEYSTORE_PASSWORD": "null",
		"PORT":              "8080",
	} {
		assert.Equal(t, value, s.RedactKeyValue(key, value), key)
	}

	assert.NotContains(t, s.Redact("password: 123456"), "123456")
	assert.Equal(t, "pin: 1, password: 1234", s.Redact("pin: 1, password: 1234"))
}

func Test_LoadConfigYAML_RejectsConditionsThatSwitchARuleOff(t *testing.T) {
	t.Parallel()

	rule := func(fields string) string { return "signatures:\n  - name: Rule\n    " + fields + "\n" }

	for name, config := range map[string]string{
		"skip that matches the empty string":           rule("part: contents\n    regex: 'abc'\n    skip: 'x*'"),
		"skip set entry that matches the empty string": "skipSets:\n  any: ['true', '[0-9]*']\n" + rule("part: contents\n    regex: 'abc'\n    skipSets: [any]"),
		"before of a name rule":                        rule("part: name\n    regex: 'abc'\n    before: 'x'"),
		"before of a regex that begins with \\b":       rule("part: contents\n    regex: '\\bkey=\\S+'\n    before: 'api_'"),
		"before of a regex that may begin with ^":      rule("part: contents\n    regex: '(?m)(?:x|^)key=\\S+'\n    before: 'api_'"),
		"skip of a name rule":                          rule("part: name\n    regex: 'abc'\n    skip: 'x'"),
		"skip sets of a name rule":                     "skipSets:\n  words: ['true']\n" + rule("part: name\n    regex: 'abc'\n    skipSets: [words]"),
	} {
		_, err := redactor.LoadConfigYAML(writeConfig(t, config))
		require.Error(t, err, name)
	}

	_, err := redactor.New(&redactor.Config{Signatures: []redactor.Signature{{Part: "contents", Regex: "abc", Skip: "x*"}}})
	require.Error(t, err)

	_, err = redactor.LoadConfigYAML(writeConfig(t, "skipSets:\n  any: ['[0-9]*']\n"+rule("part: contents\n    regex: 'abc'\n    skipSets: [any]")))
	require.ErrorContains(t, err, `signature "Rule"`)
	require.ErrorContains(t, err, `skip set "any"`)
}

// A condition that matches the empty string and nothing else switches nothing off: it leaves a
// value that is not there alone.
func Test_LoadConfigYAML_ASkipMayMatchAnEmptyValue(t *testing.T) {
	t.Parallel()

	const rule = "signatures:\n  - name: Rule\n    part: contents\n    regex: '(pin=)[^,]*'\n    replace: '$1[REDACTED]'\n"

	for name, config := range map[string]string{
		"skip":     rule + "    skip: '^\\s*$'\n",
		"skip set": "skipSets:\n  blank: ['\\s*$', '$']\n" + rule + "    skipSets: [blank]\n",
	} {
		cfg, err := redactor.LoadConfigYAML(writeConfig(t, config))
		require.NoError(t, err, name)

		s := mustNew(t, cfg).NewSession()

		assert.Equal(t, "pin=,pin= ,x", s.Redact("pin=,pin= ,x"), name)
		assert.Regexp(t, `^pin=<hmac@[0-9a-f]{8}>,x$`, s.Redact("pin=1234,x"), name)
	}
}

func Test_LoadConfigYAML_AFlagOfOneSkipSetEntryDoesNotReachTheNext(t *testing.T) {
	t.Parallel()

	cfg, err := redactor.LoadConfigYAML(writeConfig(t, "skipSets:\n  words: ['(?i)off', 'none']\n"+
		"signatures:\n  - name: Rule\n    part: contents\n    regex: '(pin=)\\S+'\n    replace: '$1[REDACTED]'\n    skipSets: [words]\n"))
	require.NoError(t, err)

	s := mustNew(t, cfg).NewSession()

	require.Equal(t, "pin=OFF", s.Redact("pin=OFF"))
	require.Equal(t, "pin=none", s.Redact("pin=none"))
	require.Regexp(t, `^pin=<hmac@[0-9a-f]{8}>$`, s.Redact("pin=NONE"))
}

// A label is the first group whichever way the template spells it.
func Test_LoadConfigYAML_ABracedGroupIsALabelToo(t *testing.T) {
	t.Parallel()

	for _, replace := range []string{"$1[REDACTED]", "${1}[REDACTED]"} {
		cfg, err := redactor.LoadConfigYAML(writeConfig(t, "skipSets:\n  words: ['off$']\n"+
			"signatures:\n  - name: Rule\n    part: contents\n    regex: '(pin=)\\S+'\n    replace: '"+replace+"'\n    skipSets: [words]\n"))
		require.NoError(t, err)

		s := mustNew(t, cfg).NewSession()

		require.Equal(t, "pin=off", s.Redact("pin=off"), replace)
		require.Equal(t, "pin=$APP_PIN", s.Redact("pin=$APP_PIN"), replace)
		require.Regexp(t, `^pin=<hmac@[0-9a-f]{8}>$`, s.Redact("pin=1234"), replace)
	}
}

// New compiles a config again, and one whose conditions were taken away since it was loaded must
// lose them.
func Test_New_DropsConditionsThatWereCleared(t *testing.T) {
	t.Parallel()

	const (
		skipped    = "test_abcdefghijklmnopqrstuvwxyzabcd"
		masked     = "docker login -u ci -p [REDACTED]"
		unlabelled = "cache_key=abc123def"
	)

	cfg, err := redactor.DefaultConfig()
	require.NoError(t, err)

	s := mustNew(t, cfg).NewSession()
	for _, kept := range []string{skipped, masked, unlabelled} {
		require.Equal(t, kept, s.Redact(kept))
	}

	for i := range cfg.Signatures {
		switch sig := &cfg.Signatures[i]; sig.Name {
		case "Chargebee API key":
			sig.Skip = ""
		case "Docker login password":
			sig.SkipSets = nil
		case "Inline key":
			sig.Before = ""
		}
	}

	s = mustNew(t, cfg).NewSession()

	assert.Equal(t, s.Placeholder(skipped), s.Redact(skipped))
	assert.Regexp(t, `^docker login -u ci -p <hmac@[0-9a-f]{8}>$`, s.Redact(masked))
	assert.Regexp(t, `^cache_key=<hmac@[0-9a-f]{8}>$`, s.Redact(unlabelled))
}

// The example at the top of the README.
func Test_READMEExample(t *testing.T) {
	t.Parallel()

	cfg, err := redactor.DefaultConfig()
	require.NoError(t, err)

	session := mustNew(t, cfg).NewSession(redactor.WithKey("k"))
	session.AddSecrets("hunter2")

	const line = `deploy --user ci --password hunter2 https://ci:pw123@example.com`

	assert.Equal(t, `deploy --user ci --password <hmac@0cd9cde6> https://<hmac@7e002575>@example.com`, session.Redact(line))
	assert.Equal(t, `deploy --user ci --password <hmac@0cd9cde6> https://ci:pw123@example.com`, session.RedactBySecretValues(line))
	assert.Equal(t, "<hmac@0cd9cde6>", session.Placeholder("hunter2"))
	assert.Equal(t, "<hmac@7e002575>", session.Placeholder("ci:pw123"))
}

// A secret has one placeholder wherever it is found: the placeholder is a hash of the value alone,
// in one pair of quotes or none, and not of the label or the key it was found by.
func Test_Placeholder_IsTheSameInEveryContext(t *testing.T) {
	t.Parallel()

	const value = "Zq7mXw3pLk9vTr4n"

	s := newSession(t)
	want := s.Placeholder(value)

	declared := newSession(t)
	declared.AddSecrets(value)

	for _, got := range []string{
		declared.Redact("deploy " + value),
		declared.RedactKeyValue("NOTES", value),
		s.Redact("password=" + value),
		s.Redact("PASSWORD: " + value),
		s.Redact("--password " + value),
		s.Redact(`"token":"` + value + `"`),
		s.Redact(`token='` + value + `'`),
		s.Redact("api_key: " + value),
		s.Redact("Authorization: " + value),
		s.Redact("docker login -u ci -p " + value),
		s.Redact("https://" + value + "@example.com/repo.git"),
		s.RedactKeyValue("API_TOKEN", value),
		s.RedactKeyValue("API_TOKEN", `"`+value+`"`),
		s.RedactKeyValue("NOTES", "token="+value),
		s.RedactKeyValue("NOTES", "token=\""+value+"\""),
	} {
		assert.Contains(t, got, want)
		assert.Equal(t, 1, strings.Count(got, "<hmac@"), got)
	}

	// A value found by its look alone: the random token, by itself.
	random := "kJ8sQ2mZ7xT4vB9nR1cW6yH3fD5gL0pAoEiUuY4a"
	assert.Equal(t, "seed "+s.Placeholder(random), s.RedactKeyValue("NOTES", "seed "+random))

	// A secret with a shape is its whole match; in a URL the user name and the password are one value.
	githubToken := "ghp_" + strings.Repeat("a1B2", 9)
	assert.Equal(t, "drop "+s.Placeholder(githubToken), s.Redact("drop "+githubToken))
	assert.Equal(t, "https://"+s.Placeholder("ci:"+value)+"@example.com", s.Redact("https://ci:"+value+"@example.com"))

	// Base64 that decodes to a secret is replaced as it is written: the placeholder is of the encoded text.
	encoded := base64.StdEncoding.EncodeToString([]byte("token=" + value))
	assert.Equal(t, "header "+s.Placeholder(encoded), s.Redact("header "+encoded))

	// The template keeps the scheme of a header and the quotes around a value in place.
	assert.Equal(t, "Authorization: "+s.Placeholder("Bearer "+value), s.Redact("Authorization: Bearer "+value))
	assert.Equal(t, `{"token":`+want+`,"x":1}`, s.Redact(`{"token":"`+value+`","x":1}`))
}

// A replacement that refers to groups making up the whole regexp would print the secret next to its
// placeholder.
func Test_LoadConfigYAML_RejectsAReplaceThatPutsTheMatchBack(t *testing.T) {
	t.Parallel()

	rule := func(regex, replace string) string {
		return "signatures:\n  - name: Rule\n    part: contents\n    regex: '" + regex + "'\n    replace: '" + replace + "'\n"
	}

	for name, config := range map[string]string{
		"a group around the regex":    rule(`(hunter2)`, `$1[REDACTED]`),
		"a named group around it":     rule(`(?i)\b(?P<all>hunter[0-9])\b`, `${all}[REDACTED]`),
		"a group around another":      rule(`((hunter)2)`, `[REDACTED]$1`),
		"groups in a row":             rule(`(hunter)(2)`, `$1[REDACTED]$2`),
		"a group in each alternative": rule(`(hunter2)|(hunter3)`, `$1$2[REDACTED]`),
	} {
		_, err := redactor.LoadConfigYAML(writeConfig(t, config))
		require.ErrorContains(t, err, "would put the match back", name)
	}

	for name, config := range map[string]string{
		"a label":                    rule(`(password=)hunter2`, `$1[REDACTED]`),
		"a label and a tail":         rule(`(user:)\S+(@host)`, `$1[REDACTED]$2`),
		"one alternative of two":     rule(`(hunter2)|(hunter3)`, `$1[REDACTED]`),
		"a group that may be absent": rule(`(hunter)+2`, `$1[REDACTED]`),
	} {
		_, err := redactor.LoadConfigYAML(writeConfig(t, config))
		require.NoError(t, err, name)
	}
}

// A password given to a command is a shell word: quoted parts that follow each other belong to it.
func Test_Redact_CommandPasswordsAreWholeShellWords(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	ph := placeholderShape

	for line, want := range map[string]string{
		`docker login -u ci -p 'abc'\''TAIL99' registry.example.com`: `^docker login -u ci -p ` + ph + ` registry\.example\.com$`,
		`docker login -u ci -p "abc"TAIL99 registry.example.com`:     `^docker login -u ci -p ` + ph + ` registry\.example\.com$`,
		`curl -u 'ci:abc'\''TAIL99' https://example.com`:             `^curl -u ` + ph + ` https://example\.com$`,
		`curl --user="ci:abc TAIL99"x https://example.com`:           `^curl --user=` + ph + ` https://example\.com$`,
		`keytool -list -storepass "abc TAIL99" -v`:                   `^keytool -list -storepass ` + ph + ` -v$`,
		`keytool -list -storepass 'abc TAIL99' -v`:                   `^keytool -list -storepass ` + ph + ` -v$`,
		`apksigner sign --ks-pass "pass:abc TAIL99" app.apk`:         `^apksigner sign --ks-pass ` + ph + ` app\.apk$`,
		`apksigner sign --ks-pass pass:"abc TAIL99" app.apk`:         `^apksigner sign --ks-pass pass:` + ph + ` app\.apk$`,
		`openssl pkcs12 -passin pass:"abc TAIL99" -nodes`:            `^openssl pkcs12 -passin pass:` + ph + ` -nodes$`,
		`openssl pkcs12 -passin pass:'abc TAIL99' -nodes`:            `^openssl pkcs12 -passin pass:` + ph + ` -nodes$`,
		`openssl pkcs12 -passin "pass:abc TAIL99" -nodes`:            `^openssl pkcs12 -passin ` + ph + ` -nodes$`,
		`openssl pkcs12 -passout 'pass:abc TAIL99' -nodes`:           `^openssl pkcs12 -passout ` + ph + ` -nodes$`,
		`openssl pkcs12 -passin pass:abc123SECRET -nodes`:            `^openssl pkcs12 -passin pass:` + ph + ` -nodes$`,
	} {
		assert.Regexp(t, want, s.Redact(line), line)
	}

	// Only pass: holds the password itself.
	for _, line := range []string{
		`openssl pkcs12 -passin file:key.txt -passout "env:OUT_PASS" -nodes`,
		`openssl pkcs12 -passin stdin`,
	} {
		assert.Equal(t, line, s.Redact(line))
	}
}

// The shell joins a quoted part and a `,` with what is glued to them, and reads a character after a
// backslash as part of the word; a serialized list has a quote or a space after its `,`.
func Test_Redact_ACommaOrABackslashDoesNotEndAShellWord(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for line, want := range map[string]string{
		`security unlock-keychain -p 'abc',TAIL99 login.keychain-db`: "security unlock-keychain -p " + s.Placeholder(`'abc',TAIL99`) + " login.keychain-db",
		`docker login -p "abc",TAIL99 registry.example.com`:          "docker login -p " + s.Placeholder(`"abc",TAIL99`) + " registry.example.com",
		`openssl pkcs12 -passin "pass:abc",TAIL99 -nodes`:            "openssl pkcs12 -passin " + s.Placeholder(`"pass:abc",TAIL99`) + " -nodes",
		`--token 'abc',TAIL99 next`:                                  "--token " + s.Placeholder(`'abc',TAIL99`) + " next",
		`docker login -u ci -p abc\ TAIL99 registry.example.com`:     "docker login -u ci -p " + s.Placeholder(`abc\ TAIL99`) + " registry.example.com",
		`curl -u ci:abc\ TAIL99 https://example.com`:                 "curl -u " + s.Placeholder(`ci:abc\ TAIL99`) + " https://example.com",
		`security unlock-keychain -p abc\ TAIL99 login.keychain-db`:  "security unlock-keychain -p " + s.Placeholder(`abc\ TAIL99`) + " login.keychain-db",
		`--token abc\ TAIL99 next`:                                   "--token " + s.Placeholder(`abc\ TAIL99`) + " next",
		`["--password","hunter22"]`:                                  `["--password",` + s.Placeholder("hunter22") + `]`,
		`--a="x1" --token="abc" --b="y2"`:                            "--a=\"x1\" --token=" + s.Placeholder("abc") + ` --b="y2"`,
		`--token "abc","x"`:                                          "--token " + s.Placeholder("abc") + `,"x"`,
		"docker login -p abc\\\nregistry.example.com":                "docker login -p " + s.Placeholder(`abc\`) + "\nregistry.example.com",
	} {
		assert.Equal(t, want, s.Redact(line), line)
	}

	assert.Equal(t, `key="v1","v2"`, s.Redact(`key="v1","v2"`))
	assert.Equal(t, "password="+s.Placeholder(`C:\path\to more`), s.Redact(`password=C:\path\to more`))
}

// A JSON object with whitespace after its `{` does not start with eyJ in base64.
func Test_Redact_AJWTWhoseJSONHasWhitespaceAfterTheBrace(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	encode := base64.RawURLEncoding.EncodeToString

	for _, space := range []string{" ", "  ", "\t", "\n", "\r\n", "\n  ", "\t\t"} {
		for _, header := range []string{`{` + space + `"alg":"HS256"}`, `{"alg":"HS256"}`} {
			jwt := encode([]byte(header)) + "." + encode([]byte(`{`+space+`"sub":"1234567890"}`)) + ".c2lnbmF0dXJlMDA"

			assert.Equal(t, "auth "+s.Placeholder(jwt)+" done", s.Redact("auth "+jwt+" done"), "%q", space)
			assert.Equal(t, s.Placeholder(jwt[:strings.LastIndex(jwt, ".")]), s.Redact(jwt[:strings.LastIndex(jwt, ".")]), "%q", space)
		}
	}
}

func Test_Redact_EveryCredentialOptionOfACurlCommand(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	ph := placeholderShape

	for line, want := range map[string]string{
		"curl -u origin:pw123 --proxy-user proxy:pw456 https://example.com":  `^curl -u ` + ph + ` --proxy-user ` + ph + ` https://example\.com$`,
		"curl --proxy-user proxy:pw456 -u origin:pw123 https://example.com":  `^curl --proxy-user ` + ph + ` -u ` + ph + ` https://example\.com$`,
		"curl -sS -U proxy:pw456 --user=origin:pw123 https://example.com":    `^curl -sS -U ` + ph + ` --user=` + ph + ` https://example\.com$`,
		"curl --user-agent Mozilla/5.0 -u origin:pw123 https://example.com":  `^curl --user-agent Mozilla/5\.0 -u ` + ph + ` https://example\.com$`,
		"curl -u origin:pw123 --user-agent Mozilla/5.0 https://example.com":  `^curl -u ` + ph + ` --user-agent Mozilla/5\.0 https://example\.com$`,
		"curl -u origin:pw123 https://example.com":                           `^curl -u ` + ph + ` https://example\.com$`,
		"curl -u <hmac@12345678> --proxy-user proxy:pw456 https://example.c": `^curl -u <hmac@12345678> --proxy-user ` + ph + ` https://example\.c$`,
	} {
		got := s.Redact(line)
		assert.Regexp(t, want, got, line)
		assert.NotContains(t, got, "pw123", line)
		assert.NotContains(t, got, "pw456", line)
	}
}

// The value of an option is on the option's line, or on the next one when a backslash continues the
// command there. A line break alone ends the command, and what follows is no value.
func Test_Redact_AnOptionValueIsOnItsLineOrAContinuation(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	ph := placeholderShape

	for _, text := range []string{
		"deploy --token\necho next line",
		"deploy --token \n\techo next line",
		"deploy --api-key\necho next line",
		"deploy --client-secret,\necho next line",
		"docker login -u ci -p\necho next line",
		"curl https://example.com -u\necho next line",
		"keytool -list -storepass\necho next line",
		"openssl pkcs12 -passin\npass:phrase",
		"security unlock-keychain -p\necho next line",
		"security set-key-partition-list -S apple: -k\necho next line",
		"xcrun altool --upload-app -u dev@example.com -p\necho next line",
		"aws configure set aws_secret_access_key\necho next line",
		"sshpass -p\necho next line",
	} {
		assert.Equal(t, text, s.Redact(text))
		assert.Equal(t, text, s.RedactKeyValue("content", text))
	}

	for text, want := range map[string]string{
		"deploy --token \\\n  abc123SECRET --region eu":                 `^deploy --token \\\n  ` + ph + ` --region eu$`,
		"deploy --api-key\\\nabc123SECRET --region eu":                  `^deploy --api-key\\\n` + ph + ` --region eu$`,
		"deploy --token\tabc123SECRET --region eu":                      `^deploy --token\t` + ph + ` --region eu$`,
		"[deploy, --token, abc123SECRET]":                               `^\[deploy, --token, ` + ph + `$`,
		"docker login -u ci -p \\\n  abc123SECRET registry.example.com": `^docker login -u ci -p \\\n  ` + ph + ` registry\.example\.com$`,
		"curl https://example.com -u \\\n  ci:abc123SECRET":             `^curl https://example\.com -u \\\n  ` + ph + `$`,
		"keytool -list -storepass \\\n  abc123SECRET -v":                `^keytool -list -storepass \\\n  ` + ph + ` -v$`,
		"openssl pkcs12 -passin \\\n  pass:abc123SECRET -nodes":         `^openssl pkcs12 -passin \\\n  pass:` + ph + ` -nodes$`,
		"security unlock-keychain -p \\\n  abc123SECRET build.keychain": `^security unlock-keychain -p \\\n  ` + ph + ` build\.keychain$`,
		"aws configure set aws_secret_access_key \\\n  abc123SECRET":    `^aws configure set aws_secret_access_key \\\n  ` + ph + `$`,
		"sshpass -p \\\n  abc123SECRET ssh host":                        `^sshpass -p \\\n  ` + ph + ` ssh host$`,
	} {
		assert.Regexp(t, want, s.Redact(text), text)
	}
}

// A certificate in a value says nothing about what stands next to it.
func Test_RedactKeyValue_APublicBlockExemptsOnlyItself(t *testing.T) {
	t.Parallel()

	const (
		body  = "Zq7mXw3pLk9vTr4nBv2cHs8dJf5gKy1uQe6aWt0iOz" //nolint:gosec // made up
		block = "-----BEGIN CERTIFICATE-----\n" + body + "\n-----END CERTIFICATE-----"
		key   = "0123456789abcdef0123456789abcdef"
	)

	s := newSession(t)
	ph := s.Placeholder(key)

	require.Equal(t, s.Placeholder(body), s.RedactKeyValue("TLS_BUNDLE", body))

	for value, want := range map[string]string{
		block:                  block,
		block + "\napi " + key: block + "\napi " + ph,
		key + "\n" + block:     ph + "\n" + block,
		key + block + key:      ph + block + ph,
		block + "\n" + key + "\n" + block + "\n" + key: block + "\n" + ph + "\n" + block + "\n" + ph,
		// A block cut off before its END line runs to the end of the value.
		key + "\n-----BEGIN PUBLIC KEY-----\n" + body: ph + "\n-----BEGIN PUBLIC KEY-----\n" + body,
	} {
		assert.Equal(t, want, s.RedactKeyValue("TLS_BUNDLE", value))
	}
}

// Base64 is redacted for what a rule would redact in the text it decodes to, not for a label alone.
func Test_Redact_Base64OfWhatTheRulesLeaveIsLeft(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	encode := func(text string) string { return base64.StdEncoding.EncodeToString([]byte(text)) }

	for _, text := range []string{
		"credential: true",
		"deploy --token --verbose now",
		"api_key: ${{ secrets.API_KEY }}",
		"password=$DB_PASSWORD",
		"token: <hmac@12345678>",
		"live_configuration_of_the_staging_environment",
	} {
		require.Equal(t, text, s.Redact(text), "the rules leave %q", text)

		encoded := encode(text)
		assert.Equal(t, "echo "+encoded+" | base64 -d", s.Redact("echo "+encoded+" | base64 -d"), text)
		assert.Equal(t, encoded, s.RedactKeyValue("RELEASE_NOTES", encoded), text)
	}

	for _, text := range []string{"credential: hunter2abc", "deploy --token abc123SECRET", "password=hunter2abc"} {
		encoded := encode(text)
		assert.Equal(t, "echo "+s.Placeholder(encoded)+" | base64 -d", s.Redact("echo "+encoded+" | base64 -d"), text)
	}
}

// A secret right after a placeholder must not take the end of the placeholder along.
func Test_RedactBySecretValues_ASecretThatTouchesAPlaceholder(t *testing.T) {
	t.Parallel()

	for secret, lines := range map[string]map[string]string{
		">":  {"<hmac@12345678>>": "<hmac@12345678>[>]", "><hmac@12345678>": "[>]<hmac@12345678>", "<sha256@12345678>>>": "<sha256@12345678>[>>]"},
		"8>": {"<hmac@12345678>8>": "<hmac@12345678>[8>]", "<hmac@12345678>8>8>": "<hmac@12345678>[8>8>]"},
		"<h": {"<h<hmac@12345678><h": "[<h]<hmac@12345678>[<h]"},
		">>": {"<hmac@12345678>>>": "<hmac@12345678>[>>]", "<hmac@12345678>>": "<hmac@12345678>[>]"},
		// Of a secret that reaches into a placeholder, what is outside it is redacted.
		"78>x": {"<hmac@12345678>x": "<hmac@12345678>[x]"},
	} {
		s := newSession(t)
		s.AddSecrets(secret)

		for line, want := range lines {
			want = regexp.MustCompile(`\[([^\]]+)\]`).ReplaceAllStringFunc(want, func(m string) string {
				return s.Placeholder(m[1 : len(m)-1])
			})

			assert.Equal(t, want, s.RedactBySecretValues(line), "%q in %q", secret, line)
			assert.Equal(t, want, s.Redact(line), "%q in %q", secret, line)
		}
	}
}

// In single quotes `$name` is a literal to the shell, however much it looks like a variable.
func Test_Redact_ASingleQuotedDollarIsNoVariableReference(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for _, line := range []string{"deploy --password '$ecret123'", "password='$ecret123'", "token: '${ecret123}'", "--api-key '$ecret123' \\"} {
		assert.NotContains(t, s.Redact(line), "ecret123", line)
	}

	for _, line := range []string{
		`deploy --token "$DEPLOY_TOKEN"`, "deploy --token $DEPLOY_TOKEN", "deploy --token ${DEPLOY_TOKEN}", "--api-key \"$API_KEY_2\" \\",
		"sh -c 'deploy --token $DEPLOY_TOKEN'", `deploy --token "'$DEPLOY_TOKEN'"`, `--auth-token "${NPM_AUTH_TOKEN}"`,
	} {
		assert.Equal(t, line, s.Redact(line))
	}
}

// Only a reference to an env of upper-case words joined by underscores is left after a label, or as
// a URL's password: a password may start with a $.
func Test_Redact_ADollarWordThatNamesNoEnvIsAPassword(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for _, value := range []string{"$Hunter2", "${pass}", "$ecret", "$ABC", "${ABC}", "$GITHUB_TOKENx", "$GITHUB_TOKEN-x", "${GITHUB_TOKEN", "$_GITHUB_TOKEN"} {
		for _, line := range []string{
			"deploy --password " + value, `deploy --password "` + value + `"`, "token=" + value, "--api-key " + value,
			"Authorization: Bearer " + value,
		} {
			assert.NotContains(t, s.Redact(line), value, line)
		}

		line := "git clone https://user:" + value + "@github.com/acme/app.git"
		assert.Equal(t, "git clone https://"+s.Placeholder("user:"+value)+"@github.com/acme/app.git", s.Redact(line), line)
	}

	for _, value := range []string{"$GITHUB_TOKEN", "${NPM_AUTH_TOKEN}", "$API_KEY_2"} {
		for _, line := range []string{
			"deploy --password " + value, `deploy --password "` + value + `"`, "token=" + value, "--api-key " + value,
			"Authorization: Bearer " + value, "git clone https://user:" + value + "@github.com/acme/app.git",
		} {
			assert.Equal(t, line, s.Redact(line))
		}
	}
}

// A reference to a secret kept elsewhere has the shape of one; a secret behind its prefix has not.
func Test_RedactKeyValue_ASecretReferenceHasAllItsParts(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for _, value := range []string{
		"arn:hunter2", "sm://hunter2", "arn:aws:hunter2", "arn:aws:ssm:eu-west-1:hunter2:parameter/db", "arn:azure:ssm:eu-west-1:123456789012:x",
		"arn:aws:ssm:eu-west-1:123456789012:", "sm://example-project/", "sm:///hunter2", "sm://hunter2 extra/words",
	} {
		assert.Regexp(t, "^"+placeholderShape+"$", s.RedactKeyValue("DB_PASSWORD", value), value)
	}

	for _, value := range []string{
		"arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/db-AbCdEf",
		"arn:aws-us-gov:ssm:us-gov-west-1:123456789012:parameter/app/db",
		"arn:aws-cn:kms:cn-north-1:123456789012:key/1a2b3c4d",
		"arn:aws:s3:::example-bucket/db.txt",
		"arn:aws:iam::aws:policy/ReadOnlyAccess",
		"sm://example-project/db-password",
		"sm://example-project/db-password#3",
		"sm://projects/example-project/secrets/db-password/versions/latest",
		" sm://example-project/db-password\n",
	} {
		assert.Equal(t, value, s.RedactKeyValue("DB_PASSWORD", value))
	}
}

// A word that names a hash is a word of the key: HASHICORP has no hash in it, nor CONVERSION a version.
func Test_RedactKeyValue_HashKeyWordsAreWholeWords(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	hex := strings.Repeat("9f3a1c7e", 4)

	const random = "kT9xQ2mW7pL4vB8nR3sZ6yH1cJ5dF0gA2eU7iO4wX9q"

	for _, key := range []string{
		"HASHICORP_UNSEAL", "REHASHED_SEED", "CONVERSION_SEED", "SUBVERSION_LOGIN", "REPUBLIC_NODE", "PUBLICATION_FEED", "COMMITTEE_PIN",
		"RECOMMITTED", "SIGNATURELESS", "hashicorpUnseal",
	} {
		assert.Equal(t, s.Placeholder(hex), s.RedactKeyValue(key, hex), key)
		assert.Equal(t, s.Placeholder(random), s.RedactKeyValue(key, random), key)
	}

	for _, key := range []string{
		"GIT_COMMIT", "COMMITS", "buildHash", "BUILD_HASHES", "APP_VERSION", "versionCode", "WIREGUARD_PEER_PUBLIC", "APK_SIGNATURE",
		"BUILD_SOURCEVERSION", "SYSTEM_PULLREQUEST_SOURCECOMMITID", "COMMITISH", "GITCOMMIT", "GITHASH", "COMMITHASH", "CONTENTHASH", "GITSHA",
	} {
		assert.Equal(t, hex, s.RedactKeyValue(key, hex), key)
	}
}

// A certificate in base64 is a .p12 as often as not, and that has the private key in it.
func Test_RedactKeyValue_ACertificateKeyNamesNoHash(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	const (
		encoded = "MIIKqQIBAzk7Zt2Lm9xQ4vB8nR3sW6yH1cJ5dF0gAeU7iO4wXpT"
		pem     = "-----BEGIN CERTIFICATE-----\nMIIDdzCCAl+gAwIBAgIEAgAAuTANBgkqhkiG9w0BAQUFADBaMQswCQYDVQQGEwJJ\n-----END CERTIFICATE-----"
	)

	for _, key := range []string{"MACOS_CERTIFICATE", "MACOS_CERTIFICATE_BASE64", "BUILD_CERT", "distCert", "IOS_CERTIFICATES"} {
		assert.Equal(t, s.Placeholder(encoded), s.RedactKeyValue(key, encoded), key)
	}

	for _, key := range []string{"MACOS_CERTIFICATE", "SSL_CERT", "CERT_FINGERPRINT", "CERTIFICATE_SERIAL", "SIGNING_CERT_SHA1"} {
		assert.Equal(t, pem, s.RedactKeyValue(key, pem), key)
	}

	for _, key := range []string{"CERT_FINGERPRINT", "CERTIFICATE_SERIAL", "SIGNING_CERT_SHA1", "CERT_THUMBPRINT"} {
		hex := strings.Repeat("2BC930AD", 5)
		assert.Equal(t, hex, s.RedactKeyValue(key, hex), key)
	}
}

func Test_RedactKeyValue_PasscodeAndBearerKeys(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for _, key := range []string{"PASSCODE", "passcode", "devicePasscode", "UNLOCK_PASSCODE_2", "API_BEARER", "BEARER", "bearerValue", "X_BEARER_PROD"} {
		assert.Regexp(t, "^"+placeholderShape+"$", s.RedactKeyValue(key, "hunter2pw"), key)
	}

	for key, value := range map[string]string{"PASSCODE_LENGTH": "six", "BEARER_TYPE": "opaque", "FORBEARERS": "plainvalue", "PASSCODES_ENABLED": "sometimes"} {
		assert.Equal(t, value, s.RedactKeyValue(key, value), key)
	}
}

func Test_NewSession_TheZeroRedactorPanicsWithAClearMessage(t *testing.T) {
	t.Parallel()

	const message = "redactor: a Redactor must come from New; the zero Redactor is not usable"

	var zero redactor.Redactor

	assert.PanicsWithValue(t, message, func() { zero.NewSession() })
	assert.PanicsWithValue(t, message, func() { (*redactor.Redactor)(nil).NewSession(redactor.WithKey("k")) })
	assert.Equal(t, "redactor.Redactor(not made by New)", fmt.Sprint(&zero))
	assert.NotPanics(t, func() { newRedactor(t).NewSession().Redact("token=abc123") })
}

// After a password or a secret the value runs to the end of the line, so what follows a placeholder
// there, glued to it or with a digit or a double quote in it, is redacted again. The placeholder
// stays as it is and what follows it gets a placeholder of its own. A placeholder followed by words
// alone is kept as a mask is: it may stand for a quoted value whose quotes went with it.
func Test_Redact_APlaceholderFollowedByMoreOfAPasswordIsRedactedAgain(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	foo := s.Placeholder("foo")

	for line, want := range map[string]string{
		"password=" + foo + " bar9":            "password=" + foo + " " + s.Placeholder("bar9"),
		"password=" + foo + "suffix":           "password=" + foo + s.Placeholder("suffix"),
		"secret: " + foo + ` and "more" words`: "secret: " + foo + " " + s.Placeholder(`and "more" words`),
		"password=" + foo + " bar baz":         "password=" + foo + " bar baz",
		`{"password":"` + foo + `","x":"y9"}`:  `{"password":"` + foo + `","x":"y9"}`,
	} {
		assert.Equal(t, want, s.Redact(line), line)
	}

	once := s.Redact(`{"password":"abc123","url":"https://u:p@example.com/x"}`)
	assert.Equal(t, once, s.Redact(once))

	once = s.Redact(`password: "abc123" # note 2`)
	assert.Equal(t, "password: "+s.Placeholder("abc123")+" # note 2", once)
	assert.Equal(t, "password: "+s.Placeholder("abc123")+" "+s.Placeholder("# note 2"), s.Redact(once),
		"a line whose quotes went with its value is not redacted twice the same way")

	// After the last placeholder only spaces, quotes and brackets are left out of what is redacted:
	// #, =, : and an escape may be the start of the rest of a password.
	for line, want := range map[string]string{
		"password=" + foo + "#=":      "password=" + foo + s.Placeholder("#="),
		"password=" + foo + `\nasty`:  "password=" + foo + s.Placeholder(`\nasty`),
		"password=" + foo + ":pa:ss:": "password=" + foo + s.Placeholder(":pa:ss:"),
		"password=" + foo + "\"":      "password=" + foo + "\"",
		`password="` + foo + `\n"`:    `password="` + foo + s.Placeholder(`\n`) + `"`,
	} {
		assert.Equal(t, want, s.Redact(line), line)
	}
}

// A placeholder in the input is a hard boundary: no pass removes, changes or hashes it again. What a
// rule would take with it, but for separators, gets placeholders of its own, so nothing that was
// redacted with the placeholder before is left in clear.
func Test_APlaceholderIsNeverRedactedAgain(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for _, existing := range []string{"<sha256@ab12cd34>", "<hmac@5e6f7a8b>"} {
		lines := map[string]string{
			"deploy --password=" + existing + " --retries 3": "deploy --password=" + existing + " " + s.Placeholder("--retries 3"),
			"token=" + existing + "suffix":                   "token=" + existing + s.Placeholder("suffix"),
			"token=suffix" + existing:                        "token=" + s.Placeholder("suffix") + existing,
			`token="` + existing + `abc"`:                    `token="` + existing + s.Placeholder("abc") + `"`,
			"api_key=" + existing + ":" + existing:           "api_key=" + existing + ":" + existing,
			"https://" + existing + ":abc123secret@example.com/x": "https://" + existing + s.Placeholder(":abc123secret") +
				"@example.com/x",
		}

		for line, want := range lines {
			got := s.Redact(line)
			assert.Equal(t, want, got, line)
			assert.Equal(t, got, s.Redact(got), "again: %s", line)
			// A password takes the rest of a line, and only the value after it in an env value.
			if !strings.HasPrefix(line, "deploy") {
				assert.Equal(t, want, s.RedactKeyValue("BUILD_LOG", line), "as an env value: %s", line)
			}
		}

		assert.Equal(t, "--password="+existing+" --retries 3", s.RedactKeyValue("BUILD_LOG", "--password="+existing+" --retries 3"))

		for key, value := range map[string]string{
			"API_TOKEN":    "foo " + existing + " bar",
			"DB_PASSWORD":  existing + "abc123secret",
			"SIGNING_KEY":  `"` + existing + `", "abc"`,
			"SUDO_COMMAND": "deploy --password=" + existing + " --retries 3",
		} {
			got := s.RedactKeyValue(key, value)
			assert.Contains(t, got, existing, "%s=%s", key, value)
			assert.NotContains(t, got, "abc", "%s=%s", key, value)
			assert.Equal(t, got, s.RedactKeyValue(key, got), "again: %s=%s", key, value)
		}

		assert.Equal(t, s.Placeholder("foo")+" "+existing+" "+s.Placeholder("bar"), s.RedactKeyValue("API_TOKEN", "foo "+existing+" bar"))
		assert.Equal(t, `"`+existing+`", "`+s.Placeholder("abc")+`"`, s.RedactKeyValue("SIGNING_KEY", `"`+existing+`", "abc"`))
	}

	t.Run("a declared secret next to a placeholder", func(t *testing.T) {
		t.Parallel()

		declared := newSession(t)
		declared.AddSecrets("hunter2")

		const existing = "<sha256@ab12cd34>"

		note := newSession(t)
		note.AddSecrets("note")
		assert.Equal(t, "password: "+note.Placeholder("abc")+" # "+note.Placeholder("note"), note.Redact(`password: "abc" # note`))

		for _, line := range []string{"token=" + existing + "hunter2", "password: " + existing + " x hunter2 9", "x " + existing + "hunter2"} {
			got := declared.Redact(line)
			assert.Contains(t, got, existing, line)
			assert.NotContains(t, got, "hunter2", line)
			assert.Equal(t, got, declared.Redact(got), "again: %s", line)
		}
	})
}

// A declared secret is masked after the signatures have run on the line as it is, so the value of
// a password that begins with it is taken as it would be had nothing been declared, and redacting
// the result again changes nothing.
func Test_Redact_ADeclaredSecretHidesNothingFromTheSignatures(t *testing.T) {
	t.Parallel()

	declared, none := newSession(t), newSession(t)
	declared.AddSecrets("foo")

	foo := declared.Placeholder("foo")

	for line, want := range map[string]string{
		"db_password: foo horse battery staple": "db_password: " + declared.Placeholder("foo horse battery staple"),
		"password=foo, bar baz":                 "password=" + declared.Placeholder("foo, bar baz"),
		`password=foo\bar baz`:                  "password=" + declared.Placeholder(`foo\bar baz`),
		"password=foo":                          "password=" + foo,
		`{"password":"foo","x":"y9"}`:           `{"password":` + foo + `,"x":"y9"}`,
		"password: foo # note":                  "password: " + declared.Placeholder("foo # note"),
	} {
		assert.Equal(t, want, none.Redact(line), "nothing declared: %s", line)
		assert.Equal(t, want, declared.Redact(line), line)
		assert.Equal(t, want, declared.Redact(want), "again: %s", line)
	}

	for line, want := range map[string]string{
		"echo foo done": "echo " + foo + " done",
		"token=abc foo": "token=" + declared.Placeholder("abc") + " " + foo,
	} {
		assert.Equal(t, want, declared.Redact(line), line)
		assert.Equal(t, want, declared.Redact(want), "again: %s", line)
	}
}

// A declared secret that a signature takes part of is masked together with that signature's
// placeholder, so no piece of it is left.
func Test_Redact_ADeclaredSecretASignatureTakesPartOfIsMaskedWhole(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	s.AddSecrets("say password=hunter2")

	got := s.Redact("we say password=hunter2 here")
	assert.Equal(t, "we "+s.Placeholder("say password="+s.Placeholder("hunter2 here")), got)
}

// A quoted value ends at its closing quote and what is glued to it, but not at a closing bracket,
// which closes what the value stands in.
func Test_Redact_AQuotedValueLeavesTheBracketAfterIt(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	p := s.Placeholder("abc123XY")

	for line, want := range map[string]string{
		`{"token":"abc123XY"}`:            `{"token":` + p + `}`,
		`login(token="abc123XY")`:         `login(token=` + p + `)`,
		`["--password","abc123XY"]`:       `["--password",` + p + `]`,
		`{"auth":{"token":"abc123XY"}}`:   `{"auth":{"token":` + p + `}}`,
		`login(token='abc123XY')`:         `login(token=` + p + `)`,
		`{"secret": "abc123XY"} and more`: `{"secret": ` + p + `} and more`,
		`-passin "pass:abc123XY")`:        `-passin ` + s.Placeholder("pass:abc123XY") + `)`,
	} {
		assert.Equal(t, want, s.Redact(line), line)
	}
}

// JSON in a string has its quotes escaped: the value ends at the escaped quote that closes it, and
// is hashed without the escaped quotes.
func Test_Redact_AValueInEscapedQuotes(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	p := s.Placeholder("abc123XY")

	for line, want := range map[string]string{
		`echo "{\"token\":\"abc123XY\",\"user\":\"ci\"}"`: `echo "{\"token\":` + p + `,\"user\":\"ci\"}"`,
		`token=\"abc123XY\"`:                              `token=` + p,
		`data={\"password\":\"abc123XY\"}`:                `data={\"password\":` + p + `}`,
	} {
		assert.Equal(t, want, s.Redact(line), line)
	}
}

func Test_Redact_AnEmptyQuotedValueIsLeftAlone(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for _, line := range []string{`token=""`, "password: ''", `{"api_key": ""}`, `assert result == {'password': '', 'remember': False}`} {
		assert.Equal(t, line, s.Redact(line))
	}
}

func Test_Redact_AnOptionTakesAQuotedPartGluedToItsValue(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	assert.Equal(t, "--password "+s.Placeholder(`abc" tail"`), s.Redact(`--password abc" tail"`))
}

// A replacement writes a dollar sign as $$.
func Test_New_AReplaceMayHaveADollarSign(t *testing.T) {
	t.Parallel()

	sig := redactor.Signature{Name: "Price", Part: "contents", Regex: `(price: )\$[0-9]+`, Replace: "$1$$[REDACTED]"}
	s := mustNew(t, &redactor.Config{Signatures: []redactor.Signature{sig}}).NewSession()

	assert.Equal(t, "price: $"+s.Placeholder("1234")+" each", s.Redact("price: $1234 each"))
}

// A $$ right after a group ends the group's name: $1$$USD is group 1 and a literal $USD.
func Test_New_ADollarSignEndsTheGroupBeforeIt(t *testing.T) {
	t.Parallel()

	sig := redactor.Signature{Name: "Price", Part: "contents", Regex: `(price: )[0-9]+`, Replace: "$1$$USD[REDACTED]"}
	s := mustNew(t, &redactor.Config{Signatures: []redactor.Signature{sig}}).NewSession()

	assert.Equal(t, "price: $USD"+s.Placeholder("price: 1234")+" each", s.Redact("price: 1234 each"))
}

// Name rules are matched against env keys, not against text, so a key and a value written out in
// base64 are not taken for a secret.
func Test_Redact_Base64OfAKeyAndAValueIsNoSecret(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	encoded := base64.StdEncoding.EncodeToString([]byte("API_TOKEN hunter2hunter2hunter2"))

	assert.Equal(t, "blob "+encoded, s.Redact("blob "+encoded))
}

// A Heroku API key is a UUID, which has no shape of its own: it is taken by the key or the label
// that holds it.
func Test_AHerokuKeyIsTakenByItsLabel(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	const key = "01234567-89ab-cdef-0123-456789abcdef"

	for _, name := range []string{"HEROKU_API_KEY", "HEROKU_TOKEN"} {
		assert.Equal(t, s.Placeholder(key), s.RedactKeyValue(name, key), name)
	}

	assert.Equal(t, "export HEROKU_API_KEY="+s.Placeholder(key), s.Redact("export HEROKU_API_KEY="+key))
	assert.Equal(t, "machine api.heroku.com login ci@example.com password "+s.Placeholder(key),
		s.Redact("machine api.heroku.com login ci@example.com password "+key))
}

// In one letter case a slug of short words and numbers has the entropy of a random string; a random
// one has a long run without a hyphen.
func Test_RedactKeyValue_ASlugInOneLetterCaseIsKept(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for _, value := range []string{
		"tfstate-prod-eu-west-1-a1b2-c3d4-e5f6-g7h8-i9j0-k1l2-m3n4",
		"tfstate-prod-eu-west-1-k3m9-q7x2-z8w4-j5n6-r1t0-y2v8-p4s6",
		"/usr/local/lib/android/sdk/ndk/26.1.10909125/toolchains/llvm/prebuilt/linux-x86_64/bin",
	} {
		assert.Equal(t, value, s.RedactKeyValue("TF_STATE", value))
	}

	random := "q7m2x9k4w1z8p3t6r5v0-n9b2c7d4f1g8h3j6l5s0"
	assert.Equal(t, s.Placeholder(random), s.RedactKeyValue("TF_STATE", random))
}

// In a path or the tail of a URL only the parts between slashes that look random are taken, when
// the others are words; a base64 blob with slashes in it is taken whole.
func Test_RedactKeyValue_OnlyTheRandomPartOfAPathIsTaken(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	const (
		asset = "asset-abcdef0123456789abcdef0123456789abcdef01"
		hash  = "0c6h3k9m2p5q8r1s4t7v0w3x6y9z2a5b-openssl-3"
		blob  = "kJ8sQ2mZ7xT4vB9nR1cW/6yH3fD5gL0pAoEiUuYM4aZx7Qp/2Lk9Wv3Nb8Hc5Rt1Ym/6Gd0Fs4Je7Ka2Uo9Ix3Pz5Vq8"
		// Between two slashes in base64 a word may stand by chance, a + in a part or not.
		shortWord = "kJ8sQ2mZ7xT4vB9nR1cW6yH3fD5gL0pAoEiUuYM4aZx7Qp/abc/2Lk9Wv3Nb8Hc5Rt1Ym6Gd0Fs4Je7Ka2Uo9Ix3Pz5Vq8"
		plus      = "kJ8sQ2mZ7xT4vB9n+R1cW6yH3fD5gL0pAoEiUuYM4aZx7Qp/abc/2Lk9Wv3Nb8Hc5+Rt1Ym6Gd0Fs4Je7Ka2Uo9Ix3Pz5Vq8"
	)

	assert.Equal(t, "https://github.com/org/repo/releases/download/v1/"+s.Placeholder(asset),
		s.RedactKeyValue("DOWNLOAD", "https://github.com/org/repo/releases/download/v1/"+asset))
	assert.Equal(t, "nix/store/"+s.Placeholder(hash)+".0.13", s.RedactKeyValue("STORE", "nix/store/"+hash+".0.13"))
	assert.Equal(t, "/nix/store/"+hash+".0.13", s.RedactKeyValue("STORE", "/nix/store/"+hash+".0.13"))
	assert.Equal(t, s.Placeholder(blob), s.RedactKeyValue("BUILD_LOG", blob))
	assert.Equal(t, s.Placeholder(shortWord), s.RedactKeyValue("BUILD_LOG", shortWord))
	assert.Equal(t, s.Placeholder(plus), s.RedactKeyValue("BUILD_LOG", plus))
}

// A path that begins with a slash, or with ~/, is no secret, nor is the rest of it after a dot
// directory (/Users/ci/.cache/<hash>/…) or the end of a file name after a dot in it
// (simdevice19.4-AB12-<hash>.statcache). A part after any other dot is judged as a token.
func Test_RedactKeyValue_AnAbsolutePathIsKeptWhole(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	const (
		hash   = "da5d0123456789abcdef0123456789ab"
		dirID  = "da5d0fa3c274ad09"
		xcode  = "/Users/ci/.bitrise/cache/xcode-dd/" + dirID + "/Build/Products/Debug-iphonesimulator/React-rendererdebug/React_rendererdebug"
		gradle = "-Dcache.dir=/home/ci/.gradle/caches/"
	)

	for key, value := range map[string]string{
		"TARGET_BUILD_DIR":       xcode,
		"HEADER_SEARCH_PATHS":    "/Users/ci/.cache/dd/" + hash + "/include  \"/Users/ci/.cache/dd/" + hash + "/React\"",
		"SDK_STAT_CACHE_PATH":    "/Users/ci/.cache/dd/StatCaches.noindex/simdevice19.4-AB12-" + hash + ".statcache",
		"CACHE_HOME":             "~/.cache/dd/" + hash + "/Build",
		"STATUS_DETAIL":          "recent build: 658/658 hits, path " + xcode + ".framework/Headers",
		"GRADLE_USER_HOME_EXTRA": gradle + dirID + "/transforms-x/Debug-simdevice/Build-Products",
	} {
		assert.Equal(t, value, s.RedactKeyValue(key, value), key)
	}

	// A part of such a path that looks random on its own, a hash of 32 digits, is replaced as in a
	// relative path.
	for value, want := range map[string]string{
		"/Users/ci/.tool-cache/derived-x/" + hash + "/Build/Products/Debug-simdevice": "/Users/ci/.tool-cache/derived-x/" + s.Placeholder(hash) + "/Build/Products/Debug-simdevice",
		gradle + hash + "/transforms-x/Debug-simdevice/Build-Products":                gradle + s.Placeholder(hash) + "/transforms-x/Debug-simdevice/Build-Products",
	} {
		assert.Equal(t, want, s.RedactKeyValue("BUILD_DIR_2", value), value)
	}

	// A relative path loses its random part, and a URL the random part of its path.
	assert.Equal(t, "cache/derived-x/"+s.Placeholder(hash)+"/Build/Products", s.RedactKeyValue("BUILD_LOG", "cache/derived-x/"+hash+"/Build/Products"))
	assert.Equal(t, "https://hooks.example.com/services/"+s.Placeholder(hash), s.RedactKeyValue("NOTIFY", "https://hooks.example.com/services/"+hash))

	// After a dot that starts no directory a part with a slash, or one no extension follows, is a
	// token as in 1.0.0.
	const random = "Qx7vWz2Lm9Kp4Rt8Ys3Nb6HcQx7vWz2L"

	for value, want := range map[string]string{
		"/api/v1.0/hooks/" + random:               "/api/v1." + s.Placeholder("0/hooks/"+random),
		"/srv/app/v2." + hash:                     "/srv/app/v2." + s.Placeholder(hash),
		"/srv/app/build." + hash + ".d9/x":        "/srv/app/build." + s.Placeholder(hash) + ".d9/x",
		"https://example.com/a/b." + hash + ".js": "https://example.com/a/b." + s.Placeholder(hash) + ".js",
	} {
		assert.Equal(t, want, s.RedactKeyValue("ENDPOINT", value), value)
	}
}

// A relative path whose parts are all words may look random as a whole, and is taken whole then, as
// a token without slashes is, unless one of its parts is a git object a forge URL names. A single
// random token has no parts to keep.
func Test_RedactKeyValue_APathOfWordsThatLooksRandomIsTakenWhole(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for _, value := range []string{
		"Debug-simdevice19/Build/Products/x86_64-Release/ABCDEF/v12/Kqz-Wvt/Hjm-Ly",
		"qz8x-Kp3/mv7w-Rt2/ly5n-Hc9/bd4j-Wf6/tg1s-Ny0",
		"Qx7vWz2Lm9Kp4Rt8Ys3Nb6Hc1Jd5Fg0Ve2Xa7Zq4Pu",
	} {
		assert.Equal(t, s.Placeholder(value), s.RedactKeyValue("BUILD_LOG", value), value)
	}

	// Words alone that do not look random as a whole are kept.
	assert.Equal(t, "Build/Products/Release/app", s.RedactKeyValue("BUILD_LOG", "Build/Products/Release/app"))
}

// After /commit/, /blob/ and the like on a forge's host a git object is what the URL names, a later
// URL after an earlier one in the same word too.
func Test_RedactKeyValue_AGitObjectInAURLIsKept(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	const sha = "0123456789abcdef0123456789abcdef01234567"

	for _, value := range []string{
		"Source commit: https://github.com/acme/app/commit/" + sha,
		"https://github.com/acme/app/pull/12/commits/" + sha,
		"https://gitlab.com/acme/app/-/commit/" + sha,
		"https://github.com/acme/app/blob/" + sha + "/README.md",
		"https://github.com/acme/app/tree/" + sha + "/src",
		"https://github.com/acme/app/compare/" + sha + "..." + sha,
		"https://github.com/acme/app/releases/tag/" + sha,
		"https://git.example.com/acme/app/commit/" + sha,
		"https://bitbucket.org/acme/app/commits/" + sha,
		"https://api.github.com/repos/acme/app/commits/" + sha,
		"https://ci.example.com/redirect?to=https://gitlab.com/acme/app/-/commit/" + sha,
	} {
		assert.Equal(t, value, s.RedactKeyValue("PULL_REQUEST_BODY", value))
	}

	// Anything else after such a word, and a git object anywhere else, is taken as it was.
	const random = "Qx7vWz2Lm9Kp4Rt8Ys3Nb6Hc1Jd5Fg0Ve2Xa7Zq4Pu"

	assert.Equal(t, "https://github.com/acme/app/commit/"+s.Placeholder(random),
		s.RedactKeyValue("PULL_REQUEST_BODY", "https://github.com/acme/app/commit/"+random))
	assert.Equal(t, "https://hooks.example.com/services/"+s.Placeholder(sha),
		s.RedactKeyValue("PULL_REQUEST_BODY", "https://hooks.example.com/services/"+sha))

	// Only in a URL with a host, an owner and a repository: on a webhook host, or in a path without
	// a host, /commit/ says nothing about what follows it.
	for _, value := range []string{
		"https://hooks.example.com/commit/" + sha,
		"https://hooks.example.com/tree/" + sha[:32],
		"x/commit/" + sha,
		"srv/acme/app/commit/" + sha,
		"https://evil.example.com/acme/app/commit/" + sha,
		"https://evil.example.com/acme/app/-/commit/" + sha,
		"https://legit.example.com/acme/app/commit/" + sha,
		"https://github.com.example.io/acme/app/commit/" + sha,
		"https://digit.example/acme/app/commit/" + sha,
	} {
		assert.NotContains(t, s.RedactKeyValue("PULL_REQUEST_BODY", value), sha[:32], value)
	}
}

// An owner or a repository that is no lowercase word (BitriseIO, iOS-App) does not hide the git object
// a forge URL names, unless it looks random, or the host is no forge's.
func Test_RedactKeyValue_AGitObjectInAURLWithAMixedCaseOwnerIsKept(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	const (
		sha    = "0123456789abcdef0123456789abcdef01234567"
		random = "Qx7vWz2Lm9Kp4Rt8Ys3N"
	)

	for _, value := range []string{
		"https://github.com/BitriseIO/iOS-App/commit/" + sha,
		"https://gitlab.com/BitriseIO/iOS-App/-/commit/" + sha,
		"https://github.com/BitriseIO/iOS-App/tree/Release-2",
	} {
		assert.Equal(t, value, s.RedactKeyValue("BUILD_LOG", value))
	}

	for _, value := range []string{
		"https://github.com/" + random + "/app/commit/" + sha,
		"https://github.com/BitriseIO/" + random + "/commit/" + sha,
		"https://ci.example.com/BitriseIO/iOS-App/commit/" + sha,
		"https://github.com/BitriseIO/iOS-App/commit/" + sha + "/" + random,
	} {
		assert.NotContains(t, s.RedactKeyValue("BUILD_LOG", value), sha[:32], value)
	}
}

// On a forge, /-/ is skipped only before a git object path; any other /-/ path is taken whole, as
// 1.0.0 did.
func Test_RedactKeyValue_AForgeDashOnlyBeforeAGitObject(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	const (
		sha    = "0123456789abcdef0123456789abcdef01234567"
		random = "Qx7vWz2Lm9Kp4Rt8Ys3Nb6Hc1Jd5Fg0Ve2Xa7Zq4Pu"
	)

	for _, host := range []string{"gitlab.com", "gitlab.example.com"} {
		for _, path := range []string{"/-/commit/" + sha, "/-/tree/" + sha + "/src"} {
			value := "https://" + host + "/acme/app" + path
			assert.Equal(t, value, s.RedactKeyValue("BUILD_LOG", value))
		}

		dot := strings.LastIndexByte(host, '.') + 1
		value := "https://" + host + "/acme/app/-/hooks/" + random
		assert.Equal(t, "https://"+host[:dot]+s.Placeholder(host[dot:]+"/acme/app/-/hooks/"+random),
			s.RedactKeyValue("BUILD_LOG", value))
	}
}

// The name of a git repository may look like a hash; it is no secret. Credentials, declared
// secrets and tokens in the URL are still taken.
func Test_RedactKeyValue_TheNameOfARepositoryIsKept(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	s.AddSecrets("hunter2hunter2")

	const repo = "0123456789abcdef0123456789abcdef01"

	for _, value := range []string{
		"https://github.com/acme/" + repo + ".git",
		"https://github.com/acme/" + repo + ".git/",
		"git@github.com:acme/" + repo + ".git",
		"ssh://github.com/acme/" + repo + ".git",
		"git clone https://github.com/acme/" + repo + ".git dir",
	} {
		assert.Equal(t, value, s.RedactKeyValue("GIT_REPOSITORY_URL", value))
	}

	token := "ghs_" + strings.Repeat("a1B2", 9)

	for value, gone := range map[string]string{
		"https://ci:pw123secret@github.com/acme/" + repo + ".git":               "pw123secret",
		"https://x-access-token:" + token + "@github.com/acme/" + repo + ".git": token,
		"https://github.com/hunter2hunter2/" + repo + ".git":                    "hunter2hunter2",
	} {
		got := s.RedactKeyValue("GIT_REPOSITORY_URL", value)
		assert.NotContains(t, got, gone, value)
		assert.Contains(t, got, repo+".git", value)
	}

	// Only a name right before .git after an owner is a repository's; a random part elsewhere in the
	// path, or before .git with no owner, is taken.
	for _, value := range []string{
		"https://hooks.example.com/services/" + repo,
		"https://example.com/" + repo + "/app.git",
		"https://example.com/" + repo + ".github",
		"https://github.com/" + repo + ".git",
		"X=" + repo + ".git",
		"pw=" + repo + ".git",
		"--value " + repo + ".git",
		":" + repo + ".git",
		repo + ".git/info",
	} {
		assert.NotContains(t, s.RedactKeyValue("NOTIFY_URL", value), repo, value)
	}

	// What 1.0.0 took of a token that ends in a repository's name is still taken, but for the name, a
	// prefix that looks random only as a whole too.
	const (
		random   = "Qx7vWz2Lm9Kp4Rt8Ys3Nb6HcQx7vWz2L"
		segments = "qz8x-Kp3/mv7w-Rt2/ly5n-Hc9/bd4j-Wf6/tg1s-Ny0"
	)

	assert.Equal(t, s.Placeholder(segments)+"/repo.git", s.RedactKeyValue("BUILD_LOG", segments+"/repo.git"))

	for value, want := range map[string]string{
		"https://h.example.com/" + random + "/repo.git": "https://h.example." + s.Placeholder("com/"+random) + "/repo.git",
		"https://h.example.com/" + random + "/" + repo + ".git": "https://h.example." + s.Placeholder("com/"+random) + "/" +
			repo + ".git",
	} {
		assert.Equal(t, want, s.RedactKeyValue("NOTIFY_URL", value), value)
	}
}

// A provider prefix glued to letters or digits of a compilation cache key Xcode prints (a digit, ~ or
// \~ and base64url characters) is there by chance. Anywhere else, after an escape or a letter, it is a
// token as in 1.0.0.
func Test_Redact_AProviderTokenIsNotTakenFromInsideALongerString(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	r := strings.Repeat

	for _, token := range []string{
		"hf_" + r("a1B2", 8) + "c3",
		"ghp_" + r("a1B2", 9),
		"github_pat_" + r("a1B2", 6) + "_" + r("c3D4", 15),
		"npm_" + r("a1B2", 9),
		"glpat-" + r("a1B2", 5),
		"bitpat_" + r("a1B2_c3-", 4),
	} {
		for _, line := range []string{
			token,
			"export X=" + token,
			"X:" + token,
			`{"x": "` + token + `"}`,
			"use " + token + " here",
			"\x1b[32m" + token + "\x1b[0m",
			"\x1b[1m" + token,
			"token%3D" + token,
			"x%2F" + token,
			"x%20" + token,
			`{"msg":"line\n` + token + `"}`,
			"https://hooks.example.com/" + token + "/run",
			"/home/ci/.secrets/" + token,
			"cache/" + token,
			"0~daDkX/" + token + "+x",
			"abc+" + token + "/Zz==",
			"key 9xY" + token,
			`{"msg":"\u003c` + token + `\u003e"}`,
			`a=1\u0026t=` + token,
			`{"msg":"\u0022` + token + `\u0022"}`,
			`\x22` + token,
			`\b` + token,
			`\f` + token,
			`\0` + token,
			"\x1b[0K" + token,
			"\x1b[K" + token,
			"\x1b[1A" + token,
			`\x1b[32m` + token,
			"^[[32m" + token,
			"x%252F" + token,
			"x%u002F" + token,
			"token=3D" + token,
			"0x" + token,
			"a~Kq7" + token,
			"0~" + r("Kq7Zx2Lm9V", 13) + token + "==",
		} {
			assert.NotContains(t, s.Redact(line), token, line)
			assert.NotContains(t, s.RedactKeyValue("BUILD_LOG", line), token, line)
		}

		for _, line := range []string{
			"SwiftCachingUpload 0~7yPIQx" + token + "Zq==",
			"ClangCachingQuery 0~daDkX" + token + "+x",
			"SwiftCachingUpload 0~" + r("Kq7Zx2Lm9V", 8) + token + "==",
			`[\"0\~` + r("Kq7Zx2Lm9V", 6) + token + `\=\=\"]`,
		} {
			assert.Equal(t, line, s.Redact(line))
		}
	}

	// A Hugging Face token is hf_ and 30 letters and digits or more, as in 1.0.0, and what follows
	// them is left.
	for line, want := range map[string]string{
		"hf_" + r("a1B2", 9):           s.Placeholder("hf_" + r("a1B2", 9)),
		"hf_" + r("a1B2", 8) + "c3_x":  s.Placeholder("hf_"+r("a1B2", 8)+"c3") + "_x",
		"hf_" + r("a1B2", 20) + "/x==": s.Placeholder("hf_"+r("a1B2", 20)) + "/x==",
	} {
		assert.Equal(t, want, s.Redact(line), line)
	}
}

// A value something upstream masked is no secret under any key, nor are the names of other envs
// under a key that says its value is a list of them.
func Test_RedactKeyValue_AMaskOrNamesOfEnvsAreKept(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for key, value := range map[string]string{
		"api_key_id":        "<unset>",
		"api_key_issuer_id": "<not set>",
		"DEPLOY_TOKEN":      "[REDACTED]",
		"keychain_password": "*****",
		"DestinationKeys":   "TOOL_WORK_DIR",
		"SourceKeys":        "SECRETS_WORKER_TEMP_DIR",
		"EXPORTED_ENVS":     "FIRST_NAME, OTHER_NAME_2,S3_BUCKET_NAME",
		"COPY_ENV_NAMES":    "BUILD_DIR",
	} {
		assert.Equal(t, value, s.RedactKeyValue(key, value), key)
	}

	// Words in capitals under a key of a secret may be a password, and so may any other word in angle
	// brackets; a key that says its value is a list of keys but names a secret is a secret's key, and
	// any other that ends in KEYS or names may be one too.
	for key, value := range map[string]string{
		"APP_KEYS":            "MY_SUPER_SECRET_PASSWORD",
		"RELEASE_KEYS":        "LIVE_KEY_ABCDEF_XYZ",
		"STRIPE_KEYS":         "OTHER_ENV_NAME,NEXT_ONE",
		"KEY_NAMES":           "OTHER_ENV_NAME,NEXT_ONE",
		"ReleaseKeys":         "OTHER_ENV_NAME",
		"destination_keys":    "OTHER_ENV_NAME",
		"_KEYS":               "OTHER_ENV_NAME",
		"SECRETS_VARS":        "OTHER_ENV_NAME",
		"KEY_VARS":            "HUNTER_TWO",
		"SIGNING_KEY_ENVS":    "HUNTER_TWO",
		"DB_PASSWORD":         "SUPER_SECRET_2024",
		"API_KEY":             "CORRECT_HORSE_BATTERY_STAPLE",
		"ADMIN_PASSWORD":      "ADMIN_PASSWORD",
		"SIGNING_KEY":         "ABCDEF_GHIJKLMNOP_QRSTUV",
		"COPY_SECRET_KEYS":    "FIRST_NAME, OTHER_NAME",
		"API_KEYS":            "FIRST_NAME",
		"MASTER_KEYS":         "PROD_PASS_2024",
		"KEYS":                "PROD_PASS_2024",
		"SIGNING_KEY_ENV_VAR": "OTHER_NAME",
		"MY_TOKEN":            "<SuperSecret>",
		"DEPLOY_PASSWORD":     "<hunter two>",
	} {
		assert.Equal(t, s.Placeholder(value), s.RedactKeyValue(key, value), "%s=%s", key, value)
	}

	for _, value := range []string{
		"KQ7ZXW2M9P4T6R1V8B3NHJ5",
		"KQ7ZXW2M_9P4T6R1V8B3NHJ5",
		"ABCDEFGHIJKLMNOPQRSTUV",
		"Secrets_Generator",
		"[REDACTED]x",
		"<unset>9",
	} {
		assert.Equal(t, s.Placeholder(value), s.RedactKeyValue("API_TOKEN", value), value)
	}
}

// A path to a file after an Authorization label is the file that holds the header, not the header.
func Test_Redact_AnAuthorizationLabelBeforeAPath(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for _, line := range []string{
		"+ grep -F -- authorization= /root/.bazelrc",
		"Authorization: ~/.config/auth.json",
		`authorization="./auth/header.txt"`,
		"authorization=/etc/ci-tools/creds.netrc",
	} {
		assert.Equal(t, line, s.Redact(line))
	}

	// Not a path of word directories ending in a file name with letters after its dot: a token with
	// a slash or a dot in it, or a file right after ./, which is as short as a token.
	for _, line := range []string{
		"Authorization: /abc123/def456",
		"Authorization: Bearer /x.y",
		"authorization=/Zx8+abc/d",
		"Authorization: /Zx9Qk2mP.aB3dE5",
		"Authorization=./secret.token",
		"Authorization: /Zx9Qk2mP/token.json",
		"Authorization: /root/.x9",
	} {
		assert.NotEqual(t, line, s.Redact(line), line)
	}
}

// In an env dump the entry after one with no value is no value of it when it is a NAME: with nothing,
// a keyword or a small number, as in 1.0.0.
func Test_Redact_TheNextEntryOfAnEnvDumpIsNoValue(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for _, line := range []string{
		"DEPLOY_TOKEN: BUILD_STATUS:0 CI:true",
		"TZ:UTC STORE_PASSWORD: BUILD_STATUS:0 CI:true",
	} {
		assert.Equal(t, line, s.Redact(line))
	}

	// Any name with a mask or a path may be a password, as may a lower-case word, a snake_case_name:
	// or anything glued to the colon.
	for _, line := range []string{
		"LANG:C.UTF-8 RELAY_SERVICE_API_KEY: TOOL_HOME:/opt/tool/share/default",
		"TZ:UTC DEPLOY_TOKEN: REGISTRY_PUSH_TOKEN:[REDACTED]",
		"feature_flag:false STORE_PASSWORD: OTHER_NAME:/a/b CI:true",
		"DEPLOY_TOKEN: TOOL_PATHS:/opt/a/bin:/opt/b/bin",
		"TOKEN: OTHER_NAME:/a/b",
		"DEPLOY_TOKEN: DOCKER_LOGIN_TOKEN:[REDACTED] DOCKER_LOGIN_USER:[REDACTED] E2E_TESTING:true",
		"build_script_path: deploy_ssh_private_key: run_root_dir:/ci/work/_tmp]",
		"feature_flag:false STORE_PASSWORD: OTHER_NAME:/a/b is_verbose:true CI:true",
		"password: my_pass:/a/b]",
		"password: correct_horse:/battery/staple]",
		"GIT_TOKEN: abc_def:/x/y]",
		"API_KEY: HUNTER2PASS:/x/y",
		"password: P4SSW0RD:[REDACTED]",
		"password: SECRET_X:****",
		"api_key: https://hooks.example.com/services/T0/B0/x",
		"password: admin:hunter2",
		"api_key: ab:hunter2",
		"password: letmein:1234",
		"TOKEN: hunter2abc:",
		"secret: s3cr3tp4ss:/x",
		"api_token: deadbeefcafe0123:true",
		"passwd=secret:42",
		"login with password root:1234",
		"token: deploy:/Zx8KqW9vLm2Np4Rt",
		"token: DEPLOY:/Zx8KqW9vLm2Np4Rt",
		"password: my_pass:1234",
		"feature_flag:false deploy_ssh_private_key: timestamps:true",
		"feature_flag:false deploy_ssh_private_key: is_verbose:true",
		"password: hunter_two:",
		"password: correct_horse_battery:",
		"token: ab_cd:true",
		"password: secret_value:[REDACTED]",
		"PASSWORD: my_pass:/a/b",
		"password: my_pass:/a/b CI",
	} {
		assert.NotEqual(t, line, s.Redact(line), line)
	}
}

// A placeholder that is the password of a URL keeps the host and the first parts of the path after it,
// after two slashes and a user name only, when a path follows the host; after a password label, or
// without a path, what follows a placeholder and an @ is redacted as in 1.0.0, a host or not.
func Test_Redact_AURLPasswordThatIsAPlaceholderKeepsItsHost(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for _, existing := range []string{"<sha256@0a1b2c3d>", "<hmac@0a1b2c3d>"} {
		for _, line := range []string{
			"https://x-access-token:" + existing + "@github.com/acme/app.git",
			"git clone https://gitlab-ci-token:" + existing + "@gitlab.example.com:8443/a/b.git dir",
			"https://x-access-token:" + existing + "@github.com/BitriseIO/iOS-App.git",
		} {
			assert.Equal(t, line, s.Redact(line), line)
			assert.Equal(t, line, s.RedactKeyValue("REPOSITORY_URL", line), line)
		}

		for line, tail := range map[string]string{
			"password=" + existing + "@xyz9Secret":               "@xyz9Secret",
			"password: " + existing + "@hunter2tail":             "@hunter2tail",
			"api_key=" + existing + "@s3cr3t-9":                  "@s3cr3t-9",
			"password=" + existing + "@secret.part2":             "@secret.part2",
			"x token:" + existing + "@host.example.com/x":        "@host.example.com/x",
			"https://x-access-token:" + existing + "@not a host": "@not",
			"https://oauth2-token:" + existing + "@example.com":  "@example.com",
			"https://ci-token:" + existing + "@s3cr3tPart.more":  "s3cr3tPart",
		} {
			got := s.Redact(line)
			assert.Contains(t, got, existing, line)
			assert.NotContains(t, got, tail, line)
		}
	}
}

// Of the path after a URL's placeholder password only two parts stay, each a placeholder or a plain
// word (an owner, a repository): a part that looks random, a third one, which a webhook keeps its token
// in, and what follows an escape (%3F, \x3F), a colon or a backslash are redacted; without a first
// part to keep, the host is redacted too.
func Test_Redact_OnlyTheFirstPlainPartsOfAPathAfterAURLPasswordStay(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	const p = "<hmac@0123abcd>"

	for line, keep := range map[string]string{
		"https://x-access-token:" + p + "@github.com/a/b%3Fpassword%3Dhunter2":                           "@github.com/a/b",
		"https://x-access-token:" + p + "@github.com/a/b\\x3Fq=hunter2":                                  "@github.com/a/b",
		"https://x-access-token:" + p + "@github.com/a/b:hunter2@other.com":                              "@github.com/a/b",
		"https://x-access-token:" + p + "@github.com/a/b/password/hunter2":                               "@github.com/a/b",
		"https://x-access-token:" + p + "@github.com/a/b/Zk9xQ2mPv8LrT4nW7yHs3JcB6dFg1aE5":               "@github.com/a/b",
		"https://token:" + p + "@hooks.example.com/services/T0ABCDEFG/B0ABCDEFGHI/aB3dE5fG7hI9jK1lM3nO5": "@hooks.example.com/services/T0ABCDEFG",
		"https://token:" + p + "@example.com/api/webhooks/123456789012345678/aB3dE5fG7hI9jK1lM3nO5pQ7":   "@example.com/api/webhooks",
		"echo https://bot-token:" + p + "@hooks.example.com/Zx9Qk2mPaB3dE5fG7hJ8kL0nQ2rT4vW6yZ8 done":    "",
	} {
		got := s.Redact(line)
		prefix := line[:strings.Index(line, p)+len(p)] + keep

		require.True(t, strings.HasPrefix(got, prefix), "%q = %q", line, got)
		assert.True(t, anyPlaceholderAt(got, len(prefix)), "%q = %q", line, got)
		assert.NotRegexp(t, `hunter2|Zk9x|aB3dE5|Zx9Qk|B0ABC|1234567`, got, line)
		assert.Equal(t, got, s.Redact(got), "%q again", line)
	}
}

func anyPlaceholderAt(s string, at int) bool {
	return regexp.MustCompile(`^<(?:hmac|sha256)@[0-9a-f]{8}>`).MatchString(s[at:])
}

// What follows the path of a URL whose password is a placeholder, a query or a fragment, is redacted
// as 1.0.0 did, around the placeholders in it; a placeholder in the path stays with the path. Redacting
// again changes nothing.
func Test_Redact_TheQueryAfterAURLPasswordThatIsAPlaceholderIsRedacted(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	token := "ghp_" + strings.Repeat("a1B2", 9)

	const p = "<hmac@0123abcd>"

	for line, keep := range map[string]string{
		"https://x-access-token:" + p + "@github.com/a?token=SECRETVALUE123":                    "https://x-access-token:" + p + "@github.com/a",
		"https://gitlab-ci-token:" + p + "@gitlab.com/a/b.git?private_token=SECRETVALUE123":     "https://gitlab-ci-token:" + p + "@gitlab.com/a/b.git",
		"https://api-key:" + p + "@example.com/x#Zq8vT2mR9pL4kW7n":                              "https://api-key:" + p + "@example.com/x",
		"https://token:" + p + "@github.com/acme/app.git?access_token=" + token:                 "https://token:" + p + "@github.com/acme/app.git",
		"https://x-access-token:" + p + "@github.com/a?apikey=SECRETVALUE123":                   "https://x-access-token:" + p + "@github.com/a",
		"https://token:" + p + "@github.com:443/acme/" + p + "/app.git?x=1#SECRETVALUE123 done": "https://token:" + p + "@github.com:443/acme/" + p,
	} {
		for name, redact := range map[string]func(string) string{
			"Redact":         s.Redact,
			"RedactKeyValue": func(v string) string { return s.RedactKeyValue("REPO_URL", v) },
		} {
			got := redact(line)
			require.True(t, strings.HasPrefix(got, keep), "%s(%q) = %q", name, line, got)
			assert.NotRegexp(t, `SECRETVALUE|Zq8vT2|a1B2|\?x=1`, got, "%s(%q)", name, line)
			assert.Equal(t, got, redact(got), "%s(%q) again", name, line)
		}
	}

	assert.Equal(t, "https://x-access-token:"+p+"@github.com/a"+s.Placeholder("?token=SECRETVALUE123"),
		s.Redact("https://x-access-token:"+p+"@github.com/a?token=SECRETVALUE123"))
}

// A value may begin with a backslash and spaces, as a shell escapes a space, but not with another
// escape: in JSON, \n or \t after a label is no start of a password that runs to the end of the line.
func Test_Redact_AnEscapeAfterAPasswordLabelInJSONEndsAtTheQuote(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for line, want := range map[string]string{
		`{"log":"password:\n","stream":"stdout"}`:    `{"log":"password:` + s.Placeholder(`\n`) + `","stream":"stdout"}`,
		`{"log":"secret: \tabc def","level":"info"}`: `{"log":"secret: ` + s.Placeholder(`\tabc`) + ` def","level":"info"}`,
		`password: \ hunter2`:                        `password: ` + s.Placeholder(`\ hunter2`),
		`pAsswd:\ 0`:                                 `pAsswd:` + s.Placeholder(`\ 0`),
	} {
		assert.Equal(t, want, s.Redact(line), line)
	}

	// Redacted again, a placeholder after a secret's label with a double quote after it on the line is
	// a mask with more of the secret after it, as in 1.0.0.
	again := `{"log":"secret: ` + s.Placeholder(`\tabc`) + ` def","level":"info"}`
	assert.Equal(t, `{"log":"secret: `+s.Placeholder(`\tabc`)+` `+s.Placeholder(`def","level":"info`)+`"}`, s.Redact(again))
}

// A quote or a closing bracket glued to a closing quote ends the value, as in 1.0.0: ""0"0 leaves "0
// after its placeholder the first time, which a rule takes the second time (gluedToPlaceholder, one
// of the exceptions 1.0.0 has too).
func Test_Redact_AQuoteAfterAClosingQuoteEndsTheValueAsIn1_0_0(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for line, rest := range map[string]string{
		`token:""0"0`:                 `"0`,
		`token:""ab"cd`:               `"cd`,
		`token=""0"0`:                 `"0`,
		`{"token":""0"0}`:             `"0}`,
		`token:""0"\0`:                `"\0`,
		`--token ""0"0`:               `"0`,
		`docker login -u ci -p ""0"0`: `"0`,
		`token:""0)0`:                 `)0`,
		`token:"a"]b`:                 `]b`,
		`token:""0))0`:                `))0`,
		`--token ""0)0`:               `)0`,
		`token="a"b"\nc`:              `"\nc`,
	} {
		once := s.Redact(line)
		assert.True(t, strings.HasSuffix(once, rest), "%s: %s", line, once)
		assert.NotContains(t, s.Redact(once), rest, line)
	}
}

// A quote at the start of what a rule takes next to a placeholder is taken with it when a quote in
// it closes it and another follows, or the next pass would pair the quote left out with that one.
func Test_Redact_AQuoteClosedInARunStaysInIt(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	s.AddSecrets(" ")

	for _, line := range []string{`&keY= "0"0&"`, `token= ""0"0&"`, `token=<hmac@0123abcd>""0"0 x"`} {
		once := s.Redact(line)
		assert.Equal(t, once, s.Redact(once), line)
	}
}

// An escaped line break or tab after a closing quote and a bracket ends the value, as in 1.0.0: what
// follows it is the next line of a log that was put on one.
func Test_Redact_AnEscapedLineBreakAfterAClosingQuoteEndsTheValue(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for line, want := range map[string]string{
		`token='abc')\nx="keep me"`:      `token=` + s.Placeholder(`abc`) + `)\nx="keep me"`,
		`--token "abc")\nnext line keep`: `--token ` + s.Placeholder(`abc`) + `)\nnext line keep`,
		`token='abc')\tx`:                `token=` + s.Placeholder(`abc`) + `)\tx`,
		`token='abc')\rx`:                `token=` + s.Placeholder(`abc`) + `)\rx`,
	} {
		assert.Equal(t, want, s.Redact(line), line)
	}
}

// A value after a password label that begins with an escape and has a placeholder in its first word
// runs to the end of the line, so that what is redacted next to the placeholder is not taken with the
// rest of the line the next time.
func Test_Redact_AnEscapeBeforeAPlaceholderInAPasswordTakesTheLine(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	const existing = "<hmac@0123abcd>"

	for _, line := range []string{
		`password: \tb` + existing + ` cd`,
		`PASSWORD: \tb` + existing + ` cd`,
		`password: \nb` + existing + ` cd`,
		`PASSWORD: \t/b` + existing + `A_B, C_D token:x`,
		`/ci/MY_ENV_VARS=PASSWORD: \t/b` + existing + `A_B, C_Dx-access-token:]~`,
		`secret: \tb` + existing + ` cd`,
	} {
		once := s.Redact(line)
		assert.Equal(t, once, s.Redact(once), line)
		assert.Contains(t, once, existing, line)

		left := regexp.MustCompile(`<hmac@[0-9a-f]{8}>`).ReplaceAllString(once, "")
		assert.NotRegexp(t, `cd|C_D`, left, line)
	}
}

// The rest of an absolute path after a dot directory is kept, unless the directory's own name looks
// random; a dot file's name is judged as any token, but for a name with an extension.
func Test_RedactKeyValue_ADotFileIsNoDotDirectory(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	const random = "Qx7vWz2Lm9Kp4Rt8Ys3Nb6HcQx7vWz2LaB3dE5gH7jK9"

	// Nor is a random part after a dot directory, or a dot directory whose name looks random, a short
	// one too, kept with the path.
	for _, value := range []string{
		"/Users/ci/.secret_" + random,
		"/Users/ci/." + random + "/Build",
		"/Users/ci/.cache/" + random + "/Build",
		"/x/.aws/" + random,
		"/Users/ci/.Zk9xQ2mPv8LrT4nW7yHs3JcB6dFg1aE5/build/x",
		"/x/.a1b2c3d4e5f6a7b8c9d0/aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zA1sec",
		"/x/.cache/zk9xq2mpv8lrt4nw7yhs3jcb6dfg1ae5/build-products/x",
	} {
		got := s.RedactKeyValue("SOME_PATH", value)
		assert.Contains(t, got, "<hmac@", value)
	}

	for _, value := range []string{
		"/Users/ci/.name-da5d0123456789abcdef0123456789ab.json",
	} {
		assert.Equal(t, value, s.RedactKeyValue("SOME_PATH", value), value)
	}
}

// A quoted value with a bracket and another quoted string glued to it leaves no word of that string
// in clear, with or without a placeholder in the value, as 1.0.0 takes it all; a quote that opened the
// value and that a rule left out would pair with the quote after the bracket the next time. Each
// output changes nothing when redacted again, and keeps the placeholders it was given.
func Test_Redact_AQuotedStringAfterABracketGluedToAValueIsTaken(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	const existing = "<hmac@0123abcd>"

	token := "ghp_" + strings.Repeat("aB3dE5gH7jK9", 3) + "abcd"

	for _, line := range []string{
		`password: "a")"hunter two"`,
		`password="a"b)"hunter two three"`,
		`secret: "a"b)"hunter two"`,
		`password: 'a'b)'hunter two'`,
		`"password": "a"b]"hunter two"`,
		`password: "a"b` + token + `c)"hunter two"`,
		`password: "x"y` + existing + `z)"hunter two three"`,
		`password: "a"b` + existing + `c)"hunter two"`,
	} {
		once := s.Redact(line)
		assert.NotRegexp(t, `hunter|two|three|ghp_`, once, line)
		assert.Equal(t, once, s.Redact(once), line)

		if strings.Contains(line, existing) {
			assert.Contains(t, once, existing, line)
		}
	}
}

// A quote left out before a placeholder that a quote in a run closes is taken, so that the next
// pass does not read it as open and take the rest of the line ("<sha256@…>\t"keep me",
// token="ab"cd<hmac@…> next). After a password or a secret it is left when no quote follows on the
// line (password="keep me"abc<hmac@…>x tail): the next pass reads the rest of the line, which the
// first pass took too. Either way redacting again changes nothing.
func Test_Redact_AQuoteBeforeAPlaceholderPairsTheSameTheNextTime(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for _, line := range []string{
		`"token":"<sha256@89abcdef>\t"keep me"`,
		`token="<hmac@0123abcd>x"y z"`,
		`token: "<hmac@0123abcd>"keep me" after`,
		`password="keep me"abc<hmac@0123abcd>x tail`,
		`x=$token= ]" {"password":"`,
	} {
		once := s.Redact(line)
		assert.Equal(t, once, s.Redact(once), line)
		assert.NotContains(t, once, "keep", line)
	}

	for line, tail := range map[string]string{
		`GITHUB_TOKEN="ghp"_<hmac@0123abcd> git push origin main`: " git push origin main",
		`--token "abc"x<hmac@0123abcd> --verbose`:                 " --verbose",
		`--token="abc"x<hmac@0123abcd> --verbose`:                 " --verbose",
		`token="ab"cd<hmac@0123abcd> next`:                        " next",
		`token: "ab"cd<hmac@0123abcd> next`:                       " next",
		`api_key='prod'.<hmac@0123abcd> region=us`:                " region=us",
		`curl -u "ci":<hmac@0123abcd> https://example.com/api`:    " https://example.com/api",
	} {
		once := s.Redact(line)
		assert.Equal(t, once, s.Redact(once), line)
		assert.True(t, strings.HasSuffix(once, "<hmac@0123abcd>"+tail), "%s: %s", line, once)
		assert.NotRegexp(t, `["']`, once, line)
	}
}

// An escape that begins a password value takes the rest of the line only when a placeholder follows
// it in the same word, up to a space, a quote, a comma, a semicolon or a &: the rest of a line of
// key=value pairs after it stays, as in 1.0.0.
func Test_Redact_AnEscapeBeforeAPlaceholderStopsAtAComma(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	line := `password:\nabc,user=bob,id=<hmac@0123abcd>,msg=visible stuff here`
	assert.Equal(t, `password:`+s.Placeholder(`\nabc`)+`,user=bob,id=<hmac@0123abcd>,msg=visible stuff here`, s.Redact(line))

	once := s.Redact(`password: \tb<hmac@0123abcd> cd`)
	assert.Equal(t, once, s.Redact(once))
	assert.NotContains(t, once, " cd")
}

// A Bitrise cache step sets BITRISE_CACHE_HIT__<cache key> to the checksum of what it restored, or to
// exact or partial. The key is not judged and the checksum does not look random; the contents rules
// still apply to the value.
func Test_RedactKeyValue_CacheHitEnvs(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	checksum := strings.Repeat("9a8b7c6d", 8)
	githubToken := "ghp_" + strings.Repeat("a1B2", 9)

	for _, key := range []string{"BITRISE_CACHE_HIT__gradle-cache-key", "BITRISE_CACHE_HIT__api_token", "BITRISE_CACHE_HIT__", "BITRISE_CACHE_HIT__gradle_cache_key"} {
		for _, value := range []string{checksum, "exact", "partial"} {
			assert.Equal(t, value, s.RedactKeyValue(key, value), key)
		}

		assert.Equal(t, s.Placeholder(githubToken), s.RedactKeyValue(key, githubToken), key)
		assert.Equal(t, "token="+s.Placeholder("abc123def456"), s.RedactKeyValue(key, "token=abc123def456"), key)
	}

	// Only the prefix of the step's envs exempts a value.
	for _, key := range []string{"BITRISE_CACHE_HIT_gradle", "CACHE_HIT__gradle", "MY_BITRISE_CACHE_HIT__x"} {
		assert.Equal(t, s.Placeholder(checksum), s.RedactKeyValue(key, checksum), key)
	}
}

// A key that ends in ENV_KEYS or DOTENV_KEYS, whose words before that name no secret, may hold a list
// of the names of envs in which a name has no underscore, when there are two names at least.
func Test_RedactKeyValue_DotenvKeysListEnvNames(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for key, value := range map[string]string{
		"EXPO_UNSAFE_DOTENV_KEYS": "PORT,API_URL,SENTRY_DSN",
		"EXPO_PUBLIC_DOTENV_KEYS": "PORT, HOST",
		"APP_ENV_KEYS":            "API_URL",
		"APP_DOTENV_KEYS":         "PORT,HOST,NODE_ENV",
	} {
		assert.Equal(t, value, s.RedactKeyValue(key, value), key)
	}

	for key, value := range map[string]string{
		"EXPO_UNSAFE_DOTENV_KEYS": "PORT",
		"APP_DOTENV_KEYS":         "hunter2",
		"APP_ENV_KEYS":            "PORT,api_url",
		"API_DOTENV_KEYS":         "PORT,API_URL",
		"SIGNING_ENV_KEYS":        "PORT,API_URL",
		"API_KEYS":                "PORT,API_URL",
		"SIGNING_KEYS":            "PORT,API_URL",
	} {
		assert.Equal(t, s.Placeholder(value), s.RedactKeyValue(key, value), key)
	}
}

// Commit messages, release notes and the other envs of free text lose their declared secrets, what
// the precise rules find, a provider's token, a JWT, URL credentials, also in base64, and a value
// after a label when it is one word. A value that runs into the prose after it (Authorization: Bearer
// <token>. Then …), or a scheme with a word of a sentence, is left, and nothing looks random there.
func Test_RedactKeyValue_FreeTextEnvs(t *testing.T) {
	t.Parallel()

	const (
		commit = "0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d"
		random = "kJ8sQ2mZ7xT4vB9nR1cW6yH3fD5gL0pAoEiUuY+/M4a="
	)

	s := newSession(t)
	s.AddSecrets("hunter2")

	githubToken := "ghp_" + strings.Repeat("a1B2", 9)
	awsKey := "AKIA" + strings.Repeat("Q7", 8)
	encoded := base64.StdEncoding.EncodeToString([]byte("remote https://ci:pw123@example.com/repo.git"))

	for _, key := range []string{
		"BITRISE_GIT_MESSAGE", "BITRISE_GIT_COMMIT_MESSAGES", "GIT_CLONE_COMMIT_MESSAGE_SUBJECT",
		"GIT_CLONE_COMMIT_MESSAGE_BODY", "RELEASE_NOTES", "ITERM_PROFILE", "BITRISE_JIRA_ACCOUNT_ID",
		"BITRISE_SECRET_FILTERING", "BITRISE_SECRET_ENVS_FILTERING", "BITRISE_SECRET_ENV_KEY_LIST",
		"GRADLE_CACHE_KEY", "APP_VERSION_KEY",
		"BUILDKITE_MESSAGE", "CI_COMMIT_MESSAGE", "CI_COMMIT_TITLE", "CI_COMMIT_DESCRIPTION",
	} {
		for value, want := range map[string]string{
			"fix: drop " + githubToken + " from the config": "fix: drop " + s.Placeholder(githubToken) + " from the config",
			"rotate " + awsKey:                                      "rotate " + s.Placeholder(awsKey),
			"revert the test token " + exampleJWT:                   "revert the test token " + s.Placeholder(exampleJWT),
			"clone https://ci:pw123@example.com/repo.git":           "clone https://" + s.Placeholder("ci:pw123") + "@example.com/repo.git",
			"notes " + encoded + " end":                             "notes " + s.Placeholder(encoded) + " end",
			"the password is hunter2, rotate it":                    "the password is " + s.Placeholder("hunter2") + ", rotate it",
			"token: abc123def456":                                   "token: " + s.Placeholder("abc123def456"),
			"fix: password=abc123 in the test config":               "fix: password=" + s.Placeholder("abc123") + " in the test config",
			"docs: run with --api-key abc123def456 or api_key=abc1": "docs: run with --api-key " + s.Placeholder("abc123def456") + " or api_key=" + s.Placeholder("abc1"),
			"ci: docker login -u ci -p s3cr3t registry.example.com": "ci: docker login -u ci -p " + s.Placeholder("s3cr3t") + " registry.example.com",
			"Authorization: Bearer abc123def456 then it works":      "Authorization: " + s.Placeholder("Bearer abc123def456") + " then it works",
			// Accepted: a word after a label in prose is taken for its value.
			"Pass --correlation-key abc to link the runs": "Pass --correlation-key " + s.Placeholder("abc") + " to link the runs",
		} {
			assert.Equal(t, want, s.RedactKeyValue(key, value), key)
		}

		for _, value := range []string{
			"Docs: set the Authorization: Bearer <token>. Then run it.",
			"Docs: send the Authorization: Bearer token. Then retry.",
			"Authorization: OAuth flow set up for the staging app",
			"Authorization: set it up in the settings",
			`fix: the password: "my old pass" was kept`,
			"password is required",
			"revert " + commit,
			"seed " + random,
		} {
			assert.Equal(t, value, s.RedactKeyValue(key, value), key)
		}
	}

	// A rule that takes its label with the credential takes it there too, spaces in between.
	codeClimate := "CODECLIMATE token " + strings.Repeat("0a1b2c3d", 8)
	artifactory := "artifactory key " + strings.Repeat("aB3dE5fG", 14)

	for _, value := range []string{"rotate the " + codeClimate, "rotate the " + artifactory} {
		got := s.RedactKeyValue("RELEASE_NOTES", value)
		assert.NotContains(t, got, strings.Repeat("0a1b2c3d", 8), value)
		assert.NotContains(t, got, strings.Repeat("aB3dE5fG", 14), value)
		assert.True(t, strings.HasPrefix(got, "rotate the <hmac@"), got)
	}

	// The same prose under an env that holds no free text is judged by the label rules in full.
	for _, key := range []string{"BUILD_NOTES", "PWD"} {
		assert.Equal(t, "Docs: set the Authorization: "+s.Placeholder("Bearer <token>.")+" Then run it.",
			s.RedactKeyValue(key, "Docs: set the Authorization: Bearer <token>. Then run it."), key)
	}
}

// In the list of the files a pull request changed, the path inside a framework, after its name and
// the dot, is words that run together: no part of it is taken for random unless it looks random on
// its own.
func Test_RedactKeyValue_FrameworkPathsInAFileList(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	files := strings.Join([]string{
		"Pods/OpenWrapSDK/OpenWrapSDK.xcframework/ios-arm64_x86_64-simulator/OpenWrapSDK.framework/Headers/OpenWrapSDK.h",
		"Pods/Google-Mobile-Ads-SDK/Frameworks/GoogleMobileAdsFramework/GoogleMobileAds.xcframework/ios-arm64_x86_64-simulator/GoogleMobileAds.framework/Info.plist",
		"Pods/OMSDK_Pubmatic/OMSDK_Pubmatic.xcframework/ios-arm64_x86_64-maccatalyst/OMSDK_Pubmatic.framework/OMSDK_Pubmatic",
		"Vendor/Acme.framework/Versions/A2/x86_64-apple-ios13.0-simulator/AcmeKit",
	}, "\n")

	for _, key := range []string{"BITRISE_GIT_CHANGED_FILES", "BUILD_LOG"} {
		assert.Equal(t, files, s.RedactKeyValue(key, files), key)
		assert.Equal(t, strings.ReplaceAll(files, "\n", " "), s.RedactKeyValue(key, strings.ReplaceAll(files, "\n", " ")), key)
	}

	// A part that looks random on its own is still taken, and the same words are judged as before
	// when no framework holds them.
	random := "kJ8sQ2mZ7xT4vB9nR1cW6yH3fD5gL0pAoEiUuY4a"
	assert.Equal(t, "Pods/Acme/Acme.xcframework/"+s.Placeholder(random)+"/Acme.framework/Acme",
		s.RedactKeyValue("BITRISE_GIT_CHANGED_FILES", "Pods/Acme/Acme.xcframework/"+random+"/Acme.framework/Acme"))

	plain := "build/xcframework/ios-arm64_x86_64-simulator/OpenWrapSDK"
	assert.Equal(t, s.Placeholder(plain), s.RedactKeyValue("BITRISE_GIT_CHANGED_FILES", plain))
}

// A word of a Gradle task path or of a Bazel label is no label, but a label after the task or the
// target is.
func Test_Redact_GradleTaskPathsAndBazelLabels(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for _, line := range []string{
		"./gradlew :feature:secret:test :feature:password:clean",
		"> Task :feature:secret:impl:compileDebugKotlin",
		"> Task :core:credentials:impl:assembleRelease",
		"bazel test //feature/secret:tests //feature/password:lib",
		"bazel build @acme//auth/token:lib //tools/credentials:go_default_library",
		"ERROR: /src/tools/credentials/BUILD.bazel:295:2: GoCompilePkg //tools/credentials:go_default_library failed",
		"./gradlew :feature:client-secret:test :feature:db_password:clean",
		"bazel test //tools/api_token:upload //auth/client.secret:lib",
	} {
		assert.Equal(t, line, s.Redact(line))
	}

	for line, want := range map[string]string{
		"./gradlew assemble --password=hunter2":                 "./gradlew assemble --password=" + s.Placeholder("hunter2"),
		"./gradlew assemble -Psigning.password=hunter2":         "./gradlew assemble -Psigning.password=" + s.Placeholder("hunter2"),
		"./gradlew :feature:secret:test --password=hunter2":     "./gradlew :feature:secret:test --password=" + s.Placeholder("hunter2"),
		"bazel run //tools/credentials:upload -- --token=abc12": "bazel run //tools/credentials:upload -- --token=" + s.Placeholder("abc12"),
		"secret: hunter2":                                        "secret: " + s.Placeholder("hunter2"),
		"ERROR:secret=hunter2":                                   "ERROR:secret=" + s.Placeholder("hunter2"),
		"app:password=hunter2":                                   "app:password=" + s.Placeholder("hunter2"),
		"options = {:password => 'hunter2'}":                     "options = {:password => " + s.Placeholder("hunter2") + "}",
		"config/secret: hunter2":                                 "config/secret: " + s.Placeholder("hunter2"),
		"https://ci.example.com/api/token=abc123":                "https://ci.example.com/api/token=" + s.Placeholder("abc123"),
		"https://ci.example.com:8443//api/token=abc123":          "https://ci.example.com:8443//api/token=" + s.Placeholder("abc123"),
		"https://ci:pw@ci.example.com:8443//api/token=abc123":    "https://" + s.Placeholder("ci:pw") + "@ci.example.com:8443//api/token=" + s.Placeholder("abc123"),
		"https://[::1]:8443//api/token=abc123":                   "https://[::1]:8443//api/token=" + s.Placeholder("abc123"),
		"https://ci.example.com//api/token=abc123":               "https://ci.example.com//api/token=" + s.Placeholder("abc123"),
		"https://ci.example.com/api//x_token=abc123":             "https://ci.example.com/api//x_token=" + s.Placeholder("abc123"),
		"./gradlew :app:test --client-secret=abc123":             "./gradlew :app:test --client-secret=" + s.Placeholder("abc123"),
		"bazel run //tools/api_token:upload -- api_token=abc123": "bazel run //tools/api_token:upload -- api_token=" + s.Placeholder("abc123"),
	} {
		assert.Equal(t, want, s.Redact(line), line)
	}
}

// A URL's password, or a user name with no password, that is only a reference to a shell variable
// holds no secret; a literal one, or a reference with more glued to it, is redacted.
func Test_Redact_AShellVariableAsURLCredentials(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for _, line := range []string{
		`git config --global url."https://x-access-token:${GITHUB_TOKEN}@github.com/".insteadOf "https://github.com/"`,
		"git clone https://user:$GIT_TOKEN@github.com/acme/app.git",
		"git clone https://$GIT_USER:${GIT_TOKEN}@github.com/acme/app.git",
		"git clone https://$GIT_TOKEN@github.com/acme/app.git",
		"git clone https://oauth2:${CI_JOB_TOKEN}@gitlab.example.com:8443/acme/app.git",
	} {
		assert.Equal(t, line, s.Redact(line))
	}

	// Only in a URL's user info: after any other label a reference with a host glued to it is a value.
	for _, line := range []string{
		"deploy --password ${GITHUB_TOKEN}@example.com",
		"deploy --token=${GITHUB_TOKEN}@example.com",
		"password: $GITHUB_TOKEN@example.com/x",
	} {
		assert.NotContains(t, s.Redact(line), "@example.com", line)
	}

	// A masked password there is left too, but not one with more glued to it or a query after it.
	masked := "git clone https://x-access-token:[REDACTED]@github.com/acme/app.git"
	assert.Equal(t, masked, s.Redact(masked))

	for _, line := range []string{
		"git clone https://x-access-token:[REDACTED]x@github.com/acme/app.git",
		"curl https://x-access-token:****@api.example.com/x?token=abc123def456",
	} {
		got := s.Redact(line)
		assert.NotContains(t, got, "[REDACTED]x", line)
		assert.NotContains(t, got, "abc123def456", line)
	}

	// A literal secret in the query after the reference is still found.
	queried := s.Redact("curl https://x-access-token:${GITHUB_TOKEN}@api.example.com/resource?token=abc123def456")
	assert.NotContains(t, queried, "abc123def456")

	for line, want := range map[string]string{
		"git clone https://user:hunter2@github.com/acme/app.git":      "git clone https://" + s.Placeholder("user:hunter2") + "@github.com/acme/app.git",
		"git clone https://user:${A}xyz@github.com/acme/app.git":      "git clone https://" + s.Placeholder("user:${A}xyz") + "@github.com/acme/app.git",
		"git clone https://user:$GIT_TOKEN-x@github.com/acme/app.git": "git clone https://" + s.Placeholder("user:$GIT_TOKEN-x") + "@github.com/acme/app.git",
		"git clone https://user:$Hunter2@github.com/acme/app.git":     "git clone https://" + s.Placeholder("user:$Hunter2") + "@github.com/acme/app.git",
		"git clone https://$TOKEN@github.com/acme/app.git":            "git clone https://" + s.Placeholder("$TOKEN") + "@github.com/acme/app.git",
		"git clone https://x-access-token:abc@github.com/acme/app":    "git clone https://" + s.Placeholder("x-access-token:abc") + "@github.com/acme/app",
		`url."https://x-access-token:${T}1@github.com/".insteadOf`:    `url."https://` + s.Placeholder("x-access-token:${T}1") + `@github.com/".insteadOf`,
	} {
		assert.Equal(t, want, s.Redact(line), line)
	}
}

// A key that ends in Flag or Version names a setting: the name rules leave its value, which the
// other rules still judge.
func Test_RedactKeyValue_KeysThatEndInFlagOrVersion(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	githubToken := "ghp_" + strings.Repeat("a1B2", 9)
	random := "mP4tW8qB1nZ6xC3vR7kL2sD9fG5hJ0aYoEiUuQ+/N7b="

	for key, value := range map[string]string{
		"autofillDisableAuthRequirementBuildFlag": "some-hyphen-words",
		"SECRET_SCANNING_FLAG":                    "enabled",
		"AppleAuth_coreVersion":                   "1.2.3",
		"googlePlayServicesAuthVersion":           "21.0.1",
	} {
		assert.Equal(t, value, s.RedactKeyValue(key, value), key)
		assert.Equal(t, s.Placeholder(githubToken), s.RedactKeyValue(key, githubToken), key)
	}

	assert.Equal(t, s.Placeholder(random), s.RedactKeyValue("autofillDisableAuthRequirementBuildFlag", random))

	// Only as the last word of the key.
	for _, key := range []string{"AUTH_FLAG_TOKEN", "SECRET_VERSION_KEY_ID", "AUTH_TOKEN"} {
		assert.Equal(t, s.Placeholder("some-hyphen-words"), s.RedactKeyValue(key, "some-hyphen-words"), key)
	}
}

// A key that ends in commit glued to the word before it holds a commit: only a git object, 40 or 64
// lower-case hexadecimal digits, is left under it.
func Test_RedactKeyValue_CommitGluedToAWord(t *testing.T) {
	t.Parallel()

	s := newSession(t)
	sha1 := strings.Repeat("0a1b2c3d", 5)
	sha256 := strings.Repeat("0a1b2c3d", 8)
	githubToken := "ghp_" + strings.Repeat("a1B2", 9)
	random := "qX5rT1wZ8mB3nC7vK2pL9sD4fG6hJ0aYoEiUuR+/P2c="

	for _, key := range []string{"CODECOMMIT", "CURSORCOMMIT", "LASTCOMMIT"} {
		for _, value := range []string{sha1, sha256} {
			assert.Equal(t, value, s.RedactKeyValue(key, value), key)
		}

		for _, value := range []string{strings.ToUpper(sha1), random, githubToken, sha1 + "0"} {
			assert.Equal(t, s.Placeholder(value), s.RedactKeyValue(key, value), key)
		}

		assert.Equal(t, "at "+s.Placeholder(sha1), s.RedactKeyValue(key, "at "+sha1), key)
	}
}

// A value masked upstream is left: in a URL's user info, and in quotes with spaces or escaped line
// ends after the mask, as a key file in JSON has it. A mask with more glued to it, or a word with a
// digit after it, is not.
func Test_Redact_MaskedMarkersAreLeftAlone(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for _, line := range []string{
		"git clone https://[REDACTED]@github.com/acme/app.git",
		"git clone https://user:[REDACTED]@github.com/acme/app.git",
		"grpcs://[REDACTED]@remote.example.com",
		"pip install --index-url https://ci:****@pypi.example.com/simple app",
		`{"private_key": "[REDACTED]\n", "client_email": "ci@example.iam.gserviceaccount.com"}`,
		`{"private_key": "[REDACTED]\r\n"}`,
		`{"private_key": "[REDACTED] "}`,
	} {
		assert.Equal(t, line, s.Redact(line))
	}

	for _, line := range []string{
		"git clone https://user:[REDACTED]x@github.com/acme/app.git",
		"git clone https://user:hunter2@github.com/acme/app.git",
		`{"private_key": "[REDACTED]x"}`,
		`{"private_key": "****abc"}`,
		"password: [REDACTED] hunter2",
		`{"private_key": "[REDACTED]\nhunter2"}`,
	} {
		assert.NotEqual(t, line, s.Redact(line), line)
	}

	assert.Equal(t, `[REDACTED]\n`, s.RedactKeyValue("PRIVATE_KEY", `[REDACTED]\n`))
	assert.Equal(t, s.Placeholder("[REDACTED]x"), s.RedactKeyValue("PRIVATE_KEY", "[REDACTED]x"))
}

// In an env of free text, a Chargebee key or a URL's user name and password in base64 is still found:
// both rules are precise.
func Test_RedactKeyValue_FreeTextEnvsFindPreciseShapesInBase64(t *testing.T) {
	t.Parallel()

	s := newSession(t)

	for _, secret := range []string{"chargebee: live_" + strings.Repeat("aB3dE6gH", 4), "postgres://ci:pw9xT@db.example.com/app"} {
		encoded := base64.StdEncoding.EncodeToString([]byte(secret))
		got := s.RedactKeyValue("GIT_CLONE_COMMIT_MESSAGE_BODY", "creds "+encoded)
		assert.Equal(t, "creds "+s.Placeholder(encoded), got, secret)
	}

	// The words of a commit message that start like such a key are left.
	for _, value := range []string{"fix test_parseConfigurationFilesCorrectly", "drop live_previewEnabledForAllUsersNow"} {
		assert.Equal(t, value, s.RedactKeyValue("GIT_CLONE_COMMIT_MESSAGE_BODY", value))
	}
}
