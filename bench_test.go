// nolint: testpackage
package redactor

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// bazelLines is build output of the kind a Bazel progress stream carries: paths, timestamps and
// compiler diagnostics, with no secrets.
func bazelLines(n int) []string {
	lines := make([]string, 0, n)

	for i := range n {
		switch i % 4 {
		case 0:
			lines = append(lines, fmt.Sprintf("(10:%02d:%02d) \x1b[32mINFO: \x1b[0mFrom Compiling external/envoy/source/common/http/conn_manager_impl_%d.cc:", i/60%60, i%60, i))
		case 1:
			lines = append(lines, fmt.Sprintf("external/envoy/source/common/http/conn_manager_impl_%d.cc:123:45: warning: unused variable 'x%d' [-Wunused-variable]", i, i))
		case 2:
			lines = append(lines, fmt.Sprintf("(10:%02d:%02d) [%d / 9000] 3 actions running; Compiling //source/common/http:conn_manager_lib; 12s remote", i/60%60, i%60, i))
		default:
			lines = append(lines, fmt.Sprintf("  Compiling external/com_google_absl/absl/strings/internal/str_format/parser_%d.cc", i))
		}
	}

	return lines
}

// ciLines is step output with the words and punctuation the rules look for, but no secrets.
func ciLines(n int) []string {
	templates := []string{
		"> Task :app:compileDebugKotlin",
		"Downloading https://repo.maven.apache.org/maven2/org/jetbrains/kotlin/kotlin-stdlib/1.9.0/kotlin-stdlib-1.9.0.jar",
		"npm WARN deprecated request@2.88.2: request has been deprecated, see https://github.com/request/request/issues/3142",
		"Resolving dependency key for package %d from cache key v2-deps-linux-x64",
		"[Step] Using token from the environment (not printing it): length=%d",
		"export BITRISE_BUILD_NUMBER=%d",
		"  CompileSwift normal arm64 /Users/vagrant/git/App/Sources/Feature%d/View.swift (in target 'App' from project 'App')",
		"git fetch origin refs/heads/main:refs/remotes/origin/main --depth=1 # attempt %d",
		"PASS app/feature_%d_test.go (0.42s)",
		"Account balance check: ok, timeout=30s, retries=%d, password policy: disabled",
	}

	lines := make([]string, 0, n)

	for i := range n {
		t := templates[i%len(templates)]
		if strings.Contains(t, "%d") {
			t = fmt.Sprintf(t, i)
		}

		lines = append(lines, t)
	}

	return lines
}

// leakyLines carries every kind of secret the rules should catch, among ordinary lines.
func leakyLines(n int) []string {
	secrets := []string{
		"aws_access_key_id=AKIAIOSFODNN7EXAMPLE",
		"Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk",
		"git clone https://user:hunter2pass@github.com/org/repo.git",
		"curl -H 'X-Auth: token=abcdef0123456789abcdef' https://api.example.com/v1/items?token=0123456789abcdefghij",
		"password=hunter2 secret_key: s3cr3tvalue",
		"npm config set //registry.npmjs.org/:_authToken=npm" + "_0123456789abcdefghijklmnopqrstuvwx",
	}
	plain := ciLines(n)
	lines := make([]string, 0, n)

	for i := range n {
		if i%10 == 0 {
			lines = append(lines, secrets[i/10%len(secrets)])
		} else {
			lines = append(lines, plain[i])
		}
	}

	return lines
}

// nonASCII adds characters build tools print (a check mark, an ellipsis) to every other line.
func nonASCII(lines []string) []string {
	out := make([]string, len(lines))

	for i, l := range lines {
		out[i] = l
		if i%2 == 0 {
			out[i] = l + " \u2713 \u2026"
		}
	}

	return out
}

// benchRedact measures Session.Redact against refRedact, the implementation that runs every signature.
func benchRedact(b *testing.B, lines []string) {
	b.Helper()

	cfg, err := DefaultConfig()
	if err != nil {
		b.Fatal(err)
	}

	session := mustNew(b, cfg).NewSession()

	var total int64
	for _, l := range lines {
		total += int64(len(l)) + 1
	}

	for _, impl := range []struct {
		redact func(string) string
		name   string
	}{
		{session.Redact, "prefilter"},
		{session.refRedact, "reference"},
	} {
		b.Run(impl.name, func(b *testing.B) {
			b.SetBytes(total)
			b.ReportAllocs()
			b.ResetTimer()

			for range b.N {
				for _, l := range lines {
					_ = impl.redact(l)
				}
			}
		})
	}
}

func BenchmarkRedactBazelLines(b *testing.B)    { benchRedact(b, bazelLines(2000)) }
func BenchmarkRedactBazelNonASCII(b *testing.B) { benchRedact(b, nonASCII(bazelLines(2000))) }
func BenchmarkRedactCILines(b *testing.B)       { benchRedact(b, ciLines(2000)) }
func BenchmarkRedactCINonASCII(b *testing.B)    { benchRedact(b, nonASCII(ciLines(2000))) }
func BenchmarkRedactLeakyLines(b *testing.B)    { benchRedact(b, leakyLines(2000)) }

func BenchmarkRedactBySecretValues(b *testing.B) {
	cfg, err := DefaultConfig()
	if err != nil {
		b.Fatal(err)
	}

	session := mustNew(b, cfg).NewSession()
	for i := range 50 {
		session.AddSecrets(fmt.Sprintf("declared-secret-value-%02d", i))
	}

	lines := bazelLines(2000)
	for i := 0; i < len(lines); i += 10 {
		lines[i] += fmt.Sprintf(" --token=declared-secret-value-%02d", i%50)
	}

	var total int64
	for _, l := range lines {
		total += int64(len(l)) + 1
	}

	b.SetBytes(total)
	b.ReportAllocs()

	for b.Loop() {
		for _, l := range lines {
			_ = session.RedactBySecretValues(l)
		}
	}
}

func BenchmarkRedactMonorepo(b *testing.B) {
	cfg, err := DefaultConfig()
	if err != nil {
		b.Fatal(err)
	}

	r := mustNew(b, cfg)

	for _, c := range []struct {
		rate    float64
		secrets int
	}{{0.03, 20}, {0.1, 20}, {0.25, 20}, {0.1, 0}, {0.1, 50}, {0.1, 200}} {
		b.Run(fmt.Sprintf("kw=%.2f/secrets=%d", c.rate, c.secrets), func(b *testing.B) {
			session := r.NewSession()
			for i := range c.secrets {
				session.AddSecrets(fmt.Sprintf("declared-secret-value-%03d", i))
			}

			lines := monorepoLines(20000, c.rate, 1, 1)

			var total int64
			for _, l := range lines {
				total += int64(len(l)) + 1
			}

			b.SetBytes(total)
			b.ReportAllocs()

			for b.Loop() {
				for _, l := range lines {
					_ = session.Redact(l)
				}
			}
		})
	}
}

// declaredSecret is the ith of the secrets the declared-secret benchmarks put in their input.
func declaredSecret(i int) string { return fmt.Sprintf("declared-secret-value-%03d", i%20) }

// BenchmarkRedactDeclaredSecrets redacts lines of which the given share hold a declared secret, with
// the secrets declared and with the same lines and nothing declared.
func BenchmarkRedactDeclaredSecrets(b *testing.B) {
	cfg, err := DefaultConfig()
	if err != nil {
		b.Fatal(err)
	}

	r := mustNew(b, cfg)

	for _, every := range []int{10, 1} {
		lines := ciLines(2000)
		for i := 0; i < len(lines); i += every {
			lines[i] += " --auth " + declaredSecret(i)
		}

		var total int64
		for _, l := range lines {
			total += int64(len(l)) + 1
		}

		for _, declared := range []bool{false, true} {
			b.Run(fmt.Sprintf("share=%d%%/declared=%t", 100/every, declared), func(b *testing.B) {
				session := r.NewSession()

				if declared {
					for i := range 20 {
						session.AddSecrets(declaredSecret(i))
					}
				}

				b.SetBytes(total)
				b.ReportAllocs()

				for b.Loop() {
					for _, l := range lines {
						_ = session.Redact(l)
					}
				}
			})
		}
	}
}

// BenchmarkRedactKeyValueDeclaredSecrets is BenchmarkRedactDeclaredSecrets for the entries of
// testdata/ordinary/env.jsonl.
func BenchmarkRedactKeyValueDeclaredSecrets(b *testing.B) {
	cfg, err := DefaultConfig()
	if err != nil {
		b.Fatal(err)
	}

	r := mustNew(b, cfg)

	for _, every := range []int{10, 1} {
		entries := jsonlEntries(b, "env.jsonl")
		for i := 0; i < len(entries); i += every {
			entries[i].V += ":" + declaredSecret(i)
		}

		for _, declared := range []bool{false, true} {
			b.Run(fmt.Sprintf("share=%d%%/declared=%t", 100/every, declared), func(b *testing.B) {
				session := r.NewSession()

				if declared {
					for i := range 20 {
						session.AddSecrets(declaredSecret(i))
					}
				}

				b.ReportAllocs()

				for b.Loop() {
					for _, e := range entries {
						_ = session.RedactKeyValue(e.K, e.V)
					}
				}
			})
		}
	}
}

// dottedPath is an absolute path whose last part is n random-looking words after dots: every one of
// them is a token after a dot in the same word, which inAbsolutePath judges.
func dottedPath(n int) string {
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	var b strings.Builder

	b.WriteString("/x/a")

	x := uint32(1)

	for range n {
		b.WriteByte('.')

		for range 40 {
			x = x*1664525 + 1013904223
			b.WriteByte(chars[x>>24%uint32(len(chars))])
		}
	}

	return b.String()
}

func BenchmarkRedactKeyValueDottedPath(b *testing.B) {
	cfg, err := DefaultConfig()
	if err != nil {
		b.Fatal(err)
	}

	session := mustNew(b, cfg).NewSession()
	value := dottedPath(8000)

	b.SetBytes(int64(len(value)))

	for b.Loop() {
		_ = session.RedactKeyValue("SOME_VALUE", value)
	}
}

// The tokens of one long word are judged in time linear in its length: four times the input takes
// four times as long, not sixteen (a look back to the start of the word for every token after a dot).
func TestRedactKeyValueTakesLinearTimeOnALongDottedPath(t *testing.T) {
	t.Parallel()

	cfg, err := DefaultConfig()
	if err != nil {
		t.Fatal(err)
	}

	session := mustNew(t, cfg).NewSession()

	fastest := func(value string) time.Duration {
		best := time.Duration(1<<63 - 1)

		for range 3 {
			start := time.Now()
			_ = session.RedactKeyValue("SOME_VALUE", value)
			best = min(best, time.Since(start))
		}

		return best
	}

	short, long := fastest(dottedPath(2000)), fastest(dottedPath(8000))
	if long > 8*short {
		t.Errorf("4x the input took %.1fx as long (%v, %v)", float64(long)/float64(short), short, long)
	}
}
