// nolint: testpackage
package redactor

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Stored build logs: the anonymized samples in testdata/buildlogs, or the files in the directory
// REDACTOR_LOGS names, gzipped or not, to run the same checks on logs of your own. Nothing below
// prints a line of a log, only counts, sizes and timings. REDACTOR_MINLEN keeps only the lines at least that long.

const sampleLogs = "testdata/buildlogs"

func storedLogs(tb testing.TB) [][]string {
	tb.Helper()

	dir := os.Getenv("REDACTOR_LOGS")
	if dir == "" {
		dir = sampleLogs
	}

	files, err := filepath.Glob(filepath.Join(dir, "*.gz"))
	if err != nil || len(files) == 0 {
		tb.Skipf("no *.gz files in %s", dir)
	}

	minLen, _ := strconv.Atoi(os.Getenv("REDACTOR_MINLEN"))
	logs := make([][]string, 0, len(files))

	for _, f := range files {
		if lines := readLog(tb, f, minLen); len(lines) > 0 {
			logs = append(logs, lines)
		}
	}

	if len(logs) == 0 {
		tb.Skipf("no lines of at least %d bytes in %s", minLen, dir)
	}

	return logs
}

func readLog(tb testing.TB, path string, minLen int) []string {
	tb.Helper()

	fh, err := os.Open(path)
	if err != nil {
		tb.Fatal(err)
	}

	defer fh.Close()

	// A file named .gz may hold plain text, when what it was downloaded with already decompressed it.
	buffered := bufio.NewReader(fh)

	var rd io.Reader = buffered

	if head, _ := buffered.Peek(2); len(head) == 2 && head[0] == 0x1f && head[1] == 0x8b {
		if rd, err = gzip.NewReader(buffered); err != nil {
			tb.Fatal(err)
		}
	}

	var lines []string

	sc := bufio.NewScanner(rd)
	sc.Buffer(make([]byte, 1<<20), 64<<20)

	for sc.Scan() {
		if l := sc.Text(); len(l) >= minLen {
			lines = append(lines, l)
		}
	}

	if err := sc.Err(); err != nil {
		tb.Fatal(err)
	}

	return lines
}

// A name spelled in \u escapes must not come through the anonymizer; escapes of punctuation and of
// control characters, which the shape of a line is made of, stay.
func TestAnonymizerReplacesEscapedLettersAndDigits(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	in := filepath.Join(dir, "in.log")

	require.NoError(t, os.WriteFile(in, []byte(`"\u0041\u0063\u006d\u0065\u0037" \u003d \u000a\u001b \u00e9\u4e2d \u005A`+"\n"), 0o600))

	//nolint:gosec // runs the generator of this repository on a file the test wrote
	out, err := exec.CommandContext(t.Context(), "go", "run", filepath.Join(sampleLogs, "anonymize.go"), "-out", dir, "-block", "1", "-every", "1", in).CombinedOutput()
	require.NoError(t, err, string(out))

	require.Equal(t, []string{`"\u0078\u0078\u0078\u0078\u0078" \u003d \u000a\u001b \u0078\u0078 \u0078`},
		readLog(t, filepath.Join(dir, "sample-1.log.gz"), 0))
}

func TestAnonymizerReplacesNamesMadeOfSingleLetters(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	in := filepath.Join(dir, "in.log")

	require.NoError(t, os.WriteFile(in, []byte("Compiling /src/A_B_C.swift and x_y.o\n"), 0o600))

	//nolint:gosec // runs the generator of this repository on a file the test wrote
	out, err := exec.CommandContext(t.Context(), "go", "run", filepath.Join(sampleLogs, "anonymize.go"), "-out", dir, "-block", "1", "-every", "1", in).CombinedOutput()
	require.NoError(t, err, string(out))

	line := readLog(t, filepath.Join(dir, "sample-1.log.gz"), 0)[0]
	require.NotContains(t, line, "A_B_C")
	require.NotContains(t, line, "x_y")
	require.Contains(t, line, ".swift")
}

func allStoredLines(tb testing.TB) []string {
	tb.Helper()

	var lines []string
	for _, l := range storedLogs(tb) {
		lines = append(lines, l...)
	}

	return lines
}

func TestStoredLogShape(t *testing.T) {
	for i, lines := range storedLogs(t) {
		var bytes, over1k, over8k, placeholders int

		lens := make([]int, len(lines))

		for j, l := range lines {
			lens[j] = len(l)
			bytes += len(l) + 1

			if len(l) > 1024 {
				over1k++
			}

			if len(l) > 8192 {
				over8k++
			}

			if strings.Contains(l, RedactedMarker) || strings.Contains(l, LegacyRedactedMarker) {
				placeholders++
			}
		}

		sort.Ints(lens)

		t.Logf("log %d: %d lines, %.1f MiB, avg %dB, p50 %dB, p90 %dB, p99 %dB, max %dB, >1KiB %d (%.2f%%), >8KiB %d, with a placeholder %d",
			i, len(lines), float64(bytes)/(1<<20), bytes/max(len(lines), 1),
			lens[len(lens)/2], lens[len(lens)*9/10], lens[len(lens)*99/100], lens[len(lines)-1],
			over1k, 100*float64(over1k)/float64(len(lines)), over8k, placeholders)
	}
}

// TestStoredLogSignatureCost reports where redactContentSignatures spends its time on the stored logs,
// per signature: lines past the prefilter, lines matched, and the time of each step per MiB.
func TestStoredLogSignatureCost(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("a report, not a check")
	}

	lines := allStoredLines(t)
	r := equivalenceRedactor(t)

	var bytes int
	for _, l := range lines {
		bytes += len(l) + 1
	}

	prepared := make([]*line, len(lines))
	for i, l := range lines {
		prepared[i] = newLine(l)
		prepared[i].prepare()
	}

	costs := make([]signatureCost, 0, len(r.config.Signatures))

	for i := range r.config.Signatures {
		sig := &r.config.Signatures[i]
		if sig.Part == PartContents || sig.Part == PartFreeform {
			costs = append(costs, measureSignature(sig, lines, prepared))
		}
	}

	sort.Slice(costs, func(i, j int) bool {
		return costs[i].filter+costs[i].match+costs[i].replace > costs[j].filter+costs[j].match+costs[j].replace
	})

	var sum time.Duration
	for _, c := range costs {
		sum += c.filter + c.match + c.replace
	}

	mib := float64(bytes) / (1 << 20)
	t.Logf("lines=%d MiB=%.1f avg=%dB", len(lines), mib, bytes/len(lines))
	t.Logf("%-34s %7s %7s %9s %9s %9s %6s", "signature", "pass%", "match%", "filter", "match", "replace", "share")

	for _, c := range costs[:min(20, len(costs))] {
		total := c.filter + c.match + c.replace
		t.Logf("%-34s %6.2f%% %6.2f%% %9.2f %9.2f %9.2f %5.1f%%", c.name,
			100*float64(c.passed)/float64(len(lines)), 100*float64(c.matched)/float64(len(lines)),
			ms(c.filter)/mib, ms(c.match)/mib, ms(c.replace)/mib, 100*float64(total)/float64(sum))
	}

	t.Logf("sum (ms/MiB): %.1f", ms(sum)/mib)
}

type signatureCost struct {
	name                   string
	passed, matched        int
	filter, match, replace time.Duration
}

func measureSignature(sig *Signature, lines []string, prepared []*line) signatureCost {
	c := signatureCost{name: sig.Name}

	var passed []string

	start := time.Now()

	for j, l := range prepared {
		if l.mayMatch(sig) {
			passed = append(passed, lines[j])
		}
	}

	c.filter = time.Since(start)
	c.passed = len(passed)

	var matched []string

	start = time.Now()

	for _, l := range passed {
		if sig.matches(l) {
			matched = append(matched, l)
		}
	}

	c.match = time.Since(start)
	c.matched = len(matched)

	start = time.Now()

	for _, l := range matched {
		_ = replaceAllMatches(sig, l, placeholders{}, nil)
	}

	c.replace = time.Since(start)

	return c
}

func ms(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

// TestStoredLogLengthBuckets splits redaction time by line length, to show whether the long tail
// of lines costs more than its share of bytes.
func TestStoredLogLengthBuckets(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("a report, not a check")
	}

	lines := allStoredLines(t)
	session := equivalenceRedactor(t).NewSession()

	for i := range 20 {
		session.AddSecrets(fmt.Sprintf("declared-secret-value-%03d", i))
	}

	bounds := []int{64, 256, 1024, 8192, 1 << 30}
	names := []string{"<=64B", "<=256B", "<=1KiB", "<=8KiB", ">8KiB"}
	bucket := func(l string) int {
		b := 0
		for len(l) > bounds[b] {
			b++
		}

		return b
	}

	const rounds = 3

	var (
		count, bytes [5]int
		took         [5]time.Duration
		totalBytes   int
		total        time.Duration
	)

	for range rounds {
		for _, l := range lines {
			start := time.Now()
			_ = session.Redact(l)
			d := time.Since(start)

			took[bucket(l)] += d
			total += d
		}
	}

	for _, l := range lines {
		count[bucket(l)]++
		bytes[bucket(l)] += len(l) + 1
		totalBytes += len(l) + 1
	}

	t.Logf("%-8s %9s %7s %9s %7s %9s", "bucket", "lines", "lines%", "bytes%", "time%", "ms/MiB")

	for b := range bounds {
		t.Logf("%-8s %9d %6.2f%% %8.2f%% %6.2f%% %9.1f", names[b], count[b],
			100*float64(count[b])/float64(len(lines)), 100*float64(bytes[b])/float64(totalBytes),
			100*float64(took[b])/float64(total), ms(took[b])/rounds/(float64(bytes[b])/(1<<20)))
	}

	t.Logf("all: %.1f ms/MiB", ms(total)/rounds/(float64(totalBytes)/(1<<20)))
}

// TestStoredLogsRedactLikeTheReference compares the redaction of every stored line, as it is and
// with declared secrets planted in it, with the reference implementation.
func TestStoredLogsRedactLikeTheReference(t *testing.T) {
	session := equivalenceRedactor(t).NewSession()

	secrets := []string{"hunter2", "s3cr3t-value", "AKIAIOSFODNN7EXAMPLE", "declared-secret-value-007", "to", "ke", "token"}
	session.AddSecrets(secrets...)

	rng := rand.New(rand.NewSource(20261029)) //nolint:gosec // a seeded generator for reproducible test input
	lines, planted := 0, 0

	// Every line, or every 25th when the reference is too slow for that.
	step := 1
	if testing.Short() || raceEnabled {
		step = 25
	}

	for _, log := range storedLogs(t) {
		for n, l := range log {
			if n%step != 0 {
				continue
			}

			lines++

			if got, want := session.Redact(l), session.refRedact(l); got != want {
				t.Fatalf("line %d of %d bytes differs from the reference", lines, len(l))
			}

			if lines%5 != 0 {
				continue
			}

			// Plant one or two secrets somewhere in the line, overlapping each other at times.
			at := rng.Intn(len(l) + 1)
			secret := secrets[rng.Intn(len(secrets))]
			p := l[:at] + secret + l[at:]

			if rng.Intn(2) == 0 {
				at2 := at + rng.Intn(len(secret)+1)
				p = p[:at2] + secrets[rng.Intn(len(secrets))] + p[at2:]
			}

			planted++

			if got, want := session.Redact(p), session.refRedact(p); got != want {
				t.Fatalf("planted line %d of %d bytes differs from the reference", lines, len(p))
			}
		}
	}

	t.Logf("%d lines and %d planted variants redact like the reference", lines, planted)
}

// clearParts are the parts of a redacted string outside its placeholders.
func clearParts(s string) []string { return anyPlaceholder.Split(s, -1) }

// TestRedactingAgainChangesNothing redacts every stored line and every ordinary line twice, with
// nothing declared and with common words declared, and holds the second pass to the first. With the
// words declared no part of a line is left in clear that is not left in clear without them.
func TestRedactingAgainChangesNothing(t *testing.T) {
	t.Parallel()

	r := equivalenceRedactor(t)
	none, declared := r.NewSession(WithKey("k")), r.NewSession(WithKey("k"))
	declared.AddSecrets("the", "build", "error", "main", "test", "foo")

	ordinary := jsonlEntries(t, "lines.jsonl")

	lines := make([]string, 0, len(ordinary))
	for _, log := range storedLogs(t) {
		lines = append(lines, log...)
	}

	for _, entry := range ordinary {
		lines = append(lines, entry.V)
	}

	lines = append(lines, `password: "abc" # note`, "db_password: foo horse battery staple", "password=foo, bar baz")

	for n, l := range lines {
		without, with := none.Redact(l), declared.Redact(l)

		if none.Redact(without) != without {
			t.Fatalf("line %d changes when redacted again", n)
		}

		if declared.Redact(with) != with {
			t.Fatalf("line %d changes when redacted again with words declared", n)
		}

		if part, ok := hidesAtLeast(with, without); !ok {
			t.Fatalf("line %d leaves %q in clear with words declared", n, part)
		}
	}

	t.Logf("%d lines", len(lines))
}

// TestRedactingAnEnvAgainChangesNothing is TestRedactingAgainChangesNothing for the entries of
// testdata/ordinary/env.jsonl and RedactKeyValue.
func TestRedactingAnEnvAgainChangesNothing(t *testing.T) {
	t.Parallel()

	r := equivalenceRedactor(t)
	none, declared := r.NewSession(WithKey("k")), r.NewSession(WithKey("k"))
	declared.AddSecrets("the", "build", "error", "main", "test", "foo", "user", "bin", "true", "app")

	entries := append(jsonlEntries(t, "env.jsonl"),
		jsonlEntry{K: "EXTRA_CONFIG", V: "client_secret=abcdef123456"}, jsonlEntry{K: "API_TOKEN", V: `"main"`},
		jsonlEntry{K: "SOME_VALUE", V: "the"}, jsonlEntry{K: "DEPLOY_SCRIPT", V: "deploy --password foo main"})

	for n, e := range entries {
		without, with := none.RedactKeyValue(e.K, e.V), declared.RedactKeyValue(e.K, e.V)

		if none.RedactKeyValue(e.K, without) != without {
			t.Fatalf("entry %d (%s) changes when redacted again", n, e.K)
		}

		if declared.RedactKeyValue(e.K, with) != with {
			t.Fatalf("entry %d (%s) changes when redacted again with words declared", n, e.K)
		}

		if part, ok := hidesAtLeast(with, without); !ok {
			t.Fatalf("entry %d (%s) leaves %q in clear with words declared", n, e.K, part)
		}
	}

	t.Logf("%d entries", len(entries))
}

// TestDeclaringASecretNeverRedactsAnEnvLess holds RedactKeyValue with a secret declared to leave no
// part of the value in clear that it leaves in clear with none declared.
func TestDeclaringASecretNeverRedactsAnEnvLess(t *testing.T) {
	t.Parallel()

	cfg, err := DefaultConfig()
	require.NoError(t, err)

	r := mustNew(t, cfg)

	for _, c := range []struct{ key, value, secret string }{
		{"EXTRA_CONFIG", "client_secret=abcdef123456", "secret"},
		{"EXTRA_CONFIG", "db password=hunter2xyz", "password"},
		{"EXTRA_CONFIG", "github_token=abcdef123456", "token"},
		{"EXTRA_ARGS", "--password hunter2xyz", "password"},
		{"EXTRA_ARGS", "--password admin123", "admin"},
		{"EXTRA_HEADERS", "Authorization: foo barbazqux1", "foo"},
		{"SOME_VALUE", "sk_Zq8Lm2Xv9Rt4Wp7Ks1Nb6Yc3Hd5Fg0Jh2Qe8Tu", "sk_"},
		{"SOME_VALUE", "plainvalue", "plainvalue"},
		{"API_TOKEN", "plainvalue", "plainvalue"},
		{"API_TOKEN", "x plainvalue y", "plainvalue"},
		{"API_TOKEN", "true", "ru"},
		{"CACHE_KEY", "v1-plainvalue-deps", "plainvalue"},
		{"DEPLOY_SCRIPT", "deploy --password foo main", "foo"},
		{"MY_VAR", "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db-AbCdEf", "123456789012"},
		{"API_TOKEN", "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db-AbCdEf", "123456789012"},
		{"API_TOKEN", "sm://my-project/db-password", "my-project"},
		{"API_TOKEN", "arn:aws:iam::123456789012:role/x", "iam"},
		{"MY_VAR", "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db-AbCdEf", "db-AbCdEf"},
	} {
		none, declared := r.NewSession(WithKey("k")), r.NewSession(WithKey("k"))
		declared.AddSecrets(c.secret)

		without, with := none.RedactKeyValue(c.key, c.value), declared.RedactKeyValue(c.key, c.value)

		part, ok := hidesAtLeast(with, without)
		require.True(t, ok, "%s=%q with %q declared leaves %q in clear: %q, without: %q", c.key, c.value, c.secret, part, with, without)
		require.NotContains(t, with, c.secret, "%s=%q", c.key, c.value)
		require.Equal(t, with, declared.RedactKeyValue(c.key, with), "%s=%q", c.key, c.value)

		if c.value == c.secret {
			require.Equal(t, declared.Placeholder(c.secret), with, "%s=%q", c.key, c.value)
		}

		if r.matchesName(c.key) && !isExemptEnv(c.key, c.value) && !secretReference.MatchString(c.value) {
			require.Equal(t, without, with, "%s=%q", c.key, c.value)
		}

		if strings.HasPrefix(c.key, "EXTRA_") {
			require.Equal(t, declared.Redact(c.value), with, "%s=%q", c.key, c.value)
		}
	}
}

// hidesAtLeast reports whether with leaves nothing in clear that without hides: each part of with
// outside its placeholders is in a part of without. It returns the first part that is not.
func hidesAtLeast(with, without string) (string, bool) {
	inClear := strings.Join(clearParts(without), "\x00")

	for _, part := range clearParts(with) {
		if !strings.Contains(inClear, part) {
			return part, false
		}
	}

	return "", true
}

// jsonlEntry is one entry of the corpora in testdata/ordinary: a log line, or an env key and value.
type jsonlEntry struct {
	K string `json:"k"`
	V string `json:"v"`
}

func jsonlEntries(tb testing.TB, file string) []jsonlEntry {
	tb.Helper()

	fh, err := os.Open(filepath.Join("testdata", "ordinary", file))
	require.NoError(tb, err)

	defer fh.Close()

	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 1<<20), 16<<20)

	var entries []jsonlEntry

	for sc.Scan() {
		var entry jsonlEntry

		require.NoError(tb, json.Unmarshal(sc.Bytes(), &entry))

		entries = append(entries, entry)
	}

	require.NoError(tb, sc.Err())

	return entries
}

func BenchmarkStoredLogs(b *testing.B) {
	cfg, err := DefaultConfig()
	if err != nil {
		b.Fatal(err)
	}

	r := mustNew(b, cfg)

	for i, lines := range storedLogs(b) {
		var total int64
		for _, l := range lines {
			total += int64(len(l)) + 1
		}

		for _, secrets := range []int{0, 20} {
			b.Run(fmt.Sprintf("log=%d/secrets=%d", i, secrets), func(b *testing.B) {
				session := r.NewSession()
				for i := range secrets {
					session.AddSecrets(fmt.Sprintf("declared-secret-value-%03d", i))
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
