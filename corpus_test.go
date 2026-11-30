// nolint: testpackage
package redactor

import (
	"fmt"
	"math/rand"
	"strings"
)

// monorepoLines is synthetic output of a large polyglot Bazel monorepo build: action progress,
// compiler diagnostics, test results and the application logs tests print. keywordRate is the share of
// identifiers drawn from the words the freeform rules look for (key, token, account, secret, ...),
// which decides how many lines get past their prefilter. longWeight is the weight (of 100) of
// command lines a few KiB long. It has no real secrets.
func monorepoLines(n int, keywordRate float64, longWeight int, seed int64) []string { //nolint:funlen // a table of line templates
	r := rand.New(rand.NewSource(seed)) //nolint:gosec // deterministic test data

	plainWords := []string{
		"atlas", "beacon", "canvas", "harbor", "lantern", "ledger", "meadow", "notes", "orchard", "quartz",
		"catalog", "search", "geo", "planner", "gallery", "journal", "compass", "garden", "library", "support",
		"notification", "feed", "sync", "export", "experiment", "schema", "client", "server", "common", "util",
	}
	keyWords := []string{
		"account", "token", "apikey", "key", "secret", "password", "credential", "credentials", "auth_token",
		"session_token", "keystore", "account_id", "access_key", "secret_manager", "primary_key", "cache_key",
	}

	word := func() string {
		if r.Float64() < keywordRate {
			return keyWords[r.Intn(len(keyWords))]
		}

		return plainWords[r.Intn(len(plainWords))]
	}
	camel := func() string {
		w := strings.ReplaceAll(word(), "_", "")

		return strings.ToUpper(w[:1]) + w[1:]
	}
	pkg := func() string {
		return fmt.Sprintf("services/%s-%s/src/main/kotlin/com/example/%s", word(), word(), word())
	}
	hex := func(k int) string {
		const digits = "0123456789abcdef"

		b := make([]byte, k)
		for i := range b {
			b[i] = digits[r.Intn(16)]
		}

		return string(b)
	}
	ts := func() string {
		return fmt.Sprintf("(%02d:%02d:%02d)", 10+r.Intn(8), r.Intn(60), r.Intn(60))
	}

	type template struct {
		gen    func() string
		weight int
	}

	templates := []template{
		{weight: 26, gen: func() string {
			verbs := []string{"Compiling Kotlin", "Building", "Linking", "Testing", "GoCompilePkg", "Executing genrule", "Action"}

			return fmt.Sprintf("[%d / %d] %s //services/%s-%s:%s_lib; %ds remote-cache, linux-sandbox",
				r.Intn(40000), 40000+r.Intn(20000), verbs[r.Intn(len(verbs))], word(), word(), word(), r.Intn(90))
		}},
		{weight: 8, gen: func() string {
			return fmt.Sprintf("%s INFO: From Compiling Kotlin %s/%s%s.kt:", ts(), pkg(), camel(), camel())
		}},
		{weight: 12, gen: func() string {
			return fmt.Sprintf("w: %s/%sService.kt:%d:%d: Parameter '%s' is never used", pkg(), camel(), r.Intn(400), r.Intn(80), word())
		}},
		{weight: 8, gen: func() string {
			return fmt.Sprintf("//services/%s-%s:%s_test%s PASSED in %d.%ds",
				word(), word(), word(), strings.Repeat(" ", 1+r.Intn(20)), r.Intn(60), r.Intn(10))
		}},
		{weight: 14, gen: func() string {
			levels := []string{"INFO ", "DEBUG", "WARN "}

			return fmt.Sprintf("2026-10-27 %02d:%02d:%02d.%03d %s [main] c.e.%s.%sService - Loaded %d %s %s entries",
				r.Intn(24), r.Intn(60), r.Intn(60), r.Intn(1000), levels[r.Intn(3)], word(), camel(), r.Intn(1000), word(), word())
		}},
		{weight: 7, gen: func() string {
			return fmt.Sprintf("tests/unit/test_%s_%s.py::test_%s_%s PASSED [%3d%%]", word(), word(), word(), word(), r.Intn(101))
		}},
		{weight: 5, gen: func() string {
			return fmt.Sprintf("%s Downloading https://repo.maven.apache.org/maven2/com/example/%s-%s/1.%d.0/%s-%s-1.%d.0.jar",
				ts(), word(), word(), r.Intn(20), word(), word(), r.Intn(20))
		}},
		{weight: 3, gen: func() string {
			return fmt.Sprintf("%s: Pushed sha256:%s size: %d", hex(12), hex(64), r.Intn(1<<20))
		}},
		{weight: 5, gen: func() string {
			return fmt.Sprintf(`{"level":"info","msg":"%s %s","%s_id":"%s","trace_id":"%s"}`, word(), word(), word(), hex(16), hex(32))
		}},
		{weight: 6, gen: func() string {
			return fmt.Sprintf("\tat com.example.%s.%s.%s%s.resolve(%s%s.kt:%d)", word(), word(), camel(), camel(), camel(), camel(), r.Intn(300))
		}},
		{weight: 6, gen: func() string {
			return fmt.Sprintf("%s [%d / %d] %d actions, %d running", ts(), r.Intn(40000), 40000+r.Intn(20000), r.Intn(300), r.Intn(200))
		}},
		// The long tail: failed-action command lines with a classpath, a few KiB each.
		{weight: longWeight, gen: func() string {
			var b strings.Builder

			b.WriteString("  bazel-out/k8-opt-exec/bin/external/rules_kotlin/kotlinc --classpath ")

			for i := range 5 + r.Intn(30) {
				if i > 0 {
					b.WriteByte(':')
				}

				fmt.Fprintf(&b, "bazel-out/k8-fastbuild/bin/services/%s-%s/lib%s.jar", word(), word(), word())
			}

			fmt.Fprintf(&b, " --module_name %s_%s -d bazel-out/k8-fastbuild/bin/services/%s", word(), word(), word())

			return b.String()
		}},
	}

	total := 0
	for _, t := range templates {
		total += t.weight
	}

	lines := make([]string, 0, n)

	for range n {
		pick := r.Intn(total)
		for _, t := range templates {
			if pick -= t.weight; pick < 0 {
				lines = append(lines, t.gen())

				break
			}
		}
	}

	return lines
}
