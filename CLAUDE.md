# CLAUDE.md

Guidance for Claude Code when working in this repository.

## Commands

```bash
make test   # race run, then plain run (the plain run checks costs and the full reference comparison)
make lint   # golangci-lint
go test -count=1 -run 'TestName' .                                   # one test
go test -count=1 -run 'FuzzRedactMatchesTheReference' .              # replay committed fuzz seeds only
go test -run '^$' -fuzz FuzzRedactMatchesTheReference -fuzztime 60s . # live fuzzing
```

## Invariants a change must keep

- Never redact less than v1.0.0, except the named fixes listed in the README; `TestRedactsAtLeastWhatVersion1Did` (golden corpus in `testdata/v1golden`) enforces it.
- Existing placeholders (`<hmac@…>`, `<sha256@…>`) are never lost or altered.
- Redacting twice equals redacting once, except the exceptions documented in the README; the fuzz target skips exactly those.
- Declaring a secret never redacts less; cost stays linear in input size.
- `equivalence_test.go` holds a slower reference implementation; a behaviour change must be mirrored there.

## Keeping review and fix rounds fast

Regex heuristics always have one more counterexample, so an open-ended "fuzz until clean" loop does not converge. Scope each round instead:

- **CI runs `make lint`, `make test` and a 3-minute fuzz; don't run them locally on every commit.** Locally, run the tests the change touches with `-run` and replay the committed seeds (`go test -run FuzzRedactMatchesTheReference .`), then push. Check CI on each pushed commit afterwards and fix a failure in the next commit.
- **Before stamping a PR as reviewed, confirm CI passed on the exact head commit being stamped.**
- **Keep live fuzzing short and focused.** CI fuzzes every push and prints the failing input. Locally, fuzz only when the change touches matching logic, with `-fuzztime 60s`, and `-fuzzminimizetime 10s` so a failure is minimized quickly instead of for the default 60s.
- **Triage a fuzz failure before fixing it.** Add the failing input as an `f.Add` seed in `fuzz_test.go`, under a short note on what it guards, and delete the generated file under `testdata/fuzz` instead of committing it; then classify it:
  - a shape real CI logs or env values contain (one `key=value`, `key: value`, a JSON field, a CLI flag, a URL, a provider token): fix it;
  - a synthetic line packing several labels, quotes and placeholders together: don't redesign for it. Document it as a known residual (or a fuzz skip that matches the README exactly), and move on.
- **Fix at most one new fuzz finding per round.** If a second one appears, commit what passes and report the open case.
- **Large generated corpora are diagnostics, not gates.** Report their counts against v1.0.0 and don't chase them to zero.
- **Reviewers only read and probe.** They don't run tests, lint or fuzz. They report only realistic shapes and get the settled decisions and accepted residuals in their prompt, so they don't re-report them.
- Build provider-shaped test tokens by concatenation in Go, never as literals, or GitHub push protection blocks the push.
