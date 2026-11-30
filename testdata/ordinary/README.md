# Ordinary build output

What a build prints and what its environment holds when nothing in it is secret, for the tests that
keep redaction from taking it: `Test_OrdinaryLogLinesStayReadable` and
`Test_OrdinaryEnvValuesStayReadable` fail when more of it is changed than a ceiling allows.

| file | entries | what |
|---|---|---|
| `lines.jsonl` | 5,246 | log lines of xcodebuild and the Swift compiler, Gradle and Kotlin, Bazel, CocoaPods, npm and yarn, pip, fastlane, git, docker, Bitrise steps, test runners, stack traces, JSON logs, messages tools print about passwords, tokens and keys, and the three shapes anonymized build logs showed the label rules getting wrong: source code quoted in compiler diagnostics, Gradle tasks of modules named after a credential, and values that are already masked |
| `env.jsonl` | 1,255 | env keys and values of shells and CI systems (Bitrise, GitHub Actions, GitLab CI, CircleCI, Buildkite, Jenkins, Azure Pipelines), Xcode build settings, Gradle properties, Bazel, Node, Ruby and Python tooling, Docker, commit hashes, cache keys and checksums under many names |

Each line is a JSON object: `cat` is the kind of entry, `v` the line or the value, and in
`env.jsonl` `k` the key. Every entry of `env.jsonl` also has `"env": true`, which marks it as an env
entry and which the tests do not read. All of it is made up: written by generators with a varied vocabulary, plus
well-known messages of the tools. No entry comes from a build log, though the last three kinds were written after looking at what the rules changed in anonymized build logs, and the names in them
(`example-corp`, `vagrant`, `runner`) are placeholders.

Not everything in here should stay as it is. A commit hash under a key that says nothing about it,
or base64 of a harmless config file, looks like a secret and is redacted by design; the ceilings are
set just above what the rules change today, so that a rule which starts taking more is noticed.
