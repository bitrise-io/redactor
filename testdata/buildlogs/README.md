# Build log samples

Anonymized build logs: excerpts rewritten by `anonymize.go` in this directory. They give the log tests
and `BenchmarkStoredLogs` what a made-up log does not have: the line lengths and punctuation of build
output, its most common tool words, and the words the redaction rules look for about as often as
they really appear.

| file | lines | shape |
|---|---|---|
| `sample-1.log.gz` | 36K | `bazel aquery` of an iOS project, JSON output; a few 8–64 KiB command lines carry most of the bytes |
| `sample-2.log.gz` | 14K | `bazel aquery`, text output; 1% of lines are command lines over 1 KiB |
| `sample-3.log.gz` | 108K | `bazel aquery`, JSON output; short lines throughout |
| `gradle-release-1.log.gz` | 4.5K | a Gradle release workflow: step output, task lines, cache steps |
| `xcode-release-1.log.gz` | 3.9K | an Xcode release workflow: dependency install, xcodebuild output, signing and upload steps |
| `react-native-release-1.log.gz` | 8K | a React Native release workflow: shell traces, native compiler warnings, Gradle tasks |
| `bazel-release-1.log.gz` | 24.5K | a `bazel build` release workflow: Swift warnings, stack traces, progress lines |
| `ccache-1.log.gz` | 5.4K | a React Native build with ccache: its setup, Gradle tasks, its statistics |

The aquery samples keep one 2,000-line block in every five, the release samples one 500-line block
in every three, and the ccache sample every line (`-block`, `-every`, `-prefix`).

What the anonymizer does to every line it keeps:

- A name stays only if it is made of words from a short list of Bazel, Gradle, Xcode, React Native,
  ccache, Swift, Clang and Apple platform vocabulary, and is not a combination of them that the toolchain does not use itself.
  Otherwise each of its words is replaced by random letters, afresh at each occurrence and of a
  length that has nothing to do with the word's own; now and then a word is left out or one is
  added, and its digits and underscores are kept or dropped at random.
- Names made of several listed words are replaced too, whether joined in one identifier
  (`OAuthToken`), by hyphens or dots, or by colons (a config, a selector, a task path), but for the
  tools' own (`FROM-CACHE`, `bazel-out`).
- Whatever the words: target labels, URLs, what is under a home directory, the paths of external
  repositories and Swift packages, and the path components aquery's JSON prints one to a line are
  replaced, but for a handful of the toolchain's own directories (`external`, `bin`, `Library`, …).
- Every digit is replaced by a random one, and so are the letters inside numbers, except in names
  such as `arm64`. UUIDs, hexadecimal strings and the hashes in placeholders are random as well, and
  the Xcode version in a path is a made-up one of a fixed form.

What is left is shape, with these limits:

- Where the punctuation and the toolchain's own words fall, how deep the paths are, about how many
  words a name has and whether each starts with a capital, and about how long each line is. Seen
  over the many times a path repeats, "about" narrows.
- The words the redaction rules look for (`key`, `token`, `auth`, …) stay where they are inside
  names. From their positions a well-known open-source package can be recognised, so the samples do
  show some public dependencies.
- Options made of listed words survive (`-Xcc`, `-Xfrontend`, `-target`); many others do not
  (`-fmodule-map-file` comes out with a made-up word in it), so the options are those of a build
  log only in part.
- A replaced name can come out oddly: an empty path component, a name that ends in a separator.

`REDACTOR_LOGS=<dir>` points the tests at other logs instead.
