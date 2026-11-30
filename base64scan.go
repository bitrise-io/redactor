package redactor

// Finding base64 candidates is done by hand, not with the regexp
// `[A-Za-z0-9+/_-]{20,}(?:\s+[A-Za-z0-9+/_-]{20,})*={0,2}`, which it gives the same matches as.

// base64MinRun is the length of the runs of base64 characters in a candidate token.
const base64MinRun = 20

// nextBase64Candidate finds the next candidate at or after from: a run of base64 characters of at
// least base64MinRun, any further such runs separated by whitespace, and up to two = of padding. Each
// part takes as much as it can, as in the regexp.
func nextBase64Candidate(s string, from int) (int, int, bool) {
	for i := from; i < len(s); {
		if !isBase64Char(s[i]) {
			i++

			continue
		}

		end := base64RunEnd(s, i)
		if end-i < base64MinRun {
			i = end

			continue
		}

		for {
			next := end
			for next < len(s) && isRegexpSpace(s[next]) {
				next++
			}

			runEnd := base64RunEnd(s, next)
			if next == end || runEnd-next < base64MinRun {
				break
			}

			end = runEnd
		}

		for padding := 0; padding < 2 && end < len(s) && s[end] == '='; padding++ {
			end++
		}

		return i, end, true
	}

	return 0, 0, false
}

func base64RunEnd(s string, from int) int {
	end := from
	for end < len(s) && isBase64Char(s[end]) {
		end++
	}

	return end
}

func isBase64Char(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '_' || c == '-'
}

// isRegexpSpace is \s in Go's regexp syntax.
func isRegexpSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r'
}

// plausiblyBase64 rejects a candidate no base64 alphabet can decode: the standard one has + and /, the
// URL-safe one - and _, so a token with characters of both is neither. Paths and identifiers, which
// the candidate pattern also matches, usually are.
func plausiblyBase64(token string) bool {
	var standard, urlSafe bool

	for i := range len(token) {
		switch token[i] {
		case '+', '/':
			standard = true
		case '-', '_':
			urlSafe = true
		}

		if standard && urlSafe {
			return false
		}
	}

	return true
}

// hasBase64Run reports whether s has a run of the characters a base64 candidate starts with, long enough
// for it to match.
func hasBase64Run(s string) bool {
	n := 0

	for i := range len(s) {
		if isBase64Char(s[i]) {
			if n++; n >= base64MinRun {
				return true
			}

			continue
		}

		n = 0
	}

	return false
}
