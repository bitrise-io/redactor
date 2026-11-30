// Command v1golden writes what redactor v1.0.0 makes of the inputs of the golden corpus, for
// TestRedactsAtLeastWhatVersion1Did. The inputs are built by the tests of the redactor, and hold
// made-up tokens in clear, so they are written to a file outside the repository first:
//
//	go test -run '^TestWriteV1GoldenInputs$' . -args -write-golden-inputs=/tmp/v1golden-inputs.jsonl
//	cd testdata/v1golden && go run . /tmp/v1golden-inputs.jsonl
//
// v1.0.0.jsonl.gz holds, for every input that is always kept and every other one 1.0.0 changes, the
// id of the input and where 1.0.0 put placeholders in it under the key "golden": the input from one
// byte offset to another, and the placeholders in its place. It holds no text of an input.
package main

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/bitrise-io/redactor"
)

type input struct {
	ID      string   `json:"id"`
	Src     string   `json:"src"`
	Mode    string   `json:"mode"`
	Key     string   `json:"k,omitempty"`
	Secrets []string `json:"secrets,omitempty"`
	In      string   `json:"in"`
	Always  bool     `json:"always,omitempty"`
}

// span is a run of placeholders in the output, P, and the bytes of the input from F to T it stands for.
type span struct {
	F int    `json:"f"`
	T int    `json:"t"`
	P string `json:"p"`
}

type record struct {
	ID    string `json:"id"`
	Spans []span `json:"r,omitempty"`
}

var placeholder = regexp.MustCompile(`<(?:hmac|sha256)@[0-9a-f]{8}>`)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: go run . <inputs.jsonl>")
		os.Exit(2)
	}

	if err := run(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(inputs string) error {
	cfg, err := redactor.DefaultConfig()
	if err != nil {
		return err
	}

	r, err := redactor.New(cfg)
	if err != nil {
		return err
	}

	in, err := os.Open(inputs)
	if err != nil {
		return err
	}
	defer in.Close()

	f, err := os.Create("v1.0.0.jsonl.gz")
	if err != nil {
		return err
	}
	defer f.Close()

	zw := gzip.NewWriter(f)
	enc := json.NewEncoder(zw)
	enc.SetEscapeHTML(false)

	n := 0
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 1<<20), 64<<20)

	for sc.Scan() {
		var rec input
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			return err
		}

		s := r.NewSession(redactor.WithKey("golden"))
		s.AddSecrets(rec.Secrets...)

		out := s.Redact(rec.In)
		if rec.Mode == "kv" {
			out = s.RedactKeyValue(rec.Key, rec.In)
		}

		if !rec.Always && out == rec.In {
			continue
		}

		spans, ok := align(rec.In, out)
		if !ok {
			return fmt.Errorf("%s: the output of 1.0.0 is not the input with placeholders in place of some of it", rec.Src)
		}

		if err := enc.Encode(record{ID: rec.ID, Spans: spans}); err != nil {
			return err
		}

		n++
	}

	if err := sc.Err(); err != nil {
		return err
	}

	if n == 0 {
		return errors.New("no inputs")
	}

	if err := zw.Close(); err != nil {
		return err
	}

	fmt.Printf("%d records\n", n)

	return nil
}

// align finds the runs of placeholders of out in the input in, as the test of the redactor does:
// the kept text at the start and at the end of out where in starts and ends with it, and every other
// piece of kept text at the first place after the piece before it.
func align(in, out string) ([]span, bool) {
	type piece struct {
		text        string
		placeholder bool
		from, to    int
	}

	var pieces []piece

	last := 0
	for _, loc := range placeholder.FindAllStringIndex(out, -1) {
		if loc[0] > last {
			pieces = append(pieces, piece{text: out[last:loc[0]]})
		}

		if n := len(pieces); n > 0 && pieces[n-1].placeholder {
			pieces[n-1].text += out[loc[0]:loc[1]]
		} else {
			pieces = append(pieces, piece{text: out[loc[0]:loc[1]], placeholder: true})
		}

		last = loc[1]
	}

	if last < len(out) {
		pieces = append(pieces, piece{text: out[last:]})
	}

	at := 0

	for i := range pieces {
		p := &pieces[i]
		if p.placeholder {
			p.from = at

			continue
		}

		var from int

		switch {
		case i == 0:
			if !strings.HasPrefix(in, p.text) || (i == len(pieces)-1 && len(in) != len(p.text)) {
				return nil, false
			}
		case i == len(pieces)-1:
			from = len(in) - len(p.text)
			if !strings.HasSuffix(in, p.text) || from < at {
				return nil, false
			}
		default:
			idx := strings.Index(in[at:], p.text)
			if idx < 0 {
				return nil, false
			}

			from = at + idx
		}

		p.from, p.to = from, from+len(p.text)

		if i > 0 && pieces[i-1].placeholder {
			pieces[i-1].to = p.from
		}

		at = p.to
	}

	switch n := len(pieces); {
	case n == 0:
		return nil, in == ""
	case pieces[n-1].placeholder:
		pieces[n-1].to = len(in)
	case pieces[n-1].to != len(in):
		return nil, false
	}

	var spans []span

	for _, p := range pieces {
		if p.placeholder {
			spans = append(spans, span{F: p.from, T: p.to, P: p.text})
		}
	}

	return spans, true
}
