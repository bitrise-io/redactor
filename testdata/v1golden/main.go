// Command v1golden writes what redactor v1.0.0 makes of the inputs of the golden corpus, for
// TestRedactsAtLeastWhatVersion1Did. The inputs are built by the tests of the redactor, and hold
// made-up tokens in clear, so they are written to a file outside the repository first:
//
//	go test -run '^TestWriteV1GoldenInputs$' . -args -write-golden-inputs=/tmp/v1golden-inputs.jsonl
//	cd testdata/v1golden && go run . /tmp/v1golden-inputs.jsonl
//
// v1.0.0.jsonl.gz holds, for every input that is always kept and every other one 1.0.0 changes, the
// id of the input and where 1.0.0 put placeholders in it under the key "golden": the input from one
// byte offset to another, and the placeholders in its place. Its last record, with the id "inputs",
// holds the sha256 of the ids of all the inputs, a line each, so that the test can tell when they
// changed. It holds no text of an input. An output whose placeholders could stand in more than one
// place of its input is an error.
package main

import (
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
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
	Sum   string `json:"sum,omitempty"`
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
	sum := sha256.New()
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 1<<20), 64<<20)

	for sc.Scan() {
		var rec input
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			return err
		}

		sum.Write([]byte(rec.ID + "\n"))

		s := r.NewSession(redactor.WithKey("golden"))
		s.AddSecrets(rec.Secrets...)

		out := s.Redact(rec.In)
		if rec.Mode == "kv" {
			out = s.RedactKeyValue(rec.Key, rec.In)
		}

		if !rec.Always && out == rec.In {
			continue
		}

		spans, ok := align(rec.In, out, false)
		if !ok {
			return fmt.Errorf("%s: the output of 1.0.0 is not the input with placeholders in place of some of it", rec.Src)
		}

		if back, _ := align(rec.In, out, true); !reflect.DeepEqual(spans, back) {
			return fmt.Errorf("%s: the placeholders of 1.0.0 may stand in more than one place of the input", rec.Src)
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

	if err := enc.Encode(record{ID: "inputs", Sum: hex.EncodeToString(sum.Sum(nil))}); err != nil {
		return err
	}

	if err := zw.Close(); err != nil {
		return err
	}

	fmt.Printf("%d records\n", n)

	return nil
}

// align finds the runs of placeholders of out in the input in, as the test of the redactor does:
// the kept text at the start and at the end of out where in starts and ends with it, and every other
// piece of kept text at the first place after the piece before it, or with fromEnd at the last place
// before the piece after it.
func align(in, out string, fromEnd bool) ([]span, bool) {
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

	n := len(pieces)

	switch {
	case n == 0:
		return nil, in == ""
	case n == 1 && !pieces[0].placeholder:
		return nil, in == out
	case n == 1:
		return []span{{F: 0, T: len(in), P: pieces[0].text}}, true
	}

	lo, hi := 0, len(in)

	if first := pieces[0]; !first.placeholder {
		if !strings.HasPrefix(in, first.text) {
			return nil, false
		}

		pieces[0].to, lo = len(first.text), len(first.text)
	}

	if end := pieces[n-1]; !end.placeholder {
		if !strings.HasSuffix(in, end.text) || len(in)-len(end.text) < lo {
			return nil, false
		}

		pieces[n-1].from, pieces[n-1].to, hi = len(in)-len(end.text), len(in), len(in)-len(end.text)
	}

	for k := 1; k < n-1; k++ {
		i := k
		if fromEnd {
			i = n - 1 - k
		}

		p := &pieces[i]
		if p.placeholder {
			continue
		}

		var idx int
		if fromEnd {
			idx = strings.LastIndex(in[lo:hi], p.text)
		} else {
			idx = strings.Index(in[lo:hi], p.text)
		}

		if idx < 0 {
			return nil, false
		}

		p.from, p.to = lo+idx, lo+idx+len(p.text)

		if fromEnd {
			hi = p.from
		} else {
			lo = p.to
		}
	}

	var spans []span

	for i, p := range pieces {
		if !p.placeholder {
			continue
		}

		from, to := 0, len(in)
		if i > 0 {
			from = pieces[i-1].to
		}

		if i < n-1 {
			to = pieces[i+1].from
		}

		spans = append(spans, span{F: from, T: to, P: p.text})
	}

	return spans, true
}
