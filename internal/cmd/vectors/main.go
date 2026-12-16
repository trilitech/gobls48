// SPDX-License-Identifier: MIT
// Copyright 2026 Nomadic Labs

// Command vectors extracts test vectors from Octez's OCaml test sources into
// the text files of testdata/octez.
//
// Usage: go run ./internal/cmd/vectors <octez checkout> <output directory>
//
// From src/lib_bls48_581_signature/test it reads reference_vectors.ml,
// rfc9380_vectors.ml and the known-answer values (let kat_... = ...) of
// test_bls48_581_signature.ml. Each list `let name = [ (f1, f2, ...); ... ]`
// becomes name.txt, one tuple per line; each KAT value becomes a line of
// kat.txt, "name value". String fields are written in hex ("-" for the empty
// string), integer fields in decimal.
package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type lexer struct {
	s   string
	pos int
}

func (l *lexer) skip() {
	for l.pos < len(l.s) {
		switch {
		case strings.HasPrefix(l.s[l.pos:], "(*"):
			depth := 0
			for l.pos < len(l.s) {
				if strings.HasPrefix(l.s[l.pos:], "(*") {
					depth++
					l.pos += 2
				} else if strings.HasPrefix(l.s[l.pos:], "*)") {
					depth--
					l.pos += 2
					if depth == 0 {
						break
					}
				} else {
					l.pos++
				}
			}
		case strings.ContainsRune(" \t\r\n", rune(l.s[l.pos])):
			l.pos++
		default:
			return
		}
	}
}

func (l *lexer) peek() byte {
	l.skip()
	if l.pos >= len(l.s) {
		return 0
	}
	return l.s[l.pos]
}

func (l *lexer) expect(tok string) {
	l.skip()
	if !strings.HasPrefix(l.s[l.pos:], tok) {
		fail("expected %q at %q", tok, l.s[l.pos:min(len(l.s), l.pos+40)])
	}
	l.pos += len(tok)
}

// str reads an OCaml string literal.
func (l *lexer) str() []byte {
	l.expect(`"`)
	var out []byte
	for {
		if l.pos >= len(l.s) {
			fail("unterminated string")
		}
		c := l.s[l.pos]
		l.pos++
		switch c {
		case '"':
			return out
		case '\\':
			e := l.s[l.pos]
			l.pos++
			switch e {
			case 'x':
				b, err := strconv.ParseUint(l.s[l.pos:l.pos+2], 16, 8)
				if err != nil {
					fail("bad escape: %v", err)
				}
				out = append(out, byte(b))
				l.pos += 2
			case '\\', '"', '\'':
				out = append(out, e)
			case 'n':
				out = append(out, '\n')
			case 't':
				out = append(out, '\t')
			default:
				if e >= '0' && e <= '9' {
					b, err := strconv.ParseUint(l.s[l.pos-1:l.pos+2], 10, 8)
					if err != nil {
						fail("bad escape: %v", err)
					}
					out = append(out, byte(b))
					l.pos += 2
				} else {
					fail("unsupported escape \\%c", e)
				}
			}
		default:
			out = append(out, c)
		}
	}
}

// field reads a string literal, Bytes.of_string of one, or an integer.
func (l *lexer) field() string {
	switch c := l.peek(); {
	case c == '"':
		return hexOrDash(l.str())
	case strings.HasPrefix(l.s[l.pos:], "Bytes.of_string"):
		l.expect("Bytes.of_string")
		return hexOrDash(l.str())
	case c >= '0' && c <= '9':
		start := l.pos
		for l.pos < len(l.s) && l.s[l.pos] >= '0' && l.s[l.pos] <= '9' {
			l.pos++
		}
		return l.s[start:l.pos]
	default:
		fail("unexpected field at %q", l.s[l.pos:min(len(l.s), l.pos+40)])
		return ""
	}
}

func hexOrDash(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return hex.EncodeToString(b)
}

// list reads [ (f, ...); ... ] after "let name =".
func (l *lexer) list() []string {
	l.expect("[")
	var lines []string
	for l.peek() != ']' {
		var fields []string
		if l.peek() == '(' {
			l.expect("(")
			for {
				fields = append(fields, l.field())
				if l.peek() == ',' {
					l.expect(",")
					continue
				}
				break
			}
			l.expect(")")
		} else {
			fields = append(fields, l.field())
		}
		lines = append(lines, strings.Join(fields, " "))
		if l.peek() == ';' {
			l.expect(";")
		}
	}
	l.expect("]")
	return lines
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "vectors: "+format+"\n", args...)
	os.Exit(1)
}

// lets returns the position after "let name =" for each top-level let whose
// name satisfies keep.
func lets(src string, keep func(string) bool) map[string]int {
	out := map[string]int{}
	for i := 0; ; {
		j := strings.Index(src[i:], "\nlet ")
		if j < 0 {
			return out
		}
		i += j + len("\nlet ")
		eq := strings.Index(src[i:], "=")
		name := strings.TrimSpace(src[i : i+eq])
		if keep(name) {
			out[name] = i + eq + 1
		}
	}
}

const header = "# Extracted from Octez (src/lib_bls48_581_signature/test/%s) by\n" +
	"# internal/cmd/vectors. SPDX-License-Identifier: MIT,\n" +
	"# SPDX-FileCopyrightText: 2026 Nomadic Labs <contact@nomadic-labs.com>.\n" +
	"# %s\n"

func write(dir, name, source, doc string, lines []string) {
	body := fmt.Sprintf(header, source, doc) + strings.Join(lines, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(dir, name+".txt"), []byte(body), 0o644); err != nil {
		fail("%v", err)
	}
}

func main() {
	if len(os.Args) != 3 {
		fail("usage: vectors <octez checkout> <output directory>")
	}
	test := filepath.Join(os.Args[1], "src", "lib_bls48_581_signature", "test")
	out := os.Args[2]
	read := func(f string) string {
		b, err := os.ReadFile(filepath.Join(test, f))
		if err != nil {
			fail("%v", err)
		}
		return string(b)
	}

	docs := map[string]string{
		"hash_to_g2":                "Fields: dst msg compressed_hash_to_g2.",
		"keygen":                    "Fields: ikm key_info sk pk.",
		"signatures":                "Fields: scheme sk msg signature; scheme is NUL, AUG, POP or POP_PROOF (in hex).",
		"expand_message_xmd_sha512": "Fields: msg len uniform_bytes (the hex of ASCII hex). DST: QUUX-V01-CS02-with-expander-SHA512-256.",
	}
	for _, f := range []string{"reference_vectors.ml", "rfc9380_vectors.ml"} {
		src := read(f)
		for name, pos := range lets(src, func(n string) bool { return docs[n] != "" }) {
			l := &lexer{s: src, pos: pos}
			write(out, name, f, docs[name], l.list())
		}
	}

	src := read("test_bls48_581_signature.ml")
	var kat []string
	for name, pos := range lets(src, func(n string) bool { return strings.HasPrefix(n, "kat_") }) {
		l := &lexer{s: src, pos: pos}
		kat = append(kat, name+" "+l.field())
	}
	if len(kat) == 0 {
		fail("no kat_ value found")
	}
	// Map order is random: sort for a stable file.
	for i := range kat {
		for j := i + 1; j < len(kat); j++ {
			if kat[j] < kat[i] {
				kat[i], kat[j] = kat[j], kat[i]
			}
		}
	}
	write(out, "kat", "test_bls48_581_signature.ml",
		"Fields: name value. kat_sk, kat_pk, kat_sig and kat_h2c are the hex of ASCII hex.", kat)
}
