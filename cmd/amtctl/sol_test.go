package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestEscapeCopy(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"abc\r~.ignored", "abc\r"}, // ~. at line start ends
		{"~.", ""},                  // at the very beginning
		{"a~.b", "a~.b"},            // not at line start
		{"\r~~x", "\r~x"},           // ~~ sends one ~
		{"\r~x", "\r~x"},            // other char passes through
		{"x\n~.", "x\n"},            // after LF too
	} {
		var out bytes.Buffer
		if err := escapeCopy(&out, strings.NewReader(c.in)); err != nil {
			t.Fatal(err)
		}
		if out.String() != c.want {
			t.Errorf("%q: got %q, want %q", c.in, out.String(), c.want)
		}
	}
}
