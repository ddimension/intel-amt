package main

import (
	"bytes"
	"testing"
)

func TestTLV(t *testing.T) {
	got := encodeTLV([]tlvParam{{1, []byte("https://example.com/boot")}, {20, []byte{1}}})
	want := []byte("\x86\x80\x01\x00\x18\x00\x00\x00https://example.com/boot" + "\x86\x80\x14\x00\x01\x00\x00\x00\x01")
	if !bytes.Equal(got, want) {
		t.Fatalf("%q", got)
	}
}

func TestHTTPSParams(t *testing.T) {
	ps, err := httpsBootParams("https://bob:pw@host.example/a.iso", 90)
	if err != nil || len(ps) != 5 || string(ps[0].value) != "https://host.example/a.iso" {
		t.Fatalf("%v %+v", err, ps)
	}
	if ps[2].typ != 30 || !bytes.Equal(ps[2].value, []byte{90, 0}) || string(ps[3].value) != "bob" || string(ps[4].value) != "pw" {
		t.Fatalf("%+v", ps)
	}
	if _, err := httpsBootParams("http://x/y", 0); err == nil {
		t.Fatal("http accepted")
	}
}
