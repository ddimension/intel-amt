package main

import "testing"

func TestUserHelpers(t *testing.T) {
	if got := digestPassword("a", "r", "p"); got != "52ibc+kTR50qQL6I8ivKaA==" {
		t.Fatal(got)
	}
	for p, ok := range map[string]bool{"Abcdef1!": true, "abcdef1!": false, "Abc1!": false, "Abcdefgh1": false, "ABCDEF1!x": true, "Ab1_cdef": true} {
		if (strongPassword(p) == nil) != ok {
			t.Errorf("%q: want ok=%v", p, ok)
		}
	}
	rs, err := parseRealms("redirection,5,Audit Log")
	if err != nil || len(rs) != 3 || rs[0] != 2 || rs[2] != 20 {
		t.Fatal(rs, err)
	}
	if _, err := parseRealms("bogus"); err == nil {
		t.Fatal("bogus realm accepted")
	}
}
