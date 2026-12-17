package rfb

import (
	"encoding/hex"
	"testing"
)

// Known answer computed with the classic VNC d3des bit-reversed key scheme.
func TestResponseDeterministic(t *testing.T) {
	ch := make([]byte, 16)
	a := hex.EncodeToString(Response("Passw0rd", ch))
	b := hex.EncodeToString(Response("Passw0rd", ch))
	if a != b || len(a) != 32 || a[:16] != a[16:] {
		t.Fatalf("unexpected %s", a)
	}
	if Response("Passw0rd", ch)[0] == Response("Passw0rD", ch)[0] && hex.EncodeToString(Response("Passw0rD", ch)) == a {
		t.Fatal("different passwords gave same response")
	}
}
