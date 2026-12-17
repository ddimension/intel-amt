package amthi

import (
	"encoding/binary"
	"errors"
	"testing"
)

type fake struct {
	status uint32
	body   []byte
	last   []byte
}

func (f *fake) Call(req []byte) ([]byte, error) {
	f.last = req
	cmd := binary.LittleEndian.Uint32(req[4:])
	r := make([]byte, 16, 16+len(f.body))
	r[0], r[1] = 1, 1
	binary.LittleEndian.PutUint32(r[4:], cmd|responseFlag)
	binary.LittleEndian.PutUint32(r[8:], uint32(4+len(f.body)))
	binary.LittleEndian.PutUint32(r[12:], f.status)
	return append(r, f.body...), nil
}

func le32(v uint32) []byte { b := make([]byte, 4); binary.LittleEndian.PutUint32(b, v); return b }

func ustr(s string) []byte {
	b := make([]byte, 22)
	binary.LittleEndian.PutUint16(b, uint16(len(s)))
	copy(b[2:], s)
	return b
}

func TestRequestHeader(t *testing.T) {
	f := &fake{body: le32(2)}
	c := &Client{T: f}
	v, err := c.ProvisioningState()
	if err != nil || v != 2 {
		t.Fatalf("got %d, %v", v, err)
	}
	want := []byte{1, 1, 0, 0, 0x11, 0, 0, 0x04, 0, 0, 0, 0}
	if string(f.last) != string(want) {
		t.Fatalf("request % x, want % x", f.last, want)
	}
}

func TestStatusError(t *testing.T) {
	c := &Client{T: &fake{status: 3}}
	_, err := c.ControlMode()
	var se StatusError
	if !errors.As(err, &se) || se != 3 {
		t.Fatalf("got %v", err)
	}
}

func TestCodeVersions(t *testing.T) {
	bios := make([]byte, 65)
	copy(bios, "SWQ6710H.86A.0067")
	body := append(bios, le32(2)...)
	body = append(body, ustr("AMT")...)
	body = append(body, ustr("7.1.91")...)
	body = append(body, ustr("Sku")...)
	body = append(body, ustr("24584")...)
	cv, err := (&Client{T: &fake{body: body}}).CodeVersions()
	if err != nil {
		t.Fatal(err)
	}
	if cv.BIOS != "SWQ6710H.86A.0067" || cv.Get("amt") != "7.1.91" || cv.Get("Sku") != "24584" {
		t.Fatalf("got %+v", cv)
	}
}

func TestLAN(t *testing.T) {
	body := append(le32(1), le32(0xC000020A)...)
	body = append(body, le32(1)...)
	body = append(body, 1, 1, 0x00, 0x22, 0x4d, 0xaa, 0xbb, 0xcc)
	f := &fake{body: body}
	s, err := (&Client{T: f}).LANSettings(true)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Enabled || s.IPv4 != "192.0.2.10" || !s.LinkUp || s.DHCPMode != "active" || s.MAC != "00:22:4d:aa:bb:cc" {
		t.Fatalf("got %+v", s)
	}
	if binary.LittleEndian.Uint32(f.last[12:]) != 1 || binary.LittleEndian.Uint32(f.last[8:]) != 4 {
		t.Fatalf("bad request % x", f.last)
	}
}

func TestUUID(t *testing.T) {
	body := []byte{0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	u, err := (&Client{T: &fake{body: body}}).UUID()
	if err != nil || u != "00112233-4455-6677-8899-aabbccddeeff" {
		t.Fatalf("got %s %v", u, err)
	}
}

func TestTruncated(t *testing.T) {
	if _, err := (&Client{T: &fake{body: []byte{1, 2}}}).LANSettings(false); err == nil {
		t.Fatal("expected error")
	}
}
