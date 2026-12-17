package ider

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"testing"
)

// fakeAMT builds the byte stream AMT would send.
type fakeAMT struct {
	buf bytes.Buffer
	seq uint32
}

func (f *fakeAMT) msg(cmd byte, body []byte) {
	h := []byte{cmd, 0, 0, 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(h[4:], f.seq)
	f.seq++
	f.buf.Write(h)
	f.buf.Write(body)
}

func (f *fakeAMT) scsi(cdb []byte) { f.scsiDev(0x10, cdb) }

// scsiDev sends a command; flags 0x10 = CD, 0x00 = floppy (byte 14).
func (f *fakeAMT) scsiDev(flags byte, cdb []byte) {
	b := make([]byte, 20)
	b[6] = flags
	copy(b[8:], cdb)
	f.msg(cmdCommandWritten, b)
}

// parse splits our output into messages: returns (cmd, body) pairs.
func parse(t *testing.T, out []byte) [][2][]byte {
	t.Helper()
	var res [][2][]byte
	for len(out) > 0 {
		cmd := out[0]
		var n int
		switch cmd {
		case cmdOpenSession:
			n = 8 + 10
		case cmdFeatures:
			n = 8 + 5
		case cmdCommandEnd, cmdGetDataFromHost:
			n = 8 + 23
		case cmdDataToHost:
			n = 8 + 26 + int(binary.LittleEndian.Uint16(out[9:11]))
		default:
			t.Fatalf("unexpected output message %#x", cmd)
		}
		res = append(res, [2][]byte{{cmd}, out[8:n]})
		out = out[n:]
	}
	return res
}

func TestServe(t *testing.T) {
	iso := make([]byte, 4*2048)
	for i := range iso {
		iso[i] = byte(i / 2048) // block number as content
	}
	var amt fakeAMT
	open := make([]byte, 22)
	binary.LittleEndian.PutUint16(open[8:], 4096)  // read buffer (offset 16 of message)
	binary.LittleEndian.PutUint16(open[10:], 8192) // write buffer (offset 18)
	amt.msg(cmdOpenSessionReply, open)
	amt.msg(cmdFeaturesReply, []byte{featRegsToggle, 1, 0, 0, 0})
	amt.scsi([]byte{0x25})                                   // READ CAPACITY
	amt.scsi([]byte{0x28, 0, 0, 0, 0, 1, 0, 0, 3, 0, 0, 0})  // READ(10) lba 1, 3 blocks
	amt.scsi([]byte{0x28, 0, 0, 0, 0, 3, 0, 0, 2, 0, 0, 0})  // out of range
	amt.scsi([]byte{0x2a, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0})  // WRITE(10) 2 blocks = 4096 bytes
	amt.msg(cmdDataFromHost, []byte{0, 0x00, 0x10, 0, 0, 0}) // host data, 4096 bytes
	amt.buf.Write(make([]byte, 4096))

	var out bytes.Buffer
	s := New(bufio.NewReader(&amt.buf), &out)
	s.CD = &Medium{R: bytes.NewReader(iso), Size: int64(len(iso))}
	enabled := false
	s.Enabled = func() { enabled = true }
	if err := s.Run(); err != io.EOF {
		t.Fatalf("Run: %v", err)
	}
	if !enabled {
		t.Error("Enabled callback not called")
	}
	m := parse(t, out.Bytes())
	// open, toggle, capacity, read chunk1, read chunk2, out-of-range error,
	// get data from host, write error
	if len(m) != 8 {
		t.Fatalf("got %d messages", len(m))
	}
	if m[1][0][0] != cmdFeatures || binary.LittleEndian.Uint32(m[1][1][1:]) != 1+StartGraceful {
		t.Errorf("toggle: %x", m[1][1])
	}
	if cap := m[2][1][26:]; binary.BigEndian.Uint32(cap) != 3 || cap[6] != 0x08 {
		t.Errorf("capacity: %x", cap)
	}
	// 3 blocks = 6144 bytes in chunks of 4096 + 2048; content = blocks 1,1,2,3
	d1, d2 := m[3][1][26:], m[4][1][26:]
	if len(d1) != 4096 || len(d2) != 2048 || d1[0] != 1 || d1[2048] != 2 || d2[0] != 3 {
		t.Errorf("read data: %d %d %d %d %d", len(d1), len(d2), d1[0], d1[2048], d2[0])
	}
	if m[3][1][12] != 0 || m[4][1][12] != 0x85 { // only the last chunk is "completed"
		t.Errorf("completion flags: %x %x", m[3][1][12], m[4][1][12])
	}
	if b := m[5][1]; b[19] != 0x51 || b[20] != 0x05 || b[21] != 0x21 {
		t.Errorf("out of range: %x", b)
	}
	if b := m[6][1]; m[6][0][0] != cmdGetDataFromHost || binary.LittleEndian.Uint16(b[1:]) != 4096 || b[10] != devCD {
		t.Errorf("get data from host: %x %x", m[6][0], b)
	}
	if b := m[7][1]; m[7][0][0] != cmdCommandEnd || b[20] != 0x07 || b[21] != 0x27 {
		t.Errorf("write: %x", b)
	}
	if s.Stats.BytesRead.Load() != 6144 || s.Stats.Commands.Load() != 4 {
		t.Errorf("stats %d %d", s.Stats.BytesRead.Load(), s.Stats.Commands.Load())
	}
}

func TestFloppy(t *testing.T) {
	img := make([]byte, 2880*512) // 1.44 MB
	for i := range img {
		img[i] = byte(i / 512)
	}
	var amt fakeAMT
	open := make([]byte, 22)
	binary.LittleEndian.PutUint16(open[8:], 1024)
	amt.msg(cmdOpenSessionReply, open)
	amt.msg(cmdFeaturesReply, []byte{featRegsToggle, 1, 0, 0, 0})
	amt.scsiDev(0, []byte{0x00})                                  // TEST UNIT READY
	amt.scsiDev(0, []byte{0x25})                                  // READ CAPACITY
	amt.scsiDev(0, []byte{0x23, 0, 0, 0, 0, 0, 0, 0, 12, 0})      // READ FORMAT CAPACITIES
	amt.scsiDev(0, []byte{0x28, 0, 0, 0, 0, 2, 0, 0, 3, 0, 0, 0}) // READ(10) lba 2, 3 sectors
	amt.scsiDev(0, []byte{0x5a, 0, 0x05, 0, 0, 0, 0, 0, 0x40, 0}) // MODE SENSE(10) flexible disk page
	amt.scsi([]byte{0x00})                                        // CD: no medium

	var out bytes.Buffer
	s := New(bufio.NewReader(&amt.buf), &out)
	s.Floppy = &Medium{R: bytes.NewReader(img), Size: int64(len(img))}
	if err := s.Run(); err != io.EOF {
		t.Fatalf("Run: %v", err)
	}
	m := parse(t, out.Bytes())
	// open, toggle, TUR ok, capacity, format capacities, read 1024+512, mode sense, CD TUR error
	if len(m) != 9 {
		t.Fatalf("got %d messages", len(m))
	}
	if b := m[2][1]; m[2][0][0] != cmdCommandEnd || b[19] != 0x50 {
		t.Errorf("floppy TUR: %x", b)
	}
	if c := m[3][1][26:]; binary.BigEndian.Uint32(c) != 2879 || c[6] != 0x02 {
		t.Errorf("floppy capacity: %x", c)
	}
	if c := m[4][1][26:]; binary.BigEndian.Uint32(c[4:]) != 2880 || c[8] != 0x02 || c[10] != 0x02 {
		t.Errorf("format capacities: %x", c)
	}
	d1, d2 := m[5][1][26:], m[6][1][26:]
	if len(d1) != 1024 || len(d2) != 512 || d1[0] != 2 || d1[512] != 3 || d2[0] != 4 {
		t.Errorf("floppy read: %d %d %d %d %d", len(d1), len(d2), d1[0], d1[512], d2[0])
	}
	if p := m[7][1][26:]; p[8] != 0x05 || p[3]&0x80 == 0 {
		t.Errorf("mode sense page 5 / write protect: %x", p[:12])
	}
	if b := m[8][1]; b[19] != 0x51 || b[21] != 0x3a {
		t.Errorf("CD without medium: %x", b)
	}
}

type memImage struct{ b []byte }

func (m *memImage) ReadAt(p []byte, off int64) (int, error)  { return copy(p, m.b[off:]), nil }
func (m *memImage) WriteAt(p []byte, off int64) (int, error) { return copy(m.b[off:], p), nil }

func TestFloppyWrite(t *testing.T) {
	img := &memImage{b: make([]byte, 2880*512)}
	var amt fakeAMT
	open := make([]byte, 22)
	binary.LittleEndian.PutUint16(open[8:], 1024)
	binary.LittleEndian.PutUint16(open[10:], 512) // write buffer: 2 chunks for 2 sectors
	amt.msg(cmdOpenSessionReply, open)
	amt.msg(cmdFeaturesReply, []byte{featRegsToggle, 1, 0, 0, 0})
	amt.scsiDev(0, []byte{0x2a, 0, 0, 0, 0, 5, 0, 0, 2, 0, 0, 0}) // WRITE(10) lba 5, 2 sectors
	for i := byte(1); i <= 2; i++ {
		amt.msg(cmdDataFromHost, []byte{0, 0x00, 0x02, 0, 0, 0})
		amt.buf.Write(bytes.Repeat([]byte{0xA0 + i}, 512))
	}
	amt.scsiDev(0, []byte{0x5a, 0, 0x05, 0, 0, 0, 0, 0, 0x40, 0}) // MODE SENSE(10): not write protected

	var out bytes.Buffer
	s := New(bufio.NewReader(&amt.buf), &out)
	s.Floppy = &Medium{R: img, W: img, Size: int64(len(img.b))}
	if err := s.Run(); err != io.EOF {
		t.Fatalf("Run: %v", err)
	}
	m := parse(t, out.Bytes())
	// open, toggle, get data, get data, write ok, mode sense
	if len(m) != 6 || m[2][0][0] != cmdGetDataFromHost || m[3][0][0] != cmdGetDataFromHost {
		t.Fatalf("messages: %d", len(m))
	}
	if b := m[4][1]; m[4][0][0] != cmdCommandEnd || b[19] != 0x50 {
		t.Errorf("write end: %x", b)
	}
	if img.b[5*512] != 0xA1 || img.b[6*512] != 0xA2 || img.b[7*512] != 0 || img.b[5*512-1] != 0 {
		t.Errorf("image content wrong")
	}
	if p := m[5][1][26:]; p[3]&0x80 != 0 {
		t.Errorf("write protect bit set on writable floppy")
	}
	if s.Stats.BytesWritten.Load() != 1024 {
		t.Errorf("bytes written %d", s.Stats.BytesWritten.Load())
	}
}
