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

func (f *fakeAMT) scsi(cdb []byte) {
	b := make([]byte, 20)
	b[6] = 0x10 // CD device (byte 14 of the message)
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
		case cmdCommandEnd:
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
	binary.LittleEndian.PutUint16(open[8:], 4096) // read buffer (offset 16 of message)
	amt.msg(cmdOpenSessionReply, open)
	amt.msg(cmdFeaturesReply, []byte{featRegsToggle, 1, 0, 0, 0})
	amt.scsi([]byte{0x25})                                  // READ CAPACITY
	amt.scsi([]byte{0x28, 0, 0, 0, 0, 1, 0, 0, 3, 0, 0, 0}) // READ(10) lba 1, 3 blocks
	amt.scsi([]byte{0x28, 0, 0, 0, 0, 3, 0, 0, 2, 0, 0, 0}) // out of range
	amt.scsi([]byte{0x2a})                                  // WRITE(10)

	var out bytes.Buffer
	s := New(bufio.NewReader(&amt.buf), &out, bytes.NewReader(iso), int64(len(iso)))
	enabled := false
	s.Enabled = func() { enabled = true }
	if err := s.Run(); err != io.EOF {
		t.Fatalf("Run: %v", err)
	}
	if !enabled {
		t.Error("Enabled callback not called")
	}
	m := parse(t, out.Bytes())
	// open, toggle, capacity, read chunk1, read chunk2, out-of-range error, write error
	if len(m) != 7 {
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
	if b := m[6][1]; b[20] != 0x07 {
		t.Errorf("write: %x", b)
	}
	if s.Stats.BytesRead.Load() != 6144 || s.Stats.Commands.Load() != 4 {
		t.Errorf("stats %d %d", s.Stats.BytesRead.Load(), s.Stats.Commands.Load())
	}
}
