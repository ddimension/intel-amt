// Package ider serves an ISO image to the host as a read-only CD/DVD drive
// over Intel AMT IDE redirection (IDE-R). It follows MeshCommander's
// amt-ider-ws implementation: AMT forwards the host's ATAPI commands, we
// answer them from the image. Protocol integers are little endian, SCSI
// fields big endian. Only the CD device is backed; the floppy has no medium.
package ider

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync/atomic"
)

// When AMT attaches the IDE-R device to the host.
const (
	StartOnReboot = 0x08
	StartGraceful = 0x10
	StartNow      = 0x18
)

const (
	devFloppy = 0xA0
	devCD     = 0xB0

	cmdOpenSession       = 0x40
	cmdOpenSessionReply  = 0x41
	cmdClose             = 0x43
	cmdKeepalivePing     = 0x44
	cmdKeepalivePong     = 0x45
	cmdResetOccurred     = 0x46
	cmdResetOccurredResp = 0x47
	cmdFeatures          = 0x48
	cmdFeaturesReply     = 0x49
	cmdErrorOccurred     = 0x4A
	cmdHeartbeat         = 0x4B
	cmdCommandWritten    = 0x50
	cmdCommandEnd        = 0x51
	cmdGetDataFromHost   = 0x52
	cmdDataFromHost      = 0x53
	cmdDataToHost        = 0x54

	featRegsStatus = 2
	featRegsToggle = 3
)

// Stats are updated atomically while serving.
type Stats struct {
	Commands  atomic.Int64
	BytesRead atomic.Int64
}

// Server answers IDE-R requests from one ISO image.
type Server struct {
	r     *bufio.Reader
	w     io.Writer
	iso   io.ReaderAt
	size  int64
	Start int // StartOnReboot, StartGraceful or StartNow
	Debug func(string, ...any)
	Stats Stats
	// Enabled is called once AMT confirmed the device toggle.
	Enabled func()

	outSeq, inSeq uint32
	readBuf       int
}

// New prepares a server for an image of the given size.
func New(r io.Reader, w io.Writer, iso io.ReaderAt, size int64) *Server {
	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReader(r)
	}
	return &Server{r: br, w: w, iso: iso, size: size, Start: StartGraceful}
}

// Open opens an ISO file and checks that it is usable as a CD image.
func Open(path string) (*os.File, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	if st.Size() == 0 || st.Size()%2048 != 0 {
		f.Close()
		return nil, 0, fmt.Errorf("%s: size %d is not a multiple of 2048 bytes (not a CD image?)", path, st.Size())
	}
	return f, st.Size(), nil
}

func (s *Server) logf(f string, a ...any) {
	if s.Debug != nil {
		s.Debug(f, a...)
	}
}

func (s *Server) blocks() uint32 { return uint32(s.size >> 11) }

func (s *Server) send(cmd byte, data []byte, completed, dma bool) error {
	attr := byte(0)
	if cmd > 50 && completed {
		attr = 2
	}
	if dma {
		attr++
	}
	b := []byte{cmd, 0, 0, attr, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(b[4:], s.outSeq)
	s.outSeq++
	b = append(b, data...)
	if cmd != cmdDataToHost {
		s.logf("ider > %x", b)
	} else {
		s.logf("ider > data %d bytes (completed=%v)", len(data)-26, completed)
	}
	_, err := s.w.Write(b)
	return err
}

// endGood reports successful completion of an ATAPI command.
func (s *Server) endGood(dev byte) error {
	return s.send(cmdCommandEnd, []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc5, 0, 3, 0, 0, 0, dev, 0x50, 0, 0, 0}, true, false)
}

// endError reports CHECK CONDITION with sense key / ASC / ASCQ.
func (s *Server) endError(dev, sense, asc, ascq byte) error {
	return s.send(cmdCommandEnd, []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x87, sense << 4, 3, 0, 0, 0, dev, 0x51, sense, asc, ascq}, true, false)
}

func (s *Server) dataToHost(dev byte, completed bool, data []byte, dma bool) error {
	n := len(data)
	dmalen := n
	if dma {
		dmalen = 0
	}
	mode := byte(0xb5)
	if dma {
		mode = 0xb4
	}
	h := []byte{0, byte(n), byte(n >> 8), 0, mode, 0, 2, 0, byte(dmalen), byte(dmalen >> 8), dev, 0x58}
	if completed {
		h = append(h, 0x85, 0, 3, 0, 0, 0, dev, 0x50, 0, 0, 0, 0, 0, 0)
	} else {
		h = append(h, make([]byte, 14)...)
	}
	return s.send(cmdDataToHost, append(h, data...), completed, dma)
}

// reply sends data truncated to the CDB allocation length; alloc 0 means
// no data is wanted, a negative alloc means no limit.
func (s *Server) reply(dev byte, data []byte, alloc int, dma bool) error {
	if alloc == 0 {
		return s.endGood(dev)
	}
	if alloc > 0 && len(data) > alloc {
		data = data[:alloc]
	}
	return s.dataToHost(dev, true, data, dma)
}

func (s *Server) readN(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := io.ReadFull(s.r, b)
	return b, err
}

// Run opens the IDE-R session and serves requests until the connection
// closes or AMT ends the session.
func (s *Server) Run() error {
	var open []byte
	open = binary.LittleEndian.AppendUint16(open, 30000) // rx timeout ms
	open = binary.LittleEndian.AppendUint16(open, 0)     // tx timeout
	open = binary.LittleEndian.AppendUint16(open, 20000) // heartbeat ms
	open = binary.LittleEndian.AppendUint32(open, 1)     // version
	if err := s.send(cmdOpenSession, open, false, false); err != nil {
		return err
	}
	for {
		h, err := s.readN(8)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return io.EOF
			}
			return err
		}
		if seq := binary.LittleEndian.Uint32(h[4:]); seq != s.inSeq {
			return fmt.Errorf("IDE-R message out of sequence (got %d, want %d)", seq, s.inSeq)
		}
		s.inSeq++
		if err := s.handle(h); err != nil {
			return err
		}
	}
}

func (s *Server) handle(h []byte) error {
	switch h[0] {
	case cmdOpenSessionReply:
		b, err := s.readN(22)
		if err != nil {
			return err
		}
		extra, err := s.readN(int(b[21]))
		if err != nil {
			return err
		}
		m := append(append(h, b...), extra...)
		s.logf("ider < %x", m)
		s.readBuf = int(binary.LittleEndian.Uint16(m[16:]))
		if proto := m[21]; proto != 0 {
			return fmt.Errorf("IDE-R: unknown protocol %d", proto)
		}
		if s.readBuf <= 0 || s.readBuf > 8192 {
			return fmt.Errorf("IDE-R: illegal read buffer size %d", s.readBuf)
		}
		return s.toggle()
	case cmdClose:
		s.logf("ider < close")
		return io.EOF
	case cmdKeepalivePing:
		return s.send(cmdKeepalivePong, nil, false, false)
	case cmdKeepalivePong, cmdHeartbeat:
		return nil
	case cmdResetOccurred:
		b, err := s.readN(1)
		if err != nil {
			return err
		}
		s.logf("ider < reset occurred (mask %x)", b[0])
		return s.send(cmdResetOccurredResp, nil, false, false)
	case cmdFeaturesReply:
		b, err := s.readN(5)
		if err != nil {
			return err
		}
		typ, val := b[0], binary.LittleEndian.Uint32(b[1:])
		s.logf("ider < features type %d value %#x", typ, val)
		switch typ {
		case 1: // REGS_AVAIL
			if val&1 != 0 {
				return s.toggle()
			}
		case featRegsToggle:
			if val != 1 {
				return fmt.Errorf("IDE-R: AMT refused to attach the device (toggle result %d)", val)
			}
			if s.Enabled != nil {
				s.Enabled()
			}
		}
		return nil
	case cmdErrorOccurred:
		b, err := s.readN(3)
		if err != nil {
			return err
		}
		s.logf("ider < error occurred %x", b)
		return nil
	case cmdCommandWritten:
		b, err := s.readN(20)
		if err != nil {
			return err
		}
		m := append(h, b...)
		dev := byte(devFloppy)
		if m[14]&0x10 != 0 {
			dev = devCD
		}
		s.Stats.Commands.Add(1)
		s.logf("ider < scsi dev=%#x cdb=%x feat=%#x", dev, m[16:28], m[9])
		return s.scsi(dev, m[14], m[16:28], m[9]&1 != 0)
	case cmdDataFromHost:
		b, err := s.readN(6)
		if err != nil {
			return err
		}
		n := int(binary.LittleEndian.Uint16(b[1:]))
		if _, err := s.readN(n); err != nil {
			return err
		}
		// Writes are not supported (read-only medium).
		return s.send(cmdCommandEnd, []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x87, 0x70, 3, 0, 0, 0, 0xa0, 0x51, 0x07, 0x27, 0}, true, false)
	}
	return fmt.Errorf("IDE-R: unknown message 0x%02x", h[0])
}

// toggle asks AMT to attach the IDE-R device to the host.
func (s *Server) toggle() error {
	return s.send(cmdFeatures, binary.LittleEndian.AppendUint32([]byte{featRegsToggle}, uint32(0x01+s.Start)), false, false)
}

func be16(b []byte) int    { return int(binary.BigEndian.Uint16(b)) }
func be32(b []byte) uint32 { return binary.BigEndian.Uint32(b) }

// Constant ATAPI answers (from MeshCommander).
var (
	modeSenseCDErrorRecovery = []byte{0x00, 0x0E, 0x01, 0x80, 0x00, 0x00, 0x00, 0x00, 0x01, 0x06, 0x00, 0xFF, 0x00, 0x00, 0x00, 0x00}
	modeSenseCD1A            = []byte{0x00, 0x12, 0x01, 0x80, 0x00, 0x00, 0x00, 0x00, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	modeSenseCD1D            = []byte{0x00, 0x12, 0x01, 0x80, 0x00, 0x00, 0x00, 0x00, 0x1D, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	modeSenseCD2A            = []byte{0x00, 0x20, 0x01, 0x80, 0x00, 0x00, 0x00, 0x00, 0x2a, 0x18, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	modeSenseCD3F            = []byte{0x00, 0x28, 0x01, 0x80, 0x00, 0x00, 0x00, 0x00, 0x01, 0x06, 0x00, 0xff, 0x00, 0x00, 0x00, 0x00, 0x2a, 0x18, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	cdProfileList            = []byte{0x00, 0x00, 0x03, 0x04, 0x00, 0x08, 0x01, 0x00}
	cdCore                   = []byte{0x00, 0x01, 0x03, 0x04, 0x00, 0x00, 0x00, 0x02}
	cdMorphing               = []byte{0x00, 0x02, 0x03, 0x04, 0x00, 0x00, 0x00, 0x00}
	cdRemovable              = []byte{0x00, 0x03, 0x03, 0x04, 0x29, 0x00, 0x00, 0x02}
	cdRandom                 = []byte{0x00, 0x10, 0x01, 0x08, 0x00, 0x00, 0x08, 0x00, 0x00, 0x01, 0x00, 0x00}
	cdRead                   = []byte{0x00, 0x1E, 0x03, 0x00}
	cdPowerMgmt              = []byte{0x01, 0x00, 0x03, 0x00}
	cdTimeout                = []byte{0x01, 0x05, 0x03, 0x00}
	cdPerformance            = []byte{0x00, 0x00, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00}
)

// scsi answers one ATAPI packet command. dev is 0xA0 (floppy, no medium)
// or 0xB0 (CD backed by the image).
func (s *Server) scsi(dev, devFlags byte, cdb []byte, dma bool) error {
	cd := dev == devCD
	switch cdb[0] {
	case 0x00: // TEST UNIT READY
		if !cd {
			return s.endError(dev, 0x02, 0x3a, 0) // medium not present
		}
		return s.endGood(dev)
	case 0x08: // READ(6)
		lba := uint32(cdb[1]&0x1f)<<16 | uint32(cdb[2])<<8 | uint32(cdb[3])
		n := uint32(cdb[4])
		if n == 0 {
			n = 256
		}
		return s.read(dev, lba, n, dma)
	case 0x28: // READ(10)
		return s.read(dev, be32(cdb[2:]), uint32(be16(cdb[7:])), dma)
	case 0x0a, 0x2a, 0x2e: // WRITE(6), WRITE(10), WRITE AND VERIFY
		return s.endError(dev, 0x07, 0x27, 0) // write protected
	case 0x1a: // MODE SENSE(6)
		if !cd {
			return s.endError(dev, 0x02, 0x3a, 0)
		}
		if cdb[2] == 0x3f && cdb[3] == 0 {
			return s.reply(dev, []byte{0, 0x05, 0x80, 0}, int(cdb[4]), dma)
		}
		return s.endError(dev, 0x05, 0x24, 0)
	case 0x1b: // START STOP UNIT (eject)
		return s.endGood(dev)
	case 0x1e: // PREVENT/ALLOW MEDIUM REMOVAL
		if !cd {
			return s.endError(dev, 0x02, 0x3a, 0)
		}
		return s.endGood(dev)
	case 0x23: // READ FORMAT CAPACITIES
		if !cd {
			return s.endError(dev, 0x05, 0x24, 0)
		}
		return s.reply(dev, []byte{0, 0, 0, 8, 0x00, 0x00, 0x0b, 0x40, 0x02, 0x00, 0x02, 0x00}, be16(cdb[7:]), dma)
	case 0x25: // READ CAPACITY
		if !cd {
			return s.endError(dev, 0x02, 0x3a, 0)
		}
		d := binary.BigEndian.AppendUint32(nil, s.blocks()-1)
		return s.dataToHost(devFlags, true, append(d, 0, 0, 0x08, 0), dma) // 2048 byte blocks
	case 0x43: // READ TOC
		if !cd {
			return s.endError(dev, 0x05, 0x20, 0)
		}
		alloc, msf, format := be16(cdb[7:]), cdb[1]&0x02 != 0, cdb[2]&0x07
		if format == 0 {
			format = cdb[9] >> 6
		}
		switch {
		case format == 1:
			return s.reply(dev, []byte{0x00, 0x0a, 0x01, 0x01, 0x00, 0x14, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00}, alloc, dma)
		case format == 0 && msf:
			return s.reply(dev, []byte{0x00, 0x12, 0x01, 0x01, 0x00, 0x14, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x14, 0xaa, 0x00, 0x00, 0x00, 0x34, 0x13}, alloc, dma)
		case format == 0:
			return s.reply(dev, []byte{0x00, 0x12, 0x01, 0x01, 0x00, 0x14, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14, 0xaa, 0x00, 0x00, 0x00, 0x00, 0x00}, alloc, dma)
		}
		return s.endError(dev, 0x05, 0x24, 0)
	case 0x46: // GET CONFIGURATION
		if !cd {
			return s.endError(dev, 0x05, 0x20, 0)
		}
		sendAll, first, alloc := cdb[1] != 2, be16(cdb[2:]), be16(cdb[7:])
		r := []byte{0, 0, 0, 0x08} // current profile: CD-ROM
		for _, f := range []struct {
			code int
			data []byte
		}{{0, cdProfileList}, {1, cdCore}, {2, cdMorphing}, {3, cdRemovable}, {0x10, cdRandom},
			{0x1e, cdRead}, {0x100, cdPowerMgmt}, {0x105, cdTimeout}} {
			if first == f.code || (sendAll && first < f.code) || (f.code == 0 && first == 0) {
				r = append(r, f.data...)
			}
		}
		r = append(binary.BigEndian.AppendUint32(nil, uint32(len(r))), r...)
		return s.reply(dev, r, alloc, dma)
	case 0x4a: // GET EVENT STATUS NOTIFICATION
		if cdb[1]&0x01 == 0 { // only polled mode is supported
			return s.endError(dev, 0x05, 0x24, 0)
		}
		present := byte(0)
		if cd {
			present = 0x02
		}
		return s.reply(dev, []byte{0x00, present, 0x80, 0x00}, be16(cdb[7:]), dma)
	case 0x51: // READ DISC INFORMATION
		return s.endError(dev, 0x05, 0x20, 0)
	case 0x5a: // MODE SENSE(10)
		if !cd {
			return s.endError(dev, 0x02, 0x3a, 0)
		}
		var r []byte
		switch cdb[2] & 0x3f {
		case 0x01:
			r = modeSenseCDErrorRecovery
		case 0x3f:
			r = modeSenseCD3F
		case 0x1a:
			r = modeSenseCD1A
		case 0x1d:
			r = modeSenseCD1D
		case 0x2a:
			r = modeSenseCD2A
		}
		if r == nil {
			return s.endError(dev, 0x05, 0x24, 0)
		}
		return s.reply(dev, r, be16(cdb[7:]), dma)
	case 0xac: // GET PERFORMANCE
		return s.reply(dev, cdPerformance, -1, dma)
	}
	return s.endError(dev, 0x05, 0x20, 0) // invalid command operation code
}

// read sends n 2048-byte blocks starting at lba in chunks of the AMT read buffer.
func (s *Server) read(dev byte, lba, n uint32, dma bool) error {
	if dev != devCD {
		return s.endError(dev, 0x02, 0x3a, 0)
	}
	if uint64(lba)+uint64(n) > uint64(s.blocks()) {
		return s.endError(dev, 0x05, 0x21, 0) // LBA out of range
	}
	if n == 0 {
		return s.endGood(dev)
	}
	off, left := int64(lba)<<11, int64(n)<<11
	buf := make([]byte, s.readBuf)
	for left > 0 {
		chunk := min(left, int64(s.readBuf))
		if _, err := s.iso.ReadAt(buf[:chunk], off); err != nil {
			return fmt.Errorf("read image at %d: %w", off, err)
		}
		off, left = off+chunk, left-chunk
		s.Stats.BytesRead.Add(chunk)
		if err := s.dataToHost(dev, left == 0, buf[:chunk], dma); err != nil {
			return err
		}
	}
	return nil
}
