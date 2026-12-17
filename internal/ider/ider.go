// Package ider serves images to the host as read-only CD/DVD and floppy
// drives over Intel AMT IDE redirection (IDE-R; on AMT 11+ the host sees
// them as USB drives, "USB-R"). It follows MeshCommander's amt-ider-ws
// implementation: AMT forwards the host's ATAPI commands, we answer them
// from the images. Protocol integers are little endian, SCSI fields big
// endian. CD images use 2048 byte blocks, floppy images 512 byte sectors;
// images of up to 1.44 MB are presented as floppy, larger ones as LS-120.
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
	Commands     atomic.Int64
	BytesRead    atomic.Int64
	BytesWritten atomic.Int64
}

// Medium is an image backing one of the two drives.
type Medium struct {
	R    io.ReaderAt
	W    io.WriterAt // non-nil: writable (floppy only)
	Size int64
}

// Server answers IDE-R requests from a CD and/or a floppy image.
type Server struct {
	r      *bufio.Reader
	w      io.Writer
	CD     *Medium // 2048 byte blocks; nil = no medium
	Floppy *Medium // 512 byte sectors; nil = no medium
	Start  int     // StartOnReboot, StartGraceful or StartNow
	Debug  func(string, ...any)
	Stats  Stats
	// AmtiderCompat builds replies like amtterm's amtider instead of
	// MeshCommander: byte count registers set for DMA (not PIO), no DMA
	// attribute bit, no drive-select mask in the good status (experiment).
	AmtiderCompat bool
	// UnitAttention answers the first TEST UNIT READY of each device with
	// 6/28 "medium may have changed" once per session, like MeshCommander
	// (experiment; default is to report ready at once).
	UnitAttention bool
	uaSent        [2]bool
	// Enabled is called once AMT confirmed the device toggle.
	Enabled func()

	outSeq, inSeq uint32
	readBuf       int
	writeBuf      int
	// Pending rejected write: the host's data must be taken before the
	// error status (on USB-R the transfer otherwise hangs).
	writeDev  byte
	writeLeft int
	writeOff  int64 // file offset for accepted writes
	writeOK   bool  // write accepted (else rejected after taking the data)
	writeErr  error
	lastData  []byte
}

// New prepares a server; set CD and/or Floppy before Run.
func New(r io.Reader, w io.Writer) *Server {
	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReader(r)
	}
	return &Server{r: br, w: w, Start: StartGraceful}
}

// OpenFloppy opens a floppy/disk image (size a multiple of 512 bytes).
// With rw the file is opened for writing.
func OpenFloppy(path string, rw bool) (*os.File, int64, error) {
	flag := os.O_RDONLY
	if rw {
		flag = os.O_RDWR
	}
	f, err := os.OpenFile(path, flag, 0)
	if err != nil {
		return nil, 0, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	if st.Size() == 0 || st.Size()%512 != 0 {
		f.Close()
		return nil, 0, fmt.Errorf("%s: size %d is not a multiple of 512 bytes (not a disk image?)", path, st.Size())
	}
	if st.Size()>>9 > 0xffffffff {
		f.Close()
		return nil, 0, fmt.Errorf("%s: too large for a floppy drive", path)
	}
	return f, st.Size(), nil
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

// medium returns the image of a drive, its block size and block count.
func (s *Server) medium(dev byte) (m *Medium, shift uint, blocks uint32) {
	if dev == devCD {
		m, shift = s.CD, 11
	} else {
		m, shift = s.Floppy, 9
	}
	if m == nil {
		return nil, shift, 0
	}
	return m, shift, uint32(m.Size >> shift)
}

// ls120 reports whether the floppy image is larger than 1.44 MB (2880 sectors).
func (s *Server) ls120() bool { return s.Floppy != nil && s.Floppy.Size>>9 > 0xb40 }

func (s *Server) send(cmd byte, data []byte, completed, dma bool) error {
	attr := byte(0)
	if cmd > 50 && completed {
		attr = 2
	}
	if dma && !s.AmtiderCompat {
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
	mask := byte(0xc5)
	if s.AmtiderCompat {
		mask = 0x85
	}
	return s.send(cmdCommandEnd, []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, mask, 0, 3, 0, 0, 0, dev, 0x50, 0, 0, 0}, true, false)
}

// endError reports CHECK CONDITION with sense key / ASC / ASCQ.
func (s *Server) endError(dev, sense, asc, ascq byte) error {
	return s.send(cmdCommandEnd, []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x87, sense << 4, 3, 0, 0, 0, dev, 0x51, sense, asc, ascq}, true, false)
}

func (s *Server) dataToHost(dev byte, completed bool, data []byte, dma bool) error {
	n := len(data)
	dmalen := n
	if dma != s.AmtiderCompat {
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
		s.writeBuf = int(binary.LittleEndian.Uint16(m[18:]))
		if s.writeBuf <= 0 || s.writeBuf > 8192 {
			s.writeBuf = 512
		}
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
		data, err := s.readN(n)
		if err != nil {
			return err
		}
		s.lastData = data
		s.logf("ider < data from host, %d bytes (%d still announced)", n, s.writeLeft-n)
		if s.writeOK && s.writeErr == nil {
			data := s.lastData
			m, _, _ := s.medium(s.writeDev)
			if _, err := m.W.WriteAt(data, s.writeOff); err != nil {
				s.writeErr = err
			} else {
				s.writeOff += int64(len(data))
				s.Stats.BytesWritten.Add(int64(len(data)))
			}
		}
		if s.writeLeft -= n; s.writeLeft > 0 {
			return s.getDataFromHost()
		}
		s.writeLeft = 0
		switch {
		case s.writeOK && s.writeErr == nil:
			return s.endGood(s.writeDev)
		case s.writeOK:
			s.logf("ider: write to image failed: %v", s.writeErr)
			return s.endError(s.writeDev, 0x03, 0x0c, 0) // medium error: write error
		}
		// All data taken: reject the write (read-only media).
		return s.endError(s.writeDev, 0x07, 0x27, 0)
	}
	return fmt.Errorf("IDE-R: unknown message 0x%02x", h[0])
}

// getDataFromHost asks AMT for the next chunk of the host's write data.
func (s *Server) getDataFromHost() error {
	n := min(s.writeLeft, s.writeBuf)
	return s.send(cmdGetDataFromHost, []byte{0, byte(n), byte(n >> 8), 0, 0xb5, 0, 0, 0, byte(n), byte(n >> 8), s.writeDev, 0x58, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, false, false)
}

// write takes the host's write data (n blocks at lba) in chunks of the
// write buffer. On a writable medium it goes into the image; otherwise it
// is rejected as "write protected" (like MeshCommander) once all data is in.
func (s *Server) write(dev byte, lba, n uint32) error {
	m, shift, blocks := s.medium(dev)
	if m == nil {
		return s.endError(dev, 0x02, 0x3a, 0)
	}
	s.writeOK = m.W != nil && uint64(lba)+uint64(n) <= uint64(blocks)
	s.writeErr = nil
	if n == 0 {
		if m.W != nil {
			return s.endGood(dev)
		}
		return s.endError(dev, 0x07, 0x27, 0)
	}
	s.writeDev, s.writeLeft, s.writeOff = dev, int(n)<<shift, int64(lba)<<shift
	return s.getDataFromHost()
}

// writable reports whether the drive's medium accepts writes.
func (s *Server) writable(dev byte) bool {
	m, _, _ := s.medium(dev)
	return m != nil && m.W != nil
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
	// Floppy (<= 1.44 MB) and LS-120 pages, write protected (byte 3 = 0x80).
	modeSenseFloppyErrorRecovery = []byte{0x00, 0x12, 0x24, 0x80, 0x00, 0x00, 0x00, 0x00, 0x01, 0x0A, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00}
	modeSenseLS120ErrorRecovery  = []byte{0x00, 0x12, 0x31, 0x80, 0x00, 0x00, 0x00, 0x00, 0x01, 0x0A, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00}
	modeSenseFloppyDisk          = []byte{0x00, 0x26, 0x24, 0x80, 0x00, 0x00, 0x00, 0x00, 0x05, 0x1E, 0x04, 0xB0, 0x02, 0x12, 0x02, 0x00, 0x00, 0x50, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xD0, 0x00, 0x00}
	modeSenseLS120Disk           = []byte{0x00, 0x26, 0x31, 0x80, 0x00, 0x00, 0x00, 0x00, 0x05, 0x1E, 0x10, 0xA9, 0x08, 0x20, 0x02, 0x00, 0x03, 0xC3, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xD0, 0x00, 0x00}
	modeSenseFloppy3F            = []byte{0x00, 0x5c, 0x24, 0x80, 0x00, 0x00, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x16, 0x00, 0xa0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x12, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa0, 0x00, 0x00, 0x00, 0x05, 0x1e, 0x04, 0xb0, 0x02, 0x12, 0x02, 0x00, 0x00, 0x50, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xd0, 0x00, 0x00, 0x08, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0b, 0x06, 0x00, 0x00, 0x00, 0x11, 0x24, 0x31}
	modeSenseLS1203F             = []byte{0x00, 0x5c, 0x24, 0x80, 0x00, 0x00, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x16, 0x00, 0xa0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x12, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa0, 0x00, 0x00, 0x00, 0x05, 0x1E, 0x10, 0xA9, 0x08, 0x20, 0x02, 0x00, 0x03, 0xC3, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xD0, 0x00, 0x00, 0x08, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0b, 0x06, 0x00, 0x00, 0x00, 0x11, 0x24, 0x31}
	cdProfileList                = []byte{0x00, 0x00, 0x03, 0x04, 0x00, 0x08, 0x01, 0x00}
	cdCore                       = []byte{0x00, 0x01, 0x03, 0x04, 0x00, 0x00, 0x00, 0x02}
	cdMorphing                   = []byte{0x00, 0x02, 0x03, 0x04, 0x00, 0x00, 0x00, 0x00}
	cdRemovable                  = []byte{0x00, 0x03, 0x03, 0x04, 0x29, 0x00, 0x00, 0x02}
	cdRandom                     = []byte{0x00, 0x10, 0x01, 0x08, 0x00, 0x00, 0x08, 0x00, 0x00, 0x01, 0x00, 0x00}
	cdRead                       = []byte{0x00, 0x1E, 0x03, 0x00}
	cdPowerMgmt                  = []byte{0x01, 0x00, 0x03, 0x00}
	cdTimeout                    = []byte{0x01, 0x05, 0x03, 0x00}
	cdPerformance                = []byte{0x00, 0x00, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00}
)

// scsi answers one ATAPI packet command for dev 0xA0 (floppy) or 0xB0 (CD).
func (s *Server) scsi(dev, devFlags byte, cdb []byte, dma bool) error {
	cd := dev == devCD
	m, _, blocks := s.medium(dev)
	present := m != nil
	switch cdb[0] {
	case 0x00: // TEST UNIT READY
		if !present {
			return s.endError(dev, 0x02, 0x3a, 0) // medium not present
		}
		if i := map[bool]int{false: 0, true: 1}[cd]; s.UnitAttention && !s.uaSent[i] {
			s.uaSent[i] = true
			return s.endError(dev, 0x06, 0x28, 0)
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
	case 0x0a: // WRITE(6)
		n := uint32(cdb[4])
		if n == 0 {
			n = 256
		}
		lba := uint32(cdb[1]&0x1f)<<16 | uint32(cdb[2])<<8 | uint32(cdb[3])
		return s.write(dev, lba, n)
	case 0x2a, 0x2e: // WRITE(10), WRITE AND VERIFY(10)
		return s.write(dev, be32(cdb[2:]), uint32(be16(cdb[7:])))
	case 0x35: // SYNCHRONIZE CACHE: writes go straight to the image
		return s.endGood(dev)
	case 0x1a: // MODE SENSE(6)
		if !present {
			return s.endError(dev, 0x02, 0x3a, 0)
		}
		if cdb[2] == 0x3f && cdb[3] == 0 {
			typ := byte(0x00) // floppy
			if cd {
				typ = 0x05
			}
			wp := byte(0x80) // write protected
			if s.writable(dev) {
				wp = 0
			}
			return s.reply(dev, []byte{0, typ, wp, 0}, int(cdb[4]), dma)
		}
		return s.endError(dev, 0x05, 0x24, 0)
	case 0x1b: // START STOP UNIT (eject)
		return s.endGood(dev)
	case 0x1e: // PREVENT/ALLOW MEDIUM REMOVAL
		if !present {
			return s.endError(dev, 0x02, 0x3a, 0)
		}
		return s.endGood(dev)
	case 0x23: // READ FORMAT CAPACITIES
		if !present {
			return s.endError(dev, 0x05, 0x24, 0)
		}
		if cd { // as MeshCommander
			return s.reply(dev, []byte{0, 0, 0, 8, 0x00, 0x00, 0x0b, 0x40, 0x02, 0x00, 0x02, 0x00}, be16(cdb[7:]), dma)
		}
		// One capacity descriptor: blocks, code 2 (formatted media), 512 byte sectors.
		d := binary.BigEndian.AppendUint32([]byte{0, 0, 0, 8}, blocks)
		return s.reply(dev, append(d, 0x02, 0x00, 0x02, 0x00), be16(cdb[7:]), dma)
	case 0x25: // READ CAPACITY
		if !present {
			return s.endError(dev, 0x02, 0x3a, 0)
		}
		bs := byte(0x02) // 512 byte sectors
		if cd {
			bs = 0x08 // 2048 byte blocks
		}
		d := binary.BigEndian.AppendUint32(nil, blocks-1)
		return s.dataToHost(devFlags, true, append(d, 0, 0, bs, 0), dma)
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
		ev := byte(0)
		if present {
			ev = 0x02
		}
		return s.reply(dev, []byte{0x00, ev, 0x80, 0x00}, be16(cdb[7:]), dma)
	case 0x51: // READ DISC INFORMATION
		return s.endError(dev, 0x05, 0x20, 0)
	case 0x5a: // MODE SENSE(10)
		if !present {
			return s.endError(dev, 0x02, 0x3a, 0)
		}
		var r []byte
		page := cdb[2] & 0x3f
		switch {
		case cd && page == 0x01:
			r = modeSenseCDErrorRecovery
		case cd && page == 0x3f:
			r = modeSenseCD3F
		case cd && page == 0x1a:
			r = modeSenseCD1A
		case cd && page == 0x1d:
			r = modeSenseCD1D
		case cd && page == 0x2a:
			r = modeSenseCD2A
		case page == 0x01:
			r = pick(s.ls120(), modeSenseLS120ErrorRecovery, modeSenseFloppyErrorRecovery)
		case page == 0x05:
			r = pick(s.ls120(), modeSenseLS120Disk, modeSenseFloppyDisk)
		case page == 0x3f:
			r = pick(s.ls120(), modeSenseLS1203F, modeSenseFloppy3F)
		}
		if r == nil {
			return s.endError(dev, 0x05, 0x24, 0)
		}
		if s.writable(dev) { // clear the write protect bit of the header copy
			r = append([]byte(nil), r...)
			r[3] &^= 0x80
		}
		return s.reply(dev, r, be16(cdb[7:]), dma)
	case 0xac: // GET PERFORMANCE
		return s.reply(dev, cdPerformance, -1, dma)
	}
	return s.endError(dev, 0x05, 0x20, 0) // invalid command operation code
}

func pick(c bool, a, b []byte) []byte {
	if c {
		return a
	}
	return b
}

// read sends n blocks (2048 bytes CD, 512 bytes floppy) starting at lba in
// chunks of the AMT read buffer.
func (s *Server) read(dev byte, lba, n uint32, dma bool) error {
	m, shift, blocks := s.medium(dev)
	if m == nil {
		return s.endError(dev, 0x02, 0x3a, 0)
	}
	if uint64(lba)+uint64(n) > uint64(blocks) {
		return s.endError(dev, 0x05, 0x21, 0) // LBA out of range
	}
	if n == 0 {
		return s.endGood(dev)
	}
	off, left := int64(lba)<<shift, int64(n)<<shift
	buf := make([]byte, s.readBuf)
	for left > 0 {
		chunk := min(left, int64(s.readBuf))
		if _, err := m.R.ReadAt(buf[:chunk], off); err != nil {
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
