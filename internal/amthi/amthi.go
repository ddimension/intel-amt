// Package amthi implements the Intel AMT Host Interface (PTHI) protocol
// spoken over MEI. Only read-only queries are implemented so far.
package amthi

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// Request command codes. Response code = request | responseFlag.
const (
	cmdProvisioningState    = 0x04000011
	cmdCodeVersions         = 0x0400001A
	cmdEnumerateHashHandles = 0x0400002C
	cmdGetCertHashEntry     = 0x0400002D
	cmdGetPKIFQDNSuffix     = 0x04000036
	cmdRemoteAccessStatus   = 0x04000046
	cmdLANInterfaceSettings = 0x04000048
	cmdGetUUID              = 0x0400005C
	cmdGetControlMode       = 0x0400006B

	responseFlag = 0x00800000
	headerLen    = 12
)

// Transport is a request/response channel to the AMTHI ME client.
type Transport interface {
	Call(req []byte) ([]byte, error)
}

// Client issues AMTHI commands.
type Client struct{ T Transport }

// StatusError is a non-zero AMT_STATUS in a response.
type StatusError uint32

var statusNames = map[uint32]string{
	1:    "internal error",
	2:    "not ready",
	3:    "invalid AMT mode",
	4:    "invalid message length",
	16:   "not permitted",
	23:   "max limit reached",
	36:   "invalid parameter",
	47:   "RNG generation in progress",
	48:   "RNG not ready",
	49:   "certificate not ready",
	2053: "invalid handle",
	2068: "not found",
}

func (s StatusError) Error() string {
	if n, ok := statusNames[uint32(s)]; ok {
		return fmt.Sprintf("AMT status 0x%x (%s)", uint32(s), n)
	}
	return fmt.Sprintf("AMT status 0x%x", uint32(s))
}

func request(cmd uint32, payload []byte) []byte {
	b := make([]byte, headerLen+len(payload))
	b[0], b[1] = 1, 1 // protocol version 1.1
	binary.LittleEndian.PutUint32(b[4:], cmd)
	binary.LittleEndian.PutUint32(b[8:], uint32(len(payload)))
	copy(b[headerLen:], payload)
	return b
}

// call sends cmd and returns the response body after the status word.
func (c *Client) call(cmd uint32, payload []byte) ([]byte, error) {
	resp, err := c.T.Call(request(cmd, payload))
	if err != nil {
		return nil, err
	}
	if len(resp) < headerLen+4 {
		return nil, fmt.Errorf("short response (%d bytes)", len(resp))
	}
	if got := binary.LittleEndian.Uint32(resp[4:]); got != cmd|responseFlag {
		return nil, fmt.Errorf("unexpected response command 0x%08x for request 0x%08x", got, cmd)
	}
	n := int(binary.LittleEndian.Uint32(resp[8:]))
	if headerLen+n < len(resp) {
		resp = resp[:headerLen+n]
	}
	if st := binary.LittleEndian.Uint32(resp[headerLen:]); st != 0 {
		return nil, StatusError(st)
	}
	return resp[headerLen+4:], nil
}

// reader is a bounds-checked little-endian decoder.
type reader struct {
	b   []byte
	err error
}

var errShort = errors.New("truncated response")

func (r *reader) take(n int) []byte {
	if r.err != nil {
		return make([]byte, n)
	}
	if n > len(r.b) {
		r.err = errShort
		return make([]byte, n)
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}
func (r *reader) u8() uint8   { return r.take(1)[0] }
func (r *reader) u16() uint16 { return binary.LittleEndian.Uint16(r.take(2)) }
func (r *reader) u32() uint32 { return binary.LittleEndian.Uint32(r.take(4)) }

// ansi reads an AMT_ANSI_STRING (u16 length + bytes).
func (r *reader) ansi() string {
	n := int(r.u16())
	if r.err == nil && n > len(r.b) {
		n = len(r.b)
	}
	return cstr(r.take(n))
}

func cstr(b []byte) string {
	if i := strings.IndexByte(string(b), 0); i >= 0 {
		b = b[:i]
	}
	return strings.TrimSpace(string(b))
}

// ---- Code versions ----

// Version is one entry of the firmware code versions table.
type Version struct {
	Description string `json:"description"`
	Version     string `json:"version"`
}

// CodeVersions is the response of GET_CODE_VERSIONS.
type CodeVersions struct {
	BIOS     string    `json:"bios"`
	Versions []Version `json:"versions"`
}

// Get returns the version for description (case-insensitive) or "".
func (cv CodeVersions) Get(desc string) string {
	for _, v := range cv.Versions {
		if strings.EqualFold(v.Description, desc) {
			return v.Version
		}
	}
	return ""
}

func (c *Client) CodeVersions() (CodeVersions, error) {
	b, err := c.call(cmdCodeVersions, nil)
	if err != nil {
		return CodeVersions{}, err
	}
	r := &reader{b: b}
	cv := CodeVersions{BIOS: cstr(r.take(65))}
	count := r.u32()
	unicode := func() string {
		n := int(r.u16())
		s := r.take(20)
		if n > len(s) {
			n = len(s)
		}
		return cstr(s[:n])
	}
	for i := uint32(0); i < count && i < 50 && r.err == nil; i++ {
		d, v := unicode(), unicode()
		if r.err == nil {
			cv.Versions = append(cv.Versions, Version{d, v})
		}
	}
	return cv, r.err
}

// ---- Provisioning / control mode / UUID ----

func (c *Client) u32Query(cmd uint32) (uint32, error) {
	b, err := c.call(cmd, nil)
	if err != nil {
		return 0, err
	}
	r := &reader{b: b}
	v := r.u32()
	return v, r.err
}

// ProvisioningState: 0 pre, 1 in, 2 post.
func (c *Client) ProvisioningState() (uint32, error) { return c.u32Query(cmdProvisioningState) }

// ControlMode: 0 none, 1 CCM, 2 ACM.
func (c *Client) ControlMode() (uint32, error) { return c.u32Query(cmdGetControlMode) }

func ProvisioningStateString(v uint32) string {
	switch v {
	case 0:
		return "pre-provisioning"
	case 1:
		return "in provisioning"
	case 2:
		return "post-provisioning"
	}
	return fmt.Sprintf("unknown (%d)", v)
}

func ControlModeString(v uint32) string {
	switch v {
	case 0:
		return "not activated"
	case 1:
		return "client control mode (CCM)"
	case 2:
		return "admin control mode (ACM)"
	}
	return fmt.Sprintf("unknown (%d)", v)
}

// UUID returns the platform UUID in SMBIOS (mixed-endian) notation.
func (c *Client) UUID() (string, error) {
	b, err := c.call(cmdGetUUID, nil)
	if err != nil {
		return "", err
	}
	r := &reader{b: b}
	u := r.take(16)
	if r.err != nil {
		return "", r.err
	}
	return fmt.Sprintf("%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		u[3], u[2], u[1], u[0], u[5], u[4], u[7], u[6],
		u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]), nil
}

// PKIDNSSuffix returns the DNS suffix used for remote configuration (PKI).
func (c *Client) PKIDNSSuffix() (string, error) {
	b, err := c.call(cmdGetPKIFQDNSuffix, nil)
	if err != nil {
		return "", err
	}
	r := &reader{b: b}
	s := r.ansi()
	return s, r.err
}

// ---- LAN ----

// LANSettings is the response of GET_LAN_INTERFACE_SETTINGS.
type LANSettings struct {
	Interface   string `json:"interface"`
	Enabled     bool   `json:"enabled"`
	IPv4        string `json:"ipv4"`
	DHCPEnabled bool   `json:"dhcp_enabled"`
	DHCPMode    string `json:"dhcp_mode"`
	LinkUp      bool   `json:"link_up"`
	MAC         string `json:"mac"`
}

// LANSettings queries interface 0 (wired) or 1 (wireless).
func (c *Client) LANSettings(wireless bool) (LANSettings, error) {
	idx := uint32(0)
	name := "wired"
	if wireless {
		idx, name = 1, "wireless"
	}
	p := make([]byte, 4)
	binary.LittleEndian.PutUint32(p, idx)
	b, err := c.call(cmdLANInterfaceSettings, p)
	if err != nil {
		return LANSettings{Interface: name}, err
	}
	r := &reader{b: b}
	s := LANSettings{Interface: name}
	s.Enabled = r.u32() == 1
	ip := r.u32()
	s.IPv4 = fmt.Sprintf("%d.%d.%d.%d", byte(ip>>24), byte(ip>>16), byte(ip>>8), byte(ip))
	s.DHCPEnabled = r.u32() == 1
	s.DHCPMode = "passive"
	if r.u8() == 1 {
		s.DHCPMode = "active"
	}
	s.LinkUp = r.u8() == 1
	m := r.take(6)
	s.MAC = fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5])
	return s, r.err
}

// ---- Remote access (CIRA) ----

type RemoteAccessStatus struct {
	Network     string `json:"network"`
	Status      string `json:"status"`
	Trigger     string `json:"trigger"`
	MPSHostname string `json:"mps_hostname"`
}

func pick(v uint32, names ...string) string {
	if int(v) < len(names) {
		return names[v]
	}
	return fmt.Sprintf("unknown (%d)", v)
}

func (c *Client) RemoteAccessStatus() (RemoteAccessStatus, error) {
	b, err := c.call(cmdRemoteAccessStatus, nil)
	if err != nil {
		return RemoteAccessStatus{}, err
	}
	r := &reader{b: b}
	s := RemoteAccessStatus{
		Network: pick(r.u32(), "direct (LAN)", "vpn", "outside enterprise (CIRA)", "unknown"),
		Status:  pick(r.u32(), "not connected", "connecting", "connected"),
		Trigger: pick(r.u32(), "user initiated", "alert", "periodic", "provisioning"),
	}
	s.MPSHostname = r.ansi()
	return s, r.err
}

// ---- Trusted root certificate hashes ----

type CertHash struct {
	Name      string `json:"name"`
	Algorithm string `json:"algorithm"`
	Hash      string `json:"hash"`
	Default   bool   `json:"default"`
	Active    bool   `json:"active"`
}

func hashAlg(a uint8) (string, int) {
	switch a {
	case 0:
		return "MD5", 16
	case 1:
		return "SHA1", 20
	case 2:
		return "SHA256", 32
	case 3:
		return "SHA384", 48
	case 4:
		return "SHA512", 64
	}
	return fmt.Sprintf("alg%d", a), 64
}

func (c *Client) CertHashes() ([]CertHash, error) {
	b, err := c.call(cmdEnumerateHashHandles, nil)
	if err != nil {
		return nil, err
	}
	r := &reader{b: b}
	n := r.u32()
	var handles []uint32
	for i := uint32(0); i < n && i < 64 && r.err == nil; i++ {
		handles = append(handles, r.u32())
	}
	if r.err != nil {
		return nil, r.err
	}
	var out []CertHash
	for _, h := range handles {
		p := make([]byte, 4)
		binary.LittleEndian.PutUint32(p, h)
		eb, err := c.call(cmdGetCertHashEntry, p)
		if err != nil {
			return out, fmt.Errorf("hash handle %d: %w", h, err)
		}
		er := &reader{b: eb}
		e := CertHash{Default: er.u32() == 1, Active: er.u32() == 1}
		hash := er.take(64)
		alg, l := hashAlg(er.u8())
		e.Algorithm = alg
		e.Hash = fmt.Sprintf("%x", hash[:l])
		e.Name = er.ansi()
		if er.err != nil {
			return out, fmt.Errorf("hash handle %d: %w", h, er.err)
		}
		out = append(out, e)
	}
	return out, nil
}

// ---- Local system account ----

const cmdGetLocalSystemAccount = 0x04000067

// LocalSystemAccount returns the ME-generated OS admin account ($$OsAdmin)
// that may authenticate to WS-MAN over LME only.
func (c *Client) LocalSystemAccount() (user, pass string, err error) {
	b, err := c.call(cmdGetLocalSystemAccount, make([]byte, 40))
	if err != nil {
		return "", "", err
	}
	r := &reader{b: b}
	user = cstr(r.take(33))
	pass = cstr(r.take(33))
	return user, pass, r.err
}

const cmdSetHostFQDN = 0x0400005B

// SetHostFQDN reports the host OS FQDN to AMT (AMT_GeneralSettings.HostOSFQDN),
// as Intel's LMS does periodically. The string is an AMT_ANSI_STRING with a
// terminating NUL counted in the length (as LMS serialises it).
func (c *Client) SetHostFQDN(fqdn string) error {
	if len(fqdn) == 0 || len(fqdn) > 255 {
		return fmt.Errorf("host FQDN must be 1..255 characters")
	}
	p := binary.LittleEndian.AppendUint16(nil, uint16(len(fqdn)+1))
	p = append(append(p, fqdn...), 0)
	_, err := c.call(cmdSetHostFQDN, p)
	return err
}
