// Package wsman is a minimal WS-Management client for Intel AMT.
// HTTP runs over an abstract transport (APF via LME, or later TCP).
package wsman

import (
	"bufio"
	"bytes"
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Transport performs one raw HTTP exchange. complete tells it when the
// response bytes form a full HTTP response.
type Transport func(req []byte, complete func([]byte) bool) ([]byte, error)

// Client talks WS-MAN to one AMT.
type Client struct {
	T        Transport
	Host     string // value for the Host header, e.g. 127.0.0.1:16992
	Username string
	Password string
	Debug    func(format string, args ...any)

	msgID  int
	digest *digestState
}

type digestState struct {
	realm, nonce, opaque, qop string
	nc                        int
}

// ---- resource URIs ----

// ResourceURI maps a class name to its WS-MAN resource URI.
func ResourceURI(class string) string {
	if strings.Contains(class, "://") {
		return class
	}
	switch {
	case strings.HasPrefix(class, "AMT_"):
		return "http://intel.com/wbem/wscim/1/amt-schema/1/" + class
	case strings.HasPrefix(class, "IPS_"):
		return "http://intel.com/wbem/wscim/1/ips-schema/1/" + class
	default:
		return "http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/" + class
	}
}

// ---- HTTP ----

// httpComplete reports whether b holds a complete HTTP/1.1 response.
func httpComplete(b []byte) bool {
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(b)), nil)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.ContentLength < 0 && len(resp.TransferEncoding) == 0 {
		return false // body delimited by close
	}
	_, err = io.ReadAll(resp.Body)
	return err == nil
}

// StatusError is a non-2xx HTTP status.
type StatusError struct {
	Code int
	Body string
}

func (e *StatusError) Error() string {
	if f := faultText(e.Body); f != "" {
		return fmt.Sprintf("HTTP %d: %s", e.Code, f)
	}
	return fmt.Sprintf("HTTP %d", e.Code)
}

func md5hex(s string) string { h := md5.Sum([]byte(s)); return hex.EncodeToString(h[:]) }

func parseChallenge(h string) (*digestState, error) {
	if !strings.HasPrefix(strings.ToLower(h), "digest ") {
		return nil, fmt.Errorf("unsupported auth challenge %q", h)
	}
	d := &digestState{}
	for _, part := range splitParams(h[7:]) {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"`)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "realm":
			d.realm = v
		case "nonce":
			d.nonce = v
		case "opaque":
			d.opaque = v
		case "qop":
			for _, q := range strings.Split(v, ",") {
				if strings.TrimSpace(q) == "auth" {
					d.qop = "auth"
				}
			}
		}
	}
	if d.nonce == "" {
		return nil, errors.New("digest challenge without nonce")
	}
	return d, nil
}

// splitParams splits a comma separated list honouring quotes.
func splitParams(s string) []string {
	var out []string
	var cur strings.Builder
	q := false
	for _, r := range s {
		switch {
		case r == '"':
			q = !q
			cur.WriteRune(r)
		case r == ',' && !q:
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	return append(out, cur.String())
}

func (c *Client) authHeader(method, uri string) string {
	d := c.digest
	d.nc++
	ha1 := md5hex(c.Username + ":" + d.realm + ":" + c.Password)
	ha2 := md5hex(method + ":" + uri)
	var b [8]byte
	_, _ = rand.Read(b[:])
	cnonce := hex.EncodeToString(b[:])
	nc := fmt.Sprintf("%08x", d.nc)
	var resp string
	if d.qop == "auth" {
		resp = md5hex(ha1 + ":" + d.nonce + ":" + nc + ":" + cnonce + ":auth:" + ha2)
	} else {
		resp = md5hex(ha1 + ":" + d.nonce + ":" + ha2)
	}
	h := fmt.Sprintf(`Digest username="%s", realm="%s", nonce="%s", uri="%s", response="%s"`,
		c.Username, d.realm, d.nonce, uri, resp)
	if d.qop == "auth" {
		h += fmt.Sprintf(`, qop=auth, nc=%s, cnonce="%s"`, nc, cnonce)
	}
	if d.opaque != "" {
		h += fmt.Sprintf(`, opaque="%s"`, d.opaque)
	}
	return h
}

func (c *Client) post(body []byte) (*http.Response, []byte, error) {
	build := func() []byte {
		var b bytes.Buffer
		fmt.Fprintf(&b, "POST /wsman HTTP/1.1\r\nHost: %s\r\n", c.Host)
		if c.digest != nil {
			fmt.Fprintf(&b, "Authorization: %s\r\n", c.authHeader("POST", "/wsman"))
		}
		fmt.Fprintf(&b, "Content-Type: application/soap+xml; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(body))
		b.Write(body)
		return b.Bytes()
	}
	fresh := false // digest taken from a challenge in this call
	for attempt := 0; attempt < 3; attempt++ {
		raw, err := c.T(build(), httpComplete)
		if err != nil && len(raw) == 0 {
			return nil, nil, err
		}
		resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), nil)
		if err != nil {
			return nil, nil, fmt.Errorf("parse HTTP response: %w", err)
		}
		rb, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusUnauthorized {
			ch := resp.Header.Get("WWW-Authenticate")
			// AMT expires nonces (long idle, host power change) without
			// saying stale=true: retry once with the new challenge; only a
			// failure with a fresh nonce is a real authentication error.
			if c.digest != nil && fresh {
				return resp, rb, errors.New("authentication failed (HTTP 401)")
			}
			if c.Username == "" {
				return resp, rb, errors.New("authentication required (HTTP 401)")
			}
			d, err := parseChallenge(ch)
			if err != nil {
				return resp, rb, err
			}
			c.digest, fresh = d, true
			continue
		}
		return resp, rb, nil
	}
	return nil, nil, errors.New("authentication failed")
}

// ---- SOAP ----

const (
	nsAddressing  = "http://schemas.xmlsoap.org/ws/2004/08/addressing"
	nsWSMan       = "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
	nsEnumeration = "http://schemas.xmlsoap.org/ws/2004/09/enumeration"
	actTransfer   = "http://schemas.xmlsoap.org/ws/2004/09/transfer/"
	actEnum       = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/"
)

// Selectors identify one instance.
type Selectors map[string]string

func esc(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func (c *Client) envelope(action, uri string, sel Selectors, body string) []byte {
	return c.envelopeRaw(action, uri, selectorXML(sel), body)
}

func selectorXML(sel Selectors) string {
	if len(sel) == 0 {
		return ""
	}
	var s strings.Builder
	s.WriteString(`<w:SelectorSet>`)
	for k, v := range sel {
		s.WriteString(`<w:Selector Name="` + esc(k) + `">` + esc(v) + `</w:Selector>`)
	}
	s.WriteString(`</w:SelectorSet>`)
	return s.String()
}

// EPR builds an EndpointReference to class with the given (ordered) selectors.
func EPR(class string, kv ...string) string {
	return "<EndpointReference xmlns=\"" + nsAddressing + "\">" + RefBody(class, "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous", kv...) + "</EndpointReference>"
}

// RefBody is the content of an endpoint reference (Address + ReferenceParameters),
// for method parameters like <h:Source> or <h:ManagedElement>.
func RefBody(class, address string, kv ...string) string {
	var s strings.Builder
	s.WriteString(`<Address xmlns="` + nsAddressing + `">` + esc(address) + `</Address>`)
	s.WriteString(`<ReferenceParameters xmlns="` + nsAddressing + `"><ResourceURI xmlns="` + nsWSMan + `">` + esc(ResourceURI(class)) + `</ResourceURI><SelectorSet xmlns="` + nsWSMan + `">`)
	for i := 0; i+1 < len(kv); i += 2 {
		s.WriteString(`<Selector Name="` + esc(kv[i]) + `">` + esc(kv[i+1]) + `</Selector>`)
	}
	s.WriteString(`</SelectorSet></ReferenceParameters>`)
	return s.String()
}

// PutRaw replaces an instance addressed by raw selector XML (for association
// classes whose selectors are EndpointReferences).
func (c *Client) PutRaw(class, selXML, instance string) ([]byte, error) {
	return c.Call(c.envelopeRaw(actTransfer+"Put", ResourceURI(class), selXML, instance))
}

func (c *Client) envelopeRaw(action, uri, selXML, body string) []byte {
	c.msgID++
	var s strings.Builder
	s.WriteString(`<?xml version="1.0" encoding="utf-8"?>`)
	s.WriteString(`<Envelope xmlns="http://www.w3.org/2003/05/soap-envelope" xmlns:a="` + nsAddressing + `" xmlns:w="` + nsWSMan + `">`)
	s.WriteString(`<Header><a:Action>` + esc(action) + `</a:Action><a:To>/wsman</a:To>`)
	s.WriteString(`<w:ResourceURI>` + esc(uri) + `</w:ResourceURI>`)
	fmt.Fprintf(&s, `<a:MessageID>%d</a:MessageID>`, c.msgID)
	s.WriteString(`<a:ReplyTo><a:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>`)
	s.WriteString(`<w:OperationTimeout>PT60S</w:OperationTimeout>`)
	s.WriteString(selXML)
	s.WriteString(`</Header><Body>` + body + `</Body></Envelope>`)
	return []byte(s.String())
}

// Call sends a raw envelope and returns the response XML (also on SOAP faults
// with HTTP 400/500, which are returned as *StatusError).
func (c *Client) Call(env []byte) ([]byte, error) {
	if c.Debug != nil {
		c.Debug("wsman > %s", env)
	}
	resp, body, err := c.post(env)
	if c.Debug != nil && resp != nil {
		c.Debug("wsman < HTTP %d %s", resp.StatusCode, body)
	}
	if err != nil {
		return body, err
	}
	if resp.StatusCode/100 != 2 {
		return body, &StatusError{Code: resp.StatusCode, Body: string(body)}
	}
	return body, nil
}

// Get fetches one instance.
func (c *Client) Get(class string, sel Selectors) ([]byte, error) {
	return c.Call(c.envelope(actTransfer+"Get", ResourceURI(class), sel, ""))
}

// Enumerate returns the Pull responses (one XML document per Pull).
func (c *Client) Enumerate(class string) ([][]byte, error) {
	uri := ResourceURI(class)
	x, err := c.Call(c.envelope(actEnum+"Enumerate", uri, nil, `<Enumerate xmlns="`+nsEnumeration+`"/>`))
	if err != nil {
		return nil, err
	}
	ctx := findText(x, "EnumerationContext")
	var out [][]byte
	for i := 0; ctx != "" && i < 100; i++ {
		x, err = c.Call(c.envelope(actEnum+"Pull", uri, nil,
			`<Pull xmlns="`+nsEnumeration+`"><EnumerationContext>`+esc(ctx)+`</EnumerationContext><MaxElements>999</MaxElements><MaxCharacters>99999</MaxCharacters></Pull>`))
		if err != nil {
			return out, err
		}
		out = append(out, x)
		if hasElement(x, "EndOfSequence") {
			break
		}
		ctx = findText(x, "EnumerationContext")
	}
	return out, nil
}

// Invoke calls a method; input is the inner XML of <h:METHOD_INPUT>.
func (c *Client) Invoke(class, method string, sel Selectors, input string) ([]byte, error) {
	uri := ResourceURI(class)
	body := `<h:` + method + `_INPUT xmlns:h="` + uri + `">` + input + `</h:` + method + `_INPUT>`
	return c.Call(c.envelope(uri+"/"+method, uri, sel, body))
}

// Put replaces an instance; instance is the complete class element XML.
func (c *Client) Put(class string, sel Selectors, instance string) ([]byte, error) {
	return c.Call(c.envelope(actTransfer+"Put", ResourceURI(class), sel, instance))
}

// Delete removes an instance.
func (c *Client) Delete(class string, sel Selectors) ([]byte, error) {
	return c.Call(c.envelope(actTransfer+"Delete", ResourceURI(class), sel, ""))
}

// ---- XML helpers ----

func findText(x []byte, local string) string {
	d := xml.NewDecoder(bytes.NewReader(x))
	in := false
	var sb strings.Builder
	for {
		t, err := d.Token()
		if err != nil {
			return ""
		}
		switch e := t.(type) {
		case xml.StartElement:
			if e.Name.Local == local {
				in = true
				sb.Reset()
			}
		case xml.CharData:
			if in {
				sb.Write(e)
			}
		case xml.EndElement:
			if in && e.Name.Local == local {
				return strings.TrimSpace(sb.String())
			}
		}
	}
}

func hasElement(x []byte, local string) bool {
	d := xml.NewDecoder(bytes.NewReader(x))
	for {
		t, err := d.Token()
		if err != nil {
			return false
		}
		if e, ok := t.(xml.StartElement); ok && e.Name.Local == local {
			return true
		}
	}
}

func faultText(body string) string {
	b := []byte(body)
	if !hasElement(b, "Fault") {
		return ""
	}
	parts := []string{}
	for _, k := range []string{"Value", "Subcode", "Text", "FaultDetail"} {
		if v := findText(b, k); v != "" {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, " / ")
}

// Field is one flattened leaf of an instance.
type Field struct{ Name, Value string }

// Instances flattens every instance found in the SOAP Body. For Get the
// instance is the Body's child; for Pull the children of <Items>.
func Instances(x []byte) (classes []string, insts [][]Field) {
	d := xml.NewDecoder(bytes.NewReader(x))
	var stack []string
	var cur []Field
	var text strings.Builder
	instDepth := -1
	hasChild := map[int]bool{}
	for {
		t, err := d.Token()
		if err != nil {
			break
		}
		switch e := t.(type) {
		case xml.StartElement:
			depth := len(stack)
			if depth > 0 {
				hasChild[depth-1] = true
			}
			stack = append(stack, e.Name.Local)
			hasChild[depth] = false
			text.Reset()
			parent := ""
			if depth > 0 {
				parent = stack[depth-1]
			}
			if instDepth < 0 && (parent == "Body" && e.Name.Local != "PullResponse" && e.Name.Local != "EnumerateResponse" || parent == "Items") {
				instDepth = depth
				cur = nil
				classes = append(classes, e.Name.Local)
			}
		case xml.CharData:
			text.Write(e)
		case xml.EndElement:
			depth := len(stack) - 1
			if instDepth >= 0 && depth > instDepth && !hasChild[depth] {
				cur = append(cur, Field{strings.Join(stack[instDepth+1:], "."), strings.TrimSpace(text.String())})
			}
			if depth == instDepth {
				insts = append(insts, cur)
				instDepth = -1
			}
			stack = stack[:depth]
			text.Reset()
		}
	}
	return classes, insts
}

// Retry helper for flaky LME sessions.
func Retry(n int, f func() error) error {
	var err error
	for i := 0; i < n; i++ {
		if err = f(); err == nil {
			return nil
		}
		var se *StatusError
		if errors.As(err, &se) {
			return err
		}
		time.Sleep(300 * time.Millisecond)
	}
	return err
}

// FindText returns the text of the first element with the given local name.
func FindText(x []byte, local string) string { return findText(x, local) }

// FieldValue returns the first field with the given name.
func FieldValue(fs []Field, name string) string {
	for _, f := range fs {
		if f.Name == name {
			return f.Value
		}
	}
	return ""
}

// InstanceXML rebuilds a Put body from fields read with Get/Enumerate.
// set overrides values, omit drops fields; nested fields are skipped.
// Repeated fields (arrays) are emitted repeatedly.
func InstanceXML(class string, fields []Field, set map[string]string, omit map[string]bool) string {
	uri := ResourceURI(class)
	var b strings.Builder
	b.WriteString(`<h:` + class + ` xmlns:h="` + uri + `">`)
	done := map[string]bool{}
	for _, f := range fields {
		if strings.Contains(f.Name, ".") || omit[f.Name] {
			continue
		}
		if v, ok := set[f.Name]; ok {
			if done[f.Name] {
				continue
			}
			done[f.Name] = true
			b.WriteString(`<h:` + f.Name + `>` + esc(v) + `</h:` + f.Name + `>`)
			continue
		}
		b.WriteString(`<h:` + f.Name + `>` + esc(f.Value) + `</h:` + f.Name + `>`)
	}
	// Overrides for fields that Get did not return (e.g. write-only).
	for k, v := range set {
		if !done[k] && FieldValue(fields, k) == "" && !hasField(fields, k) {
			b.WriteString(`<h:` + k + `>` + esc(v) + `</h:` + k + `>`)
		}
	}
	b.WriteString(`</h:` + class + `>`)
	return b.String()
}

func hasField(fs []Field, name string) bool {
	for _, f := range fs {
		if f.Name == name {
			return true
		}
	}
	return false
}

// ReturnValue extracts ReturnValue from a method response (-1 if missing).
func ReturnValue(x []byte) int {
	v := findText(x, "ReturnValue")
	n := -1
	fmt.Sscanf(v, "%d", &n)
	return n
}
