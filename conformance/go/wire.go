package ddpconformance

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// Normative bounds and timeouts from RFC-DRAFT §8.3.
const (
	MaxFrameBytes         = 1048576 // 1 MiB including trailing LF (%x0A)
	MaxJSONDepth          = 32      // Nested JSON containers
	MaxIconBytes          = 65536   // 64 KiB decoded PNG
	MaxIconBase64Chars    = 87384   // Standard Base64 max chars for 65536 bytes
	MaxIconDimension      = 256     // 1..=256 pixels
	MaxVisualizationBands = 16      // 1..=16 bands
	MaxVisualizationHz    = 30      // <= 30 Hz outbound per session
	MaxContextTextBytes   = 4096    // UTF-8 octets per ContextText field
	MaxContextItems       = 32      // ContextItem entries per DictationContext
	MaxContextTotalBytes  = 65536   // Combined UTF-8 octets across context text fields
	MaxContextVocabulary  = 128     // Unique NonEmptyIdentifier entries
	MaxFeatureListItems   = 64      // Unique FeatureId entries
	MaxSecurityLevels     = 64      // Unique OpenCode entries in SecurityLevelList
	MaxIdentifierBytes    = 256     // NonEmptyIdentifier / DiagnosticMessage UTF-8 octets
	MaxSessionIDBytes     = 128     // SessionId UTF-8 octets
	MaxOpenCodeBytes      = 64      // OpenCode ASCII octets
	MaxExtensionIDBytes   = 128     // ExtensionId ASCII octets
	MaxEndpointPathBytes  = 4096    // Endpoint path UTF-8 octets
	MaxPositiveSafeInt    = 9007199254740991
	MaxUInt32             = 4294967295
	MinConcurrentSessions = 8

	HelloTimeout     = 5 * time.Second
	StartTimeout     = 5 * time.Second
	OfferTimeout     = 5 * time.Second
	StallTimeout     = 1 * time.Second
	ProviderTimeout  = 30 * time.Second
	DeliveryTimeout  = 10 * time.Second
	EndIntentTimeout = 5 * time.Second
	FocusQueryWindow = 2 * time.Second
)

// EnvelopeKind classifies the four mutually exclusive wire shapes in RFC-DRAFT §3.5.
type EnvelopeKind int

const (
	EnvelopeInvalid EnvelopeKind = iota
	EnvelopeCommand
	EnvelopeOK
	EnvelopeError
	EnvelopeEvent
)

// WireError represents an ApiError object from RFC-DRAFT §8.1.
type WireError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *WireError) Error() string {
	return fmt.Sprintf("ddp api error %q: %s", e.Code, e.Message)
}

// Frame holds one decoded NDJSON wire frame alongside its exact raw bytes (without LF).
type Frame struct {
	Raw  []byte
	Obj  map[string]any
	Kind EnvelopeKind

	// Populated according to Kind.
	ID    uint32
	HasID bool
	Op    string
	OK    map[string]any
	Err   *WireError
	Event string
}

// Conn is a transparent, raw byte-level NDJSON connection over a stream socket.
// It deliberately implements zero protocol state machine logic so every test
// explicitly sends and inspects exact wire frames.
type Conn struct {
	raw     net.Conn
	r       *bufio.Reader
	mu      sync.Mutex
	nextID  uint32
	closed  bool
	closeMu sync.Mutex
}

// NewConn wraps an existing stream connection for raw DDP wire I/O.
func NewConn(c net.Conn) *Conn {
	return &Conn{
		raw: c,
		r:   bufio.NewReaderSize(c, 64*1024),
	}
}

// Close closes the underlying stream connection.
func (c *Conn) Close() error {
	c.closeMu.Lock()
	if c.closed {
		c.closeMu.Unlock()
		return nil
	}
	c.closed = true
	c.closeMu.Unlock()
	return c.raw.Close()
}

// NextID allocates a monotonically increasing UInt32 command id starting at 1.
func (c *Conn) NextID() uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.nextID++
	return c.nextID
}

// WriteRaw writes arbitrary raw bytes directly to the socket without framing or validation.
func (c *Conn) WriteRaw(data []byte, timeout time.Duration) error {
	if timeout > 0 {
		_ = c.raw.SetWriteDeadline(time.Now().Add(timeout))
		defer func() { _ = c.raw.SetWriteDeadline(time.Time{}) }()
	}
	_, err := c.raw.Write(data)
	return err
}

// WriteLine appends a single LF (%x0A) to payload and writes it to the socket.
func (c *Conn) WriteLine(payload []byte, timeout time.Duration) error {
	buf := make([]byte, len(payload)+1)
	copy(buf, payload)
	buf[len(payload)] = '\n'
	return c.WriteRaw(buf, timeout)
}

// WriteJSON marshals obj as compact single-line JSON (without HTML escaping) and sends it with LF.
func (c *Conn) WriteJSON(obj any, timeout time.Duration) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(obj); err != nil {
		return fmt.Errorf("encode json: %w", err)
	}
	// json.Encoder.Encode appends a single trailing '\n'.
	return c.WriteRaw(buf.Bytes(), timeout)
}

// SendCmd sends a command object with an auto-allocated id and returns that id.
func (c *Conn) SendCmd(op string, fields map[string]any) (uint32, error) {
	id := c.NextID()
	return id, c.SendCmdWithID(id, op, fields)
}

// SendCmdWithID sends a command object with an explicit id.
func (c *Conn) SendCmdWithID(id uint32, op string, fields map[string]any) error {
	msg := make(map[string]any, len(fields)+2)
	for k, v := range fields {
		msg[k] = v
	}
	msg["id"] = id
	msg["op"] = op
	return c.WriteJSON(msg, 3*time.Second)
}

// ReadRawFrame reads one raw line delimited by %x0A (LF), enforcing MaxFrameBytes
// BEFORE UTF-8 decoding or JSON parsing per RFC-DRAFT §3.5.
// The returned slice excludes the trailing %x0A.
func (c *Conn) ReadRawFrame(timeout time.Duration) ([]byte, error) {
	if timeout > 0 {
		_ = c.raw.SetReadDeadline(time.Now().Add(timeout))
		defer func() { _ = c.raw.SetReadDeadline(time.Time{}) }()
	}

	var line []byte
	for {
		frag, err := c.r.ReadSlice('\n')
		if len(frag) > 0 {
			if len(line)+len(frag) > MaxFrameBytes {
				return nil, fmt.Errorf("frame exceeds MAX_FRAME_BYTES (%d)", MaxFrameBytes)
			}
			line = append(line, frag...)
		}
		if err == nil {
			// Found '\n' at end of line.
			return line[:len(line)-1], nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) && len(line) > 0 {
			return nil, fmt.Errorf("unterminated trailing frame before EOF (%d bytes)", len(line))
		}
		return nil, err
	}
}

// ReadFrame reads one raw frame, strictly validates RFC-DRAFT §3.5 framing and
// RFC 7493 I-JSON compliance, and classifies the flat mutually exclusive envelope.
func (c *Conn) ReadFrame(timeout time.Duration) (*Frame, error) {
	raw, err := c.ReadRawFrame(timeout)
	if err != nil {
		return nil, err
	}
	return ParseFrame(raw)
}

// ParseFrame validates raw frame octets (excluding LF) per §3.5 and RFC 7493 I-JSON
// and classifies the envelope shape.
func ParseFrame(raw []byte) (*Frame, error) {
	if len(raw) == 0 {
		return nil, errors.New("empty frame (0 octets before LF)")
	}
	if len(raw)+1 > MaxFrameBytes {
		return nil, fmt.Errorf("frame length %d exceeds MAX_FRAME_BYTES %d", len(raw)+1, MaxFrameBytes)
	}
	if err := ValidateWireFrameBytes(raw); err != nil {
		return nil, err
	}
	if err := ValidateIJSONObject(raw); err != nil {
		return nil, err
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, fmt.Errorf("decode json object: %w", err)
	}
	if obj == nil {
		return nil, errors.New("top-level JSON value is not an object")
	}

	f := &Frame{Raw: raw, Obj: obj}
	_, hasID := obj["id"]
	_, hasOp := obj["op"]
	_, hasOK := obj["ok"]
	_, hasErr := obj["error"]
	_, hasEvent := obj["event"]

	switch {
	case hasID && hasOp && !hasOK && !hasErr && !hasEvent:
		id, err := parseUInt32(obj["id"])
		if err != nil {
			return nil, fmt.Errorf("invalid command id: %w", err)
		}
		op, ok := obj["op"].(string)
		if !ok {
			return nil, errors.New("command op must be string")
		}
		f.Kind = EnvelopeCommand
		f.ID = id
		f.HasID = true
		f.Op = op

	case hasID && hasOK && !hasOp && !hasErr && !hasEvent:
		id, err := parseUInt32(obj["id"])
		if err != nil {
			return nil, fmt.Errorf("invalid ok reply id: %w", err)
		}
		okObj, ok := obj["ok"].(map[string]any)
		if !ok || okObj == nil {
			return nil, errors.New("ok reply payload must be a JSON object")
		}
		f.Kind = EnvelopeOK
		f.ID = id
		f.HasID = true
		f.OK = okObj

	case hasID && hasErr && !hasOp && !hasOK && !hasEvent:
		id, err := parseUInt32(obj["id"])
		if err != nil {
			return nil, fmt.Errorf("invalid error reply id: %w", err)
		}
		errObj, ok := obj["error"].(map[string]any)
		if !ok || errObj == nil {
			return nil, errors.New("error reply payload must be a JSON object")
		}
		code, ok := errObj["code"].(string)
		if !ok {
			return nil, errors.New("error.code must be string")
		}
		msg, ok := errObj["message"].(string)
		if !ok {
			return nil, errors.New("error.message must be string")
		}
		if err := ValidateOpenCode(code); err != nil {
			return nil, fmt.Errorf("invalid error.code: %w", err)
		}
		if err := ValidateDiagnosticMessage(msg); err != nil {
			return nil, fmt.Errorf("invalid error.message: %w", err)
		}
		f.Kind = EnvelopeError
		f.ID = id
		f.HasID = true
		f.Err = &WireError{Code: code, Message: msg}

	case hasEvent && !hasID && !hasOp && !hasOK && !hasErr:
		ev, ok := obj["event"].(string)
		if !ok || ev == "" {
			return nil, errors.New("event name must be a non-empty string")
		}
		f.Kind = EnvelopeEvent
		f.Event = ev

	default:
		return nil, fmt.Errorf("frame violates mutually exclusive envelope shape (id=%v op=%v ok=%v error=%v event=%v)",
			hasID, hasOp, hasOK, hasErr, hasEvent)
	}

	return f, nil
}

// WaitClosed verifies that the peer closes the connection within timeout,
// optionally delivering a single disconnected event first (RFC-DRAFT §3.5, §4.1).
// Returns the optional disconnected event code ("" if closed with bare EOF).
func (c *Conn) WaitClosed(timeout time.Duration) (string, error) {
	deadline := time.Now().Add(timeout)
	var disconnCode string
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			return disconnCode, fmt.Errorf("connection stayed open after %v", timeout)
		}
		f, err := c.ReadFrame(rem)
		if err != nil {
			if isConnClosedErr(err) {
				return disconnCode, nil
			}
			return disconnCode, fmt.Errorf("unexpected read error waiting for close: %w", err)
		}
		if f.Kind == EnvelopeEvent && f.Event == "disconnected" {
			if err := ValidateDisconnectedEvent(f.Obj); err != nil {
				return "", fmt.Errorf("invalid disconnected event before close: %w", err)
			}
			disconnCode, _ = f.Obj["code"].(string)
			continue
		}
		return disconnCode, fmt.Errorf("expected connection close (or disconnected event), got frame: %s", string(f.Raw))
	}
}

// ReadReply reads frames until a reply matching id arrives, returning any
// interleaved events observed before the reply.
func (c *Conn) ReadReply(id uint32, timeout time.Duration) (*Frame, []*Frame, error) {
	deadline := time.Now().Add(timeout)
	var events []*Frame
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			return nil, events, fmt.Errorf("timed out waiting for reply to id=%d (saw %d events)", id, len(events))
		}
		f, err := c.ReadFrame(rem)
		if err != nil {
			return nil, events, err
		}
		if f.Kind == EnvelopeEvent {
			events = append(events, f)
			continue
		}
		if (f.Kind == EnvelopeOK || f.Kind == EnvelopeError) && f.ID == id {
			return f, events, nil
		}
		return nil, events, fmt.Errorf("unexpected reply id=%d while waiting for id=%d: %s", f.ID, id, string(f.Raw))
	}
}

// Call sends a command and waits for its matching reply (collecting any interleaved events).
func (c *Conn) Call(op string, fields map[string]any, timeout time.Duration) (*Frame, []*Frame, error) {
	id, err := c.SendCmd(op, fields)
	if err != nil {
		return nil, nil, err
	}
	return c.ReadReply(id, timeout)
}

// ExpectNoFrame verifies no frame arrives during window (connection stays open and silent).
func (c *Conn) ExpectNoFrame(window time.Duration) error {
	f, err := c.ReadFrame(window)
	if err == nil {
		return fmt.Errorf("expected silence for %v, got frame: %s", window, string(f.Raw))
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return nil
	}
	return fmt.Errorf("expected silence for %v, got read error: %w", window, err)
}

func isConnClosedErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "connection reset by peer") || strings.Contains(msg, "broken pipe")
}

// ValidateWireFrameBytes checks RFC-DRAFT §3.5 frame-octet ABNF (%x09 / %x20-FF)
// and valid UTF-8 on frame bytes excluding the terminating LF.
func ValidateWireFrameBytes(raw []byte) error {
	if len(raw) == 0 {
		return errors.New("frame must contain at least 1 octet before LF")
	}
	for i, b := range raw {
		if b < 0x20 && b != 0x09 {
			return fmt.Errorf("forbidden control octet 0x%02x at offset %d", b, i)
		}
	}
	if !utf8.Valid(raw) {
		return errors.New("frame is not valid UTF-8")
	}
	return nil
}

// ValidateIJSONObject strictly validates RFC 7493 (I-JSON) + RFC 8259 on a single-line
// JSON object: valid UTF-8, no duplicate object member names at any nesting level
// (comparing unescaped names), no unpaired UTF-16 surrogates, finite numbers,
// bounded nesting depth, and no trailing tokens.
func ValidateIJSONObject(data []byte) error {
	if !utf8.Valid(data) {
		return errors.New("not valid UTF-8")
	}
	p := &ijsonParser{b: data}
	p.skipWS()
	if p.pos >= len(p.b) || p.b[p.pos] != '{' {
		return errors.New("top-level I-JSON frame must be a JSON object")
	}
	if err := p.parseObject(1); err != nil {
		return err
	}
	p.skipWS()
	if p.pos != len(p.b) {
		return fmt.Errorf("trailing bytes after JSON object at offset %d", p.pos)
	}
	return nil
}

type ijsonParser struct {
	b   []byte
	pos int
}

func (p *ijsonParser) skipWS() {
	for p.pos < len(p.b) {
		switch p.b[p.pos] {
		case ' ', '\t':
			p.pos++
		default:
			return
		}
	}
}

func (p *ijsonParser) parseValue(depth int) error {
	p.skipWS()
	if p.pos >= len(p.b) {
		return errors.New("unexpected end of JSON input")
	}
	switch p.b[p.pos] {
	case '{':
		return p.parseObject(depth + 1)
	case '[':
		return p.parseArray(depth + 1)
	case '"':
		_, err := p.parseString()
		return err
	case 't':
		return p.expectLiteral("true")
	case 'f':
		return p.expectLiteral("false")
	case 'n':
		return p.expectLiteral("null")
	default:
		if p.b[p.pos] == '-' || (p.b[p.pos] >= '0' && p.b[p.pos] <= '9') {
			return p.parseNumber()
		}
		return fmt.Errorf("unexpected byte 0x%02x at offset %d", p.b[p.pos], p.pos)
	}
}

func (p *ijsonParser) parseObject(depth int) error {
	if depth > MaxJSONDepth {
		return fmt.Errorf("JSON nesting depth exceeds MAX_JSON_DEPTH (%d)", MaxJSONDepth)
	}
	p.pos++ // consume '{'
	p.skipWS()
	if p.pos < len(p.b) && p.b[p.pos] == '}' {
		p.pos++
		return nil
	}
	seen := make(map[string]struct{})
	for {
		p.skipWS()
		if p.pos >= len(p.b) || p.b[p.pos] != '"' {
			return fmt.Errorf("expected object key string at offset %d", p.pos)
		}
		key, err := p.parseString()
		if err != nil {
			return err
		}
		if _, dup := seen[key]; dup {
			return fmt.Errorf("duplicate JSON object key %q (RFC 7493 violation)", key)
		}
		seen[key] = struct{}{}

		p.skipWS()
		if p.pos >= len(p.b) || p.b[p.pos] != ':' {
			return fmt.Errorf("expected ':' after key %q at offset %d", key, p.pos)
		}
		p.pos++
		if err := p.parseValue(depth); err != nil {
			return err
		}
		p.skipWS()
		if p.pos >= len(p.b) {
			return errors.New("unterminated JSON object")
		}
		if p.b[p.pos] == ',' {
			p.pos++
			continue
		}
		if p.b[p.pos] == '}' {
			p.pos++
			return nil
		}
		return fmt.Errorf("expected ',' or '}' in object at offset %d", p.pos)
	}
}

func (p *ijsonParser) parseArray(depth int) error {
	if depth > MaxJSONDepth {
		return fmt.Errorf("JSON nesting depth exceeds MAX_JSON_DEPTH (%d)", MaxJSONDepth)
	}
	p.pos++ // consume '['
	p.skipWS()
	if p.pos < len(p.b) && p.b[p.pos] == ']' {
		p.pos++
		return nil
	}
	for {
		if err := p.parseValue(depth); err != nil {
			return err
		}
		p.skipWS()
		if p.pos >= len(p.b) {
			return errors.New("unterminated JSON array")
		}
		if p.b[p.pos] == ',' {
			p.pos++
			continue
		}
		if p.b[p.pos] == ']' {
			p.pos++
			return nil
		}
		return fmt.Errorf("expected ',' or ']' in array at offset %d", p.pos)
	}
}

func (p *ijsonParser) parseString() (string, error) {
	p.pos++ // consume '"'
	var out strings.Builder
	for p.pos < len(p.b) {
		ch := p.b[p.pos]
		if ch == '"' {
			p.pos++
			return out.String(), nil
		}
		if ch < 0x20 {
			return "", fmt.Errorf("unescaped control byte 0x%02x in JSON string at offset %d", ch, p.pos)
		}
		if ch == '\\' {
			p.pos++
			if p.pos >= len(p.b) {
				return "", errors.New("unterminated escape sequence in JSON string")
			}
			esc := p.b[p.pos]
			p.pos++
			switch esc {
			case '"', '\\', '/':
				out.WriteByte(esc)
			case 'b':
				out.WriteByte('\b')
			case 'f':
				out.WriteByte('\f')
			case 'n':
				out.WriteByte('\n')
			case 'r':
				out.WriteByte('\r')
			case 't':
				out.WriteByte('\t')
			case 'u':
				u1, err := p.parseHex4()
				if err != nil {
					return "", err
				}
				if u1 >= 0xDC00 && u1 <= 0xDFFF {
					return "", fmt.Errorf("unpaired low UTF-16 surrogate \\u%04X (RFC 7493 violation)", u1)
				}
				if u1 >= 0xD800 && u1 <= 0xDBFF {
					if p.pos+6 > len(p.b) || p.b[p.pos] != '\\' || p.b[p.pos+1] != 'u' {
						return "", fmt.Errorf("unpaired high UTF-16 surrogate \\u%04X (RFC 7493 violation)", u1)
					}
					p.pos += 2
					u2, err := p.parseHex4()
					if err != nil {
						return "", err
					}
					if u2 < 0xDC00 || u2 > 0xDFFF {
						return "", fmt.Errorf("invalid surrogate pair \\u%04X\\u%04X (RFC 7493 violation)", u1, u2)
					}
					out.WriteRune(utf16.DecodeRune(rune(u1), rune(u2)))
				} else {
					out.WriteRune(rune(u1))
				}
			default:
				return "", fmt.Errorf("invalid JSON escape \\%c", esc)
			}
			continue
		}
		r, size := utf8.DecodeRune(p.b[p.pos:])
		if r == utf8.RuneError && size == 1 {
			return "", fmt.Errorf("invalid UTF-8 sequence at offset %d", p.pos)
		}
		out.WriteRune(r)
		p.pos += size
	}
	return "", errors.New("unterminated JSON string")
}

func (p *ijsonParser) parseHex4() (uint16, error) {
	if p.pos+4 > len(p.b) {
		return 0, errors.New("truncated \\uXXXX escape")
	}
	var val uint16
	for i := 0; i < 4; i++ {
		c := p.b[p.pos+i]
		var d uint16
		switch {
		case c >= '0' && c <= '9':
			d = uint16(c - '0')
		case c >= 'a' && c <= 'f':
			d = uint16(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = uint16(c-'A') + 10
		default:
			return 0, fmt.Errorf("invalid hex digit %q in \\uXXXX", c)
		}
		val = (val << 4) | d
	}
	p.pos += 4
	return val, nil
}

func (p *ijsonParser) parseNumber() error {
	start := p.pos
	if p.b[p.pos] == '-' {
		p.pos++
	}
	if p.pos >= len(p.b) {
		return errors.New("invalid JSON number")
	}
	if p.b[p.pos] == '0' {
		p.pos++
	} else if p.b[p.pos] >= '1' && p.b[p.pos] <= '9' {
		for p.pos < len(p.b) && p.b[p.pos] >= '0' && p.b[p.pos] <= '9' {
			p.pos++
		}
	} else {
		return fmt.Errorf("invalid JSON number at offset %d", start)
	}
	if p.pos < len(p.b) && p.b[p.pos] == '.' {
		p.pos++
		if p.pos >= len(p.b) || p.b[p.pos] < '0' || p.b[p.pos] > '9' {
			return fmt.Errorf("invalid fractional JSON number at offset %d", start)
		}
		for p.pos < len(p.b) && p.b[p.pos] >= '0' && p.b[p.pos] <= '9' {
			p.pos++
		}
	}
	if p.pos < len(p.b) && (p.b[p.pos] == 'e' || p.b[p.pos] == 'E') {
		p.pos++
		if p.pos < len(p.b) && (p.b[p.pos] == '+' || p.b[p.pos] == '-') {
			p.pos++
		}
		if p.pos >= len(p.b) || p.b[p.pos] < '0' || p.b[p.pos] > '9' {
			return fmt.Errorf("invalid exponent in JSON number at offset %d", start)
		}
		for p.pos < len(p.b) && p.b[p.pos] >= '0' && p.b[p.pos] <= '9' {
			p.pos++
		}
	}
	f, err := strconv.ParseFloat(string(p.b[start:p.pos]), 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return fmt.Errorf("non-finite JSON number %q", string(p.b[start:p.pos]))
	}
	return nil
}

func (p *ijsonParser) expectLiteral(lit string) error {
	if p.pos+len(lit) > len(p.b) || string(p.b[p.pos:p.pos+len(lit)]) != lit {
		return fmt.Errorf("expected %q at offset %d", lit, p.pos)
	}
	p.pos += len(lit)
	return nil
}

func parseUInt32(v any) (uint32, error) {
	n, err := parseExactInt64(v)
	if err != nil {
		return 0, err
	}
	if n < 0 || n > MaxUInt32 {
		return 0, fmt.Errorf("integer %d outside UInt32 range", n)
	}
	return uint32(n), nil
}

func parsePositiveSafeInt(v any) (int64, error) {
	n, err := parseExactInt64(v)
	if err != nil {
		return 0, err
	}
	if n < 1 || n > MaxPositiveSafeInt {
		return 0, fmt.Errorf("integer %d outside PositiveSafeInt range", n)
	}
	return n, nil
}

func parseNonNegativeSafeInt(v any) (int64, error) {
	n, err := parseExactInt64(v)
	if err != nil {
		return 0, err
	}
	if n < 0 || n > MaxPositiveSafeInt {
		return 0, fmt.Errorf("integer %d outside NonNegativeSafeInt range", n)
	}
	return n, nil
}

func parseExactInt64(v any) (int64, error) {
	switch x := v.(type) {
	case json.Number:
		s := x.String()
		if strings.ContainsAny(s, ".eE") {
			return 0, fmt.Errorf("number %q is not an integer", s)
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("number %q out of int64 range: %w", s, err)
		}
		return n, nil
	case float64:
		if math.Trunc(x) != x || math.IsNaN(x) || math.IsInf(x, 0) {
			return 0, fmt.Errorf("float %v is not an integer", x)
		}
		return int64(x), nil
	case int:
		return int64(x), nil
	case int64:
		return x, nil
	case uint32:
		return int64(x), nil
	default:
		return 0, fmt.Errorf("expected integer, got %T", v)
	}
}

func parseFloat64(v any) (float64, error) {
	switch x := v.(type) {
	case json.Number:
		f, err := x.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, fmt.Errorf("invalid finite number %q", x.String())
		}
		return f, nil
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return 0, fmt.Errorf("non-finite float %v", x)
		}
		return x, nil
	default:
		return 0, fmt.Errorf("expected number, got %T", v)
	}
}
