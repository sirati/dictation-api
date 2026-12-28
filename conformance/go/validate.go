package ddpconformance

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"image"
	"image/color"
	"image/png"
	"regexp"
	"strings"
	"unicode/utf8"
)

var (
	reOpenCode    = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	reExtensionID = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*(\.[A-Za-z][A-Za-z0-9_-]*)+@[1-9][0-9]{0,8}$`)
	rePngBase64   = regexp.MustCompile(`^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$`)
	pngSignature  = []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}
)

// ValidateOpenCode checks RFC-DRAFT §2.3 OpenCode: 1..=64 ASCII octets matching open-code ABNF.
func ValidateOpenCode(s string) error {
	if len(s) < 1 || len(s) > MaxOpenCodeBytes {
		return fmt.Errorf("open_code length %d outside 1..=%d", len(s), MaxOpenCodeBytes)
	}
	if !reOpenCode.MatchString(s) {
		return fmt.Errorf("open_code %q does not match ^[a-z][a-z0-9_]*$", s)
	}
	return nil
}

// ValidateExtensionID checks RFC-DRAFT §2.3 ExtensionId: <= 128 ASCII octets matching ext-id ABNF.
func ValidateExtensionID(s string) error {
	if len(s) < 1 || len(s) > MaxExtensionIDBytes {
		return fmt.Errorf("extension_id length %d outside 1..=%d", len(s), MaxExtensionIDBytes)
	}
	if !reExtensionID.MatchString(s) {
		return fmt.Errorf("extension_id %q does not match ext-id ABNF", s)
	}
	return nil
}

// ValidateFeatureID checks RFC-DRAFT §2.3 FeatureId (OpenCode or ExtensionId).
func ValidateFeatureID(s string) error {
	if ValidateOpenCode(s) == nil || ValidateExtensionID(s) == nil {
		return nil
	}
	return fmt.Errorf("feature_id %q is neither a valid OpenCode nor a valid ExtensionId", s)
}

// ValidateFeatureList checks RFC-DRAFT §2.3 FeatureList (<= 64 unique FeatureIds).
func ValidateFeatureList(items []string) error {
	if len(items) > MaxFeatureListItems {
		return fmt.Errorf("feature list has %d items (max %d)", len(items), MaxFeatureListItems)
	}
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		if err := ValidateFeatureID(item); err != nil {
			return err
		}
		if _, dup := seen[item]; dup {
			return fmt.Errorf("duplicate feature %q in FeatureList", item)
		}
		seen[item] = struct{}{}
	}
	return nil
}

// ValidateSecurityLevelList checks RFC-DRAFT §5.5 SecurityLevelList (1..=64 unique OpenCodes).
func ValidateSecurityLevelList(items []string) error {
	if len(items) < 1 || len(items) > MaxSecurityLevels {
		return fmt.Errorf("security_levels has %d items (must be 1..=%d)", len(items), MaxSecurityLevels)
	}
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		if err := ValidateOpenCode(item); err != nil {
			return fmt.Errorf("security_levels entry %q: %w", item, err)
		}
		if _, dup := seen[item]; dup {
			return fmt.Errorf("duplicate security level %q in SecurityLevelList", item)
		}
		seen[item] = struct{}{}
	}
	return nil
}

// ExtractSecurityLevels extracts and validates an optional security_levels field from HelloReply.
func ExtractSecurityLevels(obj map[string]any) ([]string, bool, error) {
	raw, exists := obj["security_levels"]
	if !exists {
		return nil, false, nil
	}
	levels, err := extractStringList(raw, "HelloReply.security_levels")
	if err != nil {
		return nil, true, err
	}
	if err := ValidateSecurityLevelList(levels); err != nil {
		return nil, true, err
	}
	return levels, true, nil
}

// ValidateNonEmptyIdentifier checks RFC-DRAFT §2.3 NonEmptyIdentifier:
// 1..=256 UTF-8 octets with no ASCII control characters (%x00-1F, %x7F).
func ValidateNonEmptyIdentifier(s string) error {
	return validateNoControlString(s, 1, MaxIdentifierBytes, "NonEmptyIdentifier")
}

// ValidateSessionID checks RFC-DRAFT §2.3 SessionId:
// 1..=128 UTF-8 octets with no ASCII control characters (%x00-1F, %x7F).
func ValidateSessionID(s string) error {
	return validateNoControlString(s, 1, MaxSessionIDBytes, "SessionId")
}

// ValidateDiagnosticMessage checks RFC-DRAFT §2.3 DiagnosticMessage:
// 1..=256 UTF-8 octets with no ASCII control characters (%x00-1F, %x7F).
func ValidateDiagnosticMessage(s string) error {
	return validateNoControlString(s, 1, MaxIdentifierBytes, "DiagnosticMessage")
}

func validateNoControlString(s string, minBytes, maxBytes int, name string) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("%s is not valid UTF-8", name)
	}
	if len(s) < minBytes || len(s) > maxBytes {
		return fmt.Errorf("%s UTF-8 octet length %d outside %d..=%d", name, len(s), minBytes, maxBytes)
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b <= 0x1F || b == 0x7F {
			return fmt.Errorf("%s contains forbidden ASCII control byte 0x%02x at offset %d", name, b, i)
		}
	}
	return nil
}

// ValidateContextText checks RFC-DRAFT §5.4.5 ContextText:
// 0..=4096 UTF-8 octets with no ASCII control characters except HT (%x09), LF (%x0A), CR (%x0D).
func ValidateContextText(s string) error {
	if !utf8.ValidString(s) {
		return errors.New("ContextText is not valid UTF-8")
	}
	if len(s) > MaxContextTextBytes {
		return fmt.Errorf("ContextText UTF-8 octet length %d exceeds %d", len(s), MaxContextTextBytes)
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b == 0x7F || (b <= 0x1F && b != 0x09 && b != 0x0A && b != 0x0D) {
			return fmt.Errorf("ContextText contains forbidden ASCII control byte 0x%02x at offset %d", b, i)
		}
	}
	return nil
}

// ValidatePngBase64 checks RFC-DRAFT §2.3 ApplicationInfo.icon_png:
// standard Base64 (no whitespace, 4..=87384 chars), decoded <= 65536 octets,
// 8-octet PNG signature, first chunk length 13 and type IHDR, width/height in 1..=256.
func ValidatePngBase64(b64 string) error {
	if len(b64) < 4 || len(b64) > MaxIconBase64Chars {
		return fmt.Errorf("icon_png base64 length %d outside 4..=%d", len(b64), MaxIconBase64Chars)
	}
	if !rePngBase64.MatchString(b64) {
		return errors.New("icon_png is not valid standard Base64 without whitespace")
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return fmt.Errorf("icon_png base64 decode failed: %w", err)
	}
	return ValidatePNGHeaderBytes(raw)
}

// ValidatePNGHeaderBytes checks decoded PNG size, signature, IHDR chunk, and 1..=256 px dimensions.
func ValidatePNGHeaderBytes(raw []byte) error {
	if len(raw) > MaxIconBytes {
		return fmt.Errorf("decoded icon_png length %d exceeds MAX_ICON_BYTES (%d)", len(raw), MaxIconBytes)
	}
	// 8 (sig) + 4 (len) + 4 (type) + 13 (IHDR data) + 4 (CRC) = 33 bytes minimum for IHDR.
	// RFC §2.3 explicitly checks sig (8), length (4), type (4), width (4), height (4) => >= 24 bytes.
	if len(raw) < 24 {
		return fmt.Errorf("decoded icon_png too short (%d bytes)", len(raw))
	}
	if !bytes.Equal(raw[:8], pngSignature) {
		return errors.New("invalid PNG signature")
	}
	chunkLen := binary.BigEndian.Uint32(raw[8:12])
	if chunkLen != 13 {
		return fmt.Errorf("first PNG chunk length %d != 13", chunkLen)
	}
	if string(raw[12:16]) != "IHDR" {
		return fmt.Errorf("first PNG chunk type %q != IHDR", string(raw[12:16]))
	}
	width := binary.BigEndian.Uint32(raw[16:20])
	height := binary.BigEndian.Uint32(raw[20:24])
	if width < 1 || width > MaxIconDimension || height < 1 || height > MaxIconDimension {
		return fmt.Errorf("PNG dimensions %dx%d outside 1..=%d", width, height, MaxIconDimension)
	}
	return nil
}

// BuildValidPNG creates a genuine RFC 2083 PNG of size width x height.
func BuildValidPNG(width, height int) ([]byte, error) {
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	if width > 0 && height > 0 {
		img.SetRGBA(0, 0, color.RGBA{R: 0x20, G: 0x80, B: 0xE0, A: 0xFF})
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// BuildSizedPNG constructs a completely valid RFC 2083 1x1 PNG padded with a valid
// ancillary tEXt chunk so its total decoded length equals exactBytes.
func BuildSizedPNG(exactBytes int) ([]byte, error) {
	base, err := BuildValidPNG(1, 1)
	if err != nil {
		return nil, err
	}
	// IEND is the final 12 bytes (4 len + 4 "IEND" + 4 CRC).
	const iendLen = 12
	// A tEXt chunk overhead is 12 bytes (4 len + 4 "tEXt" + 4 CRC) + 2 bytes ("p\x00").
	const minChunkOverhead = 14
	if exactBytes < len(base)+minChunkOverhead {
		return nil, fmt.Errorf("exactBytes %d too small (min %d)", exactBytes, len(base)+minChunkOverhead)
	}
	padDataLen := exactBytes - len(base) - 12
	chunkData := make([]byte, padDataLen)
	chunkData[0] = 'p'
	chunkData[1] = 0
	for i := 2; i < padDataLen; i++ {
		chunkData[i] = 'a'
	}

	var out bytes.Buffer
	out.Grow(exactBytes)
	out.Write(base[:len(base)-iendLen])
	writePNGChunk(&out, "tEXt", chunkData)
	out.Write(base[len(base)-iendLen:])
	if out.Len() != exactBytes {
		return nil, fmt.Errorf("internal error: built %d bytes, expected %d", out.Len(), exactBytes)
	}
	return out.Bytes(), nil
}

// BuildCorruptDimensionPNG returns a valid-structure 1x1 PNG whose IHDR width/height
// bytes and IHDR CRC have been rewritten to the supplied values (for testing 0 or 257 px).
func BuildCorruptDimensionPNG(width, height uint32) ([]byte, error) {
	raw, err := BuildValidPNG(1, 1)
	if err != nil {
		return nil, err
	}
	out := append([]byte(nil), raw...)
	binary.BigEndian.PutUint32(out[16:20], width)
	binary.BigEndian.PutUint32(out[20:24], height)
	crc := crc32.ChecksumIEEE(out[12:29])
	binary.BigEndian.PutUint32(out[29:33], crc)
	return out, nil
}

func writePNGChunk(w *bytes.Buffer, typ string, data []byte) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(data)))
	w.Write(lenBuf[:])
	w.WriteString(typ)
	w.Write(data)
	h := crc32.NewIEEE()
	_, _ = h.Write([]byte(typ))
	_, _ = h.Write(data)
	var crcBuf [4]byte
	binary.BigEndian.PutUint32(crcBuf[:], h.Sum32())
	w.Write(crcBuf[:])
}

// ValidateEndpointObject validates an Endpoint discovery JSON object per RFC-DRAFT §3.2.
func ValidateEndpointObject(obj map[string]any) error {
	maj, err := parseExactInt64(obj["major"])
	if err != nil || maj != 0 {
		return fmt.Errorf("endpoint.major must be 0, got %v", obj["major"])
	}
	if _, err := parseUInt32(obj["minor"]); err != nil {
		return fmt.Errorf("endpoint.minor invalid: %w", err)
	}
	tr, ok := obj["transport"].(string)
	if !ok || (tr != "unix" && tr != "named_pipe") {
		return fmt.Errorf("endpoint.transport must be unix or named_pipe, got %v", obj["transport"])
	}
	nonNull := 0
	for _, field := range []string{"consumer", "provider"} {
		v, exists := obj[field]
		if !exists || v == nil {
			continue
		}
		s, ok := v.(string)
		if !ok {
			return fmt.Errorf("endpoint.%s must be string or null", field)
		}
		if err := validateNoControlString(s, 1, MaxEndpointPathBytes, "endpoint."+field); err != nil {
			return err
		}
		if tr == "unix" && !strings.HasPrefix(s, "/") {
			return fmt.Errorf("unix endpoint.%s %q must start with '/'", field, s)
		}
		if tr == "named_pipe" && !strings.HasPrefix(s, `\\.\pipe\`) {
			return fmt.Errorf("named_pipe endpoint.%s %q must start with \\\\.\\pipe\\", field, s)
		}
		nonNull++
	}
	if nonNull == 0 {
		return errors.New("endpoint must define at least one non-null consumer or provider path")
	}
	return nil
}

// ValidateApplicationInfo validates ApplicationInfo per RFC-DRAFT §2.3.
func ValidateApplicationInfo(obj map[string]any) error {
	id, ok := obj["id"].(string)
	if !ok {
		return errors.New("application.id must be string")
	}
	if err := ValidateNonEmptyIdentifier(id); err != nil {
		return fmt.Errorf("application.id: %w", err)
	}
	name, ok := obj["name"].(string)
	if !ok {
		return errors.New("application.name must be string")
	}
	if err := ValidateNonEmptyIdentifier(name); err != nil {
		return fmt.Errorf("application.name: %w", err)
	}
	if v, exists := obj["icon_png"]; exists && v != nil {
		s, ok := v.(string)
		if !ok {
			return errors.New("application.icon_png must be string or null")
		}
		if err := ValidatePngBase64(s); err != nil {
			return err
		}
	}
	return nil
}

// ValidateContextItem validates one ContextItem per RFC-DRAFT §5.4.5 and returns its text byte length.
func ValidateContextItem(obj map[string]any) (int, error) {
	kind, ok := obj["kind"].(string)
	if !ok {
		return 0, errors.New("item.kind must be string")
	}
	if err := ValidateOpenCode(kind); err != nil {
		return 0, fmt.Errorf("item.kind: %w", err)
	}
	for _, field := range []string{"role", "label"} {
		if v, exists := obj[field]; exists && v != nil {
			s, ok := v.(string)
			if !ok {
				return 0, fmt.Errorf("item.%s must be string or null", field)
			}
			if err := ValidateNonEmptyIdentifier(s); err != nil {
				return 0, fmt.Errorf("item.%s: %w", field, err)
			}
		}
	}
	if v, exists := obj["language"]; exists && v != nil {
		s, ok := v.(string)
		if !ok {
			return 0, errors.New("item.language must be string or null")
		}
		if err := ValidateOpenCode(s); err != nil {
			return 0, fmt.Errorf("item.language: %w", err)
		}
	}
	text, ok := obj["text"].(string)
	if !ok {
		return 0, errors.New("item.text must be string")
	}
	if err := ValidateContextText(text); err != nil {
		return 0, fmt.Errorf("item.text: %w", err)
	}
	return len(text), nil
}

// ValidateDictationContext validates structured DictationContext per RFC-DRAFT §5.4.5 & §8.3.
func ValidateDictationContext(obj map[string]any) error {
	for _, field := range []string{"field_kind", "language"} {
		if v, ok := obj[field]; ok && v != nil {
			s, ok := v.(string)
			if !ok {
				return fmt.Errorf("context.%s must be string or null", field)
			}
			if err := ValidateOpenCode(s); err != nil {
				return fmt.Errorf("context.%s: %w", field, err)
			}
		}
	}
	for _, field := range []string{"location", "title"} {
		if v, ok := obj[field]; ok && v != nil {
			s, ok := v.(string)
			if !ok {
				return fmt.Errorf("context.%s must be string or null", field)
			}
			if err := ValidateNonEmptyIdentifier(s); err != nil {
				return fmt.Errorf("context.%s: %w", field, err)
			}
		}
	}
	totalBytes := 0
	for _, field := range []string{"summary", "before_cursor", "selected", "after_cursor"} {
		if v, ok := obj[field]; ok && v != nil {
			s, ok := v.(string)
			if !ok {
				return fmt.Errorf("context.%s must be string or null", field)
			}
			if err := ValidateContextText(s); err != nil {
				return fmt.Errorf("context.%s: %w", field, err)
			}
			totalBytes += len(s)
		}
	}
	if v, ok := obj["items"]; ok && v != nil {
		arr, ok := v.([]any)
		if !ok {
			return errors.New("context.items must be array or null")
		}
		if len(arr) > MaxContextItems {
			return fmt.Errorf("context.items has %d items (max %d)", len(arr), MaxContextItems)
		}
		for i, rawItem := range arr {
			itemObj, ok := rawItem.(map[string]any)
			if !ok || itemObj == nil {
				return fmt.Errorf("context.items[%d] must be object", i)
			}
			n, err := ValidateContextItem(itemObj)
			if err != nil {
				return fmt.Errorf("context.items[%d]: %w", i, err)
			}
			totalBytes += n
		}
	}
	if totalBytes > MaxContextTotalBytes {
		return fmt.Errorf("combined context text bytes %d exceeds MAX_CONTEXT_TOTAL_BYTES (%d)", totalBytes, MaxContextTotalBytes)
	}
	if v, ok := obj["vocabulary"]; ok && v != nil {
		arr, ok := v.([]any)
		if !ok {
			return errors.New("context.vocabulary must be array or null")
		}
		if len(arr) > MaxContextVocabulary {
			return fmt.Errorf("context.vocabulary has %d items (max %d)", len(arr), MaxContextVocabulary)
		}
		seen := make(map[string]struct{}, len(arr))
		for i, rawItem := range arr {
			s, ok := rawItem.(string)
			if !ok {
				return fmt.Errorf("context.vocabulary[%d] must be string", i)
			}
			if err := ValidateNonEmptyIdentifier(s); err != nil {
				return fmt.Errorf("context.vocabulary[%d]: %w", i, err)
			}
			if _, dup := seen[s]; dup {
				return fmt.Errorf("duplicate vocabulary entry %q", s)
			}
			seen[s] = struct{}{}
		}
	}
	return nil
}

// ValidateVisualizationFrame validates VisualizationFrame per RFC-DRAFT §5.4.1.
func ValidateVisualizationFrame(obj map[string]any) error {
	lvl, err := parseFloat64(obj["level"])
	if err != nil || lvl < 0.0 || lvl > 1.0 {
		return fmt.Errorf("visualization.level %v outside 0.0..=1.0", obj["level"])
	}
	if v, exists := obj["bands"]; exists && v != nil {
		arr, ok := v.([]any)
		if !ok {
			return errors.New("visualization.bands must be array or null")
		}
		if len(arr) < 1 || len(arr) > MaxVisualizationBands {
			return fmt.Errorf("visualization.bands length %d outside 1..=%d", len(arr), MaxVisualizationBands)
		}
		for i, rawVal := range arr {
			b, err := parseFloat64(rawVal)
			if err != nil || b < 0.0 || b > 1.0 {
				return fmt.Errorf("visualization.bands[%d]=%v outside 0.0..=1.0", i, rawVal)
			}
		}
	}
	return nil
}

// ValidateLiveTranscript validates LiveTranscript per RFC-DRAFT §5.4.2.
func ValidateLiveTranscript(obj map[string]any) error {
	if _, err := parsePositiveSafeInt(obj["revision"]); err != nil {
		return fmt.Errorf("live_transcript.revision: %w", err)
	}
	if _, ok := obj["stable"].(string); !ok {
		return errors.New("live_transcript.stable must be string")
	}
	if _, ok := obj["tentative"].(string); !ok {
		return errors.New("live_transcript.tentative must be string")
	}
	if v, exists := obj["acked_edit_revision"]; exists && v != nil {
		if _, err := parseNonNegativeSafeInt(v); err != nil {
			return fmt.Errorf("live_transcript.acked_edit_revision: %w", err)
		}
	}
	return nil
}

// ValidateLiveTranscriptEdit validates LiveTranscriptEdit per RFC-DRAFT §5.4.2.
func ValidateLiveTranscriptEdit(obj map[string]any) error {
	if _, err := parsePositiveSafeInt(obj["edit_revision"]); err != nil {
		return fmt.Errorf("live_transcript_edit.edit_revision: %w", err)
	}
	if _, err := parseNonNegativeSafeInt(obj["base_revision"]); err != nil {
		return fmt.Errorf("live_transcript_edit.base_revision: %w", err)
	}
	if _, ok := obj["text"].(string); !ok {
		return errors.New("live_transcript_edit.text must be string")
	}
	return nil
}

// ValidateTranscript validates final Transcript per RFC-DRAFT §5.4.4.
func ValidateTranscript(obj map[string]any) error {
	text, ok := obj["text"].(string)
	if !ok {
		return errors.New("transcript.text must be string")
	}
	submit := false
	if v, exists := obj["submit"]; exists {
		b, ok := v.(bool)
		if !ok {
			return errors.New("transcript.submit must be boolean")
		}
		submit = b
	}
	if text == "" && !submit {
		return errors.New("transcript.text=\"\" is forbidden unless submit=true")
	}
	if v, exists := obj["acked_edit_revision"]; exists && v != nil {
		if _, err := parseNonNegativeSafeInt(v); err != nil {
			return fmt.Errorf("transcript.acked_edit_revision: %w", err)
		}
	}
	return nil
}

// ValidateSessionStatus validates SessionStatus (with required stalled) per RFC-DRAFT §5.4.3.
func ValidateSessionStatus(obj map[string]any) error {
	if err := validateStatusBase(obj); err != nil {
		return err
	}
	if _, ok := obj["stalled"].(bool); !ok {
		return errors.New("SessionStatus.stalled must be boolean")
	}
	return nil
}

// ValidateProviderStatus validates ProviderStatus (forbidding stalled) per RFC-DRAFT §5.4.3.
func ValidateProviderStatus(obj map[string]any) error {
	if err := validateStatusBase(obj); err != nil {
		return err
	}
	if _, exists := obj["stalled"]; exists {
		return errors.New("ProviderStatus MUST NOT include stalled")
	}
	return nil
}

func validateStatusBase(obj map[string]any) error {
	phase, ok := obj["phase"].(string)
	if !ok || (phase != "capturing" && phase != "processing") {
		return fmt.Errorf("status.phase must be capturing or processing, got %v", obj["phase"])
	}
	state, ok := obj["state"].(string)
	if !ok {
		return errors.New("status.state must be string")
	}
	if err := ValidateOpenCode(state); err != nil {
		return fmt.Errorf("status.state: %w", err)
	}
	if v, ok := obj["code"]; ok && v != nil {
		s, ok := v.(string)
		if !ok {
			return errors.New("status.code must be string or null")
		}
		if err := ValidateOpenCode(s); err != nil {
			return fmt.Errorf("status.code: %w", err)
		}
	}
	if v, ok := obj["retry_after_ms"]; ok && v != nil {
		if _, err := parseUInt32(v); err != nil {
			return fmt.Errorf("status.retry_after_ms: %w", err)
		}
	}
	if v, ok := obj["message"]; ok && v != nil {
		s, ok := v.(string)
		if !ok {
			return errors.New("status.message must be string or null")
		}
		if err := ValidateDiagnosticMessage(s); err != nil {
			return fmt.Errorf("status.message: %w", err)
		}
	}
	return nil
}

// ValidateHelloReply validates HelloReply per RFC-DRAFT §4.1, §5.5, §6.1, and §7.1.
func ValidateHelloReply(obj map[string]any) (uint32, []string, error) {
	maj, err := parseExactInt64(obj["major"])
	if err != nil || maj != 0 {
		return 0, nil, fmt.Errorf("HelloReply.major must be 0, got %v", obj["major"])
	}
	minor, err := parseUInt32(obj["minor"])
	if err != nil {
		return 0, nil, fmt.Errorf("HelloReply.minor: %w", err)
	}
	feats, err := extractStringList(obj["features"], "HelloReply.features")
	if err != nil {
		return 0, nil, err
	}
	if err := ValidateFeatureList(feats); err != nil {
		return 0, nil, err
	}
	if _, _, err := ExtractSecurityLevels(obj); err != nil {
		return 0, nil, err
	}
	return minor, feats, nil
}

// ValidateSessionSnapshot validates SessionSnapshot per RFC-DRAFT §6.4.
func ValidateSessionSnapshot(obj map[string]any) (string, []string, error) {
	sess, ok := obj["session"].(string)
	if !ok {
		return "", nil, errors.New("SessionSnapshot.session must be string")
	}
	if err := ValidateSessionID(sess); err != nil {
		return "", nil, err
	}
	prov, ok := obj["provider"].(string)
	if !ok {
		return "", nil, errors.New("SessionSnapshot.provider must be string")
	}
	if err := ValidateNonEmptyIdentifier(prov); err != nil {
		return "", nil, err
	}
	if v, exists := obj["security_level"]; exists {
		s, ok := v.(string)
		if !ok {
			return "", nil, errors.New("SessionSnapshot.security_level must be string")
		}
		if err := ValidateOpenCode(s); err != nil {
			return "", nil, fmt.Errorf("SessionSnapshot.security_level: %w", err)
		}
	}
	feats, err := extractStringList(obj["features"], "SessionSnapshot.features")
	if err != nil {
		return "", nil, err
	}
	if err := ValidateFeatureList(feats); err != nil {
		return "", nil, err
	}
	statusObj, ok := obj["status"].(map[string]any)
	if !ok || statusObj == nil {
		return "", nil, errors.New("SessionSnapshot.status must be object")
	}
	if err := ValidateSessionStatus(statusObj); err != nil {
		return "", nil, err
	}
	if v, exists := obj["latest_transcript"]; exists && v != nil {
		ltObj, ok := v.(map[string]any)
		if !ok {
			return "", nil, errors.New("SessionSnapshot.latest_transcript must be object or null")
		}
		if err := ValidateLiveTranscript(ltObj); err != nil {
			return "", nil, err
		}
	}
	if v, exists := obj["last_edit_revision"]; exists {
		if _, err := parseNonNegativeSafeInt(v); err != nil {
			return "", nil, fmt.Errorf("SessionSnapshot.last_edit_revision: %w", err)
		}
	}
	return sess, feats, nil
}

// ValidateTargetBinding validates start_session / process_session / target_updated payloads per ddp-provider.schema.json.
func ValidateTargetBinding(obj map[string]any) error {
	sess, ok := obj["session"].(string)
	if !ok {
		return errors.New("TargetBinding.session must be string")
	}
	if err := ValidateSessionID(sess); err != nil {
		return err
	}
	captured, ok := obj["captured"].(bool)
	if !ok {
		return errors.New("TargetBinding.captured must be boolean")
	}
	feats, err := extractStringList(obj["features"], "TargetBinding.features")
	if err != nil {
		return err
	}
	if err := ValidateFeatureList(feats); err != nil {
		return err
	}
	targetVal := obj["target"]
	ctxVal := obj["context"]
	if !captured {
		if targetVal != nil {
			return errors.New("TargetBinding.target MUST be omitted or null when captured=false")
		}
		if ctxVal != nil {
			return errors.New("TargetBinding.context MUST be omitted or null when captured=false")
		}
		if len(feats) != 0 {
			return fmt.Errorf("TargetBinding.features MUST be [] when captured=false, got %v", feats)
		}
	}
	if targetVal != nil {
		tObj, ok := targetVal.(map[string]any)
		if !ok {
			return errors.New("TargetBinding.target must be object or null")
		}
		if err := ValidateApplicationInfo(tObj); err != nil {
			return err
		}
	}
	if ctxVal != nil {
		if !HasFeature(feats, "context") {
			return errors.New("TargetBinding.context MUST be omitted or null when context is not in features")
		}
		cObj, ok := ctxVal.(map[string]any)
		if !ok {
			return errors.New("TargetBinding.context must be object or null")
		}
		if err := ValidateDictationContext(cObj); err != nil {
			return err
		}
	}
	return nil
}

// ValidateOfferEvent validates Consumer offer events per RFC-DRAFT §6.2 & §6.5.
func ValidateOfferEvent(obj map[string]any) error {
	if obj["event"] != "offer" {
		return fmt.Errorf("expected event=offer, got %v", obj["event"])
	}
	sess, ok := obj["session"].(string)
	if !ok {
		return errors.New("offer.session must be string")
	}
	if err := ValidateSessionID(sess); err != nil {
		return err
	}
	prov, ok := obj["provider"].(string)
	if !ok {
		return errors.New("offer.provider must be string")
	}
	if err := ValidateNonEmptyIdentifier(prov); err != nil {
		return err
	}
	if v, exists := obj["security_level"]; exists {
		s, ok := v.(string)
		if !ok {
			return errors.New("offer.security_level must be string")
		}
		if err := ValidateOpenCode(s); err != nil {
			return fmt.Errorf("offer.security_level: %w", err)
		}
	}
	feats, err := extractStringList(obj["features"], "offer.features")
	if err != nil {
		return err
	}
	return ValidateFeatureList(feats)
}

// ValidateStartSession validates Provider start_session events per RFC-DRAFT §7.2 & ddp-provider.schema.json.
func ValidateStartSession(obj map[string]any) error {
	if obj["event"] != "start_session" {
		return fmt.Errorf("expected event=start_session, got %v", obj["event"])
	}
	if err := ValidateTargetBinding(obj); err != nil {
		return err
	}
	if v, exists := obj["reason"]; exists && v != nil {
		s, ok := v.(string)
		if !ok {
			return errors.New("start_session.reason must be string or null")
		}
		if err := ValidateOpenCode(s); err != nil {
			return fmt.Errorf("start_session.reason: %w", err)
		}
	}
	return nil
}

// ValidateProcessSession validates Provider process_session events per RFC-DRAFT §7.5 & ddp-provider.schema.json.
func ValidateProcessSession(obj map[string]any) error {
	if obj["event"] != "process_session" {
		return fmt.Errorf("expected event=process_session, got %v", obj["event"])
	}
	if err := ValidateTargetBinding(obj); err != nil {
		return err
	}
	trObj, ok := obj["transcript"].(map[string]any)
	if !ok || trObj == nil {
		return errors.New("process_session.transcript must be object")
	}
	if err := ValidateTranscript(trObj); err != nil {
		return fmt.Errorf("process_session.transcript: %w", err)
	}
	if _, err := parseNonNegativeSafeInt(obj["last_revision"]); err != nil {
		return fmt.Errorf("process_session.last_revision: %w", err)
	}
	feats, _ := extractStringList(obj["features"], "process_session.features")
	if v, exists := obj["latest_edit"]; exists && v != nil {
		if !HasFeature(feats, "live_transcript_edit") {
			return errors.New("process_session.latest_edit MUST be omitted or null when live_transcript_edit is not in features")
		}
		editObj, ok := v.(map[string]any)
		if !ok {
			return errors.New("process_session.latest_edit must be object or null")
		}
		if err := ValidateLiveTranscriptEdit(editObj); err != nil {
			return fmt.Errorf("process_session.latest_edit: %w", err)
		}
	}
	return nil
}

// ValidateFinishedEvent validates Provider finished events per RFC-DRAFT §7.4 & §7.6.
func ValidateFinishedEvent(obj map[string]any) error {
	if obj["event"] != "finished" {
		return fmt.Errorf("expected event=finished, got %v", obj["event"])
	}
	sess, ok := obj["session"].(string)
	if !ok {
		return errors.New("finished.session must be string")
	}
	if err := ValidateSessionID(sess); err != nil {
		return err
	}
	if _, ok := obj["applied"].(bool); !ok {
		return errors.New("finished.applied must be boolean")
	}
	if v, exists := obj["transcript"]; exists && v != nil {
		trObj, ok := v.(map[string]any)
		if !ok {
			return errors.New("finished.transcript must be object or null")
		}
		if err := ValidateTranscript(trObj); err != nil {
			return fmt.Errorf("finished.transcript: %w", err)
		}
	}
	if v, exists := obj["message"]; exists && v != nil {
		s, ok := v.(string)
		if !ok {
			return errors.New("finished.message must be string or null")
		}
		if err := ValidateDiagnosticMessage(s); err != nil {
			return fmt.Errorf("finished.message: %w", err)
		}
	}
	return nil
}

// ValidateEndedEvent validates EndedEvent per RFC-DRAFT §8.2.
func ValidateEndedEvent(obj map[string]any) error {
	if obj["event"] != "ended" {
		return fmt.Errorf("expected event=ended, got %v", obj["event"])
	}
	sess, ok := obj["session"].(string)
	if !ok {
		return errors.New("ended.session must be string")
	}
	if err := ValidateSessionID(sess); err != nil {
		return err
	}
	code, ok := obj["code"].(string)
	if !ok {
		return errors.New("ended.code must be string")
	}
	if err := ValidateOpenCode(code); err != nil {
		return err
	}
	if v, ok := obj["message"]; ok && v != nil {
		s, ok := v.(string)
		if !ok {
			return errors.New("ended.message must be string or null")
		}
		if err := ValidateDiagnosticMessage(s); err != nil {
			return err
		}
	}
	return nil
}

// ValidateDisconnectedEvent validates DisconnectedEvent per RFC-DRAFT §8.2.
func ValidateDisconnectedEvent(obj map[string]any) error {
	if obj["event"] != "disconnected" {
		return fmt.Errorf("expected event=disconnected, got %v", obj["event"])
	}
	code, ok := obj["code"].(string)
	if !ok {
		return errors.New("disconnected.code must be string")
	}
	if err := ValidateOpenCode(code); err != nil {
		return err
	}
	if v, ok := obj["message"]; ok && v != nil {
		s, ok := v.(string)
		if !ok {
			return errors.New("disconnected.message must be string or null")
		}
		if err := ValidateDiagnosticMessage(s); err != nil {
			return err
		}
	}
	return nil
}

// HasFeature reports whether target appears in list.
func HasFeature(list []string, target string) bool {
	for _, f := range list {
		if f == target {
			return true
		}
	}
	return false
}

// SameFeatureSet checks whether two FeatureLists contain the exact same set of features.
func SameFeatureSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	m := make(map[string]struct{}, len(a))
	for _, x := range a {
		m[x] = struct{}{}
	}
	for _, y := range b {
		if _, ok := m[y]; !ok {
			return false
		}
	}
	return true
}

func extractStringList(v any, name string) ([]string, error) {
	arr, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("%s must be array", name)
	}
	out := make([]string, len(arr))
	for i, raw := range arr {
		s, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("%s[%d] must be string", name, i)
		}
		out[i] = s
	}
	return out, nil
}
