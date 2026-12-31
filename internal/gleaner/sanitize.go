package gleaner

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strings"

	"github.com/jayanthkumarak/nightjar/internal/redact"
)

// recordDisposition reports what sanitizeRecordJSON decided to do with a
// record. On error the returned bytes are nil and the disposition is
// meaningless; callers must check the error first.
type recordDisposition int

const (
	recordKeep recordDisposition = iota
	recordSkipIgnored
	recordSkipNonEvent
)

// maxSanitizeDepth bounds combined structural and embedded-JSON nesting.
// Records nested deeper than this fail closed rather than recursing without
// limit on attacker-controlled input.
const maxSanitizeDepth = 100

// maxEmbeddedJSONDepth bounds how many levels of JSON-in-JSON string
// embedding (e.g. a serialized tool_input containing another serialized
// JSON string) are recursively inspected. Real records nest one or two
// levels; deeper embedding fails closed.
const maxEmbeddedJSONDepth = 10

var (
	errInvalidRecordJSON      = errors.New("sanitize record: invalid JSON")
	errDuplicateJSONKey       = errors.New("sanitize record: duplicate JSON key")
	errRedactedKeyCollision   = errors.New("sanitize record: redacted keys collide")
	errExcessiveDepth         = errors.New("sanitize record: excessive nesting depth")
	errTuneRecordNotObject    = errors.New("sanitize record: tune record must be a JSON object")
	errMissingRecordType      = errors.New("sanitize record: missing record_type")
	errRecordTypeNotString    = errors.New("sanitize record: record_type must be a string")
	errMissingEventID         = errors.New("sanitize record: event record missing event_id")
	errUnexpectedDecodedValue = errors.New("sanitize record: unexpected decoded value")
	errEncodeSanitized        = errors.New("sanitize record: encode sanitized record")
)

// sanitizeRecordJSON decodes exactly one JSON value from raw, drops the whole
// record if any decoded string value or key (including values inside embedded
// JSON strings) matches an ignored path, and otherwise returns the record
// re-marshaled with every string value and key scrubbed through scrubber.
// Numbers keep their literal precision via json.Number. Errors never contain
// raw record bytes.
//
// When eventOnly is set (tune mode) the record must be an object with a
// nonempty string record_type; non-"event" records are skipped explicitly
// and "event" records must carry a nonempty string event_id. In audit mode
// (eventOnly false) any valid JSON value is accepted.
func sanitizeRecordJSON(raw []byte, scrubber *redact.Scrubber, eventOnly bool) ([]byte, recordDisposition, error) {
	if scrubber == nil {
		scrubber = redact.NewScrubber(nil)
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, recordKeep, errInvalidRecordJSON
	}
	// Reject trailing JSON values and trailing garbage alike: anything other
	// than clean EOF after the first value is an error.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, recordKeep, errInvalidRecordJSON
	}
	// Decoding into a map would silently collapse duplicate keys (last
	// wins), masking ambiguous records such as two different record_type
	// values. Fail closed on any duplicate decoded key at any depth.
	if err := rejectDuplicateKeys(raw); err != nil {
		return nil, recordKeep, err
	}

	if eventOnly {
		obj, ok := value.(map[string]any)
		if !ok {
			return nil, recordKeep, errTuneRecordNotObject
		}
		recordTypeRaw, present := obj["record_type"]
		if !present {
			return nil, recordKeep, errMissingRecordType
		}
		recordType, ok := recordTypeRaw.(string)
		if !ok {
			return nil, recordKeep, errRecordTypeNotString
		}
		if recordType == "" {
			return nil, recordKeep, errMissingRecordType
		}
		if recordType != "event" {
			return nil, recordSkipNonEvent, nil
		}
		eventID, ok := obj["event_id"].(string)
		if !ok || eventID == "" {
			return nil, recordKeep, errMissingEventID
		}
	}

	sanitizer := &recordSanitizer{scrubber: scrubber}
	clean, err := sanitizer.sanitizeValue(value, 0)
	if err != nil {
		return nil, recordKeep, err
	}
	if sanitizer.ignored {
		return nil, recordSkipIgnored, nil
	}
	out, err := json.Marshal(clean)
	if err != nil {
		return nil, recordKeep, errEncodeSanitized
	}
	return out, recordKeep, nil
}

// rejectDuplicateKeys tokenizes raw and reports errDuplicateJSONKey if any
// object at any depth repeats a decoded key. raw has already been validated
// as a single JSON value, so token errors are reported generically.
func rejectDuplicateKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	return scanDuplicateKeys(dec)
}

func scanDuplicateKeys(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return errInvalidRecordJSON
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return errInvalidRecordJSON
			}
			key, ok := keyTok.(string)
			if !ok {
				return errInvalidRecordJSON
			}
			if _, dup := seen[key]; dup {
				return errDuplicateJSONKey
			}
			seen[key] = struct{}{}
			if err := scanDuplicateKeys(dec); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return errInvalidRecordJSON
		}
		return nil
	case '[':
		for dec.More() {
			if err := scanDuplicateKeys(dec); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return errInvalidRecordJSON
		}
		return nil
	default:
		return errInvalidRecordJSON
	}
}

// recordSanitizer walks a decoded JSON value, flagging the whole record as
// ignored on the first ShouldIgnore match and scrubbing every string value
// and object key in place of the originals.
type recordSanitizer struct {
	scrubber      *redact.Scrubber
	ignored       bool
	embeddedDepth int
}

func (s *recordSanitizer) sanitizeValue(value any, depth int) (any, error) {
	if s.ignored {
		return nil, nil
	}
	if depth > maxSanitizeDepth {
		return nil, errExcessiveDepth
	}
	switch v := value.(type) {
	case map[string]any:
		// Sort keys so scrubber alias assignment is deterministic
		// regardless of Go map iteration order.
		keys := make([]string, 0, len(v))
		for key := range v {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		out := make(map[string]any, len(v))
		for _, key := range keys {
			if s.scrubber.ShouldIgnore(key) {
				s.ignored = true
				return nil, nil
			}
			cleanValue, err := s.sanitizeValue(v[key], depth+1)
			if err != nil || s.ignored {
				return nil, err
			}
			cleanKey, _ := s.scrubber.Text(key)
			if _, exists := out[cleanKey]; exists {
				return nil, errRedactedKeyCollision
			}
			out[cleanKey] = cleanValue
		}
		return out, nil
	case []any:
		out := make([]any, len(v))
		for i, elem := range v {
			cleanElem, err := s.sanitizeValue(elem, depth+1)
			if err != nil || s.ignored {
				return nil, err
			}
			out[i] = cleanElem
		}
		return out, nil
	case string:
		return s.sanitizeString(v, depth)
	case json.Number, bool, nil:
		return value, nil
	default:
		return nil, errUnexpectedDecodedValue
	}
}

func (s *recordSanitizer) sanitizeString(text string, depth int) (any, error) {
	// ShouldIgnore handles lexical and symlink-aware path matching (and
	// ignored-path substrings in free text) against the fully decoded
	// string, so JSON escapes such as \/ or \uXXXX cannot hide a path.
	if s.scrubber.ShouldIgnore(text) {
		s.ignored = true
		return nil, nil
	}
	// SerializedJSON fields (e.g. tool_input) hide their contents one
	// encoding level down: parse valid embedded objects/arrays and
	// recursively inspect and scrub their decoded contents, then
	// re-encode. Strings that merely look like JSON but do not parse as
	// a single object/array fall through to plain-text scrubbing.
	embedded, isEmbedded, err := parseEmbeddedJSON(text)
	if err != nil {
		return nil, err
	}
	if isEmbedded {
		s.embeddedDepth++
		if s.embeddedDepth > maxEmbeddedJSONDepth {
			s.embeddedDepth--
			return nil, errExcessiveDepth
		}
		clean, err := s.sanitizeValue(embedded, depth+1)
		s.embeddedDepth--
		if err != nil || s.ignored {
			return nil, err
		}
		encoded, err := json.Marshal(clean)
		if err != nil {
			return nil, errEncodeSanitized
		}
		return string(encoded), nil
	}
	clean, _ := s.scrubber.Text(text)
	return clean, nil
}

// parseEmbeddedJSON reports whether text is exactly one JSON object or array
// and returns its decoded value. A duplicate key inside otherwise-valid
// embedded JSON is an error (fail closed); text that is not a single JSON
// object/array is reported as not embedded so the caller treats it as plain
// text.
func parseEmbeddedJSON(text string) (value any, isEmbedded bool, err error) {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return nil, false, nil
	}
	raw := []byte(trimmed)
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&value); err != nil {
		return nil, false, nil
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, false, nil
	}
	if err := rejectDuplicateKeys(raw); err != nil {
		return nil, false, err
	}
	return value, true, nil
}
