// Package schema validates Numbat NDJSON lines against the vendored
// JSON Schemas (0.4.0 and 0.5.0) and derives dedupe keys per spec line 307.
package schema

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"

	numbat "github.com/jayanthkumarak/nightjar/api/events/numbat"
)

// Outcome is the classification of a single NDJSON line.
type Outcome string

const (
	// OutcomeValid means the line parsed and passed its JSON Schema.
	OutcomeValid Outcome = "valid"
	// OutcomeMalformed means the line is empty, not JSON, not an object,
	// or missing the required string fields schema_version/record_type.
	OutcomeMalformed Outcome = "malformed"
	// OutcomeUnknownVersion means schema_version is not 0.4.0 or 0.5.0.
	OutcomeUnknownVersion Outcome = "unknown_version"
	// OutcomeSchemaInvalid means the version is known but the record_type
	// is unknown or the line failed its JSON Schema.
	OutcomeSchemaInvalid Outcome = "schema_invalid"
)

// Result is the typed outcome of ValidateLine.
type Result struct {
	Outcome       Outcome
	SchemaVersion string
	RecordType    string
	DedupeKey     string
	// Reason is a concise machine-readable cause. It never contains
	// record content, field values, or raw line bytes.
	Reason string
}

// SupportedVersions lists the schema versions the gateway validates.
var SupportedVersions = []string{"0.4.0", "0.5.0"}

// SupportedRecordTypes lists the six Numbat record types.
var SupportedRecordTypes = []string{
	"event", "finding", "enforcement", "indicator", "diagnostic", "scan_summary",
}

var recordFile = map[string]string{
	"event":        "event-record.schema.json",
	"finding":      "finding-record.schema.json",
	"enforcement":  "enforcement-record.schema.json",
	"indicator":    "indicator-record.schema.json",
	"diagnostic":   "diagnostic-record.schema.json",
	"scan_summary": "scan-summary-record.schema.json",
}

var (
	compileOnce sync.Once
	compileErr  error
	validators  = map[string]*jsonschema.Schema{}
)

func supportedVersion(v string) bool {
	for _, s := range SupportedVersions {
		if v == s {
			return true
		}
	}
	return false
}

func supportedRecordType(t string) bool {
	_, ok := recordFile[t]
	return ok
}

func ensureCompiled() error {
	compileOnce.Do(func() {
		compileErr = compileAll()
	})
	return compileErr
}

func compileAll() error {
	for _, version := range SupportedVersions {
		compiler := jsonschema.NewCompiler()
		// Register every schema file in the version directory under one
		// base URL so relative $refs (e.g. "event-record.schema.json")
		// in record-stream.schema.json resolve.
		base := "https://nightjar.local/schemas/" + version + "/"
		for _, rt := range SupportedRecordTypes {
			name := recordFile[rt]
			raw, err := numbat.FS.ReadFile("v" + version + "/" + name)
			if err != nil {
				return fmt.Errorf("read schema %s/%s: %w", version, name, err)
			}
			var doc any
			if err := json.Unmarshal(raw, &doc); err != nil {
				return fmt.Errorf("parse schema %s/%s: %w", version, name, err)
			}
			if err := compiler.AddResource(base+name, doc); err != nil {
				return fmt.Errorf("add schema resource %s/%s: %w", version, name, err)
			}
		}
		// record-stream is referenced by nothing at runtime but must
		// at least parse; register it for completeness.
		if raw, err := numbat.FS.ReadFile("v" + version + "/record-stream.schema.json"); err == nil {
			var doc any
			if err := json.Unmarshal(raw, &doc); err == nil {
				_ = compiler.AddResource(base+"record-stream.schema.json", doc)
			}
		}
		for _, rt := range SupportedRecordTypes {
			sch, err := compiler.Compile(base + recordFile[rt])
			if err != nil {
				return fmt.Errorf("compile schema %s/%s: %w", version, rt, err)
			}
			validators[version+"/"+rt] = sch
		}
	}
	return nil
}

// Validator compiles the vendored Numbat JSON Schemas once and validates
// single NDJSON lines. Use NewValidator to construct one; the zero value
// is usable too (it compiles on first use via the package cache).
type Validator struct{}

// NewValidator returns a Validator backed by the embedded schemas.
func NewValidator() *Validator {
	_ = ensureCompiled()
	return &Validator{}
}

// ValidateLine parses one NDJSON line and validates it against the matching
// vendored JSON Schema.
func (v *Validator) ValidateLine(line []byte) Result {
	return ValidateLine(line)
}

// ValidateLine parses one NDJSON line and validates it against the matching
// vendored JSON Schema. DedupeKey is derived with an empty device ID because
// the line carries no device identity; callers re-derive the full key with
// DeriveDedupeKey once the path device_id is known.
func ValidateLine(line []byte) Result {
	if len(bytes.TrimSpace(line)) == 0 {
		return Result{Outcome: OutcomeMalformed, Reason: "empty line"}
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return Result{Outcome: OutcomeMalformed, Reason: "invalid json"}
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return Result{Outcome: OutcomeMalformed, Reason: "not a json object"}
	}
	svRaw, ok := obj["schema_version"]
	if !ok {
		return Result{Outcome: OutcomeMalformed, Reason: "missing schema_version"}
	}
	sv, ok := svRaw.(string)
	if !ok || sv == "" {
		return Result{Outcome: OutcomeMalformed, Reason: "invalid schema_version"}
	}
	rtRaw, ok := obj["record_type"]
	if !ok {
		return Result{Outcome: OutcomeMalformed, Reason: "missing record_type"}
	}
	rt, ok := rtRaw.(string)
	if !ok || rt == "" {
		return Result{Outcome: OutcomeMalformed, Reason: "invalid record_type"}
	}
	if !supportedVersion(sv) {
		return Result{Outcome: OutcomeUnknownVersion, SchemaVersion: sv, RecordType: rt, Reason: "unsupported schema_version"}
	}
	if !supportedRecordType(rt) {
		return Result{Outcome: OutcomeSchemaInvalid, SchemaVersion: sv, RecordType: rt, Reason: "unknown record_type"}
	}
	if err := ensureCompiled(); err != nil {
		return Result{Outcome: OutcomeSchemaInvalid, SchemaVersion: sv, RecordType: rt, Reason: "validator unavailable"}
	}
	sch := validators[sv+"/"+rt]
	// Validate a round-tripped map so json.Number values become float64,
	// matching what the schema compiler expects for numbers.
	raw, _ := json.Marshal(v)
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return Result{Outcome: OutcomeMalformed, SchemaVersion: sv, RecordType: rt, Reason: "invalid json"}
	}
	if err := sch.Validate(doc); err != nil {
		return Result{Outcome: OutcomeSchemaInvalid, SchemaVersion: sv, RecordType: rt, Reason: "record failed schema validation"}
	}
	key, err := DeriveDedupeKey("", rt, obj, line)
	if err != nil {
		return Result{Outcome: OutcomeSchemaInvalid, SchemaVersion: sv, RecordType: rt, Reason: "missing dedupe key field"}
	}
	return Result{Outcome: OutcomeValid, SchemaVersion: sv, RecordType: rt, DedupeKey: key, Reason: ""}
}

// DeriveDedupeKey implements spec line 307 for all six record types.
// Raw line bytes are hashed only for diagnostic and scan_summary records,
// which carry no stable identifier.
func DeriveDedupeKey(deviceID, recordType string, obj map[string]any, rawLine []byte) (string, error) {
	strField := func(name string) (string, error) {
		raw, ok := obj[name]
		if !ok {
			return "", fmt.Errorf("missing %s", name)
		}
		s, ok := raw.(string)
		if !ok || s == "" {
			return "", fmt.Errorf("invalid %s", name)
		}
		return s, nil
	}
	prefix := deviceID + ":" + recordType + ":"
	switch recordType {
	case "event":
		id, err := strField("event_id")
		if err != nil {
			return "", err
		}
		return prefix + id, nil
	case "finding":
		id, err := strField("finding_id")
		if err != nil {
			return "", err
		}
		return prefix + id, nil
	case "enforcement":
		id, err := strField("decision_id")
		if err != nil {
			return "", err
		}
		return prefix + id, nil
	case "indicator":
		runID, err := strField("run_id")
		if err != nil {
			return "", err
		}
		typ, err := strField("type")
		if err != nil {
			return "", err
		}
		val, err := strField("value")
		if err != nil {
			return "", err
		}
		// Scope the upsert key per spec: (run_id, type, value).
		var b strings.Builder
		b.WriteString(deviceID)
		b.WriteString(":indicator:")
		b.WriteString(runID)
		b.WriteString(":")
		b.WriteString(typ)
		b.WriteString(":")
		b.WriteString(val)
		return b.String(), nil
	case "diagnostic", "scan_summary":
		sum := sha256.Sum256(rawLine)
		return prefix + "sha256:" + hex.EncodeToString(sum[:]), nil
	default:
		return "", fmt.Errorf("unknown record type")
	}
}
