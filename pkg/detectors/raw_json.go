package detectors

import (
	"bytes"
	"encoding/json"
)

// RawV2JSON encodes v, normally a struct of strings, as a JSON object for a RawV2. It doesn't escape <, > and &, so
// the result is the same as a JSON object built by hand with the same fields in the same order whenever no value needs
// escaping. That keeps the RawV2 of secrets found before detectors switched to encoding it. It returns nil if v can't
// be encoded.
func RawV2JSON(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil
	}
	// Encode ends the value with a newline.
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}
