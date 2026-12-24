package decoders

import (
	"bytes"
	"encoding/binary"
	"os"
	"testing"
	"unicode/utf16"

	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
)

func TestUTF16Decoder(t *testing.T) {
	testCases := []struct {
		name      string
		input     []byte
		expected  []byte
		expectNil bool
	}{
		{
			name:      "Valid UTF-16LE input",
			input:     []byte{72, 0, 101, 0, 108, 0, 108, 0, 111, 0, 32, 0, 87, 0, 111, 0, 114, 0, 108, 0, 100, 0},
			expected:  []byte("Hello World"),
			expectNil: false,
		},
		{
			name:      "Valid UTF-16BE input",
			input:     []byte{0, 72, 0, 101, 0, 108, 0, 108, 0, 111, 0, 32, 0, 87, 0, 111, 0, 114, 0, 108, 0, 100},
			expected:  []byte("Hello World"),
			expectNil: false,
		},
		{
			name:      "Valid UTF-16LE input with BOM (FF FE)",
			input:     []byte{255, 254, 72, 0, 101, 0, 108, 0, 108, 0, 111, 0, 32, 0, 87, 0, 111, 0, 114, 0, 108, 0, 100, 0},
			expected:  []byte("Hello World"),
			expectNil: false,
		},
		{
			name:      "Valid UTF-16BE input with BOM (FE FF)",
			input:     []byte{254, 255, 0, 72, 0, 101, 0, 108, 0, 108, 0, 111, 0, 32, 0, 87, 0, 111, 0, 114, 0, 108, 0, 100},
			expected:  []byte("Hello World"),
			expectNil: false,
		},
		{
			name:      "Invalid UTF-16 input (it's UTF-8)",
			input:     []byte("Hello World!"),
			expected:  nil,
			expectNil: true,
		},
		{
			name:      "Invalid UTF-16 input (odd length)",
			input:     []byte{72, 0, 101, 0, 108, 0, 108, 0, 111, 0, 32, 0, 87, 0, 111, 0, 114, 0, 108, 0, 0},
			expected:  []byte("Hello Worl"),
			expectNil: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			chunk := &sources.Chunk{Data: tc.input}
			decoder := &UTF16{}
			decodedChunk := decoder.FromChunk(chunk)

			if tc.expectNil {
				if decodedChunk != nil {
					t.Errorf("Expected nil, got chunk with data: %v", decodedChunk.Data)
				}
				return
			}
			if decodedChunk == nil {
				t.Errorf("Expected chunk with data, got nil")
				return
			}
			if !bytes.Equal(decodedChunk.Data, tc.expected) {
				t.Errorf("Expected decoded data: %s, got: %s", tc.expected, decodedChunk.Data)
			}
		})
	}
}

// TestUTF16DecoderPreservesLineBreaks is a regression test for
// https://github.com/trufflesecurity/trufflehog/issues/5611: newline-separated
// assignments in UTF-16 files must keep their line breaks after decoding, or
// detectors that require a word boundary after a credential ID miss the pair.
func TestUTF16DecoderPreservesLineBreaks(t *testing.T) {
	const text = "AWS_ACCESS_KEY_ID=AKIABCDFGHJKLMNPQRST\nAWS_SECRET_ACCESS_KEY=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\n"

	encode := func(order binary.ByteOrder, bom []byte) []byte {
		out := append([]byte{}, bom...)
		for _, u := range utf16.Encode([]rune(text)) {
			var b [2]byte
			order.PutUint16(b[:], u)
			out = append(out, b[:]...)
		}
		return out
	}

	testCases := []struct {
		name  string
		input []byte
	}{
		{"UTF-16LE with BOM", encode(binary.LittleEndian, []byte{0xFF, 0xFE})},
		{"UTF-16BE without BOM", encode(binary.BigEndian, nil)},
		{"UTF-16BE with BOM", encode(binary.BigEndian, []byte{0xFE, 0xFF})},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			chunk := &sources.Chunk{Data: tc.input}
			decoded := (&UTF16{}).FromChunk(chunk)
			if decoded == nil {
				t.Fatal("expected decoded chunk, got nil")
			}
			if string(decoded.Data) != text {
				t.Errorf("decoded data mismatch:\n got: %q\nwant: %q", decoded.Data, text)
			}
		})
	}
}

func TestDLL(t *testing.T) {
	data, err := os.ReadFile("utf16_test.dll")
	if err != nil {
		t.Errorf("Failed to read test data: %v", err)
		return
	}

	chunk := &sources.Chunk{Data: data}
	decoder := &UTF16{}
	decodedChunk := decoder.FromChunk(chunk)
	if decodedChunk == nil {
		t.Errorf("Expected chunk with data, got nil")
		return
	}
	if !bytes.Contains(decodedChunk.Data, []byte("aws_secret_access_key")) {
		t.Errorf("Expected chunk to have aws_secret_access_key")
		return
	}
}

func BenchmarkUtf16ToUtf8(b *testing.B) {
	// Example UTF-16LE encoded data
	data := []byte{72, 0, 101, 0, 108, 0, 108, 0, 111, 0, 32, 0, 87, 0, 111, 0, 114, 0, 108, 0, 100, 0}

	for b.Loop() {
		_, _ = utf16ToUTF8(data)
	}
}
