package decoders

import (
	"bytes"
	"encoding/base64"
	"strings"
	"unicode"

	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detectorspb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
)

type (
	Base64 struct{}
)

var (
	b64Charset  = []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_=")
	b64EndChars = "+/-_="
	// One entry per possible byte value. Indexing it with a byte can never go
	// out of range, so the scan loop does not need an "is this ASCII?" check
	// first. Bytes outside the Base64 alphabet, including all non-ASCII bytes,
	// stay false.
	b64CharsetMapping [256]bool
)

func init() {
	// Build an array of all the characters in the base64 charset.
	for _, char := range b64Charset {
		b64CharsetMapping[char] = true
	}
}

func (d *Base64) Type() detectorspb.DecoderType {
	return detectorspb.DecoderType_BASE64
}

func (d *Base64) FromChunk(chunk *sources.Chunk) *DecodableChunk {
	decodableChunk := &DecodableChunk{Chunk: chunk, DecoderType: d.Type()}
	encodedSubstrings := getSubstringsOfCharacterSet(chunk.Data, 20, &b64CharsetMapping, b64EndChars)
	decodedSubstrings := make(map[string][]byte)

	for _, str := range encodedSubstrings {
		enc := b64Encoding(str)
		if enc == nil {
			continue
		}
		dec, err := enc.DecodeString(str)
		if err == nil && len(dec) > 0 && isASCII(dec) {
			decodedSubstrings[str] = dec
		}
	}

	if len(decodedSubstrings) > 0 {
		var result bytes.Buffer
		result.Grow(len(chunk.Data))

		start := 0
		for _, encoded := range encodedSubstrings {
			if decoded, ok := decodedSubstrings[encoded]; ok {
				end := bytes.Index(chunk.Data[start:], []byte(encoded))
				if end != -1 {
					result.Write(chunk.Data[start : start+end])
					result.Write(decoded)
					start += end + len(encoded)
				}
			}
		}
		result.Write(chunk.Data[start:])
		chunk.Data = result.Bytes()
		return decodableChunk
	}

	return nil
}

// b64Encoding returns the encoding to decode str with, or nil if Go would reject
// str with all of them. Failed decodes still allocate, so it is worth ruling them
// out first: '-' and '_' are only in the URL-safe alphabet, '+' and '/' only in the
// standard one, a padded length is a multiple of 4, and an unpadded length can't be
// one more than a multiple of 4.
func b64Encoding(str string) *base64.Encoding {
	urlSafe := strings.ContainsAny(str, "-_")
	if urlSafe && strings.ContainsAny(str, "+/") {
		return nil
	}

	if strings.Contains(str, "=") {
		switch {
		case len(str)%4 != 0:
			return nil
		case urlSafe:
			return base64.URLEncoding
		default:
			return base64.StdEncoding
		}
	}

	switch {
	case len(str)%4 == 1:
		return nil
	case urlSafe:
		return base64.RawURLEncoding
	default:
		return base64.RawStdEncoding
	}
}

func isASCII(b []byte) bool {
	for i := 0; i < len(b); i++ {
		if b[i] > unicode.MaxASCII {
			return false
		}
	}
	return true
}

func getSubstringsOfCharacterSet(data []byte, threshold int, charsetMapping *[256]bool, endChars string) []string {
	if len(data) == 0 {
		return nil
	}

	var substrings []string
	count := 0
	start := 0

	for i, char := range data {
		if charsetMapping[char] {
			if count == 0 {
				start = i
			}
			count++
			continue
		}
		if count > threshold {
			substrings = appendB64Substring(data, start, count, substrings, endChars)
		}
		count = 0
	}

	if count > threshold {
		substrings = appendB64Substring(data, start, count, substrings, endChars)
	}

	return substrings
}

func appendB64Substring(data []byte, start, count int, substrings []string, endChars string) []string {
	substring := bytes.TrimLeft(data[start:start+count], endChars)
	if idx := bytes.IndexByte(bytes.TrimRight(substring, endChars), '='); idx != -1 {
		substrings = append(substrings, string(substring[idx+1:]))
	} else {
		substrings = append(substrings, string(substring))
	}
	return substrings
}
