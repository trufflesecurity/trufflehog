package privatekey

import (
	"strings"
)

func Normalize(in string) string {
	in = strings.ReplaceAll(in, `"`, "")
	in = strings.ReplaceAll(in, `'`, "")
	in = strings.ReplaceAll(in, "\t", "")
	in = strings.ReplaceAll(in, `\t`, "")
	in = strings.ReplaceAll(in, `\\t`, "")
	in = strings.ReplaceAll(in, `\n`, "\n")
	in = strings.ReplaceAll(in, `\\r\\n`, "\n")
	in = strings.ReplaceAll(in, `\r\n`, "\n")
	in = strings.ReplaceAll(in, "\r\n", "\n")
	in = strings.ReplaceAll(in, `\\r`, "\n")
	in = strings.ReplaceAll(in, "\r", "\n")
	in = strings.ReplaceAll(in, `\r`, "\n")
	in = strings.ReplaceAll(in, `\\n`, "\n")
	in = strings.ReplaceAll(in, `\n\n`, "\n")
	in = strings.ReplaceAll(in, "\n\n", "\n")
	// JSON also allows escaping the forward slash (\/), which some
	// encoders emit by default (for example Slack exports and PHP's
	// json_encode). Unescape it before the backslash replacement below,
	// which would otherwise corrupt the base64 body.
	in = strings.ReplaceAll(in, `\/`, "/")
	in = strings.ReplaceAll(in, `\\`, "\n")

	cleaned := strings.Builder{}
	parts := strings.Split(in, "\n")
	for _, line := range parts {
		cleaned.WriteString(strings.TrimSpace(line) + "\n")
	}
	return cleaned.String()
}
