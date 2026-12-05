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
	in = strings.ReplaceAll(in, `\\`, "\n")
	// JSON also allows escaping the forward slash (\/), which some
	// encoders emit by default (for example Slack exports and PHP's
	// json_encode). Unescape it after the double-backslash replacement
	// above: that replacement matches two backslashes, so it cannot
	// corrupt a single-backslash \/ sequence, whereas unescaping \/
	// first would consume the second backslash of a \\/ sequence (a
	// double-backslash line separator before a base64 line starting
	// with /) and break keys that the double-backslash heuristic
	// previously recovered.
	in = strings.ReplaceAll(in, `\/`, "/")

	cleaned := strings.Builder{}
	parts := strings.Split(in, "\n")
	for _, line := range parts {
		cleaned.WriteString(strings.TrimSpace(line) + "\n")
	}
	return cleaned.String()
}
