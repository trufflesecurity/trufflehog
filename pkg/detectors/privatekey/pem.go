package privatekey

import (
	"strings"

	regexp "github.com/wasilibs/go-re2"
)

// A private key block names its own container in the BEGIN line, and the
// formats this detector reports do not share one wording: PKCS#1, PKCS#8 and
// OpenSSH keys end in "PRIVATE KEY", a PGP key is a "PGP PRIVATE KEY BLOCK",
// and an OpenVPN key names neither. Labels are looked up in this table instead
// of being matched by a pattern, so that prose or documentation that mentions
// a header cannot become a finding on its own.
//
// ssh is true for the labels x/crypto/ssh decodes. The other formats carry key
// material this detector can recognize but not parse, and are reported as
// unverified findings.
type pemLabel struct {
	format string
	ssh    bool
}

var pemPrivateKeyLabels = map[string]pemLabel{
	"RSA PRIVATE KEY":                 {format: "pkcs1", ssh: true},
	"PRIVATE KEY":                     {format: "pkcs8", ssh: true},
	"EC PRIVATE KEY":                  {format: "sec1", ssh: true},
	"OPENSSH PRIVATE KEY":             {format: "openssh", ssh: true},
	"ENCRYPTED PRIVATE KEY":           {format: "pkcs8-encrypted"},
	"DSA PRIVATE KEY":                 {format: "dsa"},
	"PGP PRIVATE KEY BLOCK":           {format: "pgp"},
	"SSH2 ENCRYPTED PRIVATE KEY":      {format: "ssh2"},
	"YUBIKEY PIV PRIVATE KEY":         {format: "yubikey-piv"},
	"OPENVPN STATIC KEY V1":           {format: "openvpn-static-key"},
	"OPENVPN TLS-CRYPT-V2 CLIENT KEY": {format: "openvpn-tls-crypt-v2"},
}

const (
	// maxPEMBlockSize bounds how far past a BEGIN line its END line is looked
	// for. Real blocks are a few kilobytes at most, and the bound keeps a
	// stray BEGIN line in a large chunk from scanning the whole chunk.
	maxPEMBlockSize = 16 * 1024
	// minPEMBodySize is the shortest body worth reporting for a container
	// x/crypto/ssh cannot decode. Those formats have no parser to reject a
	// body that is not key material, so the body has to carry enough base64
	// to be one. Decodable formats are validated by their parser instead, and
	// a legacy encrypted block is reported on its header alone, the way it was
	// before this detector learned the other containers.
	minPEMBodySize = 64
	// pemBodyWrap is the column count PEM encoders wrap the body at. Bodies
	// that were flattened onto one line are wrapped again at this width.
	pemBodyWrap = 64
)

var (
	// beginPEMPat and endPEMPat match the BEGIN and END lines of a block.
	// RFC 1421 uses five dashes and the RFC 4716 "SSH2" format uses four, so
	// both widths are accepted here and the label is checked separately.
	beginPEMPat = regexp.MustCompile(`(?i)-{4,5}\s*BEGIN\s+([A-Z0-9][A-Z0-9 _-]*?)\s*-{4,5}`)
	endPEMPat   = regexp.MustCompile(`(?i)-{4,5}\s*END\s+([A-Z0-9][A-Z0-9 _-]*?)\s*-{4,5}`)
)

// pemBlock is one private key block found in scanned data.
type pemBlock struct {
	// raw is the block as it appears in the data, BEGIN line through END line.
	raw string
	// label is the upper-case label the BEGIN and END lines share.
	label string
	// format names the container the label belongs to, as metadata reports it.
	format string
	// ssh reports whether x/crypto/ssh can decode this label.
	ssh bool
	// body is the block's base64 body with header lines and whitespace removed.
	body string
	// headers are the header lines the body carried, such as "Proc-Type".
	headers []string
}

// canonical rebuilds the block the way a PEM encoder writes it: header lines
// first, then the body wrapped at 64 columns. A key whose body was flattened
// onto a single line, or whose base64 was split by spaces rather than
// newlines, is not valid PEM until it is written back out this way.
func (b pemBlock) canonical() string {
	var out strings.Builder
	out.WriteString("-----BEGIN " + b.label + "-----\n")
	for _, header := range b.headers {
		out.WriteString(header + "\n")
	}
	if len(b.headers) > 0 {
		out.WriteString("\n")
	}
	body := b.body
	for len(body) > pemBodyWrap {
		out.WriteString(body[:pemBodyWrap] + "\n")
		body = body[pemBodyWrap:]
	}
	out.WriteString(body + "\n-----END " + b.label + "-----\n")
	return out.String()
}

// findPEMPrivateKeys returns every private key block in data whose label is
// one this detector reports and whose body holds base64 key material.
func findPEMPrivateKeys(data string) []pemBlock {
	var blocks []pemBlock

	for _, begin := range beginPEMPat.FindAllStringSubmatchIndex(data, -1) {
		label := normalizePEMLabel(data[begin[2]:begin[3]])
		kind, known := pemPrivateKeyLabels[label]
		if !known {
			// The label may still turn out to name an encrypted key; that is
			// decided from the block's headers below.
			kind = pemLabel{format: "unknown", ssh: true}
		}

		windowEnd := len(data)
		if begin[1]+maxPEMBlockSize < windowEnd {
			windowEnd = begin[1] + maxPEMBlockSize
		}
		window := data[begin[1]:windowEnd]

		for _, end := range endPEMPat.FindAllStringSubmatchIndex(window, -1) {
			if normalizePEMLabel(window[end[2]:end[3]]) != label {
				continue
			}

			// The block may sit inside a Go, JSON or YAML string, where its
			// line breaks are written as escape sequences. Normalize turns
			// those back into line breaks before the body is checked.
			body, headers, ok := cleanPEMBody(Normalize(window[:end[0]]))
			if !ok {
				break
			}

			// A label this detector does not know is still a private key when
			// the block declares itself encrypted in its headers, which is how
			// legacy PEM marks a passphrase-protected key. Its container is
			// reported as unknown, and the passphrase path reports the finding.
			if !known && !hasEncryptedHeader(headers) {
				break
			}

			blocks = append(blocks, pemBlock{
				raw:     data[begin[0] : begin[1]+end[1]],
				label:   label,
				format:  kind.format,
				ssh:     kind.ssh,
				body:    body,
				headers: headers,
			})
			break
		}
	}

	return blocks
}

// normalizePEMLabel upper-cases a label and collapses its whitespace so that
// "OpenVPN Static key V1" and "OPENVPN  STATIC KEY V1" name the same format.
func normalizePEMLabel(label string) string {
	return strings.Join(strings.Fields(strings.ToUpper(label)), " ")
}

// cleanPEMBody strips the header lines and whitespace from a block body and
// checks that what remains is base64. Requiring the body to be base64 is what
// keeps a header mentioned in prose, or a block that carries no key material,
// from being reported (issue #2507).
func cleanPEMBody(body string) (core string, headers []string, ok bool) {
	var b strings.Builder

	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// Header lines look like "Proc-Type: 4,ENCRYPTED", "DEK-Info: ..."
		// or the SSH2 format's "Comment: ...". Base64 never contains a colon.
		//
		// A block flattened onto one line carries its headers and its body on
		// that line, so a header is only taken up to the end of its value: the
		// rest of the line is checked again instead of being dropped with it.
		for {
			name, rest, found := strings.Cut(line, ":")
			if !found || !isPEMHeaderName(name) {
				break
			}
			header, remainder := line, ""
			if !headerTakesRestOfLine(name) {
				rest = strings.TrimSpace(rest)
				if value, tail, ok := strings.Cut(rest, " "); ok {
					header, remainder = name+":"+value, strings.TrimSpace(tail)
				}
			}
			headers = append(headers, strings.TrimSpace(header))
			line = remainder
			if line == "" {
				break
			}
		}
		if line == "" {
			continue
		}
		// A key whose newlines were replaced by spaces keeps the whole body
		// on one line, so whitespace inside a line is dropped as well.
		b.WriteString(strings.Map(dropPEMSpace, line))
	}

	core = b.String()
	if core == "" {
		return "", nil, false
	}
	for i := 0; i < len(core); i++ {
		if !isPEMBase64Byte(core[i]) {
			return "", nil, false
		}
	}

	return core, headers, true
}

// dropPEMSpace removes the whitespace a PEM body may be split by. Base64 and
// hex never contain it.
func dropPEMSpace(r rune) rune {
	switch r {
	case ' ', '\t', '\r', '\n':
		return -1
	default:
		return r
	}
}

// hasEncryptedHeader reports whether the block's headers mark it as a legacy
// passphrase-protected PEM key ("Proc-Type: 4,ENCRYPTED").
func hasEncryptedHeader(headers []string) bool {
	for _, header := range headers {
		name, value, found := strings.Cut(header, ":")
		if !found || !strings.EqualFold(strings.TrimSpace(name), "Proc-Type") {
			continue
		}
		if strings.Contains(strings.ToUpper(value), "ENCRYPTED") {
			return true
		}
	}
	return false
}

// headerTakesRestOfLine reports whether a header's value runs to the end of
// the line, which is true for the free-text headers a block can carry. The
// encoding headers are followed by a single value and then, in a flattened
// block, by the next header or the body.
func headerTakesRestOfLine(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "proc-type", "dek-info":
		return false
	default:
		return true
	}
}

// isPEMHeaderName reports whether name is shaped like a PEM header name, which
// is a run of letters, digits and hyphens ("Proc-Type", "DEK-Info").
func isPEMHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-':
		default:
			return false
		}
	}
	return true
}

// isPEMBase64Byte reports whether c can appear in a PEM body. The hex bodies
// the OpenVPN formats use are a subset of this alphabet.
func isPEMBase64Byte(c byte) bool {
	switch {
	case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		return true
	case c == '+', c == '/', c == '=':
		return true
	default:
		return false
	}
}
