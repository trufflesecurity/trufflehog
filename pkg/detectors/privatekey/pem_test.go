package privatekey

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

// The blocks below are shaped like the containers issue #2507 lists as missed.
// Their bodies are random base64 (hex for the OpenVPN static key) of the right
// size, so the tests describe a format instead of carrying key material that
// could be used.
var (
	pgpPrivateKeyBlock = `-----BEGIN PGP PRIVATE KEY BLOCK-----

pTyGJMuHbEL31IeL2HPcHyGcFRl1SPnXNYvMIHa/2o76umfXfKm/r5kJP1VrT+1F
Jors/6ILi8IHn5kxsC7tVO/HbkQfyy/KV5zjR3j1twdTKWTddB+XhkAS1voQG6yy
zyN9zHYIa4UOrGNATMuDJawTgsu8PO+799nKSNrh9UCauSDmLhuVtcqcYezdZ/tD
Dj8hYs5suKcNd8Zra9A9sKPxZ9W3qLy7zKUVQDT7S8sTQCBNR3YbDgbleph1QHt6
1QTC4XATWS8PHp9NHfYjFM5DI4pZj59fhZ5R1Py4oJe2JbmPTuSgR7cMy+UcU3zr
1ZtoLuCr64CxqlIOdNKhiFXiQ2hzT/pLjHX2JiCLhKcIhP6Br1iQFeOU
=hGXZ
nnal5WisCgEBCY8f5N3/ynbdrZRzsGQBJg3
-----END PGP PRIVATE KEY BLOCK-----`

	openvpnStaticKey = `-----BEGIN OpenVPN Static key V1-----
8341993ae12ebf9e9c7ae024e1e98056
a0db2a15f8422a69a32612a838ee85ab
48c61880c4912a213052eda63c5cba32
749c2a7ade7630ca91c68a36696b1fd2
8717ce5fd939297d6e6e93c83096658f
5952c27d909cfe9bd9559820a2b62236
b88c8c096e96661faed4c610ef1befef
1a19a8430c9d7baba9748d2c67f1421b
ef2319c8a0a60a9bc6c62340292b72e3
ee3fca8229ed33cb501cf357a34e006c
8488539ce4130efdc995a16f46bee52e
89c3d9ccaf0019b7590f2728e98c5256
ae13cc2bda69bdbd3e16734e7e2472a4
b9179dd5a0139e6d91c336de00668865
0b0686c56f6973e8d845f81088d09c89
a690fd845e156d19f59a93140a0ee2df
-----END OpenVPN Static key V1-----`

	openvpnTLSCryptV2ClientKey = `-----BEGIN OpenVPN tls-crypt-v2 client key-----
8h/WvlJJ47hVjrRwVvYqwrc9WH3aMrXXzw5afgRS1mGfvoz8Kl8HaTcRLK+jIuUe
BxysaRgGPTk9bYOXZau70weGrbaJWOpaNUWbbVSDJiufs3zPbdiWZTBS7TdA1g33
+oPyjnuFQySuHfF1EULmc1uGGW5rtILu0F3yzXaFTAnYXtDDlUQuJGkqTioqtAF+
DDjwaNcQY4GyQM+VmNQZ7IcyDkl+Gd0zDaMT14PN/sKeEbJlPdUAIzgNdfBNok+i
odDbiCBKqnw=
-----END OpenVPN tls-crypt-v2 client key-----`

	ssh2EncryptedPrivateKey = `---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----
Comment: "test key"
qyKx/KC9cqWH1iFCKP/JY5ZStT8W7Y2tbib/cGVJ/7gx0A5AMvZcOUXr3AcjoqTky19s2Q
35xPTlE1HFYQDkZ2ZDwNn3rGaXUNbrvcENfWGOrHN2ekhiO2zZqLYkwnJbCNZWYWV/Mfup
fBq0B4slJcL93gtaWNPvElp0QH7mX5uXCVtgi0rzegbF3y2FuGxcySLYDY+dH4oAqb530k
w61WELB4rfZjNBW5fhsLSLZDHqmmPc/kH8fnIU3hzLoEBw5kkSR5aNJV499FFiN6N0DVhW
9sEP3ZAmDbNLuk1ZqEjG8Ks0aC3GjH7K3kxtdi1Ygxn44tutuwAZbdUi8eD1e6yDFUSCIL
jiDciDCay/zBVDatXSVupnL5gfIWeVSNugYQUQm+rKDQ+K8sHN
---- END SSH2 ENCRYPTED PRIVATE KEY ----`

	yubikeyPIVPrivateKey = `-----BEGIN YUBIKEY PIV PRIVATE KEY-----
575YX8XM5mSLFy5UBIHEYeD7p4Zdl/AK6j0KgodkDINzNlxICAbaG8wy1JZirLnq
B0PRfMBH7+WY5YQ1xOy1bAimCaXyMFSb4hBqlxJJLafBvv6Q9RxXTndfYUZx9K1G
NNEgeyg1+lWIQd9JjbaCIi05fHFWkvQLuR5qREC8tnECJ9InoRJJ5vFQrtK8J1D/
BwwBJKLOg1qx647KDnL9CdO/+gBvmSZVr4/epzgZ3ZbxcoaR
-----END YUBIKEY PIV PRIVATE KEY-----`
)

// TestPrivatekey_AdditionalFormats covers the private key containers the
// detector reported nothing for: a PGP key, the RFC 4716 SSH2 format, a
// YubiKey PIV key and the two OpenVPN key formats. None of them can be decoded
// by x/crypto/ssh, so each is expected as an unverified finding that names its
// container.
func TestPrivatekey_AdditionalFormats(t *testing.T) {
	tests := []struct {
		name   string
		key    string
		format string
	}{
		{"pgp private key block", pgpPrivateKeyBlock, "pgp"},
		{"openvpn static key", openvpnStaticKey, "openvpn-static-key"},
		{"openvpn tls-crypt-v2 client key", openvpnTLSCryptV2ClientKey, "openvpn-tls-crypt-v2"},
		{"ssh2 encrypted private key", ssh2EncryptedPrivateKey, "ssh2"},
		{"yubikey piv private key", yubikeyPIVPrivateKey, "yubikey-piv"},
	}

	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := fmt.Sprintf("%s = '%s'", keyword, test.key)

			if matches := ahoCorasickCore.FindDetectorMatches([]byte(input)); len(matches) == 0 {
				t.Fatalf("keywords %v did not match a %s", d.Keywords(), test.name)
			}

			results, err := d.FromData(context.Background(), false, []byte(input))
			if err != nil {
				t.Fatalf("FromData error = %v", err)
			}
			if len(results) != 1 {
				t.Fatalf("expected 1 result for a %s, got %d", test.name, len(results))
			}
			if got := results[0].ExtraData["key_format"]; got != test.format {
				t.Errorf("expected key_format %q, got %q", test.format, got)
			}
			if results[0].Verified {
				t.Errorf("expected the finding to be unverified")
			}
		})
	}
}

// TestPrivatekey_FlattenedKeyReported covers #2338, which the issue lists as a
// key "formatted differently": a key whose newlines were replaced by spaces is
// not valid PEM until its body is wrapped again.
func TestPrivatekey_FlattenedKeyReported(t *testing.T) {
	d := Scanner{}
	flattened := strings.ReplaceAll(strings.TrimSpace(validPattern), "\n", " ")
	input := fmt.Sprintf("%s = '%s'", keyword, flattened)

	results, err := d.FromData(context.Background(), false, []byte(input))
	if err != nil {
		t.Fatalf("FromData error = %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result for a flattened key, got %d", len(results))
	}
	raw := string(results[0].Raw)
	if !strings.HasPrefix(raw, "-----BEGIN RSA PRIVATE KEY-----\n") {
		t.Errorf("expected the reported key to be wrapped as PEM, got %q", raw[:min(len(raw), 80)])
	}
}

// TestPrivatekey_FlattenedEncryptedKeyReported covers the case a review of the
// first version of this change caught: a passphrase-protected key whose line
// breaks were replaced by spaces parses only after it is wrapped again, and
// that second parse reports the passphrase rather than a key. The rewrite has
// to be kept, or the finding is dropped instead of reaching the crack path.
func TestPrivatekey_FlattenedEncryptedKeyReported(t *testing.T) {
	d := Scanner{}
	// A short encrypted body keeps the crack walk to one failing attempt: the
	// point of the test is that the finding is not dropped, not the walk.
	flattened := "-----BEGIN OPENSSH PRIVATE KEY----- " +
		"Proc-Type: 4,ENCRYPTED DEK-Info: DES-EDE3-CBC,0123456789ABCDEF QUJD " +
		"-----END OPENSSH PRIVATE KEY-----"
	input := fmt.Sprintf("%s = '%s'", keyword, flattened)

	results, err := d.FromData(context.Background(), false, []byte(input))
	if err != nil {
		t.Fatalf("FromData error = %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result for a flattened encrypted key, got %d", len(results))
	}
	if results[0].ExtraData["encrypted"] != "true" {
		t.Errorf("expected ExtraData[\"encrypted\"] = \"true\", got %q", results[0].ExtraData["encrypted"])
	}
}

// legacyEncryptedRSAKey is a throwaway RSA key in the legacy PEM form, where
// the cipher is named in Proc-Type and DEK-Info headers. Its passphrase is
// "123456", which is in the detector's wordlist, so the crack walk has to
// recover it.
var legacyEncryptedRSAKey = `-----BEGIN RSA PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: AES-128-CBC,99564B4A7C0B2F2EAF6EE65DA187EE3F

cy6RRi0IUFPeZiSQX29qFcR7CO/q62JyA9hVEDpNL0hNfyzJqLb2ERpD+/ia2wav
YxJtKSCJdj6fEPsZiVO9Eli2QgFjGz3e37W+4KWlHOXC0GgkRsvnlgrTCcGB2sTn
dPSyZgiuMkWso7/WquidIBeQeHx0xnVBOXENnIsuYI+laeUBvRhTauOMfo5mcHrZ
Gz1XKDAfNCoMvXqGmdrkmhmmhB2WIUpX3HEb4hskPZEEdzQiew+xRi2uJ5/BtOwh
2fCQx0XYI8MnvXWDgxG5UJM5OmBe0n9P5itrKU2wXjlWmxsaCAW+aZJ6h10gdpSn
vXNbC77pmS/dxUDIJcwmW0Zpw9KEiSDBYRAbrsYZs4WPrfRUirsHswQZlM+cQpjt
rB7T9+3E0pG9HYBv3tT9a/F9JPDhh/GqhA+pv4XmzOvmO4pZdkpbBwHHhD1DFv3h
21R890BmZho1h7LMkF6AGDpCLg53Njdpl273alkxXq+MrvUb3+xIjGFMZQSfTjci
2caBcKiBdBkS6lPy3YI2Y7UMAixeaNSp+aW5++/tPAvnHlAtyFwxgPEbll3FEQtw
QGMyMyQyVdXAAbKiHDZW0m6Cf35BBAFXc2wxQD+HOO3oWxLms9yU8UAe1PoSEb8s
TK4/gIkfG+zoXJo67W3m1c4pInYOS+g2UL0Sx5N+drx5egd0dpABSDXkGXh1Vb9Y
vlde3BG+gkIUtUtZu1uS6WQ3004HbbOxGBqFRwHNbGIMYW+DTM5dgUzOroN2ERHO
gyJ4Gr1RhUDteAadez5s7nvmFtYIMMReiXgZyUKhib8e/BmN45TOO37uas43gO78
-----END RSA PRIVATE KEY-----`

// TestPrivatekey_FlattenedLegacyEncryptedKeyCracked covers the second half of
// the flattened-key case: a legacy encrypted block whose headers and body were
// flattened onto one line is read by encoding/pem as headers alone. The block
// has to be rebuilt before the passphrase walk, or the key is reported but can
// never be decrypted, even with the right passphrase.
func TestPrivatekey_FlattenedLegacyEncryptedKeyCracked(t *testing.T) {
	lines := strings.Split(strings.TrimSpace(legacyEncryptedRSAKey), "\n")
	flattened := lines[0] + "\n" + strings.Join(lines[1:len(lines)-1], " ") + "\n" + lines[len(lines)-1]
	input := fmt.Sprintf("%s = '%s'", keyword, flattened)

	results, err := Scanner{}.FromData(context.Background(), false, []byte(input))
	if err != nil {
		t.Fatalf("FromData error = %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result for a flattened legacy encrypted key, got %d", len(results))
	}
	if got := results[0].ExtraData["cracked_encryption_passphrase"]; got != "true" {
		t.Errorf("expected the passphrase to be recovered, got %q", got)
	}
}

// TestPrivatekey_FlattenedHeadersWithBody checks that a header sharing its line
// with the body does not swallow the body: "Proc-Type" and "DEK-Info" carry a
// single value, and what follows them is the key.
func TestPrivatekey_FlattenedHeadersWithBody(t *testing.T) {
	d := Scanner{}
	key := "-----BEGIN RSA PRIVATE KEY-----\n" +
		"Proc-Type: 4,ENCRYPTED DEK-Info: DES-EDE3-CBC,0123456789ABCDEF " +
		strings.Repeat("QUJD", 16) + "\n" +
		"-----END RSA PRIVATE KEY-----"
	input := fmt.Sprintf("%s = '%s'", keyword, key)

	results, err := d.FromData(context.Background(), false, []byte(input))
	if err != nil {
		t.Fatalf("FromData error = %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result for a flattened encrypted block, got %d", len(results))
	}
	if results[0].ExtraData["encrypted"] != "true" {
		t.Errorf("expected the finding to be marked encrypted, got %q", results[0].ExtraData["encrypted"])
	}
}

// TestPrivatekey_NoKeyMaterialNotReported guards the other half of #2507: the
// body has to look like key material. Prose that mentions a header, a block
// with an empty body, and a block whose body is not base64 are not findings.
func TestPrivatekey_NoKeyMaterialNotReported(t *testing.T) {
	filler := strings.Repeat("MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4W", 2)

	tests := []struct {
		name  string
		input string
	}{
		{
			name:  "header mentioned in prose",
			input: "private key\nWrite -----BEGIN RSA PRIVATE KEY----- at the top of the file.",
		},
		{
			name:  "begin and end with no body",
			input: "private key\n-----BEGIN RSA PRIVATE KEY-----\n-----END RSA PRIVATE KEY-----",
		},
		{
			name:  "body that is not base64",
			input: "private key\n-----BEGIN RSA PRIVATE KEY-----\nthis is prose, not key material\n-----END RSA PRIVATE KEY-----",
		},
		{
			name:  "labels that do not match",
			input: "private key\n-----BEGIN RSA PRIVATE KEY-----\n" + filler + "\n-----END EC PRIVATE KEY-----",
		},
		{
			name:  "label that is not a private key",
			input: "private key\n-----BEGIN FOO PRIVATE KEY-----\n" + filler + "\n-----END FOO PRIVATE KEY-----",
		},
	}

	d := Scanner{}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			results, err := d.FromData(context.Background(), false, []byte(test.input))
			if err != nil {
				t.Fatalf("FromData error = %v", err)
			}
			if len(results) != 0 {
				t.Fatalf("expected no findings, got %d", len(results))
			}
		})
	}
}

// TestCleanPEMBody checks that header lines are dropped and that a body which
// is not base64 is rejected.
func TestCleanPEMBody(t *testing.T) {
	body := "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF\n\n" + strings.Repeat("QUJD", 24) + "\n"

	core, headers, ok := cleanPEMBody(body)
	if !ok {
		t.Fatalf("expected the body to be accepted")
	}
	if core != strings.Repeat("QUJD", 24) {
		t.Errorf("unexpected core %q", core)
	}
	if len(headers) != 2 {
		t.Errorf("expected 2 header lines, got %d", len(headers))
	}

	if _, _, ok := cleanPEMBody("  \n\t\n"); ok {
		t.Errorf("expected an empty body to be rejected")
	}
	if _, _, ok := cleanPEMBody(strings.Repeat("A", 64) + " not/valid!"); ok {
		t.Errorf("expected a body with non-base64 characters to be rejected")
	}
}

// TestFindPEMPrivateKeys_UnknownEncryptedLabel checks that a label this
// detector does not know is still found when the block declares itself
// encrypted, and is left alone when it does not.
func TestFindPEMPrivateKeys_UnknownEncryptedLabel(t *testing.T) {
	encrypted := "-----BEGIN ACME PRIVATE KEY-----\n" +
		"Proc-Type: 4,ENCRYPTED\n" +
		"DEK-Info: DES-EDE3-CBC,0123456789ABCDEF\n\n" +
		"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n" +
		"-----END ACME PRIVATE KEY-----"
	plain := "-----BEGIN ACME PRIVATE KEY-----\nQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n-----END ACME PRIVATE KEY-----"

	blocks := findPEMPrivateKeys(encrypted)
	if len(blocks) != 1 {
		t.Fatalf("expected the encrypted block to be found, got %d", len(blocks))
	}
	if blocks[0].format != "unknown" || !blocks[0].ssh {
		t.Errorf("expected an unknown, parseable container, got %+v", blocks[0])
	}
	if blocks := findPEMPrivateKeys(plain); len(blocks) != 0 {
		t.Errorf("expected a plain block with an unknown label to be ignored, got %d", len(blocks))
	}
}

// TestPEMBlockCanonical checks that a flattened body is written back out with
// the 64-column wrapping PEM encoders use.
func TestPEMBlockCanonical(t *testing.T) {
	block := pemBlock{
		label: "RSA PRIVATE KEY",
		body:  strings.Repeat("A", 130),
	}

	want := "-----BEGIN RSA PRIVATE KEY-----\n" +
		strings.Repeat("A", 64) + "\n" +
		strings.Repeat("A", 64) + "\n" +
		"AA\n" +
		"-----END RSA PRIVATE KEY-----\n"
	if got := block.canonical(); got != want {
		t.Errorf("unexpected canonical block:\n%s", got)
	}
}
