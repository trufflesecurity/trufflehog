package privatekey

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	logContext "github.com/trufflesecurity/trufflehog/v3/pkg/context"
)

// loadFixture reads a throwaway key from testdata. See testdata/README.md:
// every fixture was generated for these tests and none is a real key.
func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)
	return b
}

// fixtureToken returns a fixture the way production sees it: normalized
// like a regex match inside FromData.
func fixtureToken(t *testing.T, name string) []byte {
	t.Helper()
	return []byte(Normalize(string(loadFixture(t, name))))
}

// wordlistPosition returns the 1-based attempt count at which crack should
// recover passphrase, or 0 when the passphrase is not in the wordlist.
func wordlistPosition(passphrase string) int {
	for i, p := range passphrases {
		if string(p) == passphrase {
			return i + 1
		}
	}
	return 0
}

// u32be encodes a big-endian uint32.
func u32be(n uint32) []byte {
	out := make([]byte, 4)
	binary.BigEndian.PutUint32(out, n)
	return out
}

// wrapOpenSSHPEM armors a key body the way ssh-keygen writes it.
func wrapOpenSSHPEM(t *testing.T, body []byte) []byte {
	t.Helper()
	encoded := base64.StdEncoding.EncodeToString(body)
	var out strings.Builder
	out.WriteString("-----BEGIN OPENSSH PRIVATE KEY-----\n")
	for len(encoded) > 70 {
		out.WriteString(encoded[:70] + "\n")
		encoded = encoded[70:]
	}
	out.WriteString(encoded + "\n")
	out.WriteString("-----END OPENSSH PRIVATE KEY-----\n")
	return []byte(out.String())
}

// crackLogEntry is one captured log call.
type crackLogEntry struct {
	level         int
	msg           string
	err           error
	keysAndValues []any
}

// fieldsMap pairs up the alternating key/value arguments of a log call.
func (e crackLogEntry) fieldsMap() map[string]any {
	m := make(map[string]any, len(e.keysAndValues)/2)
	for i := 0; i+1 < len(e.keysAndValues); i += 2 {
		if k, ok := e.keysAndValues[i].(string); ok {
			m[k] = e.keysAndValues[i+1]
		}
	}
	return m
}

// crackLogCore is the shared state of a sink and every sink derived from
// it through WithValues/WithName.
type crackLogCore struct {
	mu      sync.Mutex
	entries []crackLogEntry
}

func (c *crackLogCore) findMsg(msg string) (crackLogEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.entries {
		if e.msg == msg {
			return e, true
		}
	}
	return crackLogEntry{}, false
}

func (c *crackLogCore) countMsg(msg string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, e := range c.entries {
		if e.msg == msg {
			n++
		}
	}
	return n
}

// renderAll flattens every captured entry into one searchable string, the
// way a real sink would emit it, so leak assertions cover everything
// logged during the test.
func (c *crackLogCore) renderAll() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var b strings.Builder
	for _, e := range c.entries {
		fmt.Fprintf(&b, "%v %v", e.msg, e.err)
		for _, v := range e.keysAndValues {
			fmt.Fprintf(&b, " %v", v)
		}
	}
	return b.String()
}

// crackLogSink captures log entries for assertions. Enabled always returns
// true so V(2) lines reach the entries even though the default logger
// would filter them.
type crackLogSink struct {
	core  *crackLogCore
	bound []any
}

func newCrackLogSink() *crackLogSink {
	return &crackLogSink{core: &crackLogCore{}}
}

func (s *crackLogSink) Init(logr.RuntimeInfo) {}

func (s *crackLogSink) Enabled(int) bool { return true }

func (s *crackLogSink) Info(level int, msg string, kvs ...any) {
	s.record(level, msg, nil, kvs)
}

func (s *crackLogSink) Error(err error, msg string, kvs ...any) {
	s.record(-1, msg, err, kvs)
}

func (s *crackLogSink) record(level int, msg string, err error, kvs []any) {
	all := append(append([]any(nil), s.bound...), kvs...)
	s.core.mu.Lock()
	defer s.core.mu.Unlock()
	s.core.entries = append(s.core.entries, crackLogEntry{level: level, msg: msg, err: err, keysAndValues: all})
}

func (s *crackLogSink) WithValues(kvs ...any) logr.LogSink {
	return &crackLogSink{core: s.core, bound: append(append([]any(nil), s.bound...), kvs...)}
}

func (s *crackLogSink) WithName(string) logr.LogSink { return s }

// crackSampleCount reads the _count series of the crack duration histogram
// for one label combination: the number of observations recorded so far.
func crackSampleCount(t *testing.T, format, rounds string) uint64 {
	t.Helper()
	observer := crackDuration.WithLabelValues(format, rounds)
	metric, ok := observer.(prometheus.Metric)
	require.True(t, ok, "histogram observer must expose its metric for reading")
	pb := &dto.Metric{}
	require.NoError(t, metric.Write(pb))
	return pb.GetHistogram().GetSampleCount()
}

// crackAttemptCount reads the crack attempts counter for one label
// combination: the cumulative passphrase attempts recorded so far.
func crackAttemptCount(t *testing.T, format, rounds string) float64 {
	t.Helper()
	pb := &dto.Metric{}
	require.NoError(t, crackAttemptsTotal.WithLabelValues(format, rounds).Write(pb))
	return pb.GetCounter().GetValue()
}

// crackAttemptTotal sums the attempts counter across every label
// combination, so zero-delta assertions cannot pass vacuously on one
// expected child while a regression increments another.
func crackAttemptTotal(t *testing.T) float64 {
	t.Helper()
	ch := make(chan prometheus.Metric, 16)
	go func() {
		crackAttemptsTotal.Collect(ch)
		close(ch)
	}()
	var total float64
	for m := range ch {
		pb := &dto.Metric{}
		require.NoError(t, m.Write(pb))
		total += pb.GetCounter().GetValue()
	}
	return total
}

// crackLabelValues collects every label value the crack metrics carry, so
// leak assertions can check that no secret material became a label.
func crackLabelValues(t *testing.T) []string {
	t.Helper()
	ch := make(chan prometheus.Metric, 16)
	go func() {
		crackDuration.Collect(ch)
		crackAttemptsTotal.Collect(ch)
		close(ch)
	}()
	var values []string
	for metric := range ch {
		pb := &dto.Metric{}
		require.NoError(t, metric.Write(pb))
		for _, label := range pb.GetLabel() {
			values = append(values, label.GetValue())
		}
	}
	return values
}

// assertLabelsBounded pins the label surface of the crack metrics: the
// label names and value sets are compatibility commitments (dashboards
// hard-code them), so every series that exists must stay inside the
// bounded sets regardless of which outcome paths have run.
func assertLabelsBounded(t *testing.T) {
	t.Helper()
	allowedValues := map[string]struct{}{
		"openssh": {},
		"pkcs1":   {},
		"pkcs8":   {},
		"sec1":    {},
		"unknown": {},
		"<=16":    {},
		"<=256":   {},
		">256":    {},
	}
	ch := make(chan prometheus.Metric, 32)
	go func() {
		crackDuration.Collect(ch)
		crackAttemptsTotal.Collect(ch)
		close(ch)
	}()
	for m := range ch {
		pb := &dto.Metric{}
		require.NoError(t, m.Write(pb))
		for _, label := range pb.GetLabel() {
			assert.Contains(t, allowedValues, label.GetValue(), "crack metric label value outside the bounded set")
			assert.Contains(t, map[string]struct{}{"format": {}, "kdf_rounds": {}}, label.GetName(), "crack metric label name outside the bounded set")
		}
	}
}

// assertNoSecretMaterialLeaked is the hygiene contract of the crack
// instrumentation: the key bytes (whose base64 body embeds the salt), the
// salt itself, and the passphrase must appear in no log output and no
// metric label value - including on the cracked path, where the passphrase
// is a live value in the process.
func assertNoSecretMaterialLeaked(t *testing.T, sink *crackLogSink, key []byte, passphrase string) {
	t.Helper()
	rendered := sink.core.renderAll()

	// The full key: any appearance of its base64 body means key bytes
	// reached the log.
	var body strings.Builder
	for _, line := range strings.Split(string(key), "\n") {
		if !strings.Contains(line, "PRIVATE KEY") && !strings.Contains(line, "Proc-Type") && !strings.Contains(line, "DEK-Info") {
			body.WriteString(strings.TrimSpace(line))
		}
	}
	assert.NotContains(t, rendered, body.String(), "log output must not contain the key")

	block, _ := pem.Decode(key)
	if block != nil && bytes.HasPrefix(block.Bytes, []byte(privateKeyAuthMagic)) {
		salt := fixtureSalt(t, key)
		assert.NotContains(t, rendered, string(salt), "log output must not contain the KDF salt")
		assert.NotContains(t, rendered, hex.EncodeToString(salt), "log output must not contain the KDF salt in hex")
		assert.NotContains(t, rendered, base64.StdEncoding.EncodeToString(salt), "log output must not contain the KDF salt in base64")
	}
	if passphrase != "" {
		assert.NotContains(t, rendered, passphrase, "log output must not contain the passphrase")
	}
	for _, labelValue := range crackLabelValues(t) {
		assert.NotContains(t, labelValue, passphrase, "metric labels must not contain the passphrase")
		assert.NotContains(t, labelValue, body.String(), "metric labels must not contain the key")
	}
	assertLabelsBounded(t)
}

// fixtureSalt extracts the bcrypt salt from an OpenSSH fixture. It
// duplicates the header walk on purpose: the metadata helpers deliberately
// never return key material, so the test needs its own reader to know
// what must not leak.
func fixtureSalt(t *testing.T, key []byte) []byte {
	t.Helper()
	block, _ := pem.Decode(key)
	require.NotNil(t, block, "fixture must be PEM")
	b := block.Bytes
	require.True(t, bytes.HasPrefix(b, []byte(privateKeyAuthMagic)), "fixture must be OpenSSH format")
	b = b[len(privateKeyAuthMagic):]
	readField := func() []byte {
		require.GreaterOrEqual(t, len(b), 4)
		n := binary.BigEndian.Uint32(b[:4])
		b = b[4:]
		require.GreaterOrEqual(t, len(b), int(n))
		v := b[:n]
		b = b[n:]
		return v
	}
	readField() // ciphername
	readField() // kdfname
	kdfOptions := readField()
	require.GreaterOrEqual(t, len(kdfOptions), 4)
	saltLen := binary.BigEndian.Uint32(kdfOptions[:4])
	require.GreaterOrEqual(t, len(kdfOptions), int(4+saltLen))
	return kdfOptions[4 : 4+saltLen]
}

// findCrackLogEntry returns the single crack log line captured by sink and
// fails the test when it is missing or duplicated.
func findCrackLogEntry(t *testing.T, sink *crackLogSink) crackLogEntry {
	t.Helper()
	require.Equal(t, 1, sink.core.countMsg(crackLogMsg), "expected exactly one crack log line per encrypted key")
	entry, ok := sink.core.findMsg(crackLogMsg)
	require.True(t, ok, "expected the crack log line to be captured")
	return entry
}

func Test_crackMetricLabels(t *testing.T) {
	tests := []struct {
		name   string
		key    []byte
		format string
		rounds string
	}{
		{
			name:   "OpenSSH at the default round count",
			key:    fixtureToken(t, "encrypted_openssh_ed25519_a16"),
			format: "openssh",
			rounds: "<=16",
		},
		{
			name:   "OpenSSH above the crack cap",
			key:    fixtureToken(t, "encrypted_openssh_ed25519_a2048"),
			format: "openssh",
			rounds: ">256",
		},
		{
			name:   "legacy PKCS1 PEM",
			key:    fixtureToken(t, "encrypted_pem_rsa"),
			format: "pkcs1",
			rounds: "unknown",
		},
		{
			name:   "not PEM at all",
			key:    []byte("definitely not a key"),
			format: "unknown",
			rounds: "unknown",
		},
		{
			// An OpenSSH-typed block whose body is shorter than the
			// magic. x/crypto's ParseRawPrivateKey reports keys carrying a
			// legacy ENCRYPTED header as passphrase-protected without
			// inspecting the body, so this exact shape reaches
			// crackMetricLabels through the Crack walk - the label reader
			// must fail closed, not slice out of range.
			name: "OpenSSH-typed block with a body shorter than the magic",
			key: []byte(`-----BEGIN OPENSSH PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: DES-EDE3-CBC,0123456789ABCDEF

QUJD
-----END OPENSSH PRIVATE KEY-----
`),
			format: "openssh",
			rounds: "unknown",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			format, rounds := crackMetricLabels(tt.key)
			assert.Equal(t, tt.format, format)
			assert.Equal(t, tt.rounds, rounds)
		})
	}
}

// Test_crackMetricLabels_tracks_xcrypto_writer pins the label reader
// against x/crypto's own writer: MarshalPrivateKeyWithPassphrase emits a
// bcrypt-protected key at 16 rounds, and the labels must read it without
// the mirror structs drifting from the library's private ones.
func Test_crackMetricLabels_tracks_xcrypto_writer(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err, "generating key")
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("passphrase"))
	require.NoError(t, err, "marshaling key")

	format, rounds := crackMetricLabels(pem.EncodeToMemory(block))
	assert.Equal(t, "openssh", format)
	assert.Equal(t, "<=16", rounds)
}

// errAfterContext implements the minimum context.Context surface for
// Crack's deadline check: Err() reports nil for the first callsBeforeDone
// calls, then the context is done. Crack consults Err() once per loop
// iteration, so the stub makes the abort land after a known number of
// attempts.
type errAfterContext struct {
	callsBeforeDone int
	calls           int
}

func (c *errAfterContext) Deadline() (time.Time, bool) { return time.Time{}, false }
func (c *errAfterContext) Done() <-chan struct{}       { return nil }
func (c *errAfterContext) Value(any) any               { return nil }

func (c *errAfterContext) Err() error {
	c.calls++
	if c.calls <= c.callsBeforeDone {
		return nil
	}
	return context.Canceled
}

// Test_crack_AttemptsPinnedOnDeadline pins the counter against the walk's
// deadline behavior: a walk whose context is already done must stop before
// the first derivation, and a walk aborted mid-way must have counted the
// attempts it started.
func Test_crack_AttemptsPinnedOnDeadline(t *testing.T) {
	t.Run("done before the walk", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		before := crackAttemptTotal(t)
		_, _, err := Crack(ctx, fixtureToken(t, "encrypted_openssh_ed25519_a16"))
		assert.ErrorIs(t, err, context.Canceled)
		assert.Equal(t, before, crackAttemptTotal(t),
			"a done context must stop the walk before the first attempt")
	})

	t.Run("aborted mid-walk", func(t *testing.T) {
		ctx := &errAfterContext{callsBeforeDone: 1}

		before := crackAttemptTotal(t)
		_, _, err := Crack(ctx, fixtureToken(t, "encrypted_openssh_ed25519_a16"))
		assert.ErrorIs(t, err, context.Canceled)
		assert.Equal(t, float64(1), crackAttemptTotal(t)-before,
			"the walk must start exactly one attempt before noticing the done context")
		assert.Equal(t, crackOutcomeAborted, crackOutcome(err))
		assert.NotErrorIs(t, err, ErrUncrackable)
	})
}

// Test_crack_CountsAttemptsOnDirectCall pins the counter on the exported
// entry point the analyzer calls: a successful crack increments once per
// wordlist position up to and including the winning passphrase.
func Test_crack_CountsAttemptsOnDirectCall(t *testing.T) {
	before := crackAttemptTotal(t)
	_, _, err := Crack(context.Background(), fixtureToken(t, "crackable_openssh_ed25519_a16"))
	require.NoError(t, err)
	assert.Equal(t, float64(wordlistPosition("password")), crackAttemptTotal(t)-before,
		"each passphrase attempt, including the successful one, increments the counter")
}

// Test_crack_CountsAttemptsOnExhaustionDirectCall pins the counter on the
// direct-call exhaustion path. A legacy-PEM key is used so the full
// wordlist walk stays cheap (block-cipher decrypts, not bcrypt); the
// expensive uncrackable-OpenSSH case is pinned through FromData by
// TestFromData_CrackMetrics_UncrackableOpenSSH16Rounds.
func Test_crack_CountsAttemptsOnExhaustionDirectCall(t *testing.T) {
	before := crackAttemptTotal(t)
	_, _, err := Crack(context.Background(), fixtureToken(t, "encrypted_pem_rsa"))
	assert.ErrorIs(t, err, ErrUncrackable)
	assert.Equal(t, float64(len(passphrases)), crackAttemptTotal(t)-before,
		"an exhausted walk counts every passphrase attempt")
}

// Test_crack_malformed_kdf_options_refuses_without_attempts pins the
// counter on the fail-closed path: a bcrypt key whose options blob carries
// trailing bytes (salt || rounds || extra) cannot be decrypted by x/crypto
// at any round count, the full-struct fail-closed read refuses it before
// any attempt, and the counter records none.
func Test_crack_malformed_kdf_options_refuses_without_attempts(t *testing.T) {
	salt := string(bytes.Repeat([]byte{0xA5}, 16))
	// KdfOpts is salt || rounds(1) || a trailing 1: a reader taking the
	// count from the blob's tail would see an in-cap value and spend
	// attempts on a key no one can decrypt. ssh.Unmarshal rejects the blob
	// outright, so the fail-closed path refuses it instead. The body is
	// marshaled from the real mirror struct so the cap check's full-struct
	// parse succeeds and reaches the options-blob check.
	kdfOptsBlob := string(ssh.Marshal(kdfOpts{Salt: salt, Rounds: 1})) + "\x00\x00\x00\x01"
	crafted := wrapOpenSSHPEM(t, append([]byte(privateKeyAuthMagic), ssh.Marshal(&openSSHEncryptedPrivateKey{
		CipherName:   "aes256-ctr",
		KdfName:      "bcrypt",
		KdfOpts:      kdfOptsBlob,
		NumKeys:      1,
		PubKey:       []byte("ignored"),
		PrivKeyBlock: []byte("ignored"),
	})...))

	before := crackAttemptTotal(t)
	_, _, err := Crack(context.Background(), crafted)
	assert.ErrorIs(t, err, ErrKDFTooExpensive)
	assert.Equal(t, before, crackAttemptTotal(t),
		"the cap refuses the key without spending attempts on it")
}

// Test_crack_zero_rounds_fails_on_first_attempt covers the zero-rounds
// cause: a well-formed options blob declaring zero rounds is under the
// cap (so it is not refused), and x/crypto rejects rounds < 1 on the
// first attempt - the walk ends immediately with that parse error.
func Test_crack_zero_rounds_fails_on_first_attempt(t *testing.T) {
	salt := string(bytes.Repeat([]byte{0xA5}, 16))
	kdfOptsBlob := string(ssh.Marshal(kdfOpts{Salt: salt, Rounds: 0}))
	crafted := wrapOpenSSHPEM(t, append([]byte(privateKeyAuthMagic), ssh.Marshal(&openSSHEncryptedPrivateKey{
		CipherName:   "aes256-ctr",
		KdfName:      "bcrypt",
		KdfOpts:      kdfOptsBlob,
		NumKeys:      1,
		PubKey:       []byte("ignored"),
		PrivKeyBlock: []byte("ignored"),
	})...))

	before := crackAttemptTotal(t)
	_, _, err := Crack(context.Background(), crafted)
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrKDFTooExpensive)
	assert.Equal(t, float64(1), crackAttemptTotal(t)-before,
		"the zero-round key fails its first attempt; nothing more is spent")
}

// Test_crack_hostile_header_fails_fast crafts a key whose header declares
// a 0xFFFFFFFF field length: every read must bounds-check against the
// buffer, and the walk must end on the first attempt's parse failure
// without panicking and without walking the list.
func Test_crack_hostile_header_fails_fast(t *testing.T) {
	body := append([]byte(privateKeyAuthMagic), u32be(0xFFFFFFFF)...)
	body = append(body, bytes.Repeat([]byte{0x41}, 64)...)
	crafted := wrapOpenSSHPEM(t, body)

	before := crackAttemptTotal(t)
	_, _, err := Crack(context.Background(), crafted)
	require.Error(t, err)
	assert.Equal(t, before+1, crackAttemptTotal(t),
		"a hostile header's parse failure stops the walk on the first attempt")
}

// findCrackLog asserts the slim crack log line's exact shape: outcome and
// duration, nothing else - the key's metadata lives on the finding's
// ExtraData, and the per-walk attempt count is deliberately absent (on a
// cracked key it identifies the passphrase's wordlist position).
func findCrackLog(t *testing.T, sink *crackLogSink, wantOutcome string) crackLogEntry {
	t.Helper()
	entry := findCrackLogEntry(t, sink)
	fields := entry.fieldsMap()
	assert.Equal(t, 2, entry.level, "the crack log line must be V(2)")
	assert.Len(t, fields, 2, "the crack log line carries exactly outcome and duration")
	assert.Equal(t, wantOutcome, fields["outcome"])
	assert.NotEmpty(t, fields["duration"])
	return entry
}

func TestFromData_CrackMetrics_CrackedOpenSSH(t *testing.T) {
	sink := newCrackLogSink()
	ctx := logContext.WithLogger(context.Background(), logr.New(sink))
	key := fixtureToken(t, "crackable_openssh_ed25519_a16")

	wantAttempts := wordlistPosition("password")
	require.NotZero(t, wantAttempts, "fixture passphrase must be in the built-in wordlist")

	before := crackSampleCount(t, "openssh", "<=16")
	beforeAttempts := crackAttemptCount(t, "openssh", "<=16")
	results, err := detectors.DetectAndVerify(ctx, Scanner{}, false, key)
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Equal(t, "true", results[0].ExtraData["encrypted"])
	assert.Equal(t, "true", results[0].ExtraData["cracked_encryption_passphrase"])
	assert.Equal(t, before+1, crackSampleCount(t, "openssh", "<=16"),
		"the crack duration histogram should record one observation per encrypted key")
	assert.Equal(t, beforeAttempts+float64(wantAttempts), crackAttemptCount(t, "openssh", "<=16"),
		"each passphrase attempt, including the successful one, increments the counter")

	// The metrics and the finding's metadata describe the same key: the
	// labels come from the same header addKeyMetadata parses.
	assert.Equal(t, "openssh", results[0].ExtraData["key_format"])
	assert.Equal(t, "aes256-ctr", results[0].ExtraData["encryption_cipher"])
	assert.Equal(t, "bcrypt", results[0].ExtraData["encryption_kdf"])
	assert.Equal(t, "16", results[0].ExtraData["encryption_kdf_rounds"])

	assertNoSecretMaterialLeaked(t, sink, key, "password")

	findCrackLog(t, sink, crackOutcomeCracked)
}

func TestFromData_CrackMetrics_UncrackableLegacyPEM(t *testing.T) {
	sink := newCrackLogSink()
	ctx := logContext.WithLogger(context.Background(), logr.New(sink))
	key := fixtureToken(t, "encrypted_pem_rsa")

	// A legacy PEM attempt costs a cheap block cipher decrypt rather than
	// bcrypt, so the full wordlist walk stays fast.
	before := crackSampleCount(t, "pkcs1", "unknown")
	beforeAttempts := crackAttemptCount(t, "pkcs1", "unknown")
	results, err := detectors.DetectAndVerify(ctx, Scanner{}, false, key)
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Equal(t, "true", results[0].ExtraData["encrypted"])
	assert.Equal(t, before+1, crackSampleCount(t, "pkcs1", "unknown"),
		"the uncrackable path must still observe the histogram")
	assert.Equal(t, beforeAttempts+float64(len(passphrases)), crackAttemptCount(t, "pkcs1", "unknown"),
		"an uncrackable key must report a full wordlist walk")

	assertNoSecretMaterialLeaked(t, sink, key, "trufflehog-test-fixture")

	findCrackLog(t, sink, crackOutcomeUncrackable)
}

func TestFromData_CrackMetrics_UncrackableOpenSSH16Rounds(t *testing.T) {
	sink := newCrackLogSink()
	ctx := logContext.WithLogger(context.Background(), logr.New(sink))
	key := fixtureToken(t, "encrypted_openssh_ed25519_a16")

	// The fixture passphrase is not in the wordlist, so this walks all of
	// it at 16 bcrypt rounds - the deliberately-slow case the histogram
	// exists to time. No test ever does this with the 2048-round fixture.
	before := crackSampleCount(t, "openssh", "<=16")
	beforeAttempts := crackAttemptCount(t, "openssh", "<=16")
	results, err := detectors.DetectAndVerify(ctx, Scanner{}, false, key)
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Equal(t, "true", results[0].ExtraData["encrypted"])
	assert.Equal(t, before+1, crackSampleCount(t, "openssh", "<=16"))
	assert.Equal(t, beforeAttempts+float64(len(passphrases)), crackAttemptCount(t, "openssh", "<=16"),
		"a full walk on an uncrackable key counts every attempt")

	assertNoSecretMaterialLeaked(t, sink, key, "trufflehog-test-fixture")

	findCrackLog(t, sink, crackOutcomeUncrackable)
}

// The abort counterpart of the instrumentation family: when the scan
// deadline fires before or during the walk, the log line must say so
// through its outcome, and the finding still surfaces - an encrypted key
// that was never cracked is a real exposure either way.
func TestFromData_CrackMetrics_AbortedWalk(t *testing.T) {
	sink := newCrackLogSink()
	baseCtx, cancel := context.WithCancel(context.Background())
	cancel()
	ctx := logContext.WithLogger(baseCtx, logr.New(sink))
	key := fixtureToken(t, "encrypted_openssh_ed25519_a16")

	before := crackSampleCount(t, "openssh", "<=16")
	beforeAttempts := crackAttemptTotal(t)
	results, err := detectors.DetectAndVerify(ctx, Scanner{}, false, key)
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Equal(t, "true", results[0].ExtraData["encrypted"])
	assert.Equal(t, before+1, crackSampleCount(t, "openssh", "<=16"),
		"an aborted walk still held its worker for the observed time and must stay in the histogram")
	assert.Equal(t, beforeAttempts, crackAttemptTotal(t),
		"a done context must stop the walk before the first attempt")
	// The failure path still attaches the key's metadata to the finding.
	assert.Equal(t, "16", results[0].ExtraData["encryption_kdf_rounds"])

	assertNoSecretMaterialLeaked(t, sink, key, "trufflehog-test-fixture")

	findCrackLog(t, sink, crackOutcomeAborted)
}

func TestFromData_CrackMetrics_FailedOutcome(t *testing.T) {
	sink := newCrackLogSink()
	ctx := logContext.WithLogger(context.Background(), logr.New(sink))

	// A legacy-PEM-shaped block whose encrypted body cannot decrypt: the
	// first passphrase attempt dies on a parse failure rather than a
	// wrong-password error, so the walk stops with outcome "failed" after
	// one attempt. The block type is not one ssh.ParseRawPrivateKey
	// accepts, so the format label is unknown.
	failedKey := []byte(`-----BEGIN ACME PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: DES-EDE3-CBC,0123456789ABCDEF

QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=
-----END ACME PRIVATE KEY-----
`)

	before := crackSampleCount(t, "unknown", "unknown")
	beforeAttempts := crackAttemptTotal(t)
	// Verify does no I/O for a key it couldn't crack; it only reports the
	// crack error, which is why this verifies.
	results, err := detectors.DetectAndVerify(ctx, Scanner{}, true, failedKey)
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Equal(t, "true", results[0].ExtraData["encrypted"])
	assert.Equal(t, before+1, crackSampleCount(t, "unknown", "unknown"),
		"the failed path must still observe the histogram")
	assert.Equal(t, float64(1), crackAttemptTotal(t)-beforeAttempts,
		"a non-password parse failure stops the walk on the first attempt")

	// The parse error itself rides the finding's verification error, and
	// the PEM block type is attacker-influenced input that ssh's error
	// strings can embed; it must not reach the log.
	verr := results[0].VerificationError()
	require.Error(t, verr)
	assert.NotContains(t, sink.core.renderAll(), "ACME")

	findCrackLog(t, sink, crackOutcomeFailed)
}

// The reachability counterpart: x/crypto's ParseRawPrivateKey reports keys
// carrying a legacy ENCRYPTED header as passphrase-protected from the
// header alone, without inspecting the body - so an OpenSSH-typed block
// whose body is shorter than the OpenSSH magic reaches the crack walk.
// The label reader must fail closed to the unknown-rounds label instead of
// panicking on the slice, and the walk must end on the first attempt's
// parse failure.
func TestFromData_CrackMetrics_TruncatedOpenSSHBody(t *testing.T) {
	sink := newCrackLogSink()
	ctx := logContext.WithLogger(context.Background(), logr.New(sink))

	truncated := []byte(`-----BEGIN OPENSSH PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: DES-EDE3-CBC,0123456789ABCDEF

QUJD
-----END OPENSSH PRIVATE KEY-----
`)

	before := crackSampleCount(t, "openssh", "unknown")
	beforeAttempts := crackAttemptTotal(t)
	results, err := detectors.DetectAndVerify(ctx, Scanner{}, false, truncated)
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Equal(t, "true", results[0].ExtraData["encrypted"])
	assert.Equal(t, before+1, crackSampleCount(t, "openssh", "unknown"),
		"the truncated-armor path must still observe the histogram")
	assert.Equal(t, beforeAttempts+float64(1), crackAttemptTotal(t),
		"the truncated body cannot be decrypted; the walk stops on the first attempt")

	// The truncated body is not a real key, so there is no passphrase to
	// leak-check; the contract this path touches is the bounded label set.
	assertLabelsBounded(t)

	findCrackLog(t, sink, crackOutcomeFailed)
}

// The cap counterpart of the instrumentation family: a key whose KDF
// exceeds the round cap is refused before any attempt, and the log line
// says so through its own outcome.
func TestFromData_CrackMetrics_TooExpensive(t *testing.T) {
	sink := newCrackLogSink()
	ctx := logContext.WithLogger(context.Background(), logr.New(sink))
	key := fixtureToken(t, "encrypted_openssh_ed25519_a2048")

	before := crackSampleCount(t, "openssh", ">256")
	beforeAttempts := crackAttemptTotal(t)
	results, err := detectors.DetectAndVerify(ctx, Scanner{}, false, key)
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Equal(t, "true", results[0].ExtraData["encrypted"])
	assert.Equal(t, before+1, crackSampleCount(t, "openssh", ">256"))
	assert.Equal(t, beforeAttempts, crackAttemptTotal(t),
		"the cap refuses the key before any attempt, so no attempt is counted")
	assert.Equal(t, "2048", results[0].ExtraData["encryption_kdf_rounds"],
		"the finding's metadata reports the real round count even when the crack was refused")

	assertNoSecretMaterialLeaked(t, sink, key, "trufflehog-test-fixture")

	findCrackLog(t, sink, crackOutcomeTooExpensive)
}
