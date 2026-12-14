package privatekey

import (
	"encoding/pem"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"golang.org/x/crypto/ssh"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
)

// crackDuration times how long the encrypted-key passphrase walk takes, by
// key format and KDF round-count class. Only the detector can see the
// format and round count (the engine's metrics attribute time to the whole
// FromData call), and both label values are bounded: format is one of the
// pemKeyFormats values or "unknown", kdf_rounds is a bucket rather than
// the raw count, because the count is an attacker-controlled header value.
// The histogram times the crack call only, so it cannot distinguish slow
// cracking from a slow verifier.
//
// Aborted observations are kept deliberately: an aborted walk still held
// its scan worker for the time observed, which is exactly the hold time
// this metric exists to size, so the observation stays in the series with
// its elapsed time at abort - indistinguishable from a completed walk. The
// outcome of the walk is not a label: it rides the V(2) log line and the
// finding's verification error.
var crackDuration = promauto.NewHistogramVec(
	prometheus.HistogramOpts{
		Namespace: common.MetricsNamespace,
		Subsystem: common.MetricsSubsystem,
		Name:      "privatekey_crack_duration_seconds",
		Help:      "Duration in seconds of private key crack walks, one observation per encrypted key found. Walks aborted by their context are included with their elapsed time at abort. Keys refused by the KDF round cap are included at near-zero duration; they make no passphrase attempts, so per-label ratios against privatekey_crack_attempts_total are not meaningful for them.",
		// ExponentialBuckets(0.05, 4, 9) generates edges at 0.05, 0.2,
		// 0.8, 3.2, 12.8, 51.2, 204.8, 819.2, and 3276.8 seconds.
		// Legacy-PEM walks land sub-second, default-round OpenSSH walks
		// near 24s (in the 12.8-51.2 bucket), and aborted walks near the
		// 10s detection deadline (in the 3.2-12.8 bucket). The headroom
		// above 51.2s absorbs no-deadline walks at the 256-round cap,
		// which run minutes total.
		Buckets: prometheus.ExponentialBuckets(0.05, 4, 9),
	},
	[]string{"format", "kdf_rounds"},
)

// crackAttemptsTotal counts individual passphrase attempts, not walks:
// duration conflates attempts with per-attempt cost (which kdf_rounds
// bounds only coarsely), while this counter separates the two. Within the
// scanner process the pairing gives mean attempts per crack call
// (attempts_total / duration_count) and per-attempt cost per round class
// (duration_sum / attempts_total); the ratios are meaningful only where
// both metrics observe - refused walks observe duration without
// attempting, and Crack callers outside the detector increment attempts
// without observing duration.
//
// The counter is also why the per-walk attempt count appears nowhere else:
// on a cracked key that count is the recovered passphrase's position in
// the wordlist, so it is deliberately absent from the log line, and at
// very low traffic a scrape delta here approaches the same figure - an
// accepted, disclosed property of aggregating in one bounded-label series.
var crackAttemptsTotal = promauto.NewCounterVec(
	prometheus.CounterOpts{
		Namespace: common.MetricsNamespace,
		Subsystem: common.MetricsSubsystem,
		Name:      "privatekey_crack_attempts_total",
		Help:      "Cumulative passphrase attempts made while cracking encrypted private keys, by key format and KDF round-count class. Each walk contributes its attempted count; keys refused by the KDF round cap contribute none.",
	},
	[]string{"format", "kdf_rounds"},
)

// crackMetricLabels derives the two bounded label values for the crack
// metrics from the key's own bytes: the container format, using the same
// pemKeyFormats vocabulary the findings' key_format field carries, and the
// bcrypt round-count bucket. It re-reads the header that
// addKeyMetadata parses for ExtraData, so a metric series and a finding's
// metadata always describe the same key. Raw round counts never become
// labels: they are attacker-controlled header values, so they collapse
// into buckets.
func crackMetricLabels(key []byte) (format, roundsLabel string) {
	block, _ := pem.Decode(key)
	if block == nil {
		return "unknown", roundsUnknown
	}
	if f, ok := pemKeyFormats[block.Type]; ok {
		format = f
	} else {
		return "unknown", roundsUnknown
	}
	if block.Type != "OPENSSH PRIVATE KEY" {
		return format, roundsUnknown
	}
	// x/crypto's ParseRawPrivateKey reports keys carrying a legacy
	// ENCRYPTED header as passphrase-protected without inspecting the
	// body, so this reader can see an OpenSSH-typed block whose body
	// never carried the magic. Guard the slice like opensshBcryptRounds
	// and fail closed to the unknown-rounds label.
	if len(block.Bytes) < len(privateKeyAuthMagic) ||
		string(block.Bytes[:len(privateKeyAuthMagic)]) != privateKeyAuthMagic {
		return format, roundsUnknown
	}
	roundsLabel = roundsUnknown
	var w openSSHEncryptedPrivateKey
	if err := ssh.Unmarshal(block.Bytes[len(privateKeyAuthMagic):], &w); err != nil {
		return format, roundsUnknown
	}
	if w.KdfName == "bcrypt" {
		var opts kdfOpts
		if err := ssh.Unmarshal([]byte(w.KdfOpts), &opts); err == nil {
			roundsLabel = kdfRoundsBucket(opts.Rounds)
		}
	}
	return format, roundsLabel
}

// roundsUnknown is the kdf_rounds label value for keys whose round count
// is not an OpenSSH bcrypt count: legacy PEM keys, unparseable headers,
// and cap-refused malformed keys.
const roundsUnknown = "unknown"

// kdfRoundsBucket maps the KDF round count to a bounded metric label
// value. Boundaries are estimated against a 10s detection timeout from a
// local benchmark: 16 rounds (the OpenSSH default) walks the wordlist in
// about 24s, so a default-cost key already overruns the timeout. Worth
// re-checking if the timeout or the benchmark changes.
func kdfRoundsBucket(rounds uint32) string {
	switch {
	case rounds <= 16:
		return "<=16"
	case rounds <= 256:
		return "<=256"
	default:
		return ">256"
	}
}
