package privatekey

import (
	"bytes"
	"context"
	"crypto/x509"
	_ "embed"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

//go:embed "list.txt"
var rawCrackList []byte
var passphrases [][]byte

func init() {
	passphrases = bytes.Split(rawCrackList, []byte("\n"))
}

var (
	ErrUncrackable = errors.New("unable to crack encryption")
	// ErrKDFTooExpensive is returned without attempting any passphrase when a
	// key's KDF is more expensive than the crack budget allows.
	ErrKDFTooExpensive = errors.New("key KDF is too expensive to crack")
)

// maxCrackRounds caps the bcrypt KDF round count this detector will attempt
// to crack. The round count is chosen by whoever created the key and the KDF
// cost is linear in rounds; OpenSSH's default is 16. 256 is 16x that default:
// a single wrong guess on a key at the cap costs on the order of a second of
// CPU, so a wordlist crack is hopeless within any bounded budget. x/crypto
// refuses round counts above 2048 on its own; this lower cap keeps
// hardened-but-legal keys from making each attempt that expensive. Division
// of labor: the cap bounds what one attempt can cost, and the context check
// below bounds the total, where the caller sets a deadline at all.
const maxCrackRounds = 256

// Outcome values for the crack log line's outcome field.
const (
	crackOutcomeCracked      = "cracked"
	crackOutcomeUncrackable  = "uncrackable"
	crackOutcomeFailed       = "failed"
	crackOutcomeTooExpensive = "too_expensive"
	crackOutcomeAborted      = "aborted"
)

// crackLogMsg is the static message of the crack log line; its dynamic
// fields carry the detail.
const crackLogMsg = "private key crack attempt finished"

// crackOutcome classifies a crack result for logging: "cracked" when a
// passphrase was recovered, "uncrackable" when the wordlist was exhausted
// without one, "failed" when a parse error ended the walk after one or
// more attempts, "too_expensive" when the KDF cap refused the key before
// any attempt, and "aborted" when the walk was stopped by its context
// before either end.
func crackOutcome(err error) string {
	switch {
	case err == nil:
		return crackOutcomeCracked
	case errors.Is(err, ErrUncrackable):
		return crackOutcomeUncrackable
	case errors.Is(err, ErrKDFTooExpensive):
		return crackOutcomeTooExpensive
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return crackOutcomeAborted
	default:
		return crackOutcomeFailed
	}
}

func Crack(ctx context.Context, in []byte) (any, string, error) {
	if rounds, ok := opensshBcryptRounds(in); ok && rounds > maxCrackRounds {
		return nil, "", fmt.Errorf("%w: %d rounds exceeds cap of %d", ErrKDFTooExpensive, rounds, maxCrackRounds)
	}
	format, roundsLabel := crackMetricLabels(in)
	attemptCounter := crackAttemptsTotal.WithLabelValues(format, roundsLabel)
	for i, passphrase := range passphrases {
		// A wrong passphrase costs a full KDF run whose cost is set by the
		// key's author, so stop between attempts once the caller's context is
		// done. The in-flight attempt cannot be interrupted:
		// ssh.ParseRawPrivateKeyWithPassphrase takes no context.
		if err := ctx.Err(); err != nil {
			return nil, "", fmt.Errorf("stopped cracking after %d of %d passphrase attempts: %w", i, len(passphrases), err)
		}
		attemptCounter.Inc()
		parsed, err := ssh.ParseRawPrivateKeyWithPassphrase(in, passphrase)
		if err != nil {
			if errors.Is(err, x509.IncorrectPasswordError) {
				continue
			} else {
				return nil, "", err
			}
		}
		return parsed, string(passphrase), nil
	}
	return nil, "", ErrUncrackable
}
