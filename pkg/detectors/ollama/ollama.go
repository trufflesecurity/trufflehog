package ollama

import (
	"context"
	"fmt"
	"io"
	"net/http"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	client *http.Client
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

// Implementing ResultVerifier lets the verification cache verify only the
// results that missed the cache. This avoids re-verifying every key found in a
// chunk when only one result is new. The shared default client is safe for
// concurrent detector workers, and DoWithDedup coalesces in-flight requests
// for the same detector and credential.
var _ detectors.ResultVerifier = (*Scanner)(nil)

const (
	usageURL              = "https://ollama.com/api/usage?range=24h"
	rotationGuideURL      = "https://ollama.com/settings/keys"
	maxResponseDrainBytes = 64 << 10
)

var (
	defaultClient = detectors.NewClientWithDedup(detectors.DetectorHttpClientWithNoLocalAddresses)

	// API keys are a 32-character lowercase hex segment, a literal dot, and a
	// 24-character URL-safe segment (57 characters in total). There is no
	// prefix. The leading boundary is part of the match because RE2 has no
	// lookbehind. The trailing boundary is checked in code instead: a
	// consuming trailing group would swallow the delimiter between adjacent
	// keys, and \b is not a boundary after the valid trailing characters '-'
	// and '_'.
	keyPat = regexp.MustCompile(`(?:^|[^A-Za-z0-9_-])([a-f0-9]{32}\.[A-Za-z0-9_-]{24})`)

	// Aho-Corasick uses the same case-insensitive keyword, but FromData can be
	// called directly, so it checks for the keyword outside the candidate too.
	contextPat = regexp.MustCompile(`(?i)ollama`)
)

func (s Scanner) Keywords() []string {
	return []string{"ollama"}
}

func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)
	keywordSpans := contextPat.FindAllStringIndex(dataStr, -1)
	if len(keywordSpans) == 0 {
		return nil, nil
	}
	// Only a keyword before the candidate or after it counts as context. A
	// keyword inside the 57-character candidate must not qualify itself.

	uniqueMatches := make(map[string]struct{})
	for _, loc := range keyPat.FindAllStringSubmatchIndex(dataStr, -1) {
		start, end := loc[2], loc[3]
		if !endsAtBoundary(dataStr, end) {
			continue
		}
		hasContext := false
		for _, span := range keywordSpans {
			if span[1] <= start || span[0] >= end {
				hasContext = true
				break
			}
		}
		if !hasContext {
			continue
		}
		uniqueMatches[dataStr[start:end]] = struct{}{}
	}

	for key := range uniqueMatches {
		result := detectors.Result{
			DetectorType: detector_typepb.DetectorType_Ollama,
			Raw:          []byte(key),
			Redacted:     key[:8] + "...",
			SecretParts:  map[string]string{"key": key},
			ExtraData: map[string]string{
				"rotation_guide": rotationGuideURL,
			},
		}

		if verify {
			s.VerifyResult(ctx, &result)
		}

		results = append(results, result)
	}

	return results, nil
}

// VerifyResult verifies one extracted key. The verification cache uses this
// method to verify only results that are not cached yet.
func (s Scanner) VerifyResult(ctx context.Context, result *detectors.Result) {
	client := s.verificationClient()
	key := string(result.Raw)
	verified, verificationErr := verifyKey(ctx, client, key)
	result.Verified = verified
	result.SetVerificationError(verificationErr, key)
}

// verificationClient keeps the shared deduplication transport while reading
// the current detector timeout. NewClientWithDedup copies the base client's
// Timeout at construction time, so a later OverrideDetectorTimeout would not
// otherwise reach the clone.
func (s Scanner) verificationClient() *http.Client {
	if s.client != nil {
		return s.client
	}
	client := *defaultClient
	client.Timeout = detectors.DetectorHttpClientWithNoLocalAddresses.Timeout
	return &client
}

// isKeyAlphabet reports whether b can appear inside an Ollama API key.
func isKeyAlphabet(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') || b == '_' || b == '-'
}

// endsAtBoundary reports whether the key ending at end is followed by the end
// of the input or a character that cannot be part of a key.
func endsAtBoundary(data string, end int) bool {
	return end >= len(data) || !isKeyAlphabet(data[end])
}

// verifyKey calls the documented read-only cloud usage endpoint.
//
// The error is non-nil only when verification is indeterminate. Ollama
// answers 200 for a usable key and 401 for an unknown or revoked key. Every
// other status, as well as transport failures and context errors, does not
// determine whether the key is valid.
func verifyKey(ctx context.Context, client *http.Client, key string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, usageURL, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Accept", "application/json")

	res, err := detectors.DoWithDedup(client, detector_typepb.DetectorType_Ollama, key, req)
	if err != nil {
		return false, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, maxResponseDrainBytes))
		_ = res.Body.Close()
	}()

	switch res.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusUnauthorized:
		return false, nil
	default:
		return false, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	}
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Ollama
}

func (s Scanner) Description() string {
	return "Ollama is a platform for running and serving large language models. Ollama cloud API keys authenticate requests to the hosted Ollama API."
}
