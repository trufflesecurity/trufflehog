package moonshot

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	client *http.Client
}

var _ detectors.Detector = (*Scanner)(nil)

var (
	defaultClient = common.SaneHttpClient()
	keyPat        = regexp.MustCompile(`\b(sk-(?:ms-)?[A-Za-z0-9]{48}|sk-ms-[A-Za-z0-9]{56})\b`)
	endpoints     = []string{
		"https://api.moonshot.ai/v1/models",
		"https://api.moonshot.cn/v1/models",
	}
)

func (s Scanner) Keywords() []string {
	return []string{"sk-ms-", "moonshot", "kimi"}
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Moonshot
}

func (s Scanner) Description() string {
	return "Moonshot AI (Kimi) API keys authenticate model calls billed to the owner's prepaid balance."
}

func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	seen := map[string]struct{}{}
	var results []detectors.Result

	for _, m := range keyPat.FindAllStringSubmatch(string(data), -1) {
		key := m[1]
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}

		r := detectors.Result{
			DetectorType: s.Type(),
			Raw:          []byte(key),
			SecretParts:  map[string]string{"key": key},
		}
		if verify {
			client := s.client
			if client == nil {
				client = defaultClient
			}
			verified, verificationErr := verifyKey(ctx, client, endpoints, key)
			r.Verified = verified
			r.SetVerificationError(verificationErr, key)
		}
		results = append(results, r)
	}
	return results, nil
}

// 200 or 403 permission_denied_error (IP-restricted live key) on either region => verified.
// 401 on all => determinately invalid. Anything else => indeterminate (error returned).
func verifyKey(ctx context.Context, client *http.Client, urls []string, key string) (bool, error) {
	var lastErr error
	allUnauthorized := true

	for _, url := range urls {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return false, err
		}
		req.Header.Set("Authorization", "Bearer "+key)

		res, err := client.Do(req)
		if err != nil {
			lastErr, allUnauthorized = err, false
			continue
		}

		var errBody struct {
			Error struct {
				Type string `json:"type"`
			} `json:"error"`
		}
		if res.StatusCode == http.StatusForbidden {
			_ = json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&errBody)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()

		switch res.StatusCode {
		case http.StatusOK:
			return true, nil
		case http.StatusForbidden:
			if errBody.Error.Type == "permission_denied_error" {
				return true, nil
			}
			allUnauthorized = false
			lastErr = fmt.Errorf("unexpected status %d from %s", res.StatusCode, url)
		case http.StatusUnauthorized:
			// keep trying the other region
		default:
			allUnauthorized = false
			lastErr = fmt.Errorf("unexpected status %d from %s", res.StatusCode, url)
		}
	}
	if allUnauthorized {
		return false, nil
	}
	return false, lastErr
}
