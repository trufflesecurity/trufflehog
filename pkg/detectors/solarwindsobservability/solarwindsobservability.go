package solarwindsobservability

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	client *http.Client
}

var _ detectors.Detector = (*Scanner)(nil)

var regions = []string{"na-01", "na-02", "eu-01", "ap-01"}

var (
	defaultClient = common.SaneHttpClient()
	keyPat        = regexp.MustCompile(detectors.PrefixRegex([]string{"solarwinds"}) + `\b([0-9a-zA-Z_-]{71})\b`)
)

func (s Scanner) Keywords() []string {
	return []string{"solarwinds"}
}

func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect finds SolarWinds Observability API tokens in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	matches := keyPat.FindAllStringSubmatch(dataStr, -1)

	var candidates []detectors.Candidate
	for _, match := range matches {
		resMatch := strings.TrimSpace(match[1])

		candidates = append(candidates, detectors.Candidate{
			DetectorType: detector_typepb.DetectorType_SolarWindsObservability,
			RawSpec:      detectors.RawSpec{Keys: []string{"key"}},
			SecretParts:  map[string]string{"key": resMatch},
		})
	}

	return candidates, nil
}

// Verify checks a SolarWinds Observability API token against each region.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	client := s.client
	if client == nil {
		client = defaultClient
	}
	isVerified, region, verificationErr := verifySolarWindsObservability(ctx, client, candidate.SecretParts["key"])
	verification := detectors.VerificationResult{Verified: isVerified, VerificationError: verificationErr}
	if region != "" {
		verification.SecretParts = map[string]string{"region": region}
		verification.ExtraData = map[string]string{"region": region}
	}
	return verification, nil
}

// verifySolarWindsObservability tries the token against each regional endpoint and returns the
// region it verified against, if any.
func verifySolarWindsObservability(ctx context.Context, client *http.Client, token string) (bool, string, error) {
	var lastErr error
	for _, region := range regions {
		url := fmt.Sprintf("https://api.%s.cloud.solarwinds.com/v1/metrics", region)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Add("Authorization", fmt.Sprintf("Bearer %s", token))

		res, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}

		verified, regionErr := func() (bool, error) {
			defer func() { _ = res.Body.Close() }()
			switch res.StatusCode {
			case http.StatusOK:
				return true, nil
			case http.StatusUnauthorized:
				return false, nil
			default:
				return false, fmt.Errorf("unexpected HTTP response status %d from region %s", res.StatusCode, region)
			}
		}()

		if verified {
			return true, region, nil
		}
		if regionErr != nil {
			lastErr = regionErr
		}
	}

	return false, "", lastErr
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_SolarWindsObservability
}

func (s Scanner) Description() string {
	return "SolarWinds Observability is a cloud-based SaaS observability platform (successor to AppOptics). Its API tokens can be used to access and manage monitoring data and configurations."
}
