package metrilo

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct{}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

var (
	client = common.SaneHttpClient()

	// Make sure that your group is surrounded in boundary characters such as below to reduce false positives.
	keyPat = regexp.MustCompile(detectors.PrefixRegex([]string{"metrilo"}) + `\b([a-z0-9]{16})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"metrilo"}
}

// Detect finds Metrilo API tokens in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	matches := keyPat.FindAllStringSubmatch(string(input.Data), -1)

	candidates := make([]detectors.Candidate, 0, len(matches))
	for _, match := range matches {
		resMatch := strings.TrimSpace(match[1])

		candidates = append(candidates, detectors.Candidate{
			DetectorType: detector_typepb.DetectorType_Metrilo,
			SecretParts:  map[string]string{"key": resMatch},
		})
	}
	return candidates, nil
}

// Raw returns the Raw and RawV2 that identify the secret with these parts.
func (s Scanner) Raw(parts map[string]string) ([]byte, []byte) {
	return []byte(parts["key"]), nil
}

// Verify checks a Metrilo API token against the tracking API.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	var result detectors.VerificationResult
	type category struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		URL  string `json:"url"`
	}
	reqBody, err := json.Marshal(struct {
		Time          int64    `json:"time"`
		Token         string   `json:"token"`
		Platform      string   `json:"platform"`
		PluginVersion string   `json:"pluginVersion"`
		Params        category `json:"params"`
	}{
		Time:          1518004715732,
		Token:         candidate.SecretParts["key"],
		Platform:      "Wordpress 4.2.7 / Woocommerce 3.5",
		PluginVersion: "1.1.0",
		Params:        category{ID: "12", Name: "Clothing", URL: "https://dummysite.com"},
	})
	if err != nil {
		return result, nil
	}
	payload := bytes.NewReader(reqBody)
	req, err := http.NewRequestWithContext(ctx, "POST", "https://trk.mtrl.me/category", payload)
	if err != nil {
		return result, nil
	}
	req.Header.Add("Content-Type", "application/json")
	req.Header.Add("Content-Length", `0`)
	res, err := client.Do(req)
	if err == nil {
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode >= 200 && res.StatusCode < 300 {
			result.Verified = true
		}
	}
	return result, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Metrilo
}

func (s Scanner) Description() string {
	return "Metrilo is an analytics and CRM platform for e-commerce. Metrilo API keys can be used to access and manage e-commerce data."
}
