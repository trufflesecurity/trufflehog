package sumologickey

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"

	regexp "github.com/wasilibs/go-re2"
)

type Scanner struct {
	client *http.Client
	detectors.EndpointSetter
	detectors.DefaultMultiPartCredentialProvider
}

// Ensure the Scanner satisfies the interface at compile time.
var (
	_ detectors.Detector           = (*Scanner)(nil)
	_ detectors.EndpointCustomizer = (*Scanner)(nil)
)

var (
	defaultClient = common.SaneHttpClient()

	// Detect which instance the key is associated with.
	// https://help.sumologic.com/docs/api/getting-started/#documentation
	urlPat = regexp.MustCompile(`(?i)api\.(?:au|ca|de|eu|fed|jp|kr|in|us2)\.sumologic\.com`)

	// Make sure that your group is surrounded in boundary characters such as below to reduce false positives.
	idPat  = regexp.MustCompile(detectors.PrefixRegex([]string{"sumo", "accessId"}) + `\b(su[A-Za-z0-9]{12})\b`)
	keyPat = regexp.MustCompile(detectors.PrefixRegex([]string{"sumo", "accessKey"}) + `\b([A-Za-z0-9]{64})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"sumo", "accessId", "accessKey"}
}

// CloudEndpoint is the US API endpoint. Endpoints are full URLs so that
// configured verifier endpoints, which may carry a path prefix, are used as
// given.
func (Scanner) CloudEndpoint() string { return "https://api.sumologic.com" }

// Detect finds SumoLogic access keys in the input. Each candidate carries the access IDs and regional endpoints found
// in the input, for Verify.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	idMatches := make(map[string]struct{})
	var ids []string
	for _, match := range idPat.FindAllStringSubmatch(dataStr, -1) {
		if _, ok := idMatches[match[1]]; !ok {
			ids = append(ids, match[1])
		}
		idMatches[match[1]] = struct{}{}
	}
	keyMatches := make(map[string]struct{})
	for _, match := range keyPat.FindAllStringSubmatch(dataStr, -1) {
		keyMatches[match[1]] = struct{}{}
	}
	hostMatches := make(map[string]struct{})
	for _, match := range urlPat.FindAllStringSubmatch(dataStr, -1) {
		hostMatches[match[0]] = struct{}{}
	}
	foundEndpoints := make([]string, 0, len(hostMatches))
	// Sorted, so the same input always gives the same parts.
	for _, host := range slices.Sorted(maps.Keys(hostMatches)) {
		foundEndpoints = append(foundEndpoints, "https://"+host)
	}

	var candidates []detectors.Candidate
	for accessKey := range keyMatches {
		c := createCandidate(accessKey, ids, foundEndpoints)
		candidates = append(candidates, c)
	}

	return candidates, nil
}

// Raw returns the Raw and RawV2 that identify the secret with these parts.
//
// RawV2 identifies the secret, so it is built only from what the data says and never from the verification outcome.
// Otherwise the same key gets a different identity when it flips between verified and unverified (for example when it
// is revoked), and consumers that dedupe on RawV2 record it as a new secret. The access ID and regional host are
// included only when the data names exactly one of each. The host is kept bare (no scheme) because existing
// identities were recorded that way.
func (s Scanner) Raw(parts map[string]string) ([]byte, []byte) {
	accessKey := parts["key"]
	accessId := parts["ids"]
	if accessId == "" || strings.Contains(accessId, "\n") {
		return []byte(accessKey), nil
	}
	identity := struct {
		AccessID  string `json:"accessId"`
		AccessKey string `json:"accessKey"`
		URL       string `json:"url,omitempty"`
	}{AccessID: accessId, AccessKey: accessKey}
	if endpoint := parts["endpoints"]; endpoint != "" && !strings.Contains(endpoint, "\n") {
		identity.URL = strings.TrimPrefix(endpoint, "https://")
	}
	return []byte(accessKey), detectors.RawV2JSON(identity)
}

// Verify tries a SumoLogic access key with each access ID found alongside it, against each endpoint.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	accessKey := candidate.SecretParts["key"]
	var ids, foundEndpoints []string
	if v := candidate.SecretParts["ids"]; v != "" {
		ids = strings.Split(v, "\n")
	}
	if v := candidate.SecretParts["endpoints"]; v != "" {
		foundEndpoints = strings.Split(v, "\n")
	}

	client := s.VerificationClient(cmp.Or(s.client, defaultClient))

	// Endpoints applies the engine's endpoint configuration:
	// configured verifier endpoints, the US cloud endpoint, and
	// regional hosts found in the data, each only when enabled.
	//
	// Only non-nil errors overwrite lastErr so that a clean 401 from
	// the wrong region or access ID doesn't erase a failure (500,
	// timeout) from a pair that might be authoritative.
	endpoints := s.Endpoints(foundEndpoints...)
	var lastErr error
	for _, id := range ids {
		for _, baseURL := range endpoints {
			isVerified, vErr := verifyMatch(ctx, client, baseURL, id, accessKey)
			if vErr != nil {
				lastErr = vErr
			}
			if isVerified {
				// Which access ID and endpoint a key verified with are reported here
				// rather than in RawV2, so they don't affect the secret's identity.
				// RawV2 omits the access ID when the data names several, and keys
				// are managed by access ID, so triage needs it from here.
				return detectors.VerificationResult{
					Verified: true,
					ExtraData: map[string]string{
						"access_id": id,
						"endpoint":  baseURL,
					},
					SecretParts: map[string]string{
						"id":  id,
						"url": baseURL,
					},
				}, nil
			}
		}
	}
	return detectors.VerificationResult{VerificationError: lastErr}, nil
}

func verifyMatch(ctx context.Context, client *http.Client, baseURL string, id string, key string) (bool, error) {
	endpoint, err := url.JoinPath(baseURL, "/api/v1/users")
	if err != nil {
		return false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return false, err
	}

	req.SetBasicAuth(id, key)
	res, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
	}()

	switch res.StatusCode {
	case http.StatusOK:
		// If the endpoint returns useful information, we can return it as a map.
		return true, nil
	case http.StatusUnauthorized:
		// The secret is determinately not verified (nothing to do)
		return false, nil
	default:
		return false, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	}
}

// createCandidate returns the candidate for an access key, with the access IDs and regional endpoints found with it,
// which Verify tries.
func createCandidate(accessKey string, ids, foundEndpoints []string) detectors.Candidate {
	c := detectors.Candidate{
		DetectorType: detector_typepb.DetectorType_SumoLogicKey,
		SecretParts:  map[string]string{"key": accessKey},
		ExtraData: map[string]string{
			"rotation_guide": "https://howtorotate.com/docs/tutorials/sumologic/",
		},
	}
	if len(ids) > 0 {
		c.SecretParts["ids"] = strings.Join(ids, "\n")
	}
	if len(foundEndpoints) > 0 {
		c.SecretParts["endpoints"] = strings.Join(foundEndpoints, "\n")
	}
	return c
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_SumoLogicKey
}

func (s Scanner) Description() string {
	return "Sumo Logic is a cloud-based machine data analytics service. Sumo Logic keys can be used to access and manage data within the Sumo Logic platform."
}
