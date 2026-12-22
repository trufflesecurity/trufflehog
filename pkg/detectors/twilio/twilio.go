package twilio

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"strings"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	detectors.DefaultMultiPartCredentialProvider
	detectors.EndpointSetter
	client *http.Client
}

// Ensure the Scanner satisfies the interface at compile time.
var (
	_ detectors.Detector           = (*Scanner)(nil)
	_ detectors.EndpointCustomizer = (*Scanner)(nil)
	_ detectors.CloudProvider      = (*Scanner)(nil)
)

func (Scanner) CloudEndpoint() string { return "https://api.twilio.com" }

var (
	defaultClient = detectors.NewClientWithDedup(common.RetryableHTTPClient())
	sidPat        = regexp.MustCompile(`\bAC[0-9a-f]{32}\b`)
	keyPat        = regexp.MustCompile(`\b[0-9a-f]{32}\b`)
)

type accountResponse struct {
	SID             string `json:"sid"`
	OwnerAccountSID string `json:"owner_account_sid"`
	FriendlyName    string `json:"friendly_name"`
	Status          string `json:"status"`
	Type            string `json:"type"`
}

func (s Scanner) getClient() *http.Client {
	return s.VerificationClient(cmp.Or(s.client, defaultClient))
}

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"sid", "twilio"}
}

// Detect finds Twilio secrets in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	var candidates []detectors.Candidate
	dataStr := string(input.Data)

	uniqueKeys := make(map[string]struct{})
	for _, k := range keyPat.FindAllString(dataStr, -1) {
		uniqueKeys[k] = struct{}{}
	}
	uniqueSIDs := make(map[string]struct{})
	for _, s := range sidPat.FindAllString(dataStr, -1) {
		uniqueSIDs[s] = struct{}{}
	}

	for sid := range uniqueSIDs {
		for key := range uniqueKeys {
			s1 := detectors.Candidate{
				DetectorType: detector_typepb.DetectorType_Twilio,
				Redacted:     sid,
				SecretParts:  map[string]string{"key": key, "sid": sid},
			}

			s1.ExtraData = map[string]string{
				"rotation_guide": "https://howtorotate.com/docs/tutorials/twilio/",
			}

			candidates = append(candidates, s1)
		}
	}

	return candidates, nil
}

// Raw returns the Raw and RawV2 that identify the secret with these parts.
func (s Scanner) Raw(parts map[string]string) ([]byte, []byte) {
	return []byte(parts["sid"]), []byte(parts["sid"] + parts["key"])
}

// Verify checks whether a Twilio candidate is live.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	key := candidate.SecretParts["key"]
	sid := candidate.SecretParts["sid"]
	verification := detectors.VerificationResult{ExtraData: make(map[string]string)}
	for _, baseURL := range s.Endpoints() {
		extraData, isVerified, verificationErr := verifyTwilio(ctx, s.getClient(), key, sid, baseURL)
		verification.Verified = isVerified
		if verificationErr != nil {
			verification.VerificationError = verificationErr
		}
		maps.Copy(verification.ExtraData, extraData)
		if isVerified {
			verification.VerificationError = nil
			break
		}
		if strings.EqualFold(extraData["status"], "closed") {
			verification.Verified = false
			verification.VerificationError = nil
			break
		}
	}
	return verification, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Twilio
}

func (s Scanner) Description() string {
	return "Twilio is a cloud communications platform that allows software developers to programmatically make and receive phone calls, send and receive text messages, and perform other communication functions using its web service APIs."
}

func verifyTwilio(ctx context.Context, client *http.Client, key, sid, baseURL string) (map[string]string, bool, error) {
	baseURL = strings.TrimRight(baseURL, "/")
	var reqURL string
	switch {
	case strings.HasSuffix(baseURL, fmt.Sprintf("/2010-04-01/Accounts/%s.json", sid)):
		reqURL = baseURL
	case strings.HasSuffix(baseURL, "/2010-04-01/Accounts.json"):
		reqURL = strings.TrimSuffix(baseURL, ".json") + fmt.Sprintf("/%s.json", sid)
	case strings.HasSuffix(baseURL, "/2010-04-01/Accounts"):
		reqURL = fmt.Sprintf("%s/%s.json", baseURL, sid)
	default:
		reqURL = fmt.Sprintf("%s/2010-04-01/Accounts/%s.json", baseURL, sid)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, false, err
	}

	req.Header.Add("Accept", "application/json")
	req.SetBasicAuth(sid, key)
	resp, err := detectors.DoWithDedup(client, detector_typepb.DetectorType_Twilio, sid+key+baseURL, req)
	if err != nil {
		return nil, false, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	switch resp.StatusCode {
	case http.StatusOK:
		var account accountResponse
		err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&account)
		if err != nil {
			return nil, false, fmt.Errorf("unexpected response payload from verifier endpoint: %w", err)
		}

		if account.SID == "" || !strings.HasPrefix(account.SID, "AC") || account.SID != sid {
			return nil, false, fmt.Errorf("unexpected response payload from verifier endpoint: SID mismatch or invalid")
		}

		extraData := make(map[string]string)
		extraData["account_sid"] = account.SID
		if account.FriendlyName != "" {
			extraData["friendly_name"] = account.FriendlyName
		}
		if account.Status != "" {
			extraData["status"] = account.Status
		}
		if account.Type != "" {
			extraData["type"] = account.Type
		}
		if account.OwnerAccountSID != "" && account.OwnerAccountSID != account.SID {
			extraData["owner_account_sid"] = account.OwnerAccountSID
			extraData["is_subaccount"] = "true"
		}

		if strings.EqualFold(extraData["status"], "closed") {
			return extraData, false, nil
		}

		return extraData, true, nil
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, false, nil
	default:
		return nil, false, fmt.Errorf("unexpected HTTP response status %d", resp.StatusCode)
	}
}
