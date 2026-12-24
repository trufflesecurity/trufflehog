package twilioapikey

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

func (Scanner) CloudEndpoint() string { return "https://verify.twilio.com/v2/Services" }

var (
	defaultClient = detectors.NewClientWithDedup(common.SaneHttpClient())
	apiKeyPat     = regexp.MustCompile(`\bSK[a-zA-Z0-9]{32}\b`)
	secretPat     = regexp.MustCompile(`\b[0-9a-zA-Z]{32}\b`)
)

func (s Scanner) getClient() *http.Client {
	return s.VerificationClient(cmp.Or(s.client, defaultClient))
}

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"twilio"}
}

// Detect finds Twilio secrets in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	var candidates []detectors.Candidate
	dataStr := string(input.Data)

	uniqueAPIKeys := make(map[string]struct{})
	for _, k := range apiKeyPat.FindAllString(dataStr, -1) {
		uniqueAPIKeys[k] = struct{}{}
	}
	uniqueSecrets := make(map[string]struct{})
	for _, sec := range secretPat.FindAllString(dataStr, -1) {
		uniqueSecrets[sec] = struct{}{}
	}

	for apiKey := range uniqueAPIKeys {
		for secret := range uniqueSecrets {
			s1 := detectors.Candidate{
				DetectorType: s.Type(),
				Redacted:     secret[:5] + "...",
				ExtraData:    make(map[string]string),
				SecretParts:  map[string]string{"key": apiKey, "secret": secret},
			}

			candidates = append(candidates, s1)
		}
	}

	return candidates, nil
}

// Raw returns the Raw and RawV2 that identify the secret with these parts.
func (s Scanner) Raw(parts map[string]string) ([]byte, []byte) {
	return []byte(parts["key"]), []byte(parts["key"] + parts["secret"])
}

// Verify checks whether a Twilio candidate is live.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	apiKey := candidate.SecretParts["key"]
	secret := candidate.SecretParts["secret"]
	verification := detectors.VerificationResult{ExtraData: make(map[string]string)}
	for _, endpointURL := range s.Endpoints() {
		extraData, isVerified, verificationErr := verifyTwilioAPIKey(ctx, s.getClient(), apiKey, secret, endpointURL)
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
	return detector_typepb.DetectorType_TwilioApiKey
}

func (s Scanner) Description() string {
	return "Twilio is a cloud communications platform that allows software developers to programmatically make and receive phone calls, send and receive text messages, and perform other communication functions using its web service APIs."
}

func verifyTwilioAPIKey(ctx context.Context, client *http.Client, apiKey, secret, endpointURL string) (map[string]string, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpointURL, nil)
	if err != nil {
		return nil, false, err
	}

	req.Header.Add("Accept", "application/json")
	req.SetBasicAuth(apiKey, secret)

	resp, err := detectors.DoWithDedup(client, detector_typepb.DetectorType_TwilioApiKey, apiKey+secret+endpointURL, req)
	if err != nil {
		return nil, false, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	switch resp.StatusCode {
	case http.StatusOK:
		bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return nil, false, err
		}

		extraData, ok := parseTwilioPayload(bodyBytes)
		// Require a confirmed Twilio service or account structure to verify the credential.
		// This prevents generic 200 OK responses (e.g. health check endpoints or auth proxy portals)
		// from falsely validating arbitrary candidate credentials.
		if !ok {
			return nil, false, fmt.Errorf("unexpected response payload from verifier endpoint")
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

// account is a Core REST API Account resource (2010-04-01/Accounts).
type account struct {
	SID             string `json:"sid"`
	OwnerAccountSID string `json:"owner_account_sid"`
	FriendlyName    string `json:"friendly_name"`
	Status          string `json:"status"`
	Type            string `json:"type"`
}

// service is a Verify API Service resource (v2/Services).
type service struct {
	FriendlyName string `json:"friendly_name"`
	AccountSID   string `json:"account_sid"`
}

// parseTwilioPayload extracts account metadata from a Verify Services list, a Core
// Accounts list, or a single Core Account response. It reports false when the body
// matches none of those shapes.
func parseTwilioPayload(body []byte) (map[string]string, bool) {
	extraData := make(map[string]string)

	var services struct {
		Services *[]service `json:"services"`
	}
	err := json.Unmarshal(body, &services)
	if err == nil && services.Services != nil {
		if len(*services.Services) > 0 {
			svc := (*services.Services)[0]
			setIfNotEmpty(extraData, "friendly_name", svc.FriendlyName)
			setIfNotEmpty(extraData, "account_sid", svc.AccountSID)
		}
		return extraData, true
	}

	var accounts struct {
		Accounts *[]account `json:"accounts"`
	}
	err = json.Unmarshal(body, &accounts)
	if err == nil && accounts.Accounts != nil {
		if len(*accounts.Accounts) > 0 {
			addAccountData(extraData, selectAccount(*accounts.Accounts))
		}
		return extraData, true
	}

	var single account
	err = json.Unmarshal(body, &single)
	if err == nil && strings.HasPrefix(single.SID, "AC") {
		addAccountData(extraData, single)
		return extraData, true
	}

	return nil, false
}

// selectAccount picks the authenticating account from an Accounts list, which also
// contains every subaccount. It prefers the main account (owner_account_sid == sid),
// then the first active account, then the first entry. accounts must be non-empty.
func selectAccount(accounts []account) account {
	for _, acc := range accounts {
		if acc.SID != "" && acc.OwnerAccountSID == acc.SID {
			return acc
		}
	}
	for _, acc := range accounts {
		if strings.EqualFold(acc.Status, "active") {
			return acc
		}
	}
	return accounts[0]
}

func addAccountData(extraData map[string]string, acc account) {
	setIfNotEmpty(extraData, "account_sid", acc.SID)
	setIfNotEmpty(extraData, "friendly_name", acc.FriendlyName)
	setIfNotEmpty(extraData, "status", acc.Status)
	setIfNotEmpty(extraData, "type", acc.Type)
}

func setIfNotEmpty(m map[string]string, key, value string) {
	if value != "" {
		m[key] = value
	}
}
