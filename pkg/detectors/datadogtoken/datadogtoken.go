package datadogtoken

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	client *http.Client
	detectors.EndpointSetter
	detectors.DefaultMultiPartCredentialProvider
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)
var _ detectors.EndpointCustomizer = (*Scanner)(nil)
var _ detectors.CloudProvider = (*Scanner)(nil)

func (Scanner) CloudEndpoint() string { return "https://api.datadoghq.com" }

var (
	defaultClient = common.SaneHttpClient()

	// Make sure that your group is surrounded in boundary characters such as below to reduce false positives.
	appPat        = regexp.MustCompile(detectors.PrefixRegex([]string{"datadog", "dd"}) + `\b([a-zA-Z-0-9]{40})\b`)
	apiPat        = regexp.MustCompile(detectors.PrefixRegex([]string{"datadog", "dd"}) + `\b([a-zA-Z-0-9]{32})\b`)
	datadogURLPat = regexp.MustCompile(`\b(api(?:\.[a-z0-9-]+)?\.(?:datadoghq|ddog-gov)\.(com|eu))\b`)
)

type userServiceResponse struct {
	Data     []*user    `json:"data"`
	Included []*options `json:"included"`
}

type user struct {
	Attributes userAttributes `json:"attributes"`
}

type userAttributes struct {
	Email            string `json:"email"`
	IsServiceAccount bool   `json:"service_account"`
	Verified         bool   `json:"verified"`
	Disabled         bool   `json:"disabled"`
}

type options struct {
	Type       string          `json:"type"`
	Attributes optionAttribute `json:"attributes"`
}

type optionAttribute struct {
	Url      string `json:"url"`
	Name     string `json:"name"`
	Disabled bool   `json:"disabled"`
}

func setUserEmails(data []*user, extraData map[string]string) {
	var emails []string
	for _, user := range data {
		// filter out non verified emails, disabled emails, service accounts
		if user.Attributes.Verified && !user.Attributes.Disabled && !user.Attributes.IsServiceAccount {
			emails = append(emails, user.Attributes.Email)
		}
	}

	if len(emails) == 0 && len(data) > 0 {
		emails = append(emails, data[0].Attributes.Email)
	}

	extraData["user_emails"] = strings.Join(emails, ", ")
}

func setOrganizationInfo(opt []*options, extraData map[string]string) {
	var orgs *options
	for _, option := range opt {
		if option.Type == "orgs" && !option.Attributes.Disabled {
			orgs = option
			break
		}
	}

	if orgs != nil {
		extraData["org_name"] = orgs.Attributes.Name
		extraData["org_url"] = orgs.Attributes.Url
	}

}

func (s Scanner) getClient() *http.Client {
	return s.VerificationClient(cmp.Or(s.client, defaultClient))
}

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"datadog", "ddog-gov"}
}

// FromData will find and optionally verify DatadogToken secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect pairs every Datadog API key in the input with every application key, with any Datadog endpoints found
// alongside them.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	appMatches := appPat.FindAllStringSubmatch(dataStr, -1)
	apiMatches := apiPat.FindAllStringSubmatch(dataStr, -1)

	var uniqueFoundUrls = make(map[string]struct{})
	for _, matches := range datadogURLPat.FindAllStringSubmatch(dataStr, -1) {
		uniqueFoundUrls["https://"+matches[1]] = struct{}{}
	}
	endpoints := make([]string, 0, len(uniqueFoundUrls))
	for endpoint := range uniqueFoundUrls {
		endpoints = append(endpoints, endpoint)
	}

	candidates := make([]detectors.Candidate, 0, len(apiMatches)*len(appMatches))
	for _, apiMatch := range apiMatches {
		resApiMatch := strings.TrimSpace(apiMatch[1])
		for _, appMatch := range appMatches {
			resAppMatch := strings.TrimSpace(appMatch[1])
			candidates = append(candidates, detectors.Candidate{
				DetectorType: detector_typepb.DetectorType_DatadogToken,
				ExtraData: map[string]string{
					"Type": "Application+APIKey",
				},
				SecretParts:         map[string]string{"api_key": resApiMatch, "app_key": resAppMatch},
				VerificationContext: map[string]string{"endpoints": strings.Join(endpoints, "\n")},
				RawSpec:             detectors.RawSpec{Keys: []string{"app_key"}},
				RawV2Spec:           &detectors.RawSpec{Keys: []string{"app_key", "api_key"}},
			})
		}
	}
	return candidates, nil
}

// Verify checks a Datadog API key / application key pair against each endpoint until one accepts it.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	var endpoints []string
	if e := candidate.VerificationContext["endpoints"]; e != "" {
		endpoints = strings.Split(e, "\n")
	}
	client := s.getClient()

	result := detectors.VerificationResult{ExtraData: map[string]string{}}
	for _, baseURL := range s.Endpoints(endpoints...) {
		res, isVerified, verificationErr := verifyMatch(ctx, client, candidate.SecretParts["api_key"], candidate.SecretParts["app_key"], baseURL)
		result.Verified = isVerified
		if verificationErr != nil {
			result.VerificationError = verificationErr
		}
		result.SecretParts = map[string]string{"endpoint": baseURL}
		if isVerified && res != nil {
			if len(res.Data) > 0 {
				setUserEmails(res.Data, result.ExtraData)
			}
			if len(res.Included) > 0 {
				setOrganizationInfo(res.Included, result.ExtraData)
			}
			break
		}
	}
	return result, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_DatadogToken
}

func (s Scanner) Description() string {
	return "Datadog is a monitoring and security platform for cloud applications. Datadog API and Application keys can be used to access and manage data and configurations within Datadog."
}

func verifyMatch(ctx context.Context, client *http.Client, apiKey, appKey, baseUrl string) (*userServiceResponse, bool, error) {
	// Reference: https://docs.datadoghq.com/api/latest/users/

	req, err := http.NewRequestWithContext(ctx, "GET", baseUrl+"/api/v2/users", nil)
	if err != nil {
		return nil, false, err
	}

	req.Header.Add("Content-Type", "application/json")
	req.Header.Add("DD-API-KEY", apiKey)
	req.Header.Add("DD-APPLICATION-KEY", appKey)
	res, err := client.Do(req)
	if err != nil {
		return nil, false, err
	}

	defer func() {
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
	}()

	switch res.StatusCode {
	case http.StatusOK:
		var serviceResponse userServiceResponse
		if err := json.NewDecoder(res.Body).Decode(&serviceResponse); err != nil {
			return nil, true, nil
		}
		return &serviceResponse, true, nil
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, false, nil
	default:
		return nil, false, fmt.Errorf("unexpected status code: %d", res.StatusCode)
	}
}
