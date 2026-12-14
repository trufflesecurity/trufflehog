package repositorykey

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os/exec"
	"strconv"
	"strings"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/cache/simple"
	logContext "github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	detectors.DefaultMultiPartCredentialProvider
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

var (
	// Make sure that your group is surrounded in boundary characters such as below to reduce false positives.
	urlPat      = regexp.MustCompile(detectors.PrefixRegex([]string{"azure", "url"}) + `([a-z0-9][a-z0-9-]{0,48}[a-z0-9]\.scm\.azure-api\.net)`)
	passwordPat = regexp.MustCompile(detectors.PrefixRegex([]string{"azure", "password"}) + `\b(git&[0-9]{12}&[a-zA-Z0-9\/+]{85}[a-zA-Z0-9]==)`)

	invalidHosts  = simple.NewCache[struct{}]()
	errNoSuchHost = errors.New("no such host")
)

const (
	azureGitUsername = "apim"
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"azure", ".scm.azure-api.net"}
}

// FromData will find and optionally verify AzureDevopsPersonalAccessToken secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect pairs every unique repository URL in the input with every unique password.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	// Deduplicate matches.
	uniqueUrlsMatches := make(map[string]struct{})
	uniquePasswordMatches := make(map[string]struct{})

	for _, matches := range urlPat.FindAllStringSubmatch(dataStr, -1) {
		uniqueUrlsMatches[strings.TrimSpace(matches[1])] = struct{}{}
	}

	for _, matches := range passwordPat.FindAllStringSubmatch(dataStr, -1) {
		uniquePasswordMatches[strings.TrimSpace(matches[1])] = struct{}{}
	}

	candidates := make([]detectors.Candidate, 0, len(uniqueUrlsMatches)*len(uniquePasswordMatches))
	for urlMatch := range uniqueUrlsMatches {
		for passwordMatch := range uniquePasswordMatches {
			candidates = append(candidates, detectors.Candidate{
				DetectorType: detector_typepb.DetectorType_AzureApiManagementRepositoryKey,
				SecretParts: map[string]string{
					"url":      urlMatch,
					"password": passwordMatch,
				},
				RawSpec:   detectors.RawSpec{Keys: []string{"password"}},
				RawV2Spec: &detectors.RawSpec{Keys: []string{"url", "password"}},
			})
		}
	}

	return candidates, nil
}

// Verify checks a repository URL and password pair with git.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	logger := logContext.AddLogger(ctx).Logger().WithName("azurecr")
	urlMatch := candidate.SecretParts["url"]

	if invalidHosts.Exists(urlMatch) {
		// An earlier candidate already proved this host does not resolve, so the lookup is
		// skipped. The finding is still reported: dropping it here would make the reported
		// secrets depend on whether verification was requested, and on the order in which
		// candidates happened to be processed.
		logger.V(3).Info("Skipping verification: no such host", "url", urlMatch)
		return detectors.VerificationResult{VerificationError: errNoSuchHost}, nil
	}

	isVerified, err := verifyUrlPassword(ctx, urlMatch, azureGitUsername, candidate.SecretParts["password"])
	if err != nil && errors.Is(err, errNoSuchHost) {
		invalidHosts.Set(urlMatch, struct{}{})
	}
	return detectors.VerificationResult{Verified: isVerified, VerificationError: err}, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_AzureApiManagementRepositoryKey
}

func (s Scanner) Description() string {
	return "Azure API Management Repository Keys provide access to the API Management (APIM) configuration repository, allowing users to directly interact with and modify API definitions, policies, and settings. These keys enable programmatic access to APIM's Git-based repository, where configurations can be cloned, edited, and pushed back to apply changes. They are primarily used for managing API configurations as code, automating deployments, and synchronizing APIM settings across environments."
}

func gitCmdCheck() error {
	if errors.Is(exec.Command("git").Run(), exec.ErrNotFound) {
		return fmt.Errorf("'git' command not found in $PATH. Make sure git is installed and included in $PATH")
	}

	// Check the version is greater than or equal to 2.20.0
	out, err := exec.Command("git", "--version").Output()
	if err != nil {
		return fmt.Errorf("failed to check git version: %w", err)
	}

	// Extract the version string using a regex to find the version numbers
	var regex = regexp.MustCompile(`\d+\.\d+\.\d+`)

	versionStr := regex.FindString(string(out))
	versionParts := strings.Split(versionStr, ".")

	// Parse version numbers
	major, _ := strconv.Atoi(versionParts[0])
	minor, _ := strconv.Atoi(versionParts[1])

	// Compare with version 2.20.0<=x<3.0.0
	if major == 2 && minor >= 20 {
		return nil
	}
	return fmt.Errorf("git version is %s, but must be greater than or equal to 2.20.0, and less than 3.0.0", versionStr)
}

func verifyUrlPassword(_ context.Context, repoUrl, user, password string) (bool, error) {
	if err := gitCmdCheck(); err != nil {
		return false, err
	}

	parsedURL, err := url.Parse(repoUrl)
	if err != nil {
		return false, err
	}

	if parsedURL.User == nil {
		parsedURL.User = url.UserPassword(user, password)
	}
	parsedURL.Scheme = "https" // Force HTTPS

	fakeRef := "TRUFFLEHOG_CHECK_GIT_REMOTE_URL_REACHABILITY"
	gitArgs := []string{"ls-remote", parsedURL.String(), "--quiet", fakeRef}
	cmd := exec.Command("git", gitArgs...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		outputString := string(output)
		if strings.Contains(outputString, "Authentication failed") {
			return false, nil
		} else if strings.Contains(outputString, "Could not resolve host") {
			return false, errNoSuchHost
		}
		return false, err
	}

	return true, nil
}
