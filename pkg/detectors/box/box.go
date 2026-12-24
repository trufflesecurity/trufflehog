package box

import (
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
	client         *http.Client
	ignorePatterns []*regexp.Regexp
}

func New(opts ...func(*Scanner)) *Scanner {
	scanner := &Scanner{}
	for _, opt := range opts {
		opt(scanner)
	}
	return scanner
}

// WithIgnorePattern drops a token when any pattern matches the token itself or
// the whole line it appears on. Matching the line lets a pattern target the
// text that makes a match a known false positive, such as a field name like
// `checkbox_hash`, but it also drops every other token on that line.
//
// Unlike the JDBC, Postgres and SQLServer options, which match only the
// detector's own match, these patterns also see the rest of the line. The line
// is not bounded: in minified or single-line data it is the whole chunk, so one
// pattern can drop every token in it, and a pattern that matches a field name
// such as `box` drops every token under that name. Near a chunk boundary a
// token can be seen without its full line, so a line pattern may miss it there;
// a pattern on the token itself does not.
//
// Empty and whitespace-only patterns are skipped. An invalid regex panics. A
// later WithIgnorePattern replaces the patterns set by an earlier one.
func WithIgnorePattern(ignoreStrings []string) func(*Scanner) {
	return func(s *Scanner) {
		var ignorePatterns []*regexp.Regexp
		for _, ignoreString := range ignoreStrings {
			if strings.TrimSpace(ignoreString) == "" {
				continue
			}
			ignorePattern, err := regexp.Compile(ignoreString)
			if err != nil {
				panic(fmt.Sprintf("%s is not a valid regex, error received: %v", ignoreString, err))
			}
			ignorePatterns = append(ignorePatterns, ignorePattern)
		}
		s.ignorePatterns = ignorePatterns
	}
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

var (
	defaultClient = common.SaneHttpClient()
	// Make sure that your group is surrounded in boundary characters such as below to reduce false positives.
	keyPat = regexp.MustCompile(detectors.PrefixRegex([]string{"box"}) + `\b([0-9a-zA-Z]{32})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"box"}
}

func (s Scanner) Description() string {
	return "Box is a service offering various service for secure collaboration, content management, and workflow. Box token can be used to access and interact with this data."
}

// FromData will find and optionally verify Box secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)

	uniqueMatches := make(map[string]struct{})
	for _, loc := range keyPat.FindAllStringSubmatchIndex(dataStr, -1) {
		if s.shouldIgnore(dataStr, loc[2], loc[3]) {
			continue
		}
		uniqueMatches[dataStr[loc[2]:loc[3]]] = struct{}{}
	}

	for match := range uniqueMatches {
		s1 := detectors.Result{
			DetectorType: detector_typepb.DetectorType_Box,
			Raw:          []byte(match),
			SecretParts:  map[string]string{"key": match},
		}

		if verify {
			client := s.client
			if client == nil {
				client = defaultClient
			}

			isVerified, extraData, verificationErr := verifyMatch(ctx, client, match)
			s1.Verified = isVerified
			s1.ExtraData = extraData
			s1.SetVerificationError(verificationErr, match)
		}

		results = append(results, s1)
	}

	return
}

// shouldIgnore reports whether data[start:end] or its line matches an ignore
// pattern.
func (s Scanner) shouldIgnore(data string, start, end int) bool {
	if len(s.ignorePatterns) == 0 {
		return false
	}
	token, line := data[start:end], lineAt(data, start, end)
	for _, ignore := range s.ignorePatterns {
		if ignore.MatchString(token) || ignore.MatchString(line) {
			return true
		}
	}
	return false
}

// lineAt returns the line of data that holds data[start:end], without its line
// ending.
func lineAt(data string, start, end int) string {
	lineStart := strings.LastIndexByte(data[:start], '\n') + 1
	lineEnd := len(data)
	if i := strings.IndexByte(data[end:], '\n'); i >= 0 {
		lineEnd = end + i
	}
	return strings.TrimSuffix(data[lineStart:lineEnd], "\r")
}

func verifyMatch(ctx context.Context, client *http.Client, token string) (bool, map[string]string, error) {
	url := "https://api.box.com/2.0/users/me"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false, nil, err
	}

	req.Header = http.Header{"Authorization": []string{"Bearer " + token}}
	req.Header.Add("content-type", "application/json")

	res, err := client.Do(req)
	if err != nil {
		return false, nil, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
	}()

	switch res.StatusCode {
	case http.StatusOK:
		{
			var u user
			if err := json.NewDecoder(res.Body).Decode(&u); err != nil {
				return false, nil, err
			}
			return true, bakeExtraDataFromUser(u), nil
		}
	case http.StatusUnauthorized:
		// 401 access token not found
		// The secret is determinately not verified (nothing to do)
		return false, nil, nil
	default:
		return false, nil, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	}
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Box
}

func bakeExtraDataFromUser(u user) map[string]string {
	return map[string]string{
		"user_id":     u.ID,
		"username":    u.Login,
		"user_status": u.Status,
	}
}

// struct to represent a Box user.
type user struct {
	ID     string `json:"id"`
	Login  string `json:"login"`
	Status string `json:"status"`
}
