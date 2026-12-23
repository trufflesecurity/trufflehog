package mongodb

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"time"

	logContext "github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"

	regexp "github.com/wasilibs/go-re2"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.mongodb.org/mongo-driver/mongo/readpref"
	"go.mongodb.org/mongo-driver/x/mongo/driver/auth"
)

type Scanner struct {
	timeout time.Duration // Zero value means "default timeout"
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)
var _ detectors.CustomFalsePositiveChecker = (*Scanner)(nil)

var (
	defaultTimeout = 10 * time.Second
	// Make sure that your group is surrounded in boundary characters such as below to reduce false positives.
	connStrPat = regexp.MustCompile(`\b(mongodb(?:\+srv)?://(?P<username>\S{3,50}):(?P<password>\S{3,88})@(?P<host>[-.%\w]+(?::\d{1,5})?(?:,[-.%\w]+(?::\d{1,5})?)*)(?:/(?P<authdb>[\w-]+)?(?P<options>\?\w+=[\w@/.$-]+(?:&(?:amp;)?\w+=[\w@/.$-]+)*)?)?)(?:\b|$)`)
	// TODO: Add support for sharded cluster, replica set and Atlas Deployment.
	placeholderPasswordPat = regexp.MustCompile(`^[xX]+|\*+$`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"mongodb"}
}

// Detect finds MongoDB connection strings with non-placeholder passwords in the input.
func (s Scanner) Detect(ctx context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	logger := logContext.AddLogger(ctx).Logger().WithName("mongodb")
	dataStr := string(input.Data)

	type mongoMatch struct {
		password  string
		parsedURL *url.URL
		original  string // the matched connection string, before URL normalization
	}
	uniqueMatches := make(map[string]mongoMatch)
	for _, match := range connStrPat.FindAllStringSubmatch(dataStr, -1) {
		// Filter out common placeholder passwords.
		password := match[3]
		if password == "" || placeholderPasswordPat.MatchString(password) {
			continue
		}

		// If the query string contains `&amp;` the options will not be parsed.
		original := match[1]
		connStr := strings.ReplaceAll(strings.TrimSpace(match[1]), "&amp;", "&")
		connUrl, err := url.Parse(connStr)
		if err != nil {
			logger.V(3).Info("Skipping invalid URL", "err", err)
			continue
		}

		params := connUrl.Query()
		for k, v := range connUrl.Query() {
			if len(v) > 0 {
				switch k {
				case "tls":
					if v[0] == "false" {
						params.Set("tls", "false")
					} else {
						params.Set("tls", "true")
					}
				}
			}
		}

		connUrl.RawQuery = params.Encode()
		connStr = connUrl.String()

		uniqueMatches[connStr] = mongoMatch{password: password, parsedURL: connUrl, original: original}
	}

	candidates := make([]detectors.Candidate, 0, len(uniqueMatches))
	for connStr, m := range uniqueMatches {
		extraData := map[string]string{
			"rotation_guide": "https://howtorotate.com/docs/tutorials/mongo/",
		}
		if m.parsedURL.Host != "" {
			extraData["host"] = m.parsedURL.Host
		}
		if m.parsedURL.User != nil && m.parsedURL.User.Username() != "" {
			extraData["username"] = m.parsedURL.User.Username()
		}
		if db := strings.TrimPrefix(m.parsedURL.Path, "/"); db != "" {
			extraData["database"] = db
		}

		candidates = append(candidates, detectors.Candidate{
			DetectorType: detector_typepb.DetectorType_MongoDB,
			ExtraData:    extraData,
			SecretParts: map[string]string{
				"key":                    connStr,
				"password":               m.password,
				"orig_connection_string": m.original,
			},
			// The raw password is redacted from verification errors.
		})
	}

	return candidates, nil
}

// Raw returns the Raw and RawV2 that identify the secret with these parts.
func (s Scanner) Raw(parts map[string]string) ([]byte, []byte) {
	return []byte(parts["key"]), nil
}

// Verify connects to the MongoDB server and pings it.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	timeout := s.timeout
	if timeout == 0 {
		timeout = defaultTimeout
	}

	isVerified, vErr := verifyUri(ctx, candidate.SecretParts["key"], timeout)
	result := detectors.VerificationResult{Verified: isVerified}
	// An auth error means the server tested the credential and rejected it. That is a determinate result,
	// so it is reported as unverified with no verification error attached. Anything else,
	// a timeout, an unreachable host, a malformed connection string is indeterminate and keeps its
	// error so the credential is retried on a later scan.
	if vErr != nil && !isErrDeterminate(vErr) {
		result.VerificationError = redactPassword(vErr, candidate.SecretParts["password"])
	}
	return result, nil
}

// redactPassword reduces err to the last error in its chain with password redacted, as SetVerificationError does.
// ToResult redacts every secret part too, but Verify's own result should hold no password for callers that use it
// directly, such as reverification.
func redactPassword(err error, password string) error {
	for unwrapped := errors.Unwrap(err); unwrapped != nil; unwrapped = errors.Unwrap(err) {
		err = unwrapped
	}
	if password == "" {
		return errors.New(err.Error())
	}
	return errors.New(strings.ReplaceAll(err.Error(), password, "[REDACTED]"))
}

func (s Scanner) IsFalsePositive(_ detectors.Result) (bool, string) {
	return false, ""
}

func (s Scanner) Description() string {
	return "MongoDB is a NoSQL database that uses a document-oriented data model. MongoDB credentials can be used to access and manipulate the database."
}

func isErrDeterminate(err error) bool {
	var authErr *auth.Error
	return errors.As(err, &authErr)
}

func verifyUri(ctx context.Context, connStr string, timeout time.Duration) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	clientOptions := options.Client().SetTimeout(timeout).ApplyURI(connStr)
	if err := clientOptions.Validate(); err != nil {
		return false, err
	}

	client, err := mongo.Connect(ctx, clientOptions)
	if err != nil {
		return false, err
	}
	defer func() {
		_ = client.Disconnect(ctx)
	}()
	err = client.Ping(ctx, readpref.Primary())
	return err == nil, err
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_MongoDB
}
