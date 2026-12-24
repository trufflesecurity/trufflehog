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
	// multiHostPlaceholder stands in for a comma-separated host list while the connection
	// string is parsed. Since Go 1.26, url.Parse rejects a host list such as
	// "h1:27017,h2:27017", which MongoDB uses for replica sets and sharded clusters.
	multiHostPlaceholder = "multi-host.trufflehog.invalid"
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"mongodb"}
}

// FromData will find and optionally verify MongoDB secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	logger := logContext.AddLogger(ctx).Logger().WithName("mongodb")
	dataStr := string(data)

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
		// Swap a multi-host list for a single placeholder host so url.Parse accepts it.
		hosts := match[4]
		parseStr, multiHost := replaceMultiHost(connStr, match[2], match[3], hosts)
		connUrl, err := url.Parse(parseStr)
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
		if multiHost {
			connStr = strings.Replace(connStr, "@"+multiHostPlaceholder, "@"+hosts, 1)
			connUrl.Host = hosts
		}

		uniqueMatches[connStr] = mongoMatch{password: password, parsedURL: connUrl, original: original}
	}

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

		r := detectors.Result{
			DetectorType: detector_typepb.DetectorType_MongoDB,
			Raw:          []byte(connStr),
			ExtraData:    extraData,
			SecretParts: map[string]string{
				"key":                    connStr,
				"orig_connection_string": m.original,
			},
		}

		if verify {
			timeout := s.timeout
			if timeout == 0 {
				timeout = defaultTimeout
			}

			isVerified, vErr := verifyUri(ctx, connStr, timeout)
			r.Verified = isVerified
			// An auth error means the server tested the credential and rejected it. That is a determinate result,
			// so it is reported as unverified with no verification error attached. Anything else,
			// a timeout, an unreachable host, a malformed connection string is indeterminate and keeps its
			// error so the credential is retried on a later scan.
			if !isErrDeterminate(vErr) {
				r.SetVerificationError(vErr, m.password)
			}
		}
		results = append(results, r)
	}

	return results, nil
}

// replaceMultiHost returns connStr with a comma-separated host list replaced by
// multiHostPlaceholder, and whether a replacement was made. The host list starts right
// after "<scheme>://<username>:<password>@".
func replaceMultiHost(connStr, username, password, hosts string) (string, bool) {
	if !strings.Contains(hosts, ",") {
		return connStr, false
	}
	schemeEnd := strings.Index(connStr, "://")
	if schemeEnd == -1 {
		return connStr, false
	}
	hostStart := schemeEnd + len("://") + len(username) + len(":") + len(password) + len("@")
	if hostStart > len(connStr) || !strings.HasPrefix(connStr[hostStart:], hosts) {
		return connStr, false
	}
	return connStr[:hostStart] + multiHostPlaceholder + connStr[hostStart+len(hosts):], true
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
