package sqlserver

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"strconv"
	"time"

	regexp "github.com/wasilibs/go-re2"

	mssql "github.com/microsoft/go-mssqldb"
	"github.com/microsoft/go-mssqldb/msdsn"

	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
)

type Scanner struct {
	ignorePatterns []*regexp.Regexp
}

func New(opts ...func(*Scanner)) *Scanner {
	scanner := &Scanner{
		ignorePatterns: []*regexp.Regexp{},
	}
	for _, opt := range opts {
		opt(scanner)
	}

	return scanner
}

func WithIgnorePattern(ignoreStrings []string) func(*Scanner) {
	return func(s *Scanner) {
		var ignorePatterns []*regexp.Regexp
		for _, ignoreString := range ignoreStrings {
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
	// SQLServer connection string is a semicolon delimited set of case-insensitive parameters which may go in any order.
	// Values stop at a line break, so a parameter without a trailing semicolon
	// doesn't run on into the next line.
	pattern = regexp.MustCompile("(?:\n|`|'|\"| )?((?:[A-Za-z0-9_ ]+=[^;$'`\"$\r\n]+;?){3,})(?:'|`|\"|\r\n|\n)?")
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"sql", "database", "Data Source", "Server=", "Network address="}
}

// Detect finds SQL Server connection strings with a password in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	var candidates []detectors.Candidate
	matches := pattern.FindAllStringSubmatch(string(input.Data), -1)
	for _, match := range matches {
		if shouldIgnore(match[1], s.ignorePatterns) {
			continue
		}
		paramsUnsafe, err := msdsn.Parse(match[1])
		if err != nil {
			continue
		}

		if paramsUnsafe.Password == "" {
			continue
		}

		candidates = append(candidates, detectors.Candidate{
			DetectorType: detector_typepb.DetectorType_SQLServer,
			SecretParts: map[string]string{
				"host":              paramsUnsafe.Host,
				"database":          paramsUnsafe.Database,
				"user":              paramsUnsafe.User,
				"password":          paramsUnsafe.Password,
				"connection_string": match[1],
			},
			Redacted: detectors.RedactURL(*paramsUnsafe.URL()),
		})
	}

	return candidates, nil
}

// Raw returns the Raw and RawV2 that identify the secret with these parts.
func (s Scanner) Raw(parts map[string]string) ([]byte, []byte) {
	paramsUnsafe, err := msdsn.Parse(parts["connection_string"])
	if err != nil {
		return []byte(parts["password"]), nil
	}
	return []byte(parts["password"]), []byte(paramsUnsafe.URL().String())
}

// Verify connects to the SQL Server named by the candidate's connection string.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	paramsUnsafe, err := msdsn.Parse(candidate.SecretParts["connection_string"])
	if err != nil {
		return detectors.VerificationResult{}, err
	}

	var verification detectors.VerificationResult
	isVerified, err := ping(ctx, paramsUnsafe)

	verification.Verified = isVerified
	mssqlErr, isMssqlErr := err.(mssql.Error)
	if isMssqlErr {
		if mssqlErr.Number == 18456 {
			// Login failed
			// Number taken from https://learn.microsoft.com/en-us/sql/relational-databases/errors-events/database-engine-events-and-errors?view=sql-server-ver16
			// Nothing to do; determinate failure to verify
		} else {
			// If it is a MSSQL error, format the error with error number and message
			verification.VerificationError = fmt.Errorf("SQL Server error %d: %s", mssqlErr.Number, mssqlErr.Message)
		}
	} else if err != nil {
		// If it is an error but not of MSSQL error type, just set error as verification error
		verification.VerificationError = err
	}
	return verification, nil
}

func shouldIgnore(uri string, ignorePatterns []*regexp.Regexp) bool {
	for _, ignore := range ignorePatterns {
		if ignore.MatchString(uri) {
			return true
		}
	}
	return false
}

const defaultSQLServerPort = 1433

// preDialAddress returns the host:port the driver will dial, or false when the
// port is resolved through SQL Browser and can't be checked ahead of time.
func preDialAddress(config msdsn.Config) (string, bool) {
	port := config.Port
	if port == 0 {
		if config.Instance != "" {
			return "", false
		}
		port = defaultSQLServerPort
	}
	return net.JoinHostPort(config.Host, strconv.Itoa(int(port))), true
}

var ping = func(ctx context.Context, config msdsn.Config) (bool, error) {
	// TCP connectivity check to prevent indefinite hangs
	if address, ok := preDialAddress(config); ok {
		dialer := &net.Dialer{
			Timeout: 3 * time.Second,
		}

		tcpConn, err := dialer.DialContext(ctx, "tcp", address) // respects context timeout
		if err != nil {
			return false, err
		}
		defer func() { _ = tcpConn.Close() }()
	}

	cleanConfig := msdsn.Config{}
	cleanConfig.Host = config.Host
	cleanConfig.Port = config.Port
	cleanConfig.User = config.User
	cleanConfig.Password = config.Password
	cleanConfig.Database = config.Database
	cleanConfig.DisableRetry = true
	cleanConfig.Encryption = config.Encryption
	cleanConfig.TLSConfig = config.TLSConfig
	cleanConfig.Instance = config.Instance
	cleanConfig.DialTimeout = time.Second * 3
	cleanConfig.ConnTimeout = time.Second * 3

	url := cleanConfig.URL()
	query := url.Query()
	url.RawQuery = query.Encode()

	conn, err := sql.Open("mssql", url.String())
	if err != nil {
		return false, err
	}
	defer func() {
		_ = conn.Close()
	}()

	err = conn.PingContext(ctx) // this doesn't seem to respect the context timeout
	if err != nil {
		return false, err
	}

	return true, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_SQLServer
}

func (s Scanner) Description() string {
	return "SQL Server is a relational database management system developed by Microsoft. SQL Server credentials can be used to access and manage databases."
}
