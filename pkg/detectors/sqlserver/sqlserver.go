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
	// A value may contain dollars and backticks (real credentials do), as long
	// as it does not end in a backtick: that closing backtick may be the quote
	// around the whole connection string, which the trailing alternation
	// consumes. A dollar followed by "(" or "{" stays out of the match, so
	// templated typed parameters (Encrypt=$(FLAG), Timeout=${T}) still end the
	// match the way they did before, and msdsn.Parse keeps working; a dollar
	// followed by any other character (Ab$cdFakeOnly123) is part of the value.
	pattern = regexp.MustCompile("(?:\n|`|'|\"| )?((?:[A-Za-z0-9_ ]+=(?:[^;'`\"$\r\n]|\\$[^;'`\"$\r\n({])(?:(?:`+(?:[^;'`\"$\r\n]|\\$[^;'`\"$\r\n({])+)|(?:[^;'`\"$\r\n]|\\$[^;'`\"$\r\n({]))*;?){3,})(?:'|`|\"|\r\n|\n)?")

	// A password that is exactly one $-style template placeholder is not a
	// credential: shell/make $(cmd) and ${var} forms cannot match the value
	// pattern at all, but a bare environment reference like $DbPassword can,
	// so it is skipped here.
	dollarPlaceholderPattern = regexp.MustCompile(`^\$[A-Za-z_][A-Za-z0-9_]*$`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"sql", "database", "Data Source", "Server=", "Network address="}
}

// FromData will find and optionally verify SQL Server credentials in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	matches := pattern.FindAllStringSubmatch(string(data), -1)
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

		if dollarPlaceholderPattern.MatchString(paramsUnsafe.Password) {
			continue
		}

		s1 := detectors.Result{
			DetectorType: detector_typepb.DetectorType_SQLServer,
			Raw:          []byte(paramsUnsafe.Password),
			RawV2:        []byte(paramsUnsafe.URL().String()),
			SecretParts: map[string]string{
				"connection_string": match[1],
				"host":              paramsUnsafe.Host,
				"database":          paramsUnsafe.Database,
				"user":              paramsUnsafe.User,
				"password":          paramsUnsafe.Password,
			},
			Redacted: detectors.RedactURL(*paramsUnsafe.URL()),
		}

		if verify {
			isVerified, err := ping(ctx, paramsUnsafe)

			s1.Verified = isVerified
			mssqlErr, isMssqlErr := err.(mssql.Error)
			if isMssqlErr {
				if mssqlErr.Number == 18456 {
					// Login failed
					// Number taken from https://learn.microsoft.com/en-us/sql/relational-databases/errors-events/database-engine-events-and-errors?view=sql-server-ver16
					// Nothing to do; determinate failure to verify
				} else {
					// If it is a MSSQL error, format the error with error number and message
					s1.SetVerificationError(fmt.Errorf("SQL Server error %d: %s", mssqlErr.Number, mssqlErr.Message), paramsUnsafe.Password)
				}
			} else if err != nil {
				// If it is an error but not of MSSQL error type, just set error as verification error
				s1.SetVerificationError(err, paramsUnsafe.Password)
			}
		}

		results = append(results, s1)
	}

	return results, nil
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
