package sqlserver

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"strconv"
	"strings"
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
	// Fields may be spread across indented LF/CRLF line breaks (e.g. one field
	// per line in a triple-quoted string) or across adjacent quoted literals
	// (e.g. Python string concatenation). The separator between fields is
	// therefore either plain spacing, a single line break, or a balanced pair
	// of quotes around an optional line break; anything else (code, blank
	// lines, commas) keeps unrelated strings separate.
	pattern = regexp.MustCompile("(?:\n|`|'|\"| )?((?:[A-Za-z0-9_ ]+=[^;$'`\"$\r\n]+;?(?:[ \t]*\r?\n[ \t]*|[\"'`][ \t]*(?:\r?\n[ \t]*)?[\"'`][ \t]*|[ \t]*)?){3,})(?:'|`|\"|\r\n|\n)?")

	// connStrNormalizer strips the line breaks and literal quotes the pattern
	// allows between fields so the result parses as a one-line connection
	// string. Keys and values cannot contain these characters, so stripping
	// them cannot alter a field.
	connStrNormalizer = strings.NewReplacer("\r", "", "\n", "", "\"", "", "'", "", "`", "")

	// fieldPattern matches a single key=value field within a connection
	// string match, mirroring the field shape in pattern above.
	fieldPattern = regexp.MustCompile("([A-Za-z0-9_ ]+)=([^;$'`\"\r\n]+);?")

	// keyAliases maps synonymous connection-string keys to a canonical key,
	// so duplicate detection in splitAdjacentConnStrs recognises e.g. a
	// second string starting with Data Source after one using Server.
	keyAliases = map[string]string{
		"data source":         "server",
		"network address":     "server",
		"addr":                "server",
		"address":             "server",
		"initial catalog":     "database",
		"user id":             "uid",
		"user":                "uid",
		"user name":           "uid",
		"username":            "uid",
		"password":            "pwd",
		"integrated security": "trusted_connection",
		"trusted connection":  "trusted_connection",
	}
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
		for _, connStr := range splitAdjacentConnStrs(match[1]) {
			if shouldIgnore(connStr, s.ignorePatterns) {
				continue
			}
			paramsUnsafe, err := msdsn.Parse(connStr)
			if err != nil {
				continue
			}

			if paramsUnsafe.Password == "" {
				continue
			}

			s1 := detectors.Result{
				DetectorType: detector_typepb.DetectorType_SQLServer,
				Raw:          []byte(paramsUnsafe.Password),
				RawV2:        []byte(paramsUnsafe.URL().String()),
				SecretParts: map[string]string{
					"host":     paramsUnsafe.Host,
					"database": paramsUnsafe.Database,
					"user":     paramsUnsafe.User,
					"password": paramsUnsafe.Password,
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
	}

	return results, nil
}

// splitAdjacentConnStrs normalizes a pattern match into one or more
// one-line connection strings. A match spanning line breaks or quoted
// literals can contain two complete connection strings back to back (e.g.
// on consecutive lines); merging those would let duplicate keys overwrite
// each other in msdsn.Parse, dropping one finding and potentially pairing
// a password with the wrong host. So once a match has crossed a line-break
// or quote boundary, a repeated key starts a new connection string —
// including when the second string begins with a previously unseen key
// such as Driver or Provider, in which case its first repeated key is what
// triggers the split. Plain same-line duplicate keys keep the prior
// last-wins behaviour. Leading indent on the first field is trimmed so
// ignore patterns and parsing see the canonical string.
func splitAdjacentConnStrs(raw string) []string {
	normalized := strings.TrimLeft(connStrNormalizer.Replace(raw), " \t")

	fields := fieldPattern.FindAllStringSubmatchIndex(raw, -1)
	if len(fields) == 0 {
		return []string{normalized}
	}

	type field struct{ key, value string }
	groups := [][]field{{}}
	seen := map[string]bool{}
	// boundaryCrossed records whether the current group already spans a
	// line-break or quote boundary. Checking only the separator immediately
	// before a repeated key would miss a second string that begins with an
	// unseen key (e.g. Driver or Provider) right after the boundary: its
	// repeated keys follow plain ";" separators, so the strings would stay
	// merged and msdsn.Parse would overwrite the first credential.
	boundaryCrossed := false
	for i, idx := range fields {
		key := strings.TrimSpace(raw[idx[2]:idx[3]])
		canonical := canonicalKey(key)
		if i > 0 {
			boundary := raw[fields[i-1][1]:idx[0]]
			if strings.ContainsAny(boundary, "\r\n\"'`") {
				boundaryCrossed = true
			}
			if boundaryCrossed && seen[canonical] {
				groups = append(groups, []field{})
				seen = map[string]bool{}
				boundaryCrossed = false
			}
		}
		seen[canonical] = true
		groups[len(groups)-1] = append(groups[len(groups)-1], field{key, raw[idx[4]:idx[5]]})
	}

	if len(groups) == 1 {
		return []string{normalized}
	}

	connStrs := make([]string, 0, len(groups))
	for _, group := range groups {
		var sb strings.Builder
		for _, f := range group {
			sb.WriteString(f.key)
			sb.WriteByte('=')
			sb.WriteString(f.value)
			sb.WriteByte(';')
		}
		connStrs = append(connStrs, sb.String())
	}
	return connStrs
}

func canonicalKey(key string) string {
	lower := strings.ToLower(key)
	if alias, ok := keyAliases[lower]; ok {
		return alias
	}
	return lower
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
