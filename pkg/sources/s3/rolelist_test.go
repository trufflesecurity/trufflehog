package s3

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	credentialspb "github.com/trufflesecurity/trufflehog/v3/pkg/pb/credentialspb"
	sourcespb "github.com/trufflesecurity/trufflehog/v3/pkg/pb/sourcespb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
)

// roleS3 serves ListBuckets per assumed role: a role whose session token says "denied" gets
// AccessDenied, every other role gets the account buckets. Assuming a role resolves real STS
// credentials, so this lets a test drive the multi-role path without reaching AWS.
type roleS3 struct {
	buckets []string
}

func (f *roleS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/")
	if path == "" {
		if strings.Contains(r.Header.Get("X-Amz-Security-Token"), "denied") {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprint(w, "<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>")
			return
		}
		b := `<?xml version="1.0" encoding="UTF-8"?><ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Buckets>`
		for _, name := range f.buckets {
			b += "<Bucket><Name>" + name + "</Name><CreationDate>2024-01-01T00:00:00.000Z</CreationDate></Bucket>"
		}
		b += "</Buckets></ListAllMyBucketsResult>"
		w.Header().Set("Content-Type", "application/xml")
		_, _ = fmt.Fprint(w, b)
		return
	}

	// Any bucket listing is empty; this test only cares which roles got to enumerate.
	w.Header().Set("Content-Type", "application/xml")
	_, _ = fmt.Fprintf(w, `<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>%s</Name><KeyCount>0</KeyCount><IsTruncated>false</IsTruncated></ListBucketResult>`, path)
}

// newRoleSTS starts a fake STS that hands back a session token naming the role it was asked to
// assume, so the fake S3 can answer per role.
func newRoleSTS(t *testing.T) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		role := "allowed"
		for _, field := range strings.Split(string(body), "&") {
			if value, ok := strings.CutPrefix(field, "RoleArn="); ok && strings.Contains(value, "denied") {
				role = "denied"
			}
		}
		w.Header().Set("Content-Type", "text/xml")
		_, _ = fmt.Fprintf(w, `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><Credentials><AccessKeyId>ASIAFAKE</AccessKeyId><SecretAccessKey>fake</SecretAccessKey><SessionToken>role-%s</SessionToken><Expiration>2030-01-01T00:00:00Z</Expiration></Credentials><AssumedRoleUser><Arn>arn:aws:sts::1:assumed-role/x/y</Arn><AssumedRoleId>AID:y</AssumedRoleId></AssumedRoleUser></AssumeRoleResult></AssumeRoleResponse>`, role)
	}))
	t.Cleanup(server.Close)
	t.Setenv("AWS_ENDPOINT_URL_STS", server.URL)
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
}

// TestSource_Enumerate_SkipsRoleThatCannotListBuckets covers a connection with several roles and
// no explicit bucket list, which the documentation allows. One role cannot call ListBuckets, and
// that denial must not stop the roles that can from being enumerated.
func TestSource_Enumerate_SkipsRoleThatCannotListBuckets(t *testing.T) {
	newRoleSTS(t)

	s3Server := httptest.NewServer(&roleS3{buckets: []string{"alpha", "beta"}})
	t.Cleanup(s3Server.Close)

	conn, err := anypb.New(&sourcespb.S3{
		Credential: &sourcespb.S3_AccessKey{AccessKey: &credentialspb.KeySecret{Key: "AKIAFAKE", Secret: "fake"}},
		Endpoint:   s3Server.URL,
		Roles:      []string{"arn:aws:iam::000000000000:role/denied", "arn:aws:iam::000000000000:role/allowed"},
	})
	require.NoError(t, err)

	s := &Source{}
	require.NoError(t, s.Init(context.Background(), "s3 multi-role test", 0, 0, false, conn, 1))

	reporter := &unitReporter{}
	err = s.Enumerate(context.Background(), reporter)

	var units []string
	for _, unit := range reporter.units {
		units = append(units, unit.(S3SourceUnit).Bucket)
	}
	sort.Strings(units)

	require.NoError(t, err, "a role that cannot list buckets must not abort the roles that can")
	assert.Equal(t, []string{"alpha", "beta"}, units)
}

// unitReporter collects the units an Enumerate call reports.
type unitReporter struct {
	units []sources.SourceUnit
	errs  []error
}

func (r *unitReporter) UnitOk(_ context.Context, unit sources.SourceUnit) error {
	r.units = append(r.units, unit)
	return nil
}

func (r *unitReporter) UnitErr(_ context.Context, err error) error {
	r.errs = append(r.errs, err)
	return nil
}

// TestSource_Enumerate_FailsWhenNoRoleCanListBuckets keeps a connection that can scan nothing
// reporting why, rather than finishing as a clean scan of an empty account.
func TestSource_Enumerate_FailsWhenNoRoleCanListBuckets(t *testing.T) {
	newRoleSTS(t)

	s3Server := httptest.NewServer(&roleS3{})
	t.Cleanup(s3Server.Close)

	conn, err := anypb.New(&sourcespb.S3{
		Credential: &sourcespb.S3_AccessKey{AccessKey: &credentialspb.KeySecret{Key: "AKIAFAKE", Secret: "fake"}},
		Endpoint:   s3Server.URL,
		Roles:      []string{"arn:aws:iam::000000000000:role/denied"},
	})
	require.NoError(t, err)

	s := &Source{}
	require.NoError(t, s.Init(context.Background(), "s3 multi-role test", 0, 0, false, conn, 1))

	err = s.Enumerate(context.Background(), &unitReporter{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "could not list any s3 buckets for scanning")
}
