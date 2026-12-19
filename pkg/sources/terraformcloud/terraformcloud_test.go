package terraformcloud

import (
	stdcontext "context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/sourcespb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sourcestest"
)

const (
	testToken = "test-token.atlasv1.abcdefghijklmnopqrstuvwxyz"
	// fakeAWSKey is AWS's documented example key, not a real credential.
	fakeAWSKey = "AKIAIOSFODNN7EXAMPLE"
)

// fakeTFC is a minimal HCP Terraform API: two organizations, workspaces with
// and without state, and state version history for one workspace.
type fakeTFC struct {
	t      *testing.T
	server *httptest.Server

	mu       sync.Mutex
	requests []string

	// rateLimitOnce makes the first workspace listing answer 429.
	rateLimitOnce atomic.Bool
	// downloadAuth records the Authorization header of state downloads.
	downloadAuth []string
	// onDownload, if set, runs before each state download is served.
	onDownload func()
}

func newFakeTFC(t *testing.T) *fakeTFC {
	t.Helper()
	f := &fakeTFC{t: t}
	f.server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeTFC) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r.URL.Path)
	f.mu.Unlock()

	if strings.HasPrefix(r.URL.Path, "/archivist/") {
		f.mu.Lock()
		f.downloadAuth = append(f.downloadAuth, r.Header.Get("Authorization"))
		onDownload := f.onDownload
		f.mu.Unlock()
		if onDownload != nil {
			onDownload()
		}
		f.serveState(w, strings.TrimPrefix(r.URL.Path, "/archivist/"))
		return
	}

	if r.Header.Get("Authorization") != "Bearer "+testToken {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	page := r.URL.Query().Get("page[number]")
	switch r.URL.Path {
	case "/api/v2/organizations":
		// Two pages, to exercise pagination.
		if page == "1" {
			writePage(w, []any{map[string]any{"id": "acme"}}, 2)
		} else {
			writePage(w, []any{map[string]any{"id": "globex"}}, 0)
		}
	case "/api/v2/organizations/acme/workspaces":
		if f.rateLimitOnce.CompareAndSwap(true, false) {
			w.Header().Set("X-RateLimit-Reset", "0.01")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		writePage(w, []any{
			workspaceJSON("ws-prod", "prod-network", "acme"),
			workspaceJSON("ws-dev", "dev-app", "acme"),
			workspaceJSON("ws-empty", "empty", "acme"),
		}, 0)
	case "/api/v2/organizations/globex/workspaces":
		writePage(w, []any{workspaceJSON("ws-globex", "globex-core", "globex")}, 0)
	case "/api/v2/workspaces/ws-prod":
		writeJSON(w, map[string]any{"data": workspaceJSON("ws-prod", "prod-network", "acme")})
	case "/api/v2/workspaces/ws-prod/current-state-version":
		writeJSON(w, map[string]any{"data": f.stateVersionJSON("sv-prod-2", 2, "run-2")})
	case "/api/v2/workspaces/ws-dev/current-state-version":
		writeJSON(w, map[string]any{"data": f.stateVersionJSON("sv-dev-1", 1, "")})
	case "/api/v2/workspaces/ws-globex/current-state-version":
		// The download fails, which must be reported, not scanned.
		writeJSON(w, map[string]any{"data": f.stateVersionJSON("sv-broken", 1, "")})
	case "/api/v2/state-versions":
		q := r.URL.Query()
		if q.Get("filter[workspace][name]") != "prod-network" || q.Get("filter[organization][name]") != "acme" {
			writePage(w, nil, 0)
			return
		}
		writePage(w, []any{
			f.stateVersionJSON("sv-prod-2", 2, "run-2"),
			f.stateVersionJSON("sv-prod-1", 1, "run-1"),
			// A pending version has no download URL and is skipped.
			map[string]any{"id": "sv-pending", "attributes": map[string]any{"serial": 3, "status": "pending"}},
		}, 0)
	default:
		// Covers ws-empty's current-state-version: a workspace without state.
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeTFC) serveState(w http.ResponseWriter, id string) {
	switch id {
	case "sv-prod-1":
		// The old version still holds a key that has since been removed.
		_, _ = fmt.Fprintf(w, `{"version":4,"serial":1,"resources":[{"type":"aws_iam_access_key","instances":[{"attributes":{"id":%q,"secret":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}}]}]}`, fakeAWSKey)
	case "sv-broken":
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprint(w, "expired signature")
	default:
		_, _ = fmt.Fprintf(w, `{"version":4,"serial":2,"resources":[{"type":"null_resource","instances":[{"attributes":{"id":%q}}]}]}`, id)
	}
}

func (f *fakeTFC) stateVersionJSON(id string, serial int, runID string) map[string]any {
	sv := map[string]any{
		"id": id,
		"attributes": map[string]any{
			"serial":                    serial,
			"status":                    "finalized",
			"created-at":                "2026-12-01T10:00:00.000Z",
			"hosted-state-download-url": f.server.URL + "/archivist/" + id,
		},
	}
	if runID != "" {
		sv["relationships"] = map[string]any{"run": map[string]any{"data": map[string]any{"id": runID, "type": "runs"}}}
	}
	return sv
}

func workspaceJSON(id, name, org string) map[string]any {
	return map[string]any{
		"id":            id,
		"type":          "workspaces",
		"attributes":    map[string]any{"name": name},
		"relationships": map[string]any{"organization": map[string]any{"data": map[string]any{"id": org, "type": "organizations"}}},
	}
}

func writePage(w http.ResponseWriter, data []any, nextPage int) {
	if data == nil {
		data = []any{}
	}
	pag := map[string]any{"current-page": 1, "next-page": nil}
	if nextPage > 0 {
		pag["next-page"] = nextPage
	}
	writeJSON(w, map[string]any{"data": data, "meta": map[string]any{"pagination": pag}})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/vnd.api+json")
	_ = json.NewEncoder(w).Encode(v)
}

func newTestSource(t *testing.T, conn *sourcespb.TerraformCloud) *Source {
	t.Helper()
	if conn.Credential == nil {
		conn.Credential = &sourcespb.TerraformCloud_Token{Token: testToken}
	}
	anyConn, err := anypb.New(conn)
	require.NoError(t, err)
	s := &Source{}
	require.NoError(t, s.Init(context.Background(), "test - terraform cloud", 0, 0, false, anyConn, 2))
	return s
}

func unitIDs(units []sources.SourceUnit) []string {
	ids := make([]string, 0, len(units))
	for _, u := range units {
		id, _ := u.SourceUnitID()
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

func TestEnumerate_AllOrganizations(t *testing.T) {
	f := newFakeTFC(t)
	f.rateLimitOnce.Store(true)
	s := newTestSource(t, &sourcespb.TerraformCloud{Endpoint: f.server.URL})

	var reporter sourcestest.TestReporter
	require.NoError(t, s.Enumerate(context.Background(), &reporter))

	assert.Empty(t, reporter.UnitErrs)
	assert.Equal(t, []string{"ws-dev", "ws-empty", "ws-globex", "ws-prod"}, unitIDs(reporter.Units))
	for _, u := range reporter.Units {
		id, kind := u.SourceUnitID()
		assert.Equal(t, SourceUnitKindWorkspace, kind)
		if id == "ws-prod" {
			assert.Equal(t, "acme/prod-network", u.Display())
		}
	}
	assert.False(t, f.rateLimitOnce.Load(), "the rate limited request should have been retried")
}

func TestEnumerate_OrganizationsAndFilters(t *testing.T) {
	f := newFakeTFC(t)
	s := newTestSource(t, &sourcespb.TerraformCloud{
		Endpoint:          f.server.URL,
		Organizations:     []string{"acme", "missing"},
		IncludeWorkspaces: []string{"prod-*", "dev-*"},
		ExcludeWorkspaces: []string{"dev-*"},
	})

	var reporter sourcestest.TestReporter
	require.NoError(t, s.Enumerate(context.Background(), &reporter))

	assert.Equal(t, []string{"ws-prod"}, unitIDs(reporter.Units))
	require.Len(t, reporter.UnitErrs, 1, "an unreadable organization is reported and enumeration continues")
	assert.Contains(t, reporter.UnitErrs[0].Error(), `"missing"`)
	assert.NotContains(t, f.requests, "/api/v2/organizations", "named organizations are not listed")
}

func TestEnumerate_InvalidToken(t *testing.T) {
	f := newFakeTFC(t)
	s := newTestSource(t, &sourcespb.TerraformCloud{
		Endpoint:   f.server.URL,
		Credential: &sourcespb.TerraformCloud_Token{Token: "wrong"},
	})

	var reporter sourcestest.TestReporter
	require.NoError(t, s.Enumerate(context.Background(), &reporter))
	assert.Empty(t, reporter.Units)
	require.Len(t, reporter.UnitErrs, 1)
	assert.Contains(t, reporter.UnitErrs[0].Error(), "invalid or expired token")
}

func TestChunkUnit_CurrentState(t *testing.T) {
	f := newFakeTFC(t)
	s := newTestSource(t, &sourcespb.TerraformCloud{Endpoint: f.server.URL})
	ctx := context.Background()

	var reporter sourcestest.TestReporter
	require.NoError(t, s.ChunkUnit(ctx, Workspace{ID: "ws-prod", Name: "prod-network", Organization: "acme"}, &reporter))
	require.NoError(t, s.ChunkUnit(ctx, Workspace{ID: "ws-empty", Name: "empty", Organization: "acme"}, &reporter))

	assert.Empty(t, reporter.ChunkErrs, "a workspace without state is not an error")
	require.Len(t, reporter.Chunks, 1)
	chunk := reporter.Chunks[0]
	assert.Contains(t, string(chunk.Data), "sv-prod-2")
	assert.NotContains(t, string(chunk.Data), fakeAWSKey, "only the current version is scanned by default")
	assert.Equal(t, SourceType, chunk.SourceType)

	meta := chunk.SourceMetadata.GetTerraformCloud()
	require.NotNil(t, meta)
	assert.Equal(t, "acme", meta.GetOrganization())
	assert.Equal(t, "prod-network", meta.GetWorkspace())
	assert.Equal(t, "ws-prod", meta.GetWorkspaceId())
	assert.Equal(t, "sv-prod-2", meta.GetStateVersionId())
	assert.Equal(t, int64(2), meta.GetSerial())
	assert.Equal(t, "run-2", meta.GetRunId())
	assert.Equal(t, "2026-12-01T10:00:00Z", meta.GetCreatedAt())
	assert.Equal(t, f.server.URL+"/app/acme/workspaces/prod-network/states/sv-prod-2", meta.GetLink())

	// The download host is the endpoint host, so it gets the token.
	assert.Equal(t, []string{"Bearer " + testToken}, f.downloadAuth)
}

func TestChunkUnit_AllStateVersions(t *testing.T) {
	f := newFakeTFC(t)
	s := newTestSource(t, &sourcespb.TerraformCloud{Endpoint: f.server.URL, AllStateVersions: true})

	var reporter sourcestest.TestReporter
	// A unit rebuilt from its ID alone is resolved through the API.
	require.NoError(t, s.ChunkUnit(context.Background(), Workspace{ID: "ws-prod"}, &reporter))

	assert.Empty(t, reporter.ChunkErrs)
	require.Len(t, reporter.Chunks, 2, "both finalized versions are scanned, the pending one is skipped")
	var found bool
	for _, c := range reporter.Chunks {
		if strings.Contains(string(c.Data), fakeAWSKey) {
			found = true
			assert.Equal(t, "sv-prod-1", c.SourceMetadata.GetTerraformCloud().GetStateVersionId())
			assert.Equal(t, "prod-network", c.SourceMetadata.GetTerraformCloud().GetWorkspace())
		}
	}
	assert.True(t, found, "the key in the old state version should be scanned")
}

func TestChunkUnit_DownloadFailureIsReported(t *testing.T) {
	f := newFakeTFC(t)
	s := newTestSource(t, &sourcespb.TerraformCloud{Endpoint: f.server.URL})

	var reporter sourcestest.TestReporter
	require.NoError(t, s.ChunkUnit(context.Background(), Workspace{ID: "ws-globex", Name: "globex-core", Organization: "globex"}, &reporter))
	assert.Empty(t, reporter.Chunks, "an error page must never be scanned as state")
	require.Len(t, reporter.ChunkErrs, 1)
	assert.Contains(t, reporter.ChunkErrs[0].Error(), "403")
}

func TestChunks(t *testing.T) {
	f := newFakeTFC(t)
	s := newTestSource(t, &sourcespb.TerraformCloud{Endpoint: f.server.URL, Organizations: []string{"acme"}})

	chunksCh := make(chan *sources.Chunk, 16)
	require.NoError(t, s.Chunks(context.Background(), chunksCh))
	close(chunksCh)

	var stateVersions []string
	for c := range chunksCh {
		stateVersions = append(stateVersions, c.SourceMetadata.GetTerraformCloud().GetStateVersionId())
	}
	slices.Sort(stateVersions)
	assert.Equal(t, []string{"sv-dev-1", "sv-prod-2"}, stateVersions)
	assert.Equal(t, int64(100), s.GetProgress().PercentComplete)
}

func TestChunks_CancelledIsNotComplete(t *testing.T) {
	f := newFakeTFC(t)
	s := newTestSource(t, &sourcespb.TerraformCloud{Endpoint: f.server.URL, Organizations: []string{"acme"}})

	ctx, cancel := context.WithCancel(context.Background())
	chunksCh := make(chan *sources.Chunk, 16)
	// Cancel as soon as the first state download starts.
	f.onDownload = cancel
	err := s.Chunks(ctx, chunksCh)
	require.ErrorIs(t, err, stdcontext.Canceled)
	assert.Less(t, s.GetProgress().PercentComplete, int64(100))
}

func TestInit(t *testing.T) {
	tests := []struct {
		name    string
		conn    *sourcespb.TerraformCloud
		wantErr string
		wantURL string
	}{
		{name: "default endpoint", conn: &sourcespb.TerraformCloud{}, wantURL: DefaultEndpoint},
		{name: "enterprise endpoint", conn: &sourcespb.TerraformCloud{Endpoint: "https://tfe.example.com/"}, wantURL: "https://tfe.example.com"},
		{name: "missing token", conn: &sourcespb.TerraformCloud{Credential: &sourcespb.TerraformCloud_Token{}}, wantErr: "requires an API token"},
		{name: "bad scheme", conn: &sourcespb.TerraformCloud{Endpoint: "ftp://tfe.example.com"}, wantErr: "must be an http(s) URL"},
		{name: "plain http", conn: &sourcespb.TerraformCloud{Endpoint: "http://tfe.example.com"}, wantErr: "must use https unless it is on localhost"},
		{name: "plain http on localhost", conn: &sourcespb.TerraformCloud{Endpoint: "http://localhost:8080"}, wantURL: "http://localhost:8080"},
		{name: "plain http on loopback IP", conn: &sourcespb.TerraformCloud{Endpoint: "http://[::1]:8080"}, wantURL: "http://[::1]:8080"},
		{name: "bad pattern", conn: &sourcespb.TerraformCloud{IncludeWorkspaces: []string{"["}}, wantErr: "invalid workspace pattern"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.conn.Credential == nil {
				tt.conn.Credential = &sourcespb.TerraformCloud_Token{Token: testToken}
			}
			anyConn, err := anypb.New(tt.conn)
			require.NoError(t, err)
			s := &Source{}
			err = s.Init(context.Background(), "test", 0, 0, false, anyConn, 1)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantURL, s.endpoint.String())
		})
	}
}

func TestTrustedHost(t *testing.T) {
	s := &Source{endpoint: &url.URL{Scheme: "https", Host: "app.terraform.io"}}
	tests := map[string]bool{
		"https://app.terraform.io/x":       true,
		"https://APP.terraform.io/x":       true,
		"https://archivist.terraform.io/x": true,
		"http://archivist.terraform.io/x":  false,
		"https://app.terraform.io:8443/x":  false,
		"https://app.terraform.io:443/x":   true,
		"https://other.terraform.io/x":     false,
		"https://terraform.io.evil.com/x":  false,
		"https://evilterraform.io/x":       false,
		"https://example.com/x":            false,
	}
	for raw, want := range tests {
		u, err := url.Parse(raw)
		require.NoError(t, err)
		assert.Equal(t, want, s.trustedHost(u), raw)
	}

	// A self-hosted endpoint trusts only its own host, never its siblings.
	s.endpoint = &url.URL{Scheme: "https", Host: "tfe.example.com"}
	for raw, want := range map[string]bool{
		"https://tfe.example.com/_archivist/x": true,
		"https://tfe.example.com:443/x":        true,
		"https://files.example.com/x":          false,
		"https://archivist.terraform.io/x":     false,
	} {
		u, err := url.Parse(raw)
		require.NoError(t, err)
		assert.Equal(t, want, s.trustedHost(u), raw)
	}
}

func TestDownload_TokenOnlyToTrustedHosts(t *testing.T) {
	var gotAuth atomic.Value
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth.Store(r.Header.Get("Authorization"))
		_, _ = fmt.Fprint(w, `{"version":4}`)
	}))
	t.Cleanup(other.Close)

	f := newFakeTFC(t)
	s := newTestSource(t, &sourcespb.TerraformCloud{Endpoint: f.server.URL})
	// The other server listens on another port, so it is another host.
	body, err := s.download(context.Background(), other.URL+"/state")
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, body)
	_ = body.Close()
	assert.Equal(t, "", gotAuth.Load(), "the token must not be sent to an untrusted host")
}

func TestRedirects_HTTPSDowngradeIsRefused(t *testing.T) {
	var plainHits atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plainHits.Add(1)
		_, _ = fmt.Fprint(w, `{"version":4}`)
	}))
	t.Cleanup(plain.Close)

	var tlsHits atomic.Int32
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tlsHits.Add(1)
		switch r.URL.Path {
		case "/state", "/api/v2/organizations":
			http.Redirect(w, r, plain.URL+r.URL.Path, http.StatusFound)
		case "/hop":
			// A redirect that stays on https is still followed.
			http.Redirect(w, r, "/final", http.StatusFound)
		case "/final":
			_, _ = fmt.Fprint(w, `{"version":4}`)
		}
	}))
	t.Cleanup(tlsServer.Close)

	endpoint, err := url.Parse(tlsServer.URL)
	require.NoError(t, err)
	s := &Source{
		token:    testToken,
		endpoint: endpoint,
		// The client Init builds, trusting the test server's certificate.
		client: newHTTPClient(func(c *retryablehttp.Client) {
			c.HTTPClient.Transport = tlsServer.Client().Transport
		}),
	}

	_, err = s.download(context.Background(), tlsServer.URL+"/state")
	require.ErrorIs(t, err, errRefusedRedirect)

	var out any
	err = s.getJSON(context.Background(), "organizations", nil, &out)
	require.ErrorIs(t, err, errRefusedRedirect)

	assert.Zero(t, plainHits.Load(), "a downgrade redirect must not be followed")
	assert.Equal(t, int32(2), tlsHits.Load(), "a refused redirect must not be retried")

	body, err := s.download(context.Background(), tlsServer.URL+"/hop")
	require.NoError(t, err)
	data, err := io.ReadAll(body)
	require.NoError(t, err)
	_ = body.Close()
	assert.JSONEq(t, `{"version":4}`, string(data))
}

func TestDownload_SizeLimit(t *testing.T) {
	old := maxStateSize
	maxStateSize = 16
	t.Cleanup(func() { maxStateSize = old })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/exact":
			_, _ = fmt.Fprint(w, strings.Repeat("a", 16))
		case "/declared":
			_, _ = fmt.Fprint(w, strings.Repeat("a", 17))
		case "/streamed":
			// Flushing first leaves the length undeclared.
			w.(http.Flusher).Flush()
			_, _ = fmt.Fprint(w, strings.Repeat("a", 17))
		}
	}))
	t.Cleanup(srv.Close)
	s := newTestSource(t, &sourcespb.TerraformCloud{Endpoint: srv.URL})

	body, err := s.download(context.Background(), srv.URL+"/exact")
	require.NoError(t, err)
	data, err := io.ReadAll(body)
	require.NoError(t, err)
	assert.Len(t, data, 16)
	_ = body.Close()

	_, err = s.download(context.Background(), srv.URL+"/declared")
	require.ErrorIs(t, err, errStateTooLarge)

	body, err = s.download(context.Background(), srv.URL+"/streamed")
	require.NoError(t, err)
	data, err = io.ReadAll(body)
	require.ErrorIs(t, err, errStateTooLarge)
	assert.Len(t, data, 16)
	_ = body.Close()
}

func TestUnmarshalSourceUnit(t *testing.T) {
	s := &Source{}
	want := Workspace{ID: "ws-prod", Name: "prod-network", Organization: "acme"}
	raw, err := json.Marshal(want)
	require.NoError(t, err)

	got, err := s.UnmarshalSourceUnit(raw)
	require.NoError(t, err)
	assert.Equal(t, want, got)

	envelope, err := json.Marshal(unitEnvelope{ID: "ws-prod", Kind: "workspace", UnitData: base64.StdEncoding.EncodeToString(raw)})
	require.NoError(t, err)
	got, err = s.UnmarshalSourceUnit(envelope)
	require.NoError(t, err)
	assert.Equal(t, want, got)

	idOnly, err := json.Marshal(unitEnvelope{ID: "ws-prod", Kind: "workspace"})
	require.NoError(t, err)
	got, err = s.UnmarshalSourceUnit(idOnly)
	require.NoError(t, err)
	assert.Equal(t, Workspace{ID: "ws-prod"}, got)

	_, err = s.UnmarshalSourceUnit([]byte(`{"name":"no id"}`))
	assert.Error(t, err)
}

func TestChunks_EnumerationFailureIsReturned(t *testing.T) {
	f := newFakeTFC(t)

	t.Run("invalid token", func(t *testing.T) {
		s := newTestSource(t, &sourcespb.TerraformCloud{
			Endpoint:   f.server.URL,
			Credential: &sourcespb.TerraformCloud_Token{Token: "wrong"},
		})
		chunksCh := make(chan *sources.Chunk, 16)
		err := s.Chunks(context.Background(), chunksCh)
		require.ErrorContains(t, err, "invalid or expired token")
		assert.Empty(t, chunksCh)
	})

	t.Run("one organization fails", func(t *testing.T) {
		s := newTestSource(t, &sourcespb.TerraformCloud{
			Endpoint:      f.server.URL,
			Organizations: []string{"acme", "missing"},
		})
		chunksCh := make(chan *sources.Chunk, 16)
		err := s.Chunks(context.Background(), chunksCh)
		require.ErrorContains(t, err, `"missing"`)
		// The organization that could be listed is still scanned.
		assert.Len(t, chunksCh, 2)
	})
}
