package datadog

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/trufflesecurity/trufflehog/v3/pkg/analyzer/analyzers"
	"github.com/trufflesecurity/trufflehog/v3/pkg/analyzer/config"
	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
)

//go:embed expected_output.json
var expectedOutput []byte

//go:embed expected_output_apikey.json
var expectedOutputAPIKey []byte

func TestAnalyzer_Analyze(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute*2)
	defer cancel()

	// Get API keys from GCP
	var apiKey, appKey string
	testSecrets, err := common.GetSecret(ctx, "trufflehog-testing", "analyzers1")
	if err != nil {
		t.Fatalf("Could not get test secrets from GCP: %s", err)
	}

	// Get the required credentials
	apiKey = testSecrets.MustGetField(t, "DATADOG_API_KEY")
	appKey = testSecrets.MustGetField(t, "DATADOG_APP_KEY")

	// Fail if credentials are not available
	if apiKey == "" || appKey == "" {
		t.Fatalf("Datadog credentials are required for this test")
	}

	tests := []struct {
		name     string
		apiKey   string
		appKey   string
		endpoint string
		want     []byte // JSON string
		wantErr  bool
	}{
		{
			name:    "valid datadog credentials",
			apiKey:  apiKey,
			appKey:  appKey,
			want:    expectedOutput,
			wantErr: false,
		},
		{
			name:     "valid datadog credentials with endpoint",
			apiKey:   apiKey,
			appKey:   appKey,
			endpoint: "https://api.us5.datadoghq.com",
			want:     expectedOutput,
			wantErr:  false,
		},
		{
			name:     "valid datadog credentials with invalid endpoint",
			apiKey:   apiKey,
			appKey:   appKey,
			endpoint: "https://api.eu.datadoghq.com",
			want: []byte(fmt.Sprintf(`{
				"AnalyzerType": %d,
				"Bindings": [],
				"UnboundedResources": null,
				"Metadata": {}
			}`, analyzers.AnalyzerTypeDatadog)),
			wantErr: true,
		},
		{
			name:    "invalid credentials",
			apiKey:  "invalid_api_key",
			appKey:  "invalid_app_key",
			want:    nil,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := Analyzer{Cfg: &config.Config{}}
			got, err := a.Analyze(ctx, map[string]string{"api_key": tt.apiKey, "app_key": tt.appKey, "endpoint": tt.endpoint})

			if (err != nil) != tt.wantErr {
				t.Errorf("Analyzer.Analyze() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			// Skip verification for error cases
			if tt.wantErr {
				return
			}

			// For valid cases, verify we got a result
			if got == nil {
				t.Errorf("Analyzer.Analyze() = nil, want non-nil")
				return
			}

			// Verify type is correct
			if got.AnalyzerType != analyzers.AnalyzerTypeDatadog {
				t.Errorf("Analyzer.Analyze() returned wrong analyzer type, got %d want %d",
					got.AnalyzerType, analyzers.AnalyzerTypeDatadog)
			}

			// Bindings and resources need to be in the same order to be comparable
			sortBindings(got.Bindings)
			sortResources(got.UnboundedResources)

			// Marshal the actual result to JSON
			gotJSON, err := json.Marshal(got)
			if err != nil {
				t.Fatalf("could not marshal got to JSON: %s", err)
			}

			// Parse the expected JSON string
			var wantObj analyzers.AnalyzerResult
			if err := json.Unmarshal(tt.want, &wantObj); err != nil {
				t.Fatalf("could not unmarshal want JSON string: %s", err)
			}

			// Bindings and resources need to be in the same order to be comparable
			sortBindings(wantObj.Bindings)
			sortResources(wantObj.UnboundedResources)

			// Marshal the expected result to JSON (to normalize)
			wantJSON, err := json.Marshal(wantObj)
			if err != nil {
				t.Fatalf("could not marshal want to JSON: %s", err)
			}

			// Compare the JSON strings
			if string(gotJSON) != string(wantJSON) {
				// Pretty-print both JSON strings for easier comparison
				var gotIndented, wantIndented []byte
				gotIndented, err = json.MarshalIndent(got, "", " ")
				if err != nil {
					t.Fatalf("could not marshal got to indented JSON: %s", err)
				}
				wantIndented, err = json.MarshalIndent(wantObj, "", " ")
				if err != nil {
					t.Fatalf("could not marshal want to indented JSON: %s", err)
				}
				t.Errorf("Analyzer.Analyze() = %s, want %s", gotIndented, wantIndented)
			}
		})
	}
}

func TestAnalyzer_Analyze_ApiKeyOnly(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute*2)
	defer cancel()

	// Get API keys from GCP
	var apiKey string
	testSecrets, err := common.GetSecret(ctx, "trufflehog-testing", "analyzers1")
	if err != nil {
		t.Fatalf("Could not get test secrets from GCP: %s", err)
	}

	// Get the required credentials
	apiKey = testSecrets.MustGetField(t, "DATADOG_API_KEY")

	// Fail if credentials are not available
	if apiKey == "" {
		t.Fatalf("Datadog credentials are required for this test")
	}
	want := expectedOutputAPIKey

	a := Analyzer{Cfg: &config.Config{}}
	got, err := a.Analyze(ctx, map[string]string{"api_key": apiKey, "endpoint": "https://api.us5.datadoghq.com"})
	if err != nil {
		t.Errorf("Analyzer.Analyze() error = %v, wantErr %v", err, false)
		return
	}

	// For valid cases, verify we got a result
	if got == nil {
		t.Errorf("Analyzer.Analyze() = nil, want non-nil")
		return
	}

	// Verify type is correct
	if got.AnalyzerType != analyzers.AnalyzerTypeDatadog {
		t.Errorf("Analyzer.Analyze() returned wrong analyzer type, got %d want %d",
			got.AnalyzerType, analyzers.AnalyzerTypeDatadog)
	}

	// Bindings and resources need to be in the same order to be comparable
	sortBindings(got.Bindings)
	sortResources(got.UnboundedResources)

	// Marshal the actual result to JSON
	gotJSON, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("could not marshal got to JSON: %s", err)
	}

	// Parse the expected JSON string
	var wantObj analyzers.AnalyzerResult
	if err := json.Unmarshal(want, &wantObj); err != nil {
		t.Fatalf("could not unmarshal want JSON string: %s", err)
	}

	// Bindings and resources need to be in the same order to be comparable
	sortBindings(wantObj.Bindings)
	sortResources(wantObj.UnboundedResources)

	// Marshal the expected result to JSON (to normalize)
	wantJSON, err := json.Marshal(wantObj)
	if err != nil {
		t.Fatalf("could not marshal want to JSON: %s", err)
	}

	// Compare the JSON strings
	if string(gotJSON) != string(wantJSON) {
		// Pretty-print both JSON strings for easier comparison
		var gotIndented, wantIndented []byte
		gotIndented, err = json.MarshalIndent(got, "", " ")
		if err != nil {
			t.Fatalf("could not marshal got to indented JSON: %s", err)
		}
		wantIndented, err = json.MarshalIndent(wantObj, "", " ")
		if err != nil {
			t.Fatalf("could not marshal want to indented JSON: %s", err)
		}
		t.Errorf("Analyzer.Analyze() = %s, want %s", gotIndented, wantIndented)
	}
}

// Helper function to sort bindings
func sortBindings(bindings []analyzers.Binding) {
	sort.SliceStable(bindings, func(i, j int) bool {
		if bindings[i].Resource.Name == bindings[j].Resource.Name {
			return bindings[i].Permission.Value < bindings[j].Permission.Value
		}
		return bindings[i].Resource.Name < bindings[j].Resource.Name
	})
}

// sortResources orders resources by name. Resources are collected
// concurrently, so their order in a live result isn't stable.
func sortResources(resources []analyzers.Resource) {
	sort.SliceStable(resources, func(i, j int) bool {
		return resources[i].Name < resources[j].Name
	})
}

// Test_secretInfoToAnalyzerResult_ResourcesAreUnbounded verifies that
// dashboards and monitors land in UnboundedResources rather than producing
// bindings with an empty Permission.Value, and that each one keeps the key's
// user as its parent when the user is known.
func Test_secretInfoToAnalyzerResult_ResourcesAreUnbounded(t *testing.T) {
	user := User{Id: "user-1", Name: "Test User", Email: "test@example.com"}
	permissions := []Permission{{Title: "Dashboards Read"}, {Title: "Monitors Read"}}
	resources := []Resource{
		{ID: "abc-def-ghi", Name: "My Dashboard", Type: ResourceTypeDashboard, MetaData: map[string]string{"URL": "/dashboard/abc-def-ghi"}},
		{ID: "12345", Name: "My Monitor", Type: ResourceTypeMonitor},
	}

	tests := []struct {
		name           string
		user           User
		wantBindingFQN string
		wantParentFQN  string
	}{
		{
			name:           "known user is the parent of permissions and resources",
			user:           user,
			wantBindingFQN: "user-1",
			wantParentFQN:  "user-1",
		},
		{
			name:           "unknown user leaves resources without a parent",
			wantBindingFQN: "Unknown User",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := secretInfoToAnalyzerResult(&SecretInfo{
				User:        tt.user,
				Permissions: permissions,
				Resources:   resources,
			})

			if len(result.Bindings) != len(permissions) {
				t.Fatalf("got %d bindings, want one per permission (%d)", len(result.Bindings), len(permissions))
			}
			for _, b := range result.Bindings {
				if b.Permission.Value == "" {
					t.Errorf("binding for %q has empty Permission.Value (would fail proto validation)", b.Resource.Name)
				}
				if b.Resource.FullyQualifiedName != tt.wantBindingFQN {
					t.Errorf("binding for %q is bound to %q, want %q", b.Permission.Value, b.Resource.FullyQualifiedName, tt.wantBindingFQN)
				}
			}

			if len(result.UnboundedResources) != len(resources) {
				t.Fatalf("got %d unbounded resources, want %d", len(result.UnboundedResources), len(resources))
			}
			for i, r := range result.UnboundedResources {
				if r.FullyQualifiedName != resources[i].ID || r.Type != resources[i].Type {
					t.Errorf("unbounded resource %d = %q (%s), want %q (%s)", i, r.FullyQualifiedName, r.Type, resources[i].ID, resources[i].Type)
				}
				gotParentFQN := ""
				if r.Parent != nil {
					gotParentFQN = r.Parent.FullyQualifiedName
				}
				if gotParentFQN != tt.wantParentFQN {
					t.Errorf("unbounded resource %q has parent %q, want %q", r.Name, gotParentFQN, tt.wantParentFQN)
				}
			}
		})
	}
}

func Test_secretInfoToAnalyzerResult_NilInfo(t *testing.T) {
	if got := secretInfoToAnalyzerResult(nil); got != nil {
		t.Errorf("secretInfoToAnalyzerResult(nil) = %+v, want nil", got)
	}
}

// newPermissionTestServer answers every permission test with 429, which every
// scope accepts as granted, except failPath, which gets 418. Resource lookups
// get 403 so the analysis goes on without resources.
func newPermissionTestServer(t *testing.T, failPath string) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/api")
		switch {
		case path == failPath:
			w.WriteHeader(http.StatusTeapot)
		case r.Method == http.MethodGet && (path == endpoints[ResourceTypeDashboard] || path == endpoints[ResourceTypeMonitor]):
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusTooManyRequests)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func permissionNames(perms []Permission) map[string]bool {
	names := make(map[string]bool, len(perms))
	for _, p := range perms {
		names[p.Name] = true
	}
	return names
}

func TestCapturePermissions_UnexpectedStatusSkipsOnlyThatScope(t *testing.T) {
	server := newPermissionTestServer(t, "/v2/incidents/does-not-exist")

	scopes, err := readInScopes()
	if err != nil {
		t.Fatal(err)
	}
	// Expect every tested scope except the failing one and the two read scopes
	// that the server answers with 403.
	var incidentWriteTitle string
	want := 0
	for _, scope := range scopes {
		h := scope.HttpTest
		if scope.Name == "incident_write" {
			incidentWriteTitle = scope.Title
		}
		if h.Endpoint == "" || scope.Name == "incident_write" ||
			(h.Method == http.MethodGet && (h.Endpoint == endpoints[ResourceTypeDashboard] || h.Endpoint == endpoints[ResourceTypeMonitor])) {
			continue
		}
		want++
	}

	info := &SecretInfo{}
	err = CapturePermissions(server.Client(), server.URL+"/api", "api-key", "app-key", info)
	if !errors.Is(err, errUnexpectedStatus) {
		t.Fatalf("CapturePermissions() error = %v, want an unexpected status error", err)
	}
	if !strings.Contains(err.Error(), "incident_write") {
		t.Errorf("CapturePermissions() error = %q, want it to name incident_write", err)
	}

	names := permissionNames(info.Permissions)
	if names["incident_write"] {
		t.Error("incident_write was granted, want it left out")
	}
	if got := len(info.Permissions); got != want {
		t.Errorf("got %d permissions, want %d", got, want)
	}
	if incidentWriteTitle == "" {
		t.Fatal("incident_write scope not found in scopes.json")
	}
}

func TestCapturePermissions_RequestErrorStopsTheAnalysis(t *testing.T) {
	server := newPermissionTestServer(t, "")
	server.Close()

	err := CapturePermissions(server.Client(), server.URL+"/api", "api-key", "app-key", &SecretInfo{})
	if err == nil {
		t.Fatal("CapturePermissions() error = nil, want a request error")
	}
	if errors.Is(err, errUnexpectedStatus) {
		t.Errorf("CapturePermissions() error = %v, want a request error, not an unexpected status", err)
	}
}

func TestAnalyzer_Analyze_UnexpectedStatusReturnsPartialResult(t *testing.T) {
	server := newPermissionTestServer(t, "/v2/incidents/does-not-exist")

	a := Analyzer{Cfg: &config.Config{}}
	result, analyzeErr := a.Analyze(context.Background(), map[string]string{
		"api_key":  "api-key",
		"app_key":  "app-key",
		"endpoint": server.URL,
	})
	if !errors.Is(analyzeErr, errUnexpectedStatus) {
		t.Fatalf("Analyze() error = %v, want an unexpected status error", analyzeErr)
	}
	var info analyzers.AnalysisErrorInfo
	if !errors.As(analyzeErr, &info) || info.Operation() != analyzers.OperationAnalyzePermissions {
		t.Errorf("Analyze() error = %v, want an analyze_permissions AnalysisError", analyzeErr)
	}
	if result == nil {
		t.Fatal("Analyze() result = nil, want a partial result")
	}
	if len(result.Bindings) == 0 {
		t.Error("partial result has no bindings, want the permissions that were found")
	}
	scopes, err := readInScopes()
	if err != nil {
		t.Fatal(err)
	}
	var incidentWriteTitle string
	for _, scope := range scopes {
		if scope.Name == "incident_write" {
			incidentWriteTitle = scope.Title
		}
	}
	for _, b := range result.Bindings {
		if b.Permission.Value == incidentWriteTitle {
			t.Error("partial result grants incident_write, want it left out")
		}
	}
}
