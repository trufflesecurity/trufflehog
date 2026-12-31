package gitlab

import (
	stdctx "context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sync/errgroup"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/feature"
	"github.com/trufflesecurity/trufflehog/v3/pkg/log/logtest"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/sourcespb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources/git"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sourcestest"
)

func Test_setProgressCompleteWithRepo_resumeInfo(t *testing.T) {
	tests := []struct {
		startingResumeInfoSlice []string
		repoURL                 string
		wantResumeInfoSlice     []string
	}{
		{
			startingResumeInfoSlice: []string{},
			repoURL:                 "a",
			wantResumeInfoSlice:     []string{"a"},
		},
		{
			startingResumeInfoSlice: []string{"b"},
			repoURL:                 "a",
			wantResumeInfoSlice:     []string{"a", "b"},
		},
	}

	s := &Source{repos: []string{}}

	for _, tt := range tests {
		s.resumeInfoSlice = tt.startingResumeInfoSlice
		s.setProgressCompleteWithRepo(0, 0, tt.repoURL)
		if !reflect.DeepEqual(s.resumeInfoSlice, tt.wantResumeInfoSlice) {
			t.Errorf("s.setProgressCompleteWithRepo() got: %v, want: %v", s.resumeInfoSlice, tt.wantResumeInfoSlice)
		}
	}
}

func Test_setProgressCompleteWithRepo_Progress(t *testing.T) {
	repos := []string{"a", "b", "c", "d", "e"}
	tests := map[string]struct {
		repos                 []string
		index                 int
		offset                int
		wantPercentComplete   int64
		wantSectionsCompleted int32
		wantSectionsRemaining int32
	}{
		"starting from the beginning, no offset": {
			repos:                 repos,
			index:                 0,
			offset:                0,
			wantPercentComplete:   0,
			wantSectionsCompleted: 0,
			wantSectionsRemaining: 5,
		},
		"resume from the third, offset 2": {
			repos:                 repos[2:],
			index:                 0,
			offset:                2,
			wantPercentComplete:   40,
			wantSectionsCompleted: 2,
			wantSectionsRemaining: 5,
		},
		"resume from the third, on last repo, offset 2": {
			repos:                 repos[2:],
			index:                 2,
			offset:                2,
			wantPercentComplete:   80,
			wantSectionsCompleted: 4,
			wantSectionsRemaining: 5,
		},
	}

	for _, tt := range tests {
		s := &Source{
			repos: tt.repos,
		}

		s.setProgressCompleteWithRepo(tt.index, tt.offset, "")
		gotProgress := s.GetProgress()
		if gotProgress.PercentComplete != tt.wantPercentComplete {
			t.Errorf("s.setProgressCompleteWithRepo() PercentComplete got: %v want: %v", gotProgress.PercentComplete, tt.wantPercentComplete)
		}
		if gotProgress.SectionsCompleted != tt.wantSectionsCompleted {
			t.Errorf("s.setProgressCompleteWithRepo() PercentComplete got: %v want: %v", gotProgress.SectionsCompleted, tt.wantSectionsCompleted)
		}
		if gotProgress.SectionsRemaining != tt.wantSectionsRemaining {
			t.Errorf("s.setProgressCompleteWithRepo() PercentComplete got: %v want: %v", gotProgress.SectionsRemaining, tt.wantSectionsRemaining)
		}
	}
}

func Test_scanRepos_SetProgressComplete(t *testing.T) {
	testCases := []struct {
		name         string
		repos        []string
		wantComplete bool
		wantErr      bool
	}{
		{
			name:         "no repos",
			wantComplete: true,
		},
		{
			name:         "one valid repo",
			repos:        []string{"repo"},
			wantComplete: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			src := &Source{
				repos: tc.repos,
			}
			src.jobPool = &errgroup.Group{}
			src.scanOptions = &git.ScanOptions{}

			_ = src.scanRepos(context.Background(), nil)
			if !tc.wantErr {
				assert.Equal(t, "", src.GetProgress().EncodedResumeInfo)
			}

			gotComplete := src.GetProgress().PercentComplete == 100
			if gotComplete != tc.wantComplete {
				t.Errorf("got: %v, want: %v", gotComplete, tc.wantComplete)
			}
		})
	}
}

func Test_normalizeGitlabEndpoint(t *testing.T) {
	testCases := map[string]struct {
		inputEndpoint  string
		outputEndpoint string
		wantErr        bool
	}{
		"the cloud url should return the cloud url": {
			inputEndpoint:  gitlabCloudBaseURL,
			outputEndpoint: gitlabCloudBaseURL,
		},
		"empty string should return the cloud url": {
			inputEndpoint:  "",
			outputEndpoint: gitlabCloudBaseURL,
		},
		"no scheme cloud url should return the cloud url": {
			inputEndpoint:  "gitlab.com",
			outputEndpoint: gitlabCloudBaseURL,
		},
		"no scheme cloud url with trailing slash should return the cloud url": {
			inputEndpoint:  "gitlab.com/",
			outputEndpoint: gitlabCloudBaseURL,
		},
		"http scheme cloud url with organization should return the cloud url": {
			inputEndpoint:  "http://gitlab.com/trufflesec",
			outputEndpoint: gitlabCloudBaseURL,
		},
		// On-prem endpoint testing.
		"on-prem url should be unchanged": {
			inputEndpoint:  "https://gitlab.trufflesec.com/",
			outputEndpoint: "https://gitlab.trufflesec.com/",
		},
		"on-prem url without trailing slash should have trailing slash added": {
			inputEndpoint:  "https://gitlab.trufflesec.com",
			outputEndpoint: "https://gitlab.trufflesec.com/",
		},
		"on-prem url with http scheme should return an error": {
			inputEndpoint: "http://gitlab.trufflesec.com/",
			wantErr:       true,
		},
		"on-prem with gitlab.com should not rewrite to the cloud url": {
			inputEndpoint:  "https://gitlab.com.trufflesec.com/",
			outputEndpoint: "https://gitlab.com.trufflesec.com/",
		},
	}

	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			output, err := normalizeGitlabEndpoint(tc.inputEndpoint)
			assert.Equal(t, tc.outputEndpoint, output)
			assert.Equal(t, tc.wantErr, err != nil)
		})
	}
}

func TestSource_DebugLogging(t *testing.T) {
	const testToken = "glpat-debuglogtestsecret"

	// fakeGitLab serves two pages of group projects. The first request for
	// page 1 fails with a 503, so the client retries it.
	newFakeGitLab := func(t *testing.T) *httptest.Server {
		var failed atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/v4/groups/1/projects" {
				http.NotFound(w, r)
				return
			}
			if !failed.Swap(true) {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			project := func(id int, path, repoAccess string) map[string]any {
				return map[string]any{
					"id":                      id,
					"name_with_namespace":     path,
					"path_with_namespace":     path,
					"http_url_to_repo":        "https://gitlab.example.com/" + path + ".git",
					"repository_access_level": repoAccess,
				}
			}
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Query().Get("page") == "2" {
				_ = json.NewEncoder(w).Encode([]any{
					project(3, "org/third", "enabled"),
					project(4, "org/disabled", "disabled"),
				})
				return
			}
			w.Header().Set("X-Next-Page", "2")
			_ = json.NewEncoder(w).Encode([]any{
				project(1, "org/first", "enabled"),
				project(2, "org/ignored", "enabled"),
			})
		}))
		t.Cleanup(srv.Close)
		return srv
	}

	runSource := func(t *testing.T, debug bool) []observer.LoggedEntry {
		ctx, logs := logtest.SourceContext(debug)
		srv := newFakeGitLab(t)
		conn, err := anypb.New(&sourcespb.GitLab{
			Credential:  &sourcespb.GitLab_Token{Token: testToken},
			Endpoint:    "https://gitlab.example.com",
			GroupIds:    []string{"1"},
			IgnoreRepos: []string{"*ignored*"},
		})
		require.NoError(t, err)

		s := Source{}
		require.NoError(t, s.Init(ctx, "test debug logging", 1, 1, false, conn, 1))
		if debug {
			logtest.CheckInitLine(t, logs.All())
		}
		// Init only accepts https, so point the client at the fake server afterwards.
		s.url = srv.URL + "/"

		reporter := sourcestest.TestReporter{}
		require.NoError(t, s.Enumerate(ctx, &reporter))
		require.Empty(t, reporter.UnitErrs)

		// an ignored unit and an empty-URL unit return before cloning
		ignored := git.SourceUnit{Kind: git.UnitRepo, ID: "https://gitlab.example.com/org/ignored.git"}
		require.NoError(t, s.ChunkUnit(ctx, ignored, &reporter))
		emptyUnit := git.SourceUnit{Kind: git.UnitRepo, ID: "   "}
		require.NoError(t, s.ChunkUnit(ctx, emptyUnit, &reporter))
		return logs.All()
	}

	t.Run("debug on", func(t *testing.T) {
		logtest.CheckSourceLines(t, runSource(t, true), testToken)
	})

	t.Run("debug off", func(t *testing.T) {
		logtest.CheckNoDebugLines(t, runSource(t, false))
	})
}

func TestSource_EnumerateCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// the first request cancels the scan and hangs until the client gives up
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cancel()
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)

	conn, err := anypb.New(&sourcespb.GitLab{
		Credential: &sourcespb.GitLab_Token{Token: "glpat-cancelledtestsecret"},
		Endpoint:   "https://gitlab.example.com",
		GroupIds:   []string{"1", "2", "3"},
	})
	require.NoError(t, err)

	s := Source{}
	require.NoError(t, s.Init(ctx, "test cancelled", 1, 1, false, conn, 1))
	s.url = srv.URL + "/"

	reporter := sourcestest.TestReporter{}
	err = s.Enumerate(ctx, &reporter)
	assert.ErrorIs(t, err, stdctx.Canceled)
	// the groups left are not reported as listing errors
	assert.Empty(t, reporter.UnitErrs)
}

func TestSource_EnumerateSkipsDisabledRepositories(t *testing.T) {
	makeProject := func(id int, path, repoAccessLevel, repoURL string, simple bool) map[string]any {
		p := map[string]any{
			"id":                  id,
			"name_with_namespace": path,
			"path_with_namespace": path,
			"http_url_to_repo":    repoURL,
		}
		// Real GitLab omits repository_access_level when simple=true (BasicProjectDetails).
		if !simple && repoAccessLevel != "" {
			p["repository_access_level"] = repoAccessLevel
		}
		return p
	}

	buildPayload := func(simple bool) []any {
		return []any{
			makeProject(1, "org/enabled", "enabled", "https://gitlab.example.com/org/enabled.git", simple),
			makeProject(2, "org/private", "private", "https://gitlab.example.com/org/private.git", simple),
			makeProject(3, "org/disabled", "disabled", "https://gitlab.example.com/org/disabled.git", simple),
			makeProject(4, "org/empty-url", "enabled", "", simple),
			makeProject(5, "org/whitespace-url", "enabled", "   ", simple),
			makeProject(6, "org/omitted-level", "", "https://gitlab.example.com/org/omitted-level.git", simple),
		}
	}

	wantUnitIDs := []string{
		"https://gitlab.example.com/org/enabled.git",
		"https://gitlab.example.com/org/private.git",
		"https://gitlab.example.com/org/omitted-level.git",
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		simple := r.URL.Query().Get("simple") == "true"
		switch r.URL.Path {
		case "/api/v4/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 42, "username": "scanner"})
		case "/api/v4/users/42/projects":
			_ = json.NewEncoder(w).Encode(buildPayload(simple))
		case "/api/v4/groups":
			_ = json.NewEncoder(w).Encode([]any{map[string]any{"id": 1, "full_path": "org"}})
		case "/api/v4/groups/1/projects", "/api/v4/groups/2/projects":
			_ = json.NewEncoder(w).Encode(buildPayload(simple))
		case "/api/v4/projects":
			_ = json.NewEncoder(w).Encode(buildPayload(simple))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	unitIDs := func(reporter *sourcestest.TestReporter) []string {
		ids := make([]string, 0, len(reporter.Units))
		for _, u := range reporter.Units {
			id, _ := u.SourceUnitID()
			ids = append(ids, id)
		}
		return ids
	}

	t.Run("getAllProjectRepos", func(t *testing.T) {
		prev := feature.UseSimplifiedGitlabEnumeration.Load()
		feature.UseSimplifiedGitlabEnumeration.Store(false)
		t.Cleanup(func() { feature.UseSimplifiedGitlabEnumeration.Store(prev) })

		ctx := context.Background()
		conn, err := anypb.New(&sourcespb.GitLab{
			Credential: &sourcespb.GitLab_Token{Token: "glpat-disabledrepotest"},
			Endpoint:   "https://gitlab.example.com",
		})
		require.NoError(t, err)

		s := Source{}
		require.NoError(t, s.Init(ctx, "test disabled repos v1", 1, 1, false, conn, 1))
		s.url = srv.URL + "/"

		reporter := sourcestest.TestReporter{}
		require.NoError(t, s.Enumerate(ctx, &reporter))
		assert.Empty(t, reporter.UnitErrs)
		assert.Equal(t, wantUnitIDs, unitIDs(&reporter))
	})

	t.Run("getAllProjectReposV2 default CLI path", func(t *testing.T) {
		prev := feature.UseSimplifiedGitlabEnumeration.Load()
		feature.UseSimplifiedGitlabEnumeration.Store(true)
		t.Cleanup(func() { feature.UseSimplifiedGitlabEnumeration.Store(prev) })

		ctx := context.Background()
		conn, err := anypb.New(&sourcespb.GitLab{
			Credential: &sourcespb.GitLab_Token{Token: "glpat-disabledrepotest"},
			Endpoint:   "https://gitlab.example.com",
		})
		require.NoError(t, err)

		s := Source{}
		require.NoError(t, s.Init(ctx, "test disabled repos v2", 1, 1, false, conn, 1))
		s.url = srv.URL + "/"

		reporter := sourcestest.TestReporter{}
		require.NoError(t, s.Enumerate(ctx, &reporter))
		assert.Empty(t, reporter.UnitErrs)
		assert.Equal(t, wantUnitIDs, unitIDs(&reporter))
	})

	t.Run("getAllProjectReposInGroups deduplicates across shared groups", func(t *testing.T) {
		ctx := context.Background()
		conn, err := anypb.New(&sourcespb.GitLab{
			Credential: &sourcespb.GitLab_Token{Token: "glpat-disabledrepotest"},
			Endpoint:   "https://gitlab.example.com",
			GroupIds:   []string{"1", "2"},
		})
		require.NoError(t, err)

		s := Source{}
		require.NoError(t, s.Init(ctx, "test disabled repos groups", 1, 1, false, conn, 1))
		s.url = srv.URL + "/"

		reporter := sourcestest.TestReporter{}
		require.NoError(t, s.Enumerate(ctx, &reporter))
		assert.Empty(t, reporter.UnitErrs)
		assert.Equal(t, wantUnitIDs, unitIDs(&reporter))
	})
}

func TestSource_ChunkUnit_DisabledAndFailedRepos(t *testing.T) {
	var cloneAttempts atomic.Int32

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v4/projects/org/disabled":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                      10,
				"name_with_namespace":     "org/disabled",
				"path_with_namespace":     "org/disabled",
				"http_url_to_repo":        srv.URL + "/org/disabled.git",
				"repository_access_level": "disabled",
			})
		case r.URL.Path == "/api/v4/projects/org/broken":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                      11,
				"name_with_namespace":     "org/broken",
				"path_with_namespace":     "org/broken",
				"http_url_to_repo":        srv.URL + "/org/broken.git",
				"repository_access_level": "enabled",
			})
		case strings.HasPrefix(r.URL.Path, "/org/"):
			cloneAttempts.Add(1)
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	newSource := func(t *testing.T) *Source {
		ctx := context.Background()
		conn, err := anypb.New(&sourcespb.GitLab{
			Credential: &sourcespb.GitLab_Token{Token: "glpat-chunkunittest"},
			Endpoint:   "https://gitlab.example.com",
		})
		require.NoError(t, err)
		s := &Source{}
		require.NoError(t, s.Init(ctx, "test chunk unit", 1, 1, false, conn, 1))
		s.url = srv.URL + "/"
		return s
	}

	t.Run("skips disabled repo via metadata lookup before git clone", func(t *testing.T) {
		cloneAttempts.Store(0)
		s := newSource(t)
		reporter := sourcestest.TestReporter{}
		unit := git.SourceUnit{Kind: git.UnitRepo, ID: srv.URL + "/org/disabled.git"}

		require.NoError(t, s.ChunkUnit(context.Background(), unit, &reporter))
		assert.Empty(t, reporter.ChunkErrs)
		assert.Zero(t, cloneAttempts.Load(), "should not invoke git clone when repository_access_level is disabled")
	})

	t.Run("skips repo disabled after enumeration on clone failure without error", func(t *testing.T) {
		cloneAttempts.Store(0)
		s := newSource(t)
		repoURL := srv.URL + "/org/disabled.git"
		// Simulate stale or BasicProjectDetails cache entry with omitted repository_access_level.
		s.projectMetadataCache.Add(repoURL, &projectMetadata{id: 10, name: "org/disabled"})

		reporter := sourcestest.TestReporter{}
		unit := git.SourceUnit{Kind: git.UnitRepo, ID: repoURL}

		require.NoError(t, s.ChunkUnit(context.Background(), unit, &reporter))
		assert.Empty(t, reporter.ChunkErrs, "disabled repository should be skipped, not recorded as a ChunkErr")
		assert.Positive(t, cloneAttempts.Load())
	})

	t.Run("reports genuine clone failure via ChunkErr instead of aborting scan", func(t *testing.T) {
		s := newSource(t)
		reporter := sourcestest.TestReporter{}
		unit := git.SourceUnit{Kind: git.UnitRepo, ID: srv.URL + "/org/broken.git"}

		require.NoError(t, s.ChunkUnit(context.Background(), unit, &reporter))
		require.Len(t, reporter.ChunkErrs, 1)
		assert.Contains(t, reporter.ChunkErrs[0].Error(), "could not clone repo")
	})

	t.Run("cancelled context returns Canceled without recording ChunkErr", func(t *testing.T) {
		s := newSource(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		reporter := sourcestest.TestReporter{}
		unit := git.SourceUnit{Kind: git.UnitRepo, ID: srv.URL + "/org/broken.git"}

		err := s.ChunkUnit(ctx, unit, &reporter)
		assert.ErrorIs(t, err, stdctx.Canceled)
		assert.Empty(t, reporter.ChunkErrs)
	})
}

func TestValidateNoScannableProjectsMessage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v4/user":
			_, _ = w.Write([]byte(`{"id":1,"username":"tester"}`))
		case "/api/v4/projects":
			_, _ = w.Write([]byte(`[
				{"id":1,"path_with_namespace":"org/disabled","http_url_to_repo":"https://gitlab.example.com/org/disabled.git","repository_access_level":"disabled"},
				{"id":2,"path_with_namespace":"org/empty-url","http_url_to_repo":"","repository_access_level":"enabled"}
			]`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	newSource := func(t *testing.T, ignoreRepos []string) *Source {
		t.Helper()
		conn, err := anypb.New(&sourcespb.GitLab{
			Credential:  &sourcespb.GitLab_Token{Token: "glpat-validatetest"},
			Endpoint:    "https://gitlab.example.com",
			IgnoreRepos: ignoreRepos,
		})
		require.NoError(t, err)
		s := &Source{}
		require.NoError(t, s.Init(context.Background(), "test validate", 1, 1, false, conn, 1))
		s.url = srv.URL + "/"
		return s
	}

	t.Run("no filter patterns configured", func(t *testing.T) {
		errs := newSource(t, nil).Validate(context.Background())
		require.Len(t, errs, 1)
		assert.NotContains(t, errs[0].Error(), "ignore patterns")
		assert.Contains(t, errs[0].Error(), "disabled repositories")
	})

	t.Run("filter patterns configured", func(t *testing.T) {
		errs := newSource(t, []string{"org/other*"}).Validate(context.Background())
		require.Len(t, errs, 1)
		assert.Contains(t, errs[0].Error(), "include/ignore patterns")
		assert.Contains(t, errs[0].Error(), "disabled repositories")
	})
}
