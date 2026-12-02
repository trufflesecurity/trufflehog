package circleci

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/log/logtest"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/sourcespb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
)

func TestSource_Scan(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*10)
	defer cancel()

	secret, err := common.GetSecret(ctx, "trufflehog-testing", "test")
	if err != nil {
		t.Fatal(fmt.Errorf("failed to access secret: %v", err))
	}
	// Fix the chunks test, which might involve updating this token.
	token := secret.MustGetField(t, "CIRCLECI_TOKEN")

	type init struct {
		name       string
		verify     bool
		connection *sourcespb.CircleCI
	}
	tests := []struct {
		name                 string
		init                 init
		wantErr              bool
		totalScannedProjects int32
	}{
		{
			name: "scan all projects",
			init: init{
				name: "trufflehog-test",
				connection: &sourcespb.CircleCI{
					Credential: &sourcespb.CircleCI_Token{
						Token: token,
					},
				},
				verify: true,
			},
			wantErr:              false,
			totalScannedProjects: 3,
		},
		{
			name: "invalid token",
			init: init{
				name: "invalid token test",
				connection: &sourcespb.CircleCI{
					Credential: &sourcespb.CircleCI_Token{
						Token: "invalid-token",
					},
				},
				verify: true,
			},
			wantErr:              true,
			totalScannedProjects: 0,
		},
		{
			name: "empty token",
			init: init{
				name: "empty token test",
				connection: &sourcespb.CircleCI{
					Credential: &sourcespb.CircleCI_Token{
						Token: "",
					},
				},
				verify: true,
			},
			wantErr:              true,
			totalScannedProjects: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := Source{}

			conn, err := anypb.New(tt.init.connection)
			assert.NoError(t, err)

			err = s.Init(ctx, tt.init.name, 0, 0, tt.init.verify, conn, 5)
			assert.NoError(t, err)

			chunksCh := make(chan *sources.Chunk, 1000)
			chunkErr := s.Chunks(ctx, chunksCh)
			close(chunksCh)

			// check error
			if tt.wantErr {
				assert.Error(t, chunkErr)
			} else {
				assert.NoError(t, chunkErr)
			}

			// check total count of projects scanned
			progress := s.GetProgress()
			assert.Equal(t, tt.totalScannedProjects, progress.SectionsCompleted)
		})
	}
}

// additional test for edge cases
func TestSource_EdgeCases(t *testing.T) {
	tests := []struct {
		name string
		test func(t *testing.T)
	}{
		{
			name: "nil connection",
			test: func(t *testing.T) {
				s := Source{}
				err := s.Init(context.Background(), "test", 0, 0, false, nil, 5)
				assert.Error(t, err)
			},
		},
		{
			name: "cancelled context",
			test: func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				cancel() // cancel immediately

				s := Source{}
				conn, _ := anypb.New(&sourcespb.CircleCI{
					Credential: &sourcespb.CircleCI_Token{
						Token: "test-token",
					},
				})

				err := s.Init(ctx, "test", 0, 0, false, conn, 5)
				assert.NoError(t, err)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, tt.test)
	}
}

// fakeServer records what the source asked for, so tests can check what it skipped.
type fakeServer struct {
	*httptest.Server
	oldRunFetched   atomic.Bool
	emptyStepRead   atomic.Bool
	skippedJobRead  atomic.Bool
	artifactAuthHdr atomic.Value
}

// fakeCircleCI serves the parts of the CircleCI v3 API the source uses. One org
// has three projects: "empty" (followed, no runs), "app" (followed) and
// "unfollowed". "app" has two pages of runs: two recent ones and one older than
// the cutoff. The recent job has two parallel executions, a step with no
// output, a step whose output has expired (403), and one artifact behind a
// signed URL. The first followed-projects call returns a 503, which the client
// retries.
func fakeCircleCI(t *testing.T, secretOutput string) *fakeServer {
	t.Helper()
	fake := &fakeServer{}
	var projectCalls atomic.Int32
	write := func(w http.ResponseWriter, body any) {
		_ = json.NewEncoder(w).Encode(body)
	}
	list := func(w http.ResponseWriter, next string, items ...map[string]any) {
		page := map[string]any{"next": nil}
		if next != "" {
			page["next"] = next
		}
		if items == nil {
			items = []map[string]any{}
		}
		write(w, map[string]any{"data": items, "page": page})
	}
	orgRef := map[string]any{"org": map[string]any{"id": "o1", "attributes": map[string]any{"name": "org"}}}
	proj := func(id, name string) map[string]any {
		return map[string]any{"id": id, "attributes": map[string]any{"name": name}, "references": orgRef}
	}
	runAt := func(id string, number int, age time.Duration) map[string]any {
		return map[string]any{"id": id, "attributes": map[string]any{"number": number, "created_at": time.Now().Add(-age).Format(time.RFC3339)}}
	}
	bytesOf := func(n int) *int { return &n }
	step := func(num int, name string, command string, stdout, stderr int) map[string]any {
		st := map[string]any{"num": num, "name": name, "stdout_bytes": bytesOf(stdout), "stderr_bytes": bytesOf(stderr)}
		if command != "" {
			st["command"] = command
		}
		return st
	}

	fake.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/artifact/report.txt" {
			fake.artifactAuthHdr.Store(r.Header.Get("Authorization"))
			_, _ = w.Write([]byte("artifact " + secretOutput))
			return
		}
		if r.URL.Path == "/artifact/big.bin" {
			// Claims to be over the size cap, then stalls. A source that
			// downloads skipped artifacts in full hangs here.
			w.Header().Set("Content-Length", strconv.Itoa(maxArtifactSize+1))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("partial"))
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
			}
			return
		}
		if r.Header.Get("Authorization") != "Bearer test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		q := r.URL.Query()
		cursor := q.Get("page[cursor]")
		switch r.URL.Path {
		case "/orgs":
			list(w, "", map[string]any{"id": "o1", "attributes": map[string]any{"name": "org", "vcs": map[string]any{"provider": "github"}}})
		case "/projects":
			switch {
			case q.Get("filter[org_id]") == "o1":
				list(w, "", proj("p0", "empty"), proj("p1", "app"), proj("p2", "unfollowed"))
			case q.Get("filter[following]") == "true" && cursor == "":
				if projectCalls.Add(1) == 1 {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				list(w, "circlecursorprojects", proj("p0", "empty"))
			case q.Get("filter[following]") == "true" && cursor == "circlecursorprojects":
				list(w, "", proj("p1", "app"))
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
		case "/runs":
			switch {
			case q.Get("filter[project_id]") == "p1" && cursor == "":
				list(w, "circlecursorruns", runAt("r1", 2, time.Hour))
			case q.Get("filter[project_id]") == "p1" && cursor == "circlecursorruns":
				list(w, "", runAt("r0", 1, 2*time.Hour), runAt("rOld", 0, 100*24*time.Hour))
			default:
				list(w, "")
			}
		case "/workflows":
			switch q.Get("filter[run_id]") {
			case "r1":
				list(w, "", map[string]any{"id": "w1"})
			case "rOld":
				fake.oldRunFetched.Store(true)
				list(w, "", map[string]any{"id": "wOld"})
			default:
				list(w, "")
			}
		case "/jobs":
			switch q.Get("filter[workflow_id]") {
			case "w1":
				list(w, "",
					map[string]any{"id": "j1", "attributes": map[string]any{"name": "test", "number": 7, "outcome": "success"}},
					map[string]any{"id": "j5", "attributes": map[string]any{"name": "release", "number": 8}},
					map[string]any{"id": "j6", "attributes": map[string]any{"name": "cancel", "number": 9, "outcome": "not_run"}},
				)
			case "wOld":
				list(w, "", map[string]any{"id": "jOld", "attributes": map[string]any{"name": "test", "number": 1}})
			default:
				list(w, "")
			}
		case "/jobs/j1":
			write(w, map[string]any{"data": map[string]any{"attributes": map[string]any{"parallel_executions": []map[string]any{
				{"steps": []map[string]any{
					step(0, "checkout", "git clone", 0, 0),
					step(101, "build", "make build", 10, 5),
					step(102, "deploy", "", 10, 0),
				}},
				{"steps": []map[string]any{step(101, "build", "make build", 10, 0)}},
			}}}})
		case "/jobs/jOld":
			write(w, map[string]any{"data": map[string]any{"attributes": map[string]any{"parallel_executions": []map[string]any{
				{"steps": []map[string]any{step(0, "old", "", 3, 0)}},
			}}}})
		case "/jobs/j1/stdout", "/jobs/jOld/stdout":
			switch q.Get("filter[step_num]") + "/" + q.Get("filter[execution]") {
			case "0/0":
				if r.URL.Path == "/jobs/j1/stdout" {
					fake.emptyStepRead.Store(true)
				}
				_, _ = w.Write([]byte("old output"))
			case "101/0":
				_, _ = w.Write([]byte(secretOutput + "\nexport CIRCLE_SHA1=abc123"))
			case "101/1":
				_, _ = w.Write([]byte("execution one output"))
			case "102/0":
				w.WriteHeader(http.StatusForbidden)
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
		case "/jobs/j1/stderr":
			_, _ = w.Write([]byte("a warning"))
		case "/v2/pipeline/r1/config":
			write(w, map[string]any{"source": "version: 2.1 # " + secretOutput, "compiled": "not scanned"})
		case "/jobs/j5":
			// A release job has no executions, and the API has no artifacts for it.
			write(w, map[string]any{"data": map[string]any{"attributes": map[string]any{"parallel_executions": nil}}})
		case "/jobs/j6", "/jobs/j5/artifacts":
			fake.skippedJobRead.Store(true)
			w.WriteHeader(http.StatusNotFound)
		case "/jobs/j1/artifacts":
			list(w, "",
				map[string]any{"attributes": map[string]any{"path": "report.txt", "url": fake.URL + "/artifact/report.txt?sig=circledebuglogtestsig", "execution": 0}},
				map[string]any{"attributes": map[string]any{"path": "big.bin", "url": fake.URL + "/artifact/big.bin?sig=circledebuglogtestsig", "execution": 0}},
			)
		default:
			list(w, "")
		}
	}))
	return fake
}

// scanFake runs the source against fake with the given options and returns
// its chunks and progress.
func scanFake(t *testing.T, ctx context.Context, fake *fakeServer, conn *sourcespb.CircleCI) ([]*sources.Chunk, *sources.Progress) {
	t.Helper()
	oldBaseURL, oldV2BaseURL := baseURL, v2BaseURL
	baseURL, v2BaseURL = fake.URL, fake.URL+"/v2"
	t.Cleanup(func() { baseURL, v2BaseURL = oldBaseURL, oldV2BaseURL })

	conn.Credential = &sourcespb.CircleCI_Token{Token: "test-token"}
	anyConn, err := anypb.New(conn)
	require.NoError(t, err)

	s := Source{}
	require.NoError(t, s.Init(ctx, "test source", 1, 1, false, anyConn, 1))

	chunksCh := make(chan *sources.Chunk, 100)
	require.NoError(t, s.Chunks(ctx, chunksCh))
	close(chunksCh)

	var chunks []*sources.Chunk
	for chunk := range chunksCh {
		chunks = append(chunks, chunk)
	}
	return chunks, s.GetProgress()
}

// chunkFor returns the first chunk with the given step name.
func chunkFor(t *testing.T, chunks []*sources.Chunk, step string) *sources.Chunk {
	t.Helper()
	for _, chunk := range chunks {
		if chunk.SourceMetadata.GetCircleci().GetBuildStep() == step {
			return chunk
		}
	}
	t.Fatalf("no chunk for step %q", step)
	return nil
}

func buildSteps(chunks []*sources.Chunk) []string {
	var steps []string
	for _, chunk := range chunks {
		steps = append(steps, chunk.SourceMetadata.GetCircleci().GetBuildStep())
	}
	return steps
}

// defaultSteps is what one scan of the recent run yields: its config, then the
// job's commands once, stdout per execution, stderr, and the artifact. The empty
// and expired outputs, the job that did not run, and run 1's missing config are skipped.
var defaultSteps = []string{
	"config", "checkout (command)", "build (command)", "build", "build (stderr)", "build", "artifact: report.txt",
}

func TestSource_Chunks(t *testing.T) {
	const secret = "circlechunkstestsecret"

	t.Run("followed projects, last 90 days", func(t *testing.T) {
		fake := fakeCircleCI(t, secret)
		defer fake.Close()

		start := time.Now()
		chunks, progress := scanFake(t, context.Background(), fake, &sourcespb.CircleCI{})
		// The too-large artifact stalls for 10s if it is downloaded in full.
		assert.Less(t, time.Since(start), 5*time.Second, "skipped artifact was downloaded in full")

		assert.Equal(t, defaultSteps, buildSteps(chunks))
		assert.Equal(t, int32(2), progress.SectionsCompleted)
		assert.False(t, fake.oldRunFetched.Load(), "run older than the cutoff was fetched")
		assert.False(t, fake.emptyStepRead.Load(), "step with no output was read")
		assert.Equal(t, "", fake.artifactAuthHdr.Load(), "token sent to a non-CircleCI host")

		out := chunkFor(t, chunks, "build")
		assert.Contains(t, string(out.Data), secret)
		assert.NotContains(t, string(out.Data), "CIRCLE_SHA1")
		meta := out.SourceMetadata.GetCircleci()
		assert.Equal(t, "github", meta.GetVcsType())
		assert.Equal(t, "org", meta.GetUsername())
		assert.Equal(t, "app", meta.GetRepository())
		assert.Equal(t, int64(7), meta.GetBuildNumber())
		assert.Equal(t, "https://app.circleci.com/pipelines/github/org/app/2/workflows/w1/jobs/7", meta.GetLink())

		assert.Contains(t, string(chunkFor(t, chunks, "artifact: report.txt").Data), "artifact "+secret)

		config := chunkFor(t, chunks, "config")
		assert.Contains(t, string(config.Data), secret)
		assert.Equal(t, "https://app.circleci.com/pipelines/github/org/app/2", config.SourceMetadata.GetCircleci().GetLink())
		assert.False(t, fake.skippedJobRead.Load(), "a job that did not run, or its missing artifacts, was fetched")
	})

	t.Run("all history", func(t *testing.T) {
		fake := fakeCircleCI(t, secret)
		defer fake.Close()

		chunks, _ := scanFake(t, context.Background(), fake, &sourcespb.CircleCI{AllHistory: true})

		assert.True(t, fake.oldRunFetched.Load())
		assert.Equal(t, append(append([]string{}, defaultSteps...), "old"), buildSteps(chunks))
	})

	t.Run("all org projects", func(t *testing.T) {
		fake := fakeCircleCI(t, secret)
		defer fake.Close()

		chunks, progress := scanFake(t, context.Background(), fake, &sourcespb.CircleCI{AllOrgProjects: true})

		assert.Equal(t, int32(3), progress.SectionsCompleted)
		assert.Equal(t, defaultSteps, buildSteps(chunks))
	})
}

func TestSource_DebugLogging(t *testing.T) {
	const (
		testSecret = "circledebuglogtestsecret"
		testSig    = "circledebuglogtestsig"
	)

	runSource := func(t *testing.T, debug bool) []observer.LoggedEntry {
		t.Helper()
		fake := fakeCircleCI(t, "token = "+testSecret)
		defer fake.Close()

		ctx, logs := logtest.SourceContext(debug)
		scanFake(t, ctx, fake, &sourcespb.CircleCI{})
		if debug {
			logtest.CheckInitLine(t, logs.All())
		}
		return logs.All()
	}

	t.Run("debug on", func(t *testing.T) {
		// Signed URL parts and paging cursors are opaque and must never be logged.
		logtest.CheckSourceLines(t, runSource(t, true), testSecret, testSig, "circlecursorprojects", "circlecursorruns")
	})

	t.Run("debug off", func(t *testing.T) {
		logtest.CheckNoDebugLines(t, runSource(t, false))
	})
}
