package docker

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	dockerimage "github.com/docker/docker/api/types/image"
	dockerclient "github.com/docker/docker/client"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/daemon"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/credentialspb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/sourcespb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
)

func buildTestImageTarball(t *testing.T, tagStr string, files map[string]string) ([]byte, v1.Image) {
	t.Helper()

	var layerTar bytes.Buffer
	tw := tar.NewWriter(&layerTar)
	for filePath, content := range files {
		require.NoError(t, tw.WriteHeader(&tar.Header{
			Name: filePath,
			Mode: 0o600,
			Size: int64(len(content)),
		}))
		_, err := tw.Write([]byte(content))
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())

	layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(layerTar.Bytes())), nil
	})
	require.NoError(t, err)

	img, err := mutate.Append(empty.Image, mutate.Addendum{
		Layer:   layer,
		History: v1.History{CreatedBy: "COPY secret.txt /secret.txt"},
	})
	require.NoError(t, err)

	tag, err := name.NewTag(tagStr)
	require.NoError(t, err)

	var out bytes.Buffer
	require.NoError(t, tarball.Write(tag, img, &out))
	return out.Bytes(), img
}

type handlerRoundTripper struct {
	handler http.Handler
}

func (rt handlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.handler.ServeHTTP(rec, req)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

func newMockDockerClient(handler http.Handler) (daemon.Client, error) {
	return newContainerdDaemonClient(
		dockerclient.WithHost("http://mock-docker-daemon"),
		dockerclient.WithHTTPClient(&http.Client{Transport: handlerRoundTripper{handler: handler}}),
	)
}

func TestContainerdDaemonClient_DockerV29PlatformFallback(t *testing.T) {
	const imageRef = "contoso.azurecr.io/repo/default:pr_comment-4b89a10"
	const secretPayload = "TOKEN_FROM_DOCKER_V29_CONTAINERD_LAYER"

	tarBytes, img := buildTestImageTarball(t, imageRef, map[string]string{
		"secret.txt": secretPayload,
	})
	cfgHash, err := img.ConfigName()
	require.NoError(t, err)
	cfgFile, err := img.ConfigFile()
	require.NoError(t, err)

	diffIDs := make([]string, len(cfgFile.RootFS.DiffIDs))
	for i, d := range cfgFile.RootFS.DiffIDs {
		diffIDs[i] = d.String()
	}

	var saveSawPlatform bool
	var historySawPlatform bool
	var inspectSawPlatform bool

	// Simulate Docker Engine v29 (API 1.52) with containerd image store where an image
	// whose available manifest platform differs from the host default returns 404 on
	// un-platformed /images/{name}/json, but is returned with its platform in
	// /images/json?manifests=1 and succeeds once ?platform= is supplied.
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Api-Version", "1.52")
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.URL.Path == "/_ping":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK"))

		case strings.HasSuffix(r.URL.Path, "/images/json"):
			summaries := []dockerimage.Summary{
				{
					ID:       cfgHash.String(),
					RepoTags: []string{imageRef},
					Manifests: []dockerimage.ManifestSummary{
						{
							ID:        cfgHash.String(),
							Available: true,
							Kind:      dockerimage.ManifestKindImage,
							ImageData: &dockerimage.ImageProperties{
								Platform: ocispec.Platform{OS: "linux", Architecture: "amd64"},
							},
						},
					},
				},
			}
			_ = json.NewEncoder(w).Encode(summaries)

		case strings.HasSuffix(r.URL.Path, "/json") && strings.Contains(r.URL.Path, "/images/"):
			if r.URL.Query().Get("platform") == "" {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]string{
					"message": "No such image: " + imageRef,
				})
				return
			}
			inspectSawPlatform = true
			resp := dockerimage.InspectResponse{
				ID:           cfgHash.String(),
				RepoTags:     []string{imageRef},
				Created:      time.Unix(1700000000, 0).UTC().Format(time.RFC3339Nano),
				Architecture: "amd64",
				Os:           "linux",
				RootFS: dockerimage.RootFS{
					Type:   "layers",
					Layers: diffIDs,
				},
			}
			_ = json.NewEncoder(w).Encode(resp)

		case strings.HasSuffix(r.URL.Path, "/history") && strings.Contains(r.URL.Path, "/images/"):
			if r.URL.Query().Get("platform") == "" {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]string{"message": "No such image"})
				return
			}
			historySawPlatform = true
			items := []dockerimage.HistoryResponseItem{
				{
					Created:   1700000000,
					CreatedBy: "COPY secret.txt /secret.txt",
					Size:      int64(len(secretPayload)),
				},
			}
			_ = json.NewEncoder(w).Encode(items)

		case strings.HasSuffix(r.URL.Path, "/images/get"):
			if r.URL.Query().Get("platform") == "" {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]string{"message": "No such image"})
				return
			}
			saveSawPlatform = true
			w.Header().Set("Content-Type", "application/x-tar")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(tarBytes)

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	conn, err := anypb.New(&sourcespb.Docker{
		Credential: &sourcespb.Docker_Unauthenticated{
			Unauthenticated: &credentialspb.Unauthenticated{},
		},
		Images: []string{"docker://" + imageRef},
	})
	require.NoError(t, err)

	s := &Source{
		daemonClientFactory: func() (daemon.Client, error) {
			return newMockDockerClient(handler)
		},
	}
	require.NoError(t, s.Init(context.Background(), "docker-v29-test", 1, 1, false, conn, 1))

	chunksChan := make(chan *sources.Chunk, 8)
	require.NoError(t, s.Chunks(context.Background(), chunksChan))
	close(chunksChan)

	var foundSecret, foundHistory bool
	for ch := range chunksChan {
		if isHistoryChunk(t, ch) {
			foundHistory = true
		}
		if strings.Contains(string(ch.Data), secretPayload) {
			foundSecret = true
		}
	}

	require.True(t, inspectSawPlatform, "expected ImageInspect retry to pass platform parameter")
	require.True(t, historySawPlatform, "expected ImageHistory to pass platform parameter")
	require.True(t, saveSawPlatform, "expected ImageSave to pass platform parameter")
	require.True(t, foundHistory, "expected image history chunk to be emitted")
	require.True(t, foundSecret, "expected secret from Docker v29 containerd image layer to be emitted")
}

func TestContainerdDaemonClient_CanonicalNameSaveFallback(t *testing.T) {
	const shortTag = "localapp:v1"
	const secretPayload = "CANONICAL_TAG_FALLBACK_SECRET"

	tarBytes, img := buildTestImageTarball(t, shortTag, map[string]string{
		"env.txt": secretPayload,
	})
	cfgHash, err := img.ConfigName()
	require.NoError(t, err)
	cfgFile, err := img.ConfigFile()
	require.NoError(t, err)
	diffIDs := make([]string, len(cfgFile.RootFS.DiffIDs))
	for i, d := range cfgFile.RootFS.DiffIDs {
		diffIDs[i] = d.String()
	}

	// Simulate a daemon that recognizes "localapp:v1" on inspect/list,
	// but rejects "index.docker.io/library/localapp:v1" (which ggcr passes to ImageSave via ref.Name()).
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Api-Version", "1.52")
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.URL.Path == "/_ping":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK"))
		case strings.HasSuffix(r.URL.Path, "/images/json"):
			_ = json.NewEncoder(w).Encode([]dockerimage.Summary{
				{ID: cfgHash.String(), RepoTags: []string{shortTag}},
			})
		case strings.HasSuffix(r.URL.Path, "/json") && strings.Contains(r.URL.Path, "/images/"):
			if !strings.Contains(r.URL.Path, shortTag) && !strings.Contains(r.URL.Path, cfgHash.String()) {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]string{"message": "No such image"})
				return
			}
			_ = json.NewEncoder(w).Encode(dockerimage.InspectResponse{
				ID:       cfgHash.String(),
				RepoTags: []string{shortTag},
				Created:  time.Unix(1700000000, 0).UTC().Format(time.RFC3339Nano),
				RootFS:   dockerimage.RootFS{Type: "layers", Layers: diffIDs},
			})
		case strings.HasSuffix(r.URL.Path, "/history") && strings.Contains(r.URL.Path, "/images/"):
			_ = json.NewEncoder(w).Encode([]dockerimage.HistoryResponseItem{
				{Created: 1700000000, CreatedBy: "COPY env.txt /env.txt", Size: int64(len(secretPayload))},
			})
		case strings.HasSuffix(r.URL.Path, "/images/get"):
			names := r.URL.Query()["names"]
			if len(names) != 1 || names[0] != shortTag {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]string{"message": "No such image: " + strings.Join(names, ",")})
				return
			}
			w.Header().Set("Content-Type", "application/x-tar")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(tarBytes)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	conn, err := anypb.New(&sourcespb.Docker{
		Credential: &sourcespb.Docker_Unauthenticated{
			Unauthenticated: &credentialspb.Unauthenticated{},
		},
		Images: []string{"docker://" + shortTag},
	})
	require.NoError(t, err)

	s := &Source{
		daemonClientFactory: func() (daemon.Client, error) {
			return newMockDockerClient(handler)
		},
	}
	require.NoError(t, s.Init(context.Background(), "docker-canonical-test", 1, 1, false, conn, 1))

	chunksChan := make(chan *sources.Chunk, 8)
	require.NoError(t, s.Chunks(context.Background(), chunksChan))
	close(chunksChan)

	var foundSecret bool
	for ch := range chunksChan {
		if strings.Contains(string(ch.Data), secretPayload) {
			foundSecret = true
		}
	}
	require.True(t, foundSecret, "expected secret from locally tagged image to be emitted")
}

func TestContainerdDaemonClient_MissingImageReturnsNotFound(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Api-Version", "1.52")
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/_ping":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK"))
		case strings.HasSuffix(r.URL.Path, "/images/json"):
			_ = json.NewEncoder(w).Encode([]dockerimage.Summary{})
		default:
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"message": "No such image: doesnotexist:latest"})
		}
	})

	conn, err := anypb.New(&sourcespb.Docker{
		Credential: &sourcespb.Docker_Unauthenticated{
			Unauthenticated: &credentialspb.Unauthenticated{},
		},
		Images: []string{"docker://doesnotexist:latest"},
	})
	require.NoError(t, err)

	s := &Source{
		daemonClientFactory: func() (daemon.Client, error) {
			return newMockDockerClient(handler)
		},
	}
	require.NoError(t, s.Init(context.Background(), "docker-missing-test", 1, 1, false, conn, 1))

	_, err = s.processImage(context.Background(), "docker://doesnotexist:latest")
	require.Error(t, err)
	require.Contains(t, err.Error(), "No such image")
}

func TestSelectAvailablePlatformFor(t *testing.T) {
	manifests := []dockerimage.ManifestSummary{
		{
			Available: true,
			Kind:      dockerimage.ManifestKindImage,
			ImageData: &dockerimage.ImageProperties{
				Platform: ocispec.Platform{OS: "linux", Architecture: "amd64"},
			},
		},
		{
			Available: true,
			Kind:      dockerimage.ManifestKindImage,
			ImageData: &dockerimage.ImageProperties{
				Platform: ocispec.Platform{OS: "linux", Architecture: "arm64"},
			},
		},
	}

	// On macOS arm64 (Docker Desktop), prefer linux/arm64 instead of the first listed linux/amd64.
	got := selectAvailablePlatformFor(manifests, "darwin", "arm64")
	require.NotNil(t, got)
	require.Equal(t, "linux", got.OS)
	require.Equal(t, "arm64", got.Architecture)

	// On Windows amd64, prefer linux/amd64.
	got = selectAvailablePlatformFor(manifests, "windows", "amd64")
	require.NotNil(t, got)
	require.Equal(t, "linux", got.OS)
	require.Equal(t, "amd64", got.Architecture)

	// On an architecture with no match, fall back to the first available manifest.
	got = selectAvailablePlatformFor(manifests, "linux", "riscv64")
	require.NotNil(t, got)
	require.Equal(t, "linux", got.OS)
	require.Equal(t, "amd64", got.Architecture)
}
