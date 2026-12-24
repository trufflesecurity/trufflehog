package docker

import (
	stdctx "context"
	"io"
	"runtime"
	"strings"
	"sync"

	"github.com/containerd/errdefs"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/daemon"
	dockerimage "github.com/moby/moby/api/types/image"
	dockerclient "github.com/moby/moby/client"
	"github.com/moby/moby/client/pkg/versions"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

type resolvedDaemonImage struct {
	ref      string
	id       string
	platform *ocispec.Platform
}

// containerdDaemonClient wraps *dockerclient.Client to implement daemon.Client with
// fallback resolution for Docker v29+ / containerd image store daemons, where
// un-platformed ImageInspect/ImageSave calls can return "No such image" for local
// images whose manifest platform differs from the host default or whose canonical
// reference differs from the stored tag/ID.
type containerdDaemonClient struct {
	cli *dockerclient.Client

	mu       sync.Mutex
	resolved map[string]resolvedDaemonImage
}

var _ daemon.Client = (*containerdDaemonClient)(nil)

func newContainerdDaemonClient(opts ...dockerclient.Opt) (*containerdDaemonClient, error) {
	baseOpts := append([]dockerclient.Opt{
		dockerclient.FromEnv,
		dockerclient.WithAPIVersionNegotiation(),
	}, opts...)
	cli, err := dockerclient.New(baseOpts...)
	if err != nil {
		return nil, err
	}
	return &containerdDaemonClient{
		cli:      cli,
		resolved: make(map[string]resolvedDaemonImage),
	}, nil
}

func (c *containerdDaemonClient) Ping(ctx stdctx.Context, options dockerclient.PingOptions) (dockerclient.PingResult, error) {
	return c.cli.Ping(ctx, options)
}

func (c *containerdDaemonClient) ImageLoad(ctx stdctx.Context, input io.Reader, loadOpts ...dockerclient.ImageLoadOption) (dockerclient.ImageLoadResult, error) {
	return c.cli.ImageLoad(ctx, input, loadOpts...)
}

func (c *containerdDaemonClient) ImageTag(ctx stdctx.Context, options dockerclient.ImageTagOptions) (dockerclient.ImageTagResult, error) {
	return c.cli.ImageTag(ctx, options)
}

// ImageInspect resolves imageID with the containerd-store fallback. Caller
// options (such as ImageInspectWithRawResponse) are applied to whichever
// request ultimately succeeds.
func (c *containerdDaemonClient) ImageInspect(ctx stdctx.Context, imageID string, inspectOpts ...dockerclient.ImageInspectOption) (dockerclient.ImageInspectResult, error) {
	if resolved, ok := c.lookupResolved(imageID); ok {
		res, err := c.inspectResolved(ctx, resolved, inspectOpts)
		if err == nil {
			return res, nil
		}
	}

	res, err := c.cli.ImageInspect(ctx, imageID, inspectOpts...)
	if err == nil {
		c.cacheResolved(imageID, resolvedDaemonImage{ref: imageID, id: res.ID})
		return res, nil
	}
	if !errdefs.IsNotFound(err) {
		return res, err
	}

	resolved, found, listErr := c.resolveFromImageList(ctx, imageID)
	if listErr != nil || !found {
		return res, err
	}

	res2, err2 := c.inspectResolved(ctx, resolved, inspectOpts)
	if err2 != nil {
		return res, err
	}
	if resolved.id == "" {
		resolved.id = res2.ID
	}
	c.cacheResolved(imageID, resolved)
	return res2, nil
}

func (c *containerdDaemonClient) ImageHistory(ctx stdctx.Context, imageID string, historyOpts ...dockerclient.ImageHistoryOption) (dockerclient.ImageHistoryResult, error) {
	if resolved, ok := c.lookupResolved(imageID); ok {
		opts := append([]dockerclient.ImageHistoryOption(nil), historyOpts...)
		if resolved.platform != nil && len(opts) == 0 && c.supportsAPIVersion("1.48") {
			opts = append(opts, dockerclient.ImageHistoryWithPlatform(*resolved.platform))
		}
		items, err := c.cli.ImageHistory(ctx, resolved.ref, opts...)
		if err == nil {
			return items, nil
		}
		if resolved.id != "" && resolved.id != resolved.ref {
			if items2, err2 := c.cli.ImageHistory(ctx, resolved.id, opts...); err2 == nil {
				return items2, nil
			}
		}
	}

	items, err := c.cli.ImageHistory(ctx, imageID, historyOpts...)
	if err == nil || !errdefs.IsNotFound(err) {
		return items, err
	}

	resolved, found, listErr := c.resolveFromImageList(ctx, imageID)
	if listErr != nil || !found {
		return items, err
	}
	c.cacheResolved(imageID, resolved)
	opts := append([]dockerclient.ImageHistoryOption(nil), historyOpts...)
	if resolved.platform != nil && len(opts) == 0 && c.supportsAPIVersion("1.48") {
		opts = append(opts, dockerclient.ImageHistoryWithPlatform(*resolved.platform))
	}
	return c.cli.ImageHistory(ctx, resolved.ref, opts...)
}

func (c *containerdDaemonClient) ImageSave(ctx stdctx.Context, imageIDs []string, saveOpts ...dockerclient.ImageSaveOption) (dockerclient.ImageSaveResult, error) {
	mapped := make([]string, len(imageIDs))
	var platforms []ocispec.Platform
	for i, id := range imageIDs {
		if resolved, ok := c.lookupResolved(id); ok {
			mapped[i] = resolved.ref
			if resolved.platform != nil {
				platforms = append(platforms, *resolved.platform)
			}
		} else {
			mapped[i] = id
		}
	}

	opts := append([]dockerclient.ImageSaveOption(nil), saveOpts...)
	if len(platforms) > 0 && len(opts) == 0 && c.supportsAPIVersion("1.48") {
		opts = append(opts, dockerclient.ImageSaveWithPlatforms(platforms...))
	}

	rc, err := c.cli.ImageSave(ctx, mapped, opts...)
	if err == nil || !errdefs.IsNotFound(err) {
		return rc, err
	}

	// Retry by resolving any unmapped or canonicalized image references from ImageList.
	retryIDs := make([]string, len(imageIDs))
	retryPlatforms := make([]ocispec.Platform, 0, len(imageIDs))
	anyChanged := false
	for i, id := range imageIDs {
		resolved, found, listErr := c.resolveFromImageList(ctx, id)
		if listErr == nil && found {
			c.cacheResolved(id, resolved)
			if resolved.ref != mapped[i] {
				anyChanged = true
			}
			retryIDs[i] = resolved.ref
			if resolved.platform != nil {
				retryPlatforms = append(retryPlatforms, *resolved.platform)
				anyChanged = true
			}
		} else if cached, ok := c.lookupResolved(id); ok && cached.id != "" && cached.id != mapped[i] {
			retryIDs[i] = cached.id
			anyChanged = true
		} else {
			retryIDs[i] = mapped[i]
		}
	}
	if !anyChanged {
		return rc, err
	}

	retryOpts := append([]dockerclient.ImageSaveOption(nil), saveOpts...)
	if len(retryPlatforms) > 0 && len(retryOpts) == 0 && c.supportsAPIVersion("1.48") {
		retryOpts = append(retryOpts, dockerclient.ImageSaveWithPlatforms(retryPlatforms...))
	}
	return c.cli.ImageSave(ctx, retryIDs, retryOpts...)
}

func (c *containerdDaemonClient) supportsAPIVersion(minVersion string) bool {
	ver := c.cli.ClientVersion()
	if ver == "" {
		return false
	}
	return versions.GreaterThanOrEqualTo(ver, minVersion)
}

func (c *containerdDaemonClient) inspectResolved(ctx stdctx.Context, resolved resolvedDaemonImage, callerOpts []dockerclient.ImageInspectOption) (dockerclient.ImageInspectResult, error) {
	candidates := []string{resolved.ref}
	if resolved.id != "" && resolved.id != resolved.ref {
		candidates = append(candidates, resolved.id)
	}

	var lastErr error
	for _, ref := range candidates {
		opts := append([]dockerclient.ImageInspectOption(nil), callerOpts...)
		if resolved.platform != nil && c.supportsAPIVersion("1.49") {
			opts = append(opts, dockerclient.ImageInspectWithPlatform(resolved.platform))
		}
		res, err := c.cli.ImageInspect(ctx, ref, opts...)
		if err == nil {
			return res, nil
		}
		lastErr = err
	}
	return dockerclient.ImageInspectResult{}, lastErr
}

func (c *containerdDaemonClient) resolveFromImageList(ctx stdctx.Context, target string) (resolvedDaemonImage, bool, error) {
	list, err := c.cli.ImageList(ctx, dockerclient.ImageListOptions{All: true, Manifests: true})
	if err != nil {
		// Retry without Manifests in case the daemon rejects the parameter.
		list, err = c.cli.ImageList(ctx, dockerclient.ImageListOptions{All: true})
		if err != nil {
			return resolvedDaemonImage{}, false, err
		}
	}

	targetNorm := normalizeDockerRef(target)
	for _, summary := range list.Items {
		matchedRef := matchSummaryRef(summary, target, targetNorm)
		if matchedRef == "" {
			continue
		}
		return resolvedDaemonImage{
			ref:      matchedRef,
			id:       summary.ID,
			platform: selectAvailablePlatform(summary.Manifests),
		}, true, nil
	}
	return resolvedDaemonImage{}, false, nil
}

func matchSummaryRef(summary dockerimage.Summary, target, targetNorm string) string {
	for _, tag := range summary.RepoTags {
		if tag == target || (targetNorm != "" && normalizeDockerRef(tag) == targetNorm) {
			return tag
		}
	}
	for _, digest := range summary.RepoDigests {
		if digest == target || (targetNorm != "" && normalizeDockerRef(digest) == targetNorm) {
			return digest
		}
	}
	if summary.ID != "" {
		if summary.ID == target || strings.TrimPrefix(summary.ID, "sha256:") == strings.TrimPrefix(target, "sha256:") {
			return summary.ID
		}
		if idx := strings.LastIndex(target, "@"); idx != -1 {
			if summary.ID == target[idx+1:] {
				return summary.ID
			}
		}
	}
	return ""
}

func selectAvailablePlatform(manifests []dockerimage.ManifestSummary) *ocispec.Platform {
	return selectAvailablePlatformFor(manifests, runtime.GOOS, runtime.GOARCH)
}

func selectAvailablePlatformFor(manifests []dockerimage.ManifestSummary, goos, goarch string) *ocispec.Platform {
	var linuxArchMatch *ocispec.Platform
	var archMatch *ocispec.Platform
	var fallback *ocispec.Platform
	for _, m := range manifests {
		if !m.Available || m.Kind != dockerimage.ManifestKindImage {
			continue
		}
		var p *ocispec.Platform
		if m.ImageData != nil && (m.ImageData.Platform.OS != "" || m.ImageData.Platform.Architecture != "") {
			cp := m.ImageData.Platform
			p = &cp
		} else if m.Descriptor.Platform != nil && (m.Descriptor.Platform.OS != "" || m.Descriptor.Platform.Architecture != "") {
			cp := *m.Descriptor.Platform
			p = &cp
		}
		if p == nil {
			continue
		}
		if p.OS == goos && p.Architecture == goarch {
			return p
		}
		// Docker Desktop on macOS/Windows runs Linux containers, so prefer linux/<goarch>
		// before falling back to an arbitrary architecture.
		if linuxArchMatch == nil && p.OS == "linux" && p.Architecture == goarch {
			linuxArchMatch = p
		}
		if archMatch == nil && p.Architecture == goarch {
			archMatch = p
		}
		if fallback == nil {
			fallback = p
		}
	}
	if linuxArchMatch != nil {
		return linuxArchMatch
	}
	if archMatch != nil {
		return archMatch
	}
	return fallback
}

func normalizeDockerRef(ref string) string {
	parsed, err := name.ParseReference(ref)
	if err != nil {
		return ""
	}
	return parsed.Name()
}

func (c *containerdDaemonClient) lookupResolved(key string) (resolvedDaemonImage, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if r, ok := c.resolved[key]; ok {
		return r, true
	}
	if norm := normalizeDockerRef(key); norm != "" {
		if r, ok := c.resolved[norm]; ok {
			return r, true
		}
	}
	return resolvedDaemonImage{}, false
}

func (c *containerdDaemonClient) cacheResolved(key string, r resolvedDaemonImage) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.resolved[key] = r
	if norm := normalizeDockerRef(key); norm != "" {
		c.resolved[norm] = r
	}
	if r.ref != "" {
		c.resolved[r.ref] = r
		if norm := normalizeDockerRef(r.ref); norm != "" {
			c.resolved[norm] = r
		}
	}
}
