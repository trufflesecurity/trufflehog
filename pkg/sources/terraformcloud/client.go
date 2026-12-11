package terraformcloud

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/go-retryablehttp"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
)

// pageSize is the largest page the API allows.
const pageSize = 100

var errNotFound = errors.New("not found")

// apiURL joins the API path onto the endpoint.
func (s *Source) apiURL(path string, query url.Values) string {
	u := s.endpoint.JoinPath("api/v2", path)
	if len(query) > 0 {
		u.RawQuery = query.Encode()
	}
	return u.String()
}

// getJSON sends an authenticated GET to the API and decodes the response into out.
func (s *Source) getJSON(ctx context.Context, path string, query url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.apiURL(path, query), http.NoBody)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Accept", "application/vnd.api+json")

	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	switch resp.StatusCode {
	case http.StatusOK:
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			return fmt.Errorf("cannot decode %s response: %w", path, err)
		}
		return nil
	case http.StatusUnauthorized:
		return fmt.Errorf("invalid or expired token, status %d while fetching %s", resp.StatusCode, path)
	case http.StatusNotFound:
		// The API answers 404 both for missing resources and for ones the token
		// cannot read.
		return errNotFound
	default:
		if isRedirect(resp.StatusCode) {
			return fmt.Errorf("%w while fetching %s (status %d)", errRefusedRedirect, path, resp.StatusCode)
		}
		return fmt.Errorf("unexpected status code %d while fetching %s", resp.StatusCode, path)
	}
}

// forEachPage calls fn with each page of a list until fn returns false or
// there are no more pages.
func forEachPage[T any](ctx context.Context, s *Source, path string, query url.Values, fn func([]T) (bool, error)) error {
	if query == nil {
		query = url.Values{}
	}
	query.Set("page[size]", strconv.Itoa(pageSize))
	page := 1
	for {
		query.Set("page[number]", strconv.Itoa(page))
		var resp listPage[T]
		if err := s.getJSON(ctx, path, query, &resp); err != nil {
			return err
		}
		next := resp.Meta.Pagination.NextPage
		ctx.Logger().V(4).Info("listed page", "path", path, "page", page, "items", len(resp.Data), "has_next", next != nil)
		more, err := fn(resp.Data)
		if err != nil || !more || next == nil || *next <= page {
			return err
		}
		page = *next
	}
}

func listAll[T any](ctx context.Context, s *Source, path string, query url.Values) ([]T, error) {
	var all []T
	err := forEachPage(ctx, s, path, query, func(items []T) (bool, error) {
		all = append(all, items...)
		return true, nil
	})
	return all, err
}

// maxStateSize caps how much of one state download is read. Terraform state
// is JSON and rarely more than tens of MB; a larger body is refused rather
// than streamed without bound.
var maxStateSize int64 = 512 << 20

var errStateTooLarge = errors.New("state exceeds the 512 MiB size limit")

// hcpStateHosts are the hosts, besides the endpoint itself, that HCP
// Terraform serves state downloads from.
var hcpStateHosts = map[string][]string{
	"app.terraform.io": {"archivist.terraform.io"},
}

// download opens the raw state at a hosted download URL. The caller closes
// the body, which fails with errStateTooLarge past maxStateSize.
func (s *Source) download(ctx context.Context, rawURL string) (io.ReadCloser, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid state download URL: %w", err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, fmt.Errorf("invalid state download URL scheme %q", u.Scheme)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), http.NoBody)
	if err != nil {
		return nil, err
	}
	// Download URLs are signed, but some deployments also accept the token.
	// Only send it to the endpoint itself and HCP's known state hosts.
	if s.trustedHost(u) {
		req.Header.Set("Authorization", "Bearer "+s.token)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if isRedirect(resp.StatusCode) {
			return nil, fmt.Errorf("%w while downloading state (status %d)", errRefusedRedirect, resp.StatusCode)
		}
		// An error page must never be scanned as state.
		return nil, fmt.Errorf("unexpected status code %d while downloading state", resp.StatusCode)
	}
	if resp.ContentLength > maxStateSize {
		_ = resp.Body.Close()
		return nil, errStateTooLarge
	}
	return &limitedBody{ReadCloser: resp.Body, remaining: maxStateSize}, nil
}

// limitedBody fails with errStateTooLarge once more than remaining bytes are
// read, so oversized state is reported instead of silently truncated.
type limitedBody struct {
	io.ReadCloser
	remaining int64
}

func (b *limitedBody) Read(p []byte) (int, error) {
	if b.remaining < 0 {
		return 0, errStateTooLarge
	}
	// Read one byte past the limit to tell a body of exactly the limit from
	// a larger one.
	if int64(len(p)) > b.remaining+1 {
		p = p[:b.remaining+1]
	}
	n, err := b.ReadCloser.Read(p)
	b.remaining -= int64(n)
	if b.remaining < 0 {
		return n + int(b.remaining), errStateTooLarge
	}
	return n, err
}

// trustedHost reports whether the token may be sent to u: only over the
// endpoint's scheme, to the endpoint's own host and port, or to one of HCP
// Terraform's known state hosts.
func (s *Source) trustedHost(u *url.URL) bool {
	if u.Scheme != s.endpoint.Scheme {
		return false
	}
	host := canonicalHost(u)
	endpointHost := canonicalHost(s.endpoint)
	if host == endpointHost {
		return true
	}
	return slices.Contains(hcpStateHosts[endpointHost], host)
}

// canonicalHost is u's lowercased host, with the port kept only when it is
// not the scheme's default.
func canonicalHost(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" || (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		return host
	}
	return net.JoinHostPort(host, port)
}

// newHTTPClient builds the source's HTTP client. Options in extra are applied
// last; tests use them to swap the transport.
func newHTTPClient(extra ...common.ClientOption) *http.Client {
	opts := []common.ClientOption{
		common.WithAPILogHooks("terraformcloud"),
		common.WithBackoff(rateLimitBackoff),
		common.WithMaxRetries(maxRetries),
		// retryablehttp's inner client follows redirects first.
		func(c *retryablehttp.Client) { c.HTTPClient.CheckRedirect = checkRedirect },
	}
	client := common.RetryableHTTPClientTimeout(httpTimeout, append(opts, extra...)...)
	// The standard client wrapped around it would follow a redirect the
	// inner client handed back, so it needs the guard too.
	client.CheckRedirect = checkRedirect
	return client
}

// checkRedirect stops at a redirect that would downgrade from HTTPS, where
// the standard client would keep the Authorization header, and hands back
// the redirect response instead of following it. Returning a plain error
// would make retryablehttp retry the request.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
		return http.ErrUseLastResponse
	}
	return nil
}

// isRedirect reports whether status is a redirect that checkRedirect
// refused to follow.
func isRedirect(status int) bool {
	return status >= 300 && status < 400
}

// errRefusedRedirect is returned for a redirect that was not followed.
var errRefusedRedirect = errors.New("refused a redirect from https to http")

// rateLimitBackoff honors the X-RateLimit-Reset header HCP Terraform sends
// with 429 responses, and falls back to the default backoff otherwise.
func rateLimitBackoff(minWait, maxWait time.Duration, attempt int, resp *http.Response) time.Duration {
	if resp != nil && resp.StatusCode == http.StatusTooManyRequests {
		if reset, err := strconv.ParseFloat(resp.Header.Get("X-RateLimit-Reset"), 64); err == nil && reset > 0 {
			wait := time.Duration(math.Ceil(reset*1000)) * time.Millisecond
			if wait < minWait {
				wait = minWait
			}
			if wait > maxWait {
				wait = maxWait
			}
			return wait
		}
	}
	return retryablehttp.DefaultBackoff(minWait, maxWait, attempt, resp)
}
