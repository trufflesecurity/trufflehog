package terraformcloud

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/go-retryablehttp"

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

// download opens the raw state at a hosted download URL. The caller closes
// the body.
func (s *Source) download(ctx context.Context, rawURL string) (io.ReadCloser, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid state download URL: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), http.NoBody)
	if err != nil {
		return nil, err
	}
	// Download URLs are signed, but some deployments also accept the token.
	// Only send it to hosts belonging to the endpoint's own domain.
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
		// An error page must never be scanned as state.
		return nil, fmt.Errorf("unexpected status code %d while downloading state", resp.StatusCode)
	}
	return resp.Body, nil
}

// trustedHost reports whether u is on the endpoint's host or a sibling host
// in the same parent domain, e.g. archivist.terraform.io for app.terraform.io.
func (s *Source) trustedHost(u *url.URL) bool {
	if u.Scheme != s.endpoint.Scheme {
		return false
	}
	host := strings.ToLower(u.Hostname())
	endpointHost := strings.ToLower(s.endpoint.Hostname())
	if host == endpointHost {
		return true
	}
	// Only consider a parent domain that still has at least two labels, so
	// that "example.com" never widens to "com".
	if _, parent, ok := strings.Cut(endpointHost, "."); ok && strings.Contains(parent, ".") {
		return strings.HasSuffix(host, "."+parent)
	}
	return false
}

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
