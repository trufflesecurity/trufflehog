package circleci

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/go-errors/errors"

	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
)

// baseURL is the CircleCI v3 API. It is a var so tests can point it at a fake server.
var baseURL = "https://circleci.com/api/v3"

// v2BaseURL is used only for a run's config, which v3 does not return. v2
// accepts the same Bearer token, and its pipeline ID is the v3 run ID.
var v2BaseURL = "https://circleci.com/api/v2"

var (
	// errOutputExpired means a step's output or an artifact is gone. CircleCI
	// deletes them after its retention period, so old jobs return 403 or 404.
	// That is expected, so it is skipped instead of reported as an error.
	errOutputExpired = errors.New("output expired")

	errNotFound = errors.New("not found")
)

// forEachPage calls fn with each page of a v3 list until fn returns false or
// there are no more pages.
func forEachPage[T any](ctx context.Context, s *Source, path string, query url.Values, fn func([]T) (bool, error)) error {
	if query == nil {
		query = url.Values{}
	}
	for {
		var page listPage[T]
		if err := s.getJSON(ctx, path, query, &page); err != nil {
			return err
		}
		hasNext := page.Page.Next != nil && *page.Page.Next != ""
		// The cursor is opaque, so only whether there is one is logged.
		ctx.Logger().V(4).Info("Listed page", "path", path, "items", len(page.Data), "has_next", hasNext)
		more, err := fn(page.Data)
		if err != nil || !more || !hasNext {
			return err
		}
		query.Set("page[cursor]", *page.Page.Next)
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

// get sends an authenticated GET to the API at base. The caller closes the body.
func (s *Source) get(ctx context.Context, base, path string, query url.Values) (*http.Response, error) {
	u := base + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, http.NoBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Accept", "application/json")

	return s.client.Do(req)
}

func (s *Source) getJSON(ctx context.Context, path string, query url.Values, out any) error {
	return s.getJSONFrom(ctx, baseURL, path, query, out)
}

func (s *Source) getJSONFrom(ctx context.Context, base, path string, query url.Values, out any) error {
	resp, err := s.get(ctx, base, path, query)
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
			return fmt.Errorf("cannot decode CircleCI %s JSON: %w", path, err)
		}
		return nil
	case http.StatusUnauthorized:
		return fmt.Errorf("invalid credentials, status %d", resp.StatusCode)
	case http.StatusNotFound:
		return errNotFound
	default:
		return fmt.Errorf("unexpected status code: %d while fetching %s", resp.StatusCode, path)
	}
}

// getText reads a step's output.
func (s *Source) getText(ctx context.Context, path string, query url.Values) ([]byte, error) {
	resp, err := s.get(ctx, baseURL, path, query)
	if err != nil {
		return nil, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	// An error page must never be scanned as build output.
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNoContent:
		return nil, nil
	case http.StatusForbidden, http.StatusNotFound:
		return nil, errOutputExpired
	default:
		return nil, fmt.Errorf("unexpected status code: %d while fetching step output", resp.StatusCode)
	}

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %w", err)
	}
	return data, nil
}
