package web

import (
	"bytes"
	stdctx "context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gocolly/colly/v2"
	"golang.org/x/net/html"
	"golang.org/x/sync/errgroup"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/source_metadatapb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/sourcespb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
)

const SourceType = sourcespb.SourceType_SOURCE_TYPE_WEB

const defaultUserAgent = "trufflehog-web (+https://github.com/trufflesecurity/trufflehog)"

type Source struct {
	name        string
	sourceId    sources.SourceID
	jobId       sources.JobID
	verify      bool
	concurrency int
	conn        sourcespb.Web

	sources.Progress
	sources.CommonSourceUnitUnmarshaller
}

// Ensure the Source satisfies the interfaces at compile time
var _ sources.Source = (*Source)(nil)
var _ sources.SourceUnitUnmarshaller = (*Source)(nil)

func (s *Source) Type() sourcespb.SourceType { return SourceType }
func (s *Source) SourceID() sources.SourceID { return s.sourceId }
func (s *Source) JobID() sources.JobID       { return s.jobId }

// Init initializes the source.
func (s *Source) Init(ctx context.Context, name string, jobId sources.JobID, sourceId sources.SourceID,
	verify bool, connection *anypb.Any, concurrency int,
) error {
	s.name = name
	s.sourceId = sourceId
	s.jobId = jobId
	s.verify = verify
	s.concurrency = concurrency
	// If s.concurrency is 0, use 1
	// TODO: make it configurable
	if s.concurrency == 0 {
		s.concurrency = 1
	}

	if err := anypb.UnmarshalTo(connection, &s.conn, proto.UnmarshalOptions{}); err != nil {
		return fmt.Errorf("error unmarshalling connection: %w", err)
	}

	// Use the user-provided User-Agent if set; otherwise fall back to a default that identifies TruffleHog.
	if s.conn.GetUserAgent() == "" {
		s.conn.UserAgent = defaultUserAgent
	}

	// The 30-second timeout is a safety net
	if s.conn.GetTimeout() <= 0 {
		s.conn.Timeout = 30
	}

	if s.conn.GetDepth() < 0 {
		return fmt.Errorf("invalid depth %d: must be 0 (unlimited) or positive", s.conn.GetDepth())
	}
	if s.conn.GetDelay() < 0 {
		return fmt.Errorf("invalid delay %d: must be zero or positive", s.conn.GetDelay())
	}

	if s.conn.GetIgnoreRobots() {
		ctx.Logger().Info("Warning: Robots.txt is ignored. Only use this if you have permission to crawl the target site.")
	}

	// validations
	if len(s.conn.GetUrls()) == 0 {
		return errors.New("no URL provided")
	}

	// Validate URLs format and detect duplicates
	seen := make(map[string]struct{}, len(s.conn.GetUrls()))
	for _, u := range s.conn.GetUrls() {
		if _, dup := seen[u]; dup {
			return fmt.Errorf("duplicate URL %q", u)
		}
		seen[u] = struct{}{}

		parsedURL, err := url.Parse(u)
		if err != nil {
			return fmt.Errorf("invalid URL %q: %w", u, err)
		}
		if parsedURL.Scheme == "" {
			return fmt.Errorf("invalid URL %q: missing scheme (must be http or https)", u)
		}
		if parsedURL.Scheme != "http" && parsedURL.Scheme != "https" {
			return fmt.Errorf("invalid URL %q: unsupported scheme %q (must be http or https)", u, parsedURL.Scheme)
		}
		if parsedURL.Host == "" {
			return fmt.Errorf("invalid URL %q: missing host", u)
		}
	}

	// metrics
	jobIDStr := fmt.Sprint(s.jobId)
	webUrlsScanned.WithLabelValues(s.name, jobIDStr).Set(0)

	ctx.Logger().V(1).Info("Web source initialized",
		"urls", len(s.conn.GetUrls()),
		"crawl", s.conn.GetCrawl(),
		"depth", s.conn.GetDepth(),
		"delay", s.conn.GetDelay(),
		"timeout", s.conn.GetTimeout(),
		"user_agent", s.conn.GetUserAgent(),
		"ignore_robots", s.conn.GetIgnoreRobots(),
		"concurrency", s.concurrency,
	)
	return nil
}

// Chunks emits data over a channel that is decoded and scanned for secrets.
func (s *Source) Chunks(ctx context.Context, chunksChan chan *sources.Chunk, _ ...sources.ChunkingTarget) error {
	var eg errgroup.Group
	eg.SetLimit(s.concurrency)
	scanErrs := sources.NewScanErrors()
	var totalPages atomic.Int64

	// Each seed URL has its own collector, and colly's parallelism limit is
	// per collector. Sharing one transport caps the requests of the whole
	// scan at s.concurrency.
	transport := newLimitedTransport(http.DefaultTransport, s.concurrency)

	// Seeds on the same host are crawled one after another, so --delay holds
	// for that host. Colly's delay is per collector and would not be shared.
	for _, seeds := range groupByHost(s.conn.GetUrls()) {
		eg.Go(func() error {
			for _, u := range seeds {
				pages, err := s.crawlSeed(ctx, u, transport, chunksChan)
				totalPages.Add(pages)
				if err != nil {
					ctx.Logger().Error(err, "Crawl failed", "url", redactURL(u))
					scanErrs.Add(fmt.Errorf("%s: %w", redactURL(u), err))
				}
			}
			return nil // continue on error; don't propagate to errgroup
		})
	}

	_ = eg.Wait()

	ctx.Logger().Info("Finished scanning web",
		"urls", len(s.conn.GetUrls()),
		"pages", totalPages.Load(),
		"failed_urls", scanErrs.Count(),
	)
	return scanErrs.Errors()
}

// crawlSeed crawls one seed URL with its own --timeout budget, so the flag
// applies per URL and not to the combined crawl of every seed URL.
func (s *Source) crawlSeed(ctx context.Context, seedURL string, transport http.RoundTripper, chunksChan chan *sources.Chunk) (int64, error) {
	crawlCtx, cancel := context.WithTimeout(ctx, time.Duration(s.conn.GetTimeout())*time.Second)
	defer cancel()
	return s.crawlURL(crawlCtx, seedURL, transport, chunksChan)
}

// crawlURL crawls one seed URL and returns how many pages it scanned. Hitting
// the --timeout is not an error: the pages scanned so far are kept and the
// crawl stops with a warning.
func (s *Source) crawlURL(ctx context.Context, seedURL string, transport http.RoundTripper, chunksChan chan *sources.Chunk) (int64, error) {
	parsedURL, err := url.Parse(seedURL)
	if err != nil {
		return 0, fmt.Errorf("invalid URL %q: %w", redactURL(seedURL), err)
	}

	// Every line for this crawl carries the seed URL, without any credentials in it.
	ctx = context.WithValues(ctx, "seed_url", parsedURL.Redacted())

	var pages atomic.Int64
	// A failed seed fetch only reaches OnError, not Visit's return value, so
	// keep it here to fail the crawl.
	var seedErrMu sync.Mutex
	var seedErr error

	// On a timeout this function returns while colly callbacks may still
	// run, and the source manager closes chunksChan once Chunks returns. The
	// flag stops callbacks from sending after that, and taking the write
	// lock waits for a send that is already running.
	var stopMu sync.RWMutex
	stopped := false
	defer func() {
		stopMu.Lock()
		stopped = true
		stopMu.Unlock()
	}()

	// docs: http://go-colly.org/docs/introduction/configuration/
	collector := colly.NewCollector(
		colly.UserAgent(s.conn.GetUserAgent()),
		colly.Async(true),
		colly.MaxBodySize(10*1024*1024), // 10 MB limit per response
	)

	// Apply depth limit only when crawling is enabled and a positive depth is set.
	if s.conn.GetCrawl() && s.conn.GetDepth() > 0 {
		collector.MaxDepth = int(s.conn.GetDepth())
	}

	// By default, the crawler respects robots.txt rules. Setting IgnoreRobotsTxt to true overrides this behavior.
	// Users can enable this only when they have explicit permission to crawl the target site.
	collector.IgnoreRobotsTxt = s.conn.GetIgnoreRobots()

	if err := collector.Limit(&colly.LimitRule{
		DomainGlob:  "*",
		Parallelism: s.concurrency,
		Delay:       time.Duration(s.conn.GetDelay()) * time.Second,
	}); err != nil {
		return 0, fmt.Errorf("failed to limit rules to the colly collector: %w", err)
	}

	// Wire the collector to our cancellable context so in-flight HTTP requests
	// are cancelled immediately when the context deadline fires.
	collector.Context = ctx

	// Per-request HTTP timeout as a safety net for individual slow responses.
	// This is separate from the overall crawl timeout controlled by ctx.
	collector.SetRequestTimeout(30 * time.Second)
	collector.WithTransport(transport)

	// Redirects are followed inside the HTTP client and never reach
	// OnRequest, so they need the same domain check.
	collector.SetRedirectHandler(func(req *http.Request, via []*http.Request) error {
		if !inSeedDomain(req.URL.Hostname(), parsedURL.Hostname()) {
			return fmt.Errorf("redirect to %s is outside the seed domain", req.URL.Redacted())
		}
		// Setting a handler replaces colly's own redirect limit, so keep Go's
		// default of 10.
		if len(via) >= 10 {
			return http.ErrUseLastResponse
		}
		return nil
	})

	// request validations
	collector.OnRequest(func(r *colly.Request) {
		if !inSeedDomain(r.URL.Hostname(), parsedURL.Hostname()) {
			ctx.Logger().V(4).Info("Skipping page", "url", r.URL.Redacted(), "reason", "outside seed domain")
			r.Abort()
		}
	})

	// Set up callbacks
	collector.OnResponse(func(r *colly.Response) {
		stopMu.RLock()
		defer stopMu.RUnlock()
		if stopped {
			return
		}
		// Increment metric for each page actually fetched.
		jobIDStr := fmt.Sprint(s.jobId)
		webUrlsScanned.WithLabelValues(s.name, jobIDStr).Inc()
		pages.Add(1)
		if err := s.processChunk(ctx, r, chunksChan); err != nil {
			ctx.Logger().Error(err, "Failed to process page", "url", r.Request.URL.Redacted())
		}
	})
	collector.OnError(func(r *colly.Response, err error) {
		// Broken links on crawled pages are common, so only the seed URL is
		// an error. Colly gives the seed request depth 1.
		if r.Request.Depth <= 1 {
			if r.StatusCode != 0 {
				err = fmt.Errorf("status %d: %w", r.StatusCode, err)
			}
			seedErrMu.Lock()
			seedErr = errors.Join(seedErr, err)
			seedErrMu.Unlock()
			return
		}
		ctx.Logger().V(4).Info("Skipping page", "url", r.Request.URL.Redacted(),
			"status", r.StatusCode, "reason", err.Error())
	})

	// Follow links only when crawling is explicitly enabled.
	if s.conn.GetCrawl() {
		visitDiscoveredURL := func(e *colly.HTMLElement, rawURL, kind string) {
			link := e.Request.AbsoluteURL(rawURL)
			if link == "" {
				return
			}

			if err := e.Request.Visit(link); err != nil {
				if _, ok := err.(*colly.AlreadyVisitedError); !ok {
					ctx.Logger().V(4).Info("Skipping "+kind, "url", redactURL(link), "reason", err.Error())
				}
			}
		}

		collector.OnHTML("a[href]", func(e *colly.HTMLElement) {
			visitDiscoveredURL(e, e.Attr("href"), "link")
		})

		// Also enqueue linked JavaScript files - a common location for hardcoded secrets.
		collector.OnHTML("script[src]", func(e *colly.HTMLElement) {
			visitDiscoveredURL(e, e.Attr("src"), "script")
		})
	}

	// Buffered so the crawl goroutine can always deliver its result and exit,
	// even if we stop waiting on it below (e.g. collector.Wait() never
	// returns because colly does not guarantee prompt reaction to context
	// cancellation). An unbuffered channel would otherwise leak this
	// goroutine, blocked forever on the send.
	done := make(chan error, 1)
	go func() {
		ctx.Logger().V(2).Info("Crawling URL")
		if err := collector.Visit(seedURL); err != nil {
			done <- err
			return
		}
		collector.Wait() // blocks until all requests finish
		done <- nil      // Signal successful completion
	}()

	// Wait for either crawl to finish or context cancellation.
	select {
	case err := <-done:
		if err != nil {
			return pages.Load(), err
		}
		seedErrMu.Lock()
		err = seedErr
		seedErrMu.Unlock()
		if err != nil {
			return pages.Load(), err
		}
		ctx.Logger().V(2).Info("Finished crawling URL", "pages", pages.Load())
		return pages.Load(), nil
	case <-ctx.Done():
		// Don't block on <-done here: collector.Wait() is not guaranteed to
		// return promptly on cancellation. Return immediately and let the
		// crawl goroutine finish (or leak) on its own; the buffered channel
		// above ensures it won't itself deadlock.
		if errors.Is(ctx.Err(), stdctx.DeadlineExceeded) {
			ctx.Logger().Info("Crawl stopped at timeout, some pages may not be scanned",
				"timeout_seconds", s.conn.GetTimeout(), "pages", pages.Load())
			return pages.Load(), nil
		}
		return pages.Load(), ctx.Err()
	}
}

func (s *Source) processChunk(ctx context.Context, data *colly.Response, chunksChan chan *sources.Chunk) error {
	contentType := data.Headers.Get("Content-Type")
	// Only HTML has a <title>, so don't parse JS, JSON or other bodies.
	var pageTitle string
	if strings.Contains(contentType, "html") {
		pageTitle = extractPageTitle(data.Body)
	}

	ctx.Logger().V(3).Info("Scanning page",
		"url", data.Request.URL.Redacted(),
		"depth", data.Request.Depth,
		"content_type", contentType,
		"size", len(data.Body),
	)

	// Create a chunk from the response body.
	chunk := &sources.Chunk{
		Data:         data.Body,
		SourceType:   s.Type(),
		SourceName:   s.name,
		SourceID:     s.SourceID(),
		JobID:        s.JobID(),
		SourceVerify: s.verify,
		SourceMetadata: &source_metadatapb.MetaData{
			Data: &source_metadatapb.MetaData_Web{
				Web: &source_metadatapb.Web{
					Url:         data.Request.URL.String(),
					PageTitle:   pageTitle,
					Depth:       int64(data.Request.Depth),
					ContentType: contentType,
					Timestamp:   time.Now().UTC().Format(time.RFC3339),
				},
			},
		},
	}

	return common.CancellableWrite(ctx, chunksChan, chunk)
}

// redactURL hides any password in rawURL so it can be logged. A URL that does
// not parse is not logged at all.
func redactURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "<unparsable URL>"
	}
	return u.Redacted()
}

// extractPageTitle parses an HTML document and returns the text content of the
// first <title> element, with leading and trailing whitespace trimmed.
// Returns an empty string if the body is empty, cannot be parsed, or contains
// no <title> element.
func extractPageTitle(body []byte) string {
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return ""
	}

	var title string

	// f is a recursive depth-first walker over the HTML node tree.
	// It is declared as a variable first so that the closure can reference
	// itself when recursing into child nodes.
	var f func(*html.Node)
	f = func(n *html.Node) {
		if title != "" {
			return // already found, skip the rest of the tree
		}
		// We are only interested in element nodes (e.g. <title>, <div>).
		// Text, comment, and doctype nodes are skipped by this check.
		if n.Type == html.ElementNode && n.Data == "title" && n.FirstChild != nil {
			// <title> content is always a single text node directly inside
			// the element. n.FirstChild.Data holds the raw string value.
			title = strings.TrimSpace(n.FirstChild.Data)
			return
		}

		// Recurse into child nodes to continue the depth-first traversal.
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			f(c)
		}
	}
	f(doc)
	return title
}

// inSeedDomain reports whether host is the seed host or one of its
// subdomains. Hostnames are not case sensitive.
func inSeedDomain(host, seedHost string) bool {
	host = strings.ToLower(host)
	seedHost = strings.ToLower(seedHost)
	return host == seedHost || strings.HasSuffix(host, "."+seedHost)
}

// groupByHost groups seed URLs by hostname, keeping the order they were given
// in. Init has already checked that every URL parses.
func groupByHost(urls []string) [][]string {
	var groups [][]string
	index := make(map[string]int)
	for _, u := range urls {
		parsed, err := url.Parse(u)
		host := u
		if err == nil {
			host = strings.ToLower(parsed.Hostname())
		}
		i, ok := index[host]
		if !ok {
			i = len(groups)
			index[host] = i
			groups = append(groups, nil)
		}
		groups[i] = append(groups[i], u)
	}
	return groups
}

// limitedTransport lets at most cap(slots) requests run at once, across every
// collector that shares it.
type limitedTransport struct {
	base  http.RoundTripper
	slots chan struct{}
}

func newLimitedTransport(base http.RoundTripper, limit int) *limitedTransport {
	return &limitedTransport{base: base, slots: make(chan struct{}, limit)}
}

func (t *limitedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	select {
	case t.slots <- struct{}{}:
	case <-req.Context().Done():
		return nil, req.Context().Err()
	}
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		<-t.slots
		return nil, err
	}
	// The request is still in flight while the body is read, so give the
	// slot back only when the body is closed.
	resp.Body = &slotBody{ReadCloser: resp.Body, release: func() { <-t.slots }}
	return resp, nil
}

// slotBody gives a limitedTransport slot back the first time it is closed.
type slotBody struct {
	io.ReadCloser
	once    sync.Once
	release func()
}

func (b *slotBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(b.release)
	return err
}
