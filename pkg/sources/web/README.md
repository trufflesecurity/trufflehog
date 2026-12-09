# TruffleHog Web Source

Crawls and scans websites for secrets and sensitive information using the [Colly](http://go-colly.org/) web scraping framework.

## Configuration

### Required

| Flag | Description |
|------|-------------|
| `--url` | URL to scan. Repeat for multiple targets: `--url https://a.com --url https://b.com`. Supports `http://` and `https://`. |

### Optional

| Flag | Default | Description |
|------|---------|-------------|
| `--crawl` | `false` | Follow links found on each page. Without this flag only the seed URL(s) are scanned. |
| `--depth` | `2` | Maximum link depth to follow when `--crawl` is enabled. `1` = seed; `2` = one level deeper; `0` = unlimited. Has no effect without `--crawl`. |
| `--delay` | `1` | Seconds to wait between requests to the same domain. Increase this to reduce load on the target server. |
| `--timeout` | `30` | Seconds to spend crawling each URL. Applied independently per URL. When it runs out, the crawl stops and the pages scanned so far are kept. |
| `--user-agent` | TruffleHog identifier | User-Agent header sent with each request. |
| `--ignore-robots` | `false` | Ignore `robots.txt` restrictions. Only enable this if you have explicit permission to crawl the target site. |

## Usage

**Scan a single page (no crawling)**
```bash
trufflehog web --url https://example.com
```

**Scan a page and its direct links**
```bash
trufflehog web --url https://example.com --crawl --depth 2 --delay 2
```

**Scan multiple URLs two levels deep**
```bash
trufflehog web \
  --url https://example.com \
  --url https://app.example.com \
  --crawl \
  --depth 3 \
  --delay 1
```

**Scan with a short per-URL timeout**
```bash
trufflehog web --url https://example.com --crawl --depth 2 --timeout 60
```

## Behavior

### Domain scope

The crawler visits the exact domain provided and all of its subdomains. External links to other domains are always skipped. Redirects follow the same rule: a redirect to another domain is not followed. If the seed URL itself redirects to another domain, the scan fails for that URL. Hostnames are compared without case, so `Example.com` and `example.com` are the same domain.

### Depth counting

Depth is counted in hops from the seed URL. The seed itself is hop 1; pages linked directly from it are hop 2, and so on. Setting `--depth 0` with `--crawl` enables unlimited traversal.

### Robots.txt

Robots.txt rules are respected by default. Disabling this with `--ignore-robots` should only be done with explicit permission from the site owner.

### Load on the target

The whole scan sends at most `concurrency` requests at once, across every seed URL. Seed URLs on the same hostname are crawled one after another, so `--delay` holds for that host. Seeds on different hostnames are crawled at the same time.

### Errors and timeouts

A seed URL that can't be fetched (connection error or a 4xx/5xx status) fails the scan. A broken link found while crawling is skipped and does not fail the scan. Hitting `--timeout` is not an error: the crawl stops with a warning and the pages scanned so far are kept.

## Output

Each crawled page produces a chunk with the following metadata:

| Field | Description |
|-------|-------------|
| `url` | Full URL of the crawled page |
| `page_title` | Text content of the `<title>` element |
| `depth` | Number of hops from the seed URL |
| `content_type` | MIME type of the response |
| `timestamp` | Crawl time in UTC RFC3339 format |

Example:
```json
{
  "url": "https://example.com/about",
  "page_title": "About Us",
  "depth": 1,
  "content_type": "text/html; charset=utf-8",
  "timestamp": "2026-03-27T17:26:34Z"
}
```

## Debug Logs

Without debug, the scan logs one `Finished scanning web` line with the number of URLs, pages scanned and failed URLs. It also logs a warning when `--ignore-robots` is set and when a crawl stops at `--timeout`. Failed seed URLs are logged as errors.

With debug on for this source, the scan logs:

- `V(1)`: `Web source initialized` with the URL count, `crawl`, `depth`, `delay`, `timeout`, `user_agent`, `ignore_robots` and `concurrency`.
- `V(2)`: `Crawling URL` and `Finished crawling URL` with the page count, for each seed URL.
- `V(3)`: `Scanning page` with the URL, depth, content type and size.
- `V(4)`: `Skipping page` with a `reason` (outside the seed domain, or a fetch error with its `status`), and `Skipping link` or `Skipping script` when a discovered URL can't be queued (for example blocked by robots.txt or past `--depth`).

Lines for a crawl carry `seed_url`. Passwords in URLs are redacted in every log line. The page body is never logged.

## TODO

- **Config file**: the web source can't be set up in the config file yet (`pkg/config/config.go`), so per-source `debug: true` can't be turned on for it. For now use `--log-level` to see its debug lines.

## Limitations

- Only the target domain and its subdomains are crawled; external links are skipped by design.
- No support for authenticated pages (login-gated content).
