package git

import (
	"fmt"
	"strings"
	"time"

	regexp "github.com/wasilibs/go-re2"
)

// sinceDateRelativePattern matches the relative dates --since accepts. "now" and
// "today" are left out because git reads both as the current moment, which would
// scan nothing and look like a clean result.
var sinceDateRelativePattern = regexp.MustCompile(`(?i)^(yesterday|\d+\s+(second|minute|hour|day|week|month|year)s?\s+ago)$`)

// ParseSinceDate checks a --since value and returns the date to give git. Git never
// rejects a date: it reads a typo as the current time, and a plain YYYY-MM-DD as that
// day at the current time of day. Both silently skip commits, so absolute dates are
// resolved here, in local time unless the value has an offset.
func ParseSinceDate(value string, now time.Time) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}

	for _, layout := range []string{time.DateOnly, "2006-01-02T15:04:05", time.DateTime, time.RFC3339} {
		date, err := time.ParseInLocation(layout, value, now.Location())
		if err != nil {
			continue
		}
		if date.After(now) {
			return "", fmt.Errorf("invalid --since value %q: date is in the future", value)
		}
		return date.Format(time.RFC3339), nil
	}

	if sinceDateRelativePattern.MatchString(value) {
		return value, nil
	}

	return "", fmt.Errorf("invalid --since value %q: expected YYYY-MM-DD, RFC 3339, \"yesterday\", or a relative date such as \"2 weeks ago\"", value)
}
