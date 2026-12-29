package git

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseSinceDate(t *testing.T) {
	now := time.Date(2026, 12, 29, 13, 0, 0, 0, time.FixedZone("test", 5*60*60))

	valid := map[string]string{
		"":                          "",
		"2026-12-29":                "2026-12-29T00:00:00+05:00",
		" 2026-01-02 ":              "2026-01-02T00:00:00+05:00",
		"2026-01-02 03:04:05":       "2026-01-02T03:04:05+05:00",
		"2026-01-02T03:04:05":       "2026-01-02T03:04:05+05:00",
		"2026-01-02T03:04:05Z":      "2026-01-02T03:04:05Z",
		"2026-01-02T03:04:05-08:00": "2026-01-02T03:04:05-08:00",
		"yesterday":                 "yesterday",
		"1 day ago":                 "1 day ago",
		"2 Weeks Ago":               "2 Weeks Ago",
	}
	for input, want := range valid {
		t.Run("valid "+input, func(t *testing.T) {
			got, err := ParseSinceDate(input, now)
			require.NoError(t, err)
			assert.Equal(t, want, got)
		})
	}

	for _, input := range []string{"garbage", "2026-13-45", "now", "today", "2 weeks", "2026-12-30", "2062-01-01"} {
		t.Run("invalid "+input, func(t *testing.T) {
			_, err := ParseSinceDate(input, now)
			assert.Error(t, err)
		})
	}
}
