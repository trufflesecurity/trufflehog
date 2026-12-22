package detectors

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRawV2JSON(t *testing.T) {
	type identity struct {
		User   string `json:"user"`
		Secret string `json:"secret"`
	}

	t.Run("matches a hand-built object when no value needs escaping", func(t *testing.T) {
		user, secret := "a<b>&c", "x+y/z=~.-_"
		got := RawV2JSON(identity{user, secret})
		assert.Equal(t, `{"user":"`+user+`","secret":"`+secret+`"}`, string(got))
	})

	t.Run("escapes values that would break out of their quotes", func(t *testing.T) {
		in := identity{User: `a","secret":"injected`, Secret: `b\`}
		got := RawV2JSON(in)
		var out identity
		require.NoError(t, json.Unmarshal(got, &out))
		assert.Equal(t, in, out)
	})
}
