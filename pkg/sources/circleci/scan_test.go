package circleci

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsCircleCIHost(t *testing.T) {
	for host, want := range map[string]bool{
		"circleci.com":                  true,
		"output.circle-artifacts.com":   true,
		"dl.circleci.com":               true,
		"evilcircleci.com":              false,
		"circleci.com.attacker.example": false,
		"s3.amazonaws.com":              false,
		"127.0.0.1":                     false,
	} {
		assert.Equal(t, want, isCircleCIHost(host), host)
	}
}
