package terraformcloud

import (
	"net/url"
	"strings"
)

const cliTokenEnvPrefix = "TF_TOKEN_"

// TokenFromEnv returns the token the Terraform CLI would use for the
// endpoint's host, from a TF_TOKEN_<host> variable in environ (formatted as
// os.Environ). It decodes variable names the way the CLI does: a double
// underscore is a hyphen, a single underscore is a dot, and the host is
// compared case-insensitively, so TF_TOKEN_APP_TERRAFORM_IO and
// TF_TOKEN_app_terraform_io both match app.terraform.io.
func TokenFromEnv(endpoint string, environ []string) string {
	if endpoint == "" {
		endpoint = DefaultEndpoint
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	host := strings.ToLower(u.Hostname())

	for _, kv := range environ {
		name, value, ok := strings.Cut(kv, "=")
		if !ok || value == "" || !strings.HasPrefix(name, cliTokenEnvPrefix) {
			continue
		}
		encoded := strings.TrimPrefix(name, cliTokenEnvPrefix)
		decoded := strings.ReplaceAll(strings.ReplaceAll(encoded, "__", "-"), "_", ".")
		if strings.ToLower(decoded) == host {
			return value
		}
	}
	return ""
}
