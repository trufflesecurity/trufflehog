package terraformcloud

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestTokenFromEnv(t *testing.T) {
	tests := []struct {
		name     string
		endpoint string
		environ  []string
		want     string
	}{
		{name: "lowercase", endpoint: "https://app.terraform.io", environ: []string{"TF_TOKEN_app_terraform_io=lower"}, want: "lower"},
		{name: "uppercase", endpoint: "https://app.terraform.io", environ: []string{"TF_TOKEN_APP_TERRAFORM_IO=upper"}, want: "upper"},
		{name: "mixed case endpoint", endpoint: "https://App.Terraform.io/", environ: []string{"TF_TOKEN_app_terraform_io=mixed"}, want: "mixed"},
		{name: "default endpoint", endpoint: "", environ: []string{"TF_TOKEN_app_terraform_io=default"}, want: "default"},
		{name: "hyphenated host", endpoint: "https://tfe.my-company.example", environ: []string{"TF_TOKEN_tfe_my__company_example=hyphen"}, want: "hyphen"},
		{name: "other host", endpoint: "https://tfe.example.com", environ: []string{"TF_TOKEN_app_terraform_io=wrong"}, want: ""},
		{name: "empty value skipped", endpoint: "https://app.terraform.io", environ: []string{"TF_TOKEN_APP_TERRAFORM_IO=", "TF_TOKEN_app_terraform_io=second"}, want: "second"},
		{name: "value with equals", endpoint: "https://app.terraform.io", environ: []string{"TF_TOKEN_app_terraform_io=a=b"}, want: "a=b"},
		{name: "unrelated variables", endpoint: "https://app.terraform.io", environ: []string{"TFE_TOKEN=x", "PATH=/bin"}, want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, TokenFromEnv(tt.endpoint, tt.environ))
		})
	}
}
