package syslog

import (
	"github.com/trufflesecurity/trufflehog/v3/pkg/tui/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/tui/components/textinputs"
)

type syslogCmdModel struct {
	textinputs.Model
}

// TODO: review fields
func GetFields() syslogCmdModel {
	protocol := textinputs.InputConfig{
		Label:       "Protocol",
		Key:         "protocol",
		Required:    false,
		Help:        "udp or tcp. Defaults to tcp with TLS, udp without.",
		Placeholder: "tcp",
	}

	listenAddress := textinputs.InputConfig{
		Label:       "Address",
		Key:         "address",
		Help:        "Address and port to listen on for syslog. Defaults to :5140.",
		Required:    false,
		Placeholder: ":5140",
	}

	tlsCert := textinputs.InputConfig{
		Label:       "TLS Certificate",
		Key:         "cert",
		Required:    false,
		Help:        "Path to TLS certificate",
		Placeholder: "/path/to/cert",
	}

	tlsKey := textinputs.InputConfig{
		Label:       "TLS Key",
		Key:         "key",
		Required:    false,
		Help:        "Path to TLS key",
		Placeholder: "/path/to/key",
	}

	format := textinputs.InputConfig{
		Label:       "Log format",
		Key:         "format",
		Required:    true,
		Help:        "Can be rfc3164 or rfc5424",
		Placeholder: "rfc3164",
	}

	return syslogCmdModel{textinputs.New([]textinputs.InputConfig{listenAddress, protocol, tlsCert, tlsKey, format})}
}

func (m syslogCmdModel) Cmd() []string {
	var command []string
	command = append(command, "trufflehog", "syslog")

	inputs := m.GetInputs()
	syslogKeys := [5]string{"address", "protocol", "cert", "key", "format"}

	for _, key := range syslogKeys {
		if inputs[key].Value == "" {
			continue
		}
		command = append(command, "--"+key+"="+inputs[key].Value)
	}

	return command
}

func (m syslogCmdModel) Summary() string {
	inputs := m.GetInputs()
	labels := m.GetLabels()
	keys := []string{"address", "protocol", "cert", "key", "format"}

	return common.SummarizeSource(keys, inputs, labels)
}
