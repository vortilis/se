// install.go defines the public install parameters tunnel-gateway hands
// to an OIDC admin for a spoke's first vorp-agent Helm install: the
// externally reachable agent endpoints, the chart/image the hub ships with and
// the names of the pull Secrets the agent's pod uses on its cluster.
// They live in a chart-rendered JSON file that tunnel-gateway re-reads on every
// request, so renaming an ingress host never restarts the gateway and its
// tunnels. The agent CA certificate and token limits come from
// AgentEnrollmentConfig.
package agentconfig

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"

	"vortilis.com/vorpilot/internal/config"
)

const (
	// DefaultAgentInstallFile is where the chart mounts the install ConfigMap.
	DefaultAgentInstallFile = "/etc/scout/gateway/agent-install/install.json"
	// maxAgentInstallReferenceLength bounds chart and image references. They
	// are copied verbatim into a shell command, so the bound also caps what
	// the UI renders.
	maxAgentInstallReferenceLength = 512
	maxAgentInstallFileBytes       = 16 * 1024
)

var (
	imageDigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	// installReferencePattern admits chart references (a name, ./path, repo/name,
	// oci://host/path) and image repositories (host:port/path). It is an
	// allowlist: no shell metacharacter, no `~` (unexpanded once quoted), and no
	// leading `-` (Helm would parse the reference as a flag).
	installReferencePattern = regexp.MustCompile(`^[A-Za-z0-9._/][A-Za-z0-9._/:@+-]*$`)
	// imageTagPattern is the OCI distribution tag grammar.
	imageTagPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
)

// AgentInstallConfig is optional as a whole: every field may stay empty, and
// the install-parameters RPC then reports why a command cannot be built. Each
// endpoint is an address/server-name pair that is set together or not at all.
// JSON keys are the chart's file contract.
type AgentInstallConfig struct {
	ControlAddress    string `json:"controlAddress"`
	ControlServerName string `json:"controlServerName"`
	TunnelAddress     string `json:"tunnelAddress"`
	TunnelServerName  string `json:"tunnelServerName"`
	ChartRef          string `json:"chartRef"`
	ImageRepository   string `json:"imageRepository"`
	ImageTag          string `json:"imageTag"`
	ImageDigest       string `json:"imageDigest"`
	// ImagePullSecrets names the pull Secrets the agent's pod uses on its own
	// cluster; the commands pass the names to the agent chart.
	ImagePullSecrets []string `json:"imagePullSecrets"`
}

// maxAgentPullSecrets bounds the pull Secret names (each goes into the
// command the admin copies).
const maxAgentPullSecrets = 8

// LoadAgentInstallFile reads, trims and validates the install file. Unknown
// keys are ignored so a newer chart does not break an older gateway.
func LoadAgentInstallFile(path string) (AgentInstallConfig, error) {
	file, err := os.Open(path)
	if err != nil {
		return AgentInstallConfig{}, err
	}
	defer func() { _ = file.Close() }()
	raw, err := io.ReadAll(io.LimitReader(file, maxAgentInstallFileBytes+1))
	if err != nil {
		return AgentInstallConfig{}, fmt.Errorf("read agent install parameters: %w", err)
	}
	if len(raw) > maxAgentInstallFileBytes {
		return AgentInstallConfig{}, fmt.Errorf("agent install parameters exceed %d bytes", maxAgentInstallFileBytes)
	}
	var install AgentInstallConfig
	if err := json.NewDecoder(bytes.NewReader(raw)).Decode(&install); err != nil {
		return AgentInstallConfig{}, fmt.Errorf("decode agent install parameters: %w", err)
	}
	install.trim()
	if err := install.Validate(); err != nil {
		return AgentInstallConfig{}, err
	}
	return install, nil
}

func (c *AgentInstallConfig) trim() {
	for _, field := range []*string{
		&c.ControlAddress, &c.ControlServerName, &c.TunnelAddress, &c.TunnelServerName,
		&c.ChartRef, &c.ImageRepository, &c.ImageTag, &c.ImageDigest,
	} {
		*field = strings.TrimSpace(*field)
	}
	for i := range c.ImagePullSecrets {
		c.ImagePullSecrets[i] = strings.TrimSpace(c.ImagePullSecrets[i])
	}
}

// Validate rejects malformed values only; absent values are legal and surface
// as "not ready" with a reason.
func (c AgentInstallConfig) Validate() error {
	if err := validateAgentEndpoint("control", c.ControlAddress, c.ControlServerName); err != nil {
		return err
	}
	if err := validateAgentEndpoint("tunnel", c.TunnelAddress, c.TunnelServerName); err != nil {
		return err
	}
	for _, reference := range []struct {
		key, value string
		pattern    *regexp.Regexp
	}{
		{"chartRef", c.ChartRef, installReferencePattern},
		{"imageRepository", c.ImageRepository, installReferencePattern},
		{"imageTag", c.ImageTag, imageTagPattern},
	} {
		if err := validateInstallReference(reference.key, reference.value, reference.pattern); err != nil {
			return err
		}
	}
	if c.ImageDigest != "" && !imageDigestPattern.MatchString(c.ImageDigest) {
		return fmt.Errorf("imageDigest must be sha256:<64 lowercase hex>")
	}
	if c.ImageRepository == "" && (c.ImageTag != "" || c.ImageDigest != "") {
		return fmt.Errorf("imageRepository is required with an image tag or digest")
	}
	return validatePullSecrets(c.ImagePullSecrets)
}

// validatePullSecrets admits Secret names only (DNS-1123 subdomains, which
// are also safe shell words), each once, at most maxAgentPullSecrets.
func validatePullSecrets(names []string) error {
	if len(names) > maxAgentPullSecrets {
		return fmt.Errorf("imagePullSecrets holds at most %d names", maxAgentPullSecrets)
	}
	seen := map[string]bool{}
	for _, name := range names {
		if errors := validation.IsDNS1123Subdomain(name); len(errors) > 0 {
			return fmt.Errorf("imagePullSecrets: %q is not a Secret name: %s", name, strings.Join(errors, "; "))
		}
		if seen[name] {
			return fmt.Errorf("imagePullSecrets: %q is named twice", name)
		}
		seen[name] = true
	}
	return nil
}

func validateAgentEndpoint(name, address, serverName string) error {
	if (address == "") != (serverName == "") {
		return fmt.Errorf("%s address and server name must be set together", name)
	}
	if address == "" {
		return nil
	}
	if err := config.ValidateHostPort(name+" address", address); err != nil {
		return err
	}
	// The vorp-agent chart takes each endpoint as a DNS host + port and uses
	// the host as the TLS server name, so the parameters must say
	// exactly that: a DNS host, not an IP, and a server name equal to it.
	// Anything else would give the one-command install a wrong server name.
	host, _, _ := net.SplitHostPort(address)
	if net.ParseIP(host) != nil {
		return fmt.Errorf("%s address host must be a DNS name, not an IP", name)
	}
	if errors := validation.IsDNS1123Subdomain(host); len(errors) > 0 {
		return fmt.Errorf("%s address host must be a DNS subdomain: %s", name, strings.Join(errors, "; "))
	}
	if serverName != host {
		return fmt.Errorf("%s server name must equal the address host %q", name, host)
	}
	return nil
}

// validateInstallReference keeps a reference one safe shell word (the UI
// still quotes it): the allowlist pattern, bounded length. Empty is legal.
func validateInstallReference(key, value string, pattern *regexp.Regexp) error {
	if value == "" {
		return nil
	}
	if len(value) > maxAgentInstallReferenceLength {
		return fmt.Errorf("%s must not exceed %d characters", key, maxAgentInstallReferenceLength)
	}
	if !pattern.MatchString(value) {
		return fmt.Errorf("%s has characters outside the allowed reference set or starts with '-'", key)
	}
	return nil
}
