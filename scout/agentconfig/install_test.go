// install_test.go verifies the optional install parameters file of the
// tunnel-gateway role: absent values are legal, malformed ones are rejected.
package agentconfig

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validAgentInstall() AgentInstallConfig {
	return AgentInstallConfig{
		ControlAddress: "agents.example.com:443", ControlServerName: "agents.example.com",
		TunnelAddress: "tunnel.example.com:443", TunnelServerName: "tunnel.example.com",
		ChartRef: "oci://registry.example.com/charts/vorp-agent", ImageRepository: "registry.example.com/example/scout",
		ImageTag: "1.2.3", ImageDigest: "sha256:" + strings.Repeat("a", 64),
	}
}

func TestAgentInstallConfig_Validate(t *testing.T) {
	if err := (AgentInstallConfig{}).Validate(); err != nil {
		t.Fatalf("empty config must be legal: %v", err)
	}
	if err := validAgentInstall().Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	const (
		together   = "must be set together"
		notIP      = "must be a DNS name, not an IP"
		notDNS     = "must be a DNS subdomain"
		sameName   = "server name must equal the address host"
		characters = "has characters outside the allowed reference set"
		secretName = "is not a Secret name"
	)
	// Both halves of an endpoint change where the host itself is wrong: with
	// one half the rule that they must be equal would refuse it first.
	control := func(host string) func(*AgentInstallConfig) {
		return func(c *AgentInstallConfig) {
			c.ControlAddress, c.ControlServerName = net.JoinHostPort(host, "443"), host
		}
	}
	tunnel := func(host string) func(*AgentInstallConfig) {
		return func(c *AgentInstallConfig) { c.TunnelAddress, c.TunnelServerName = net.JoinHostPort(host, "443"), host }
	}
	for name, tc := range map[string]struct {
		mutate func(*AgentInstallConfig)
		want   string
	}{
		"address without server name": {func(c *AgentInstallConfig) { c.ControlServerName = "" }, together},
		"server name without address": {func(c *AgentInstallConfig) { c.TunnelAddress = "" }, together},
		"address without port":        {func(c *AgentInstallConfig) { c.ControlAddress = "agents.example.com" }, "must be a valid host:port"},
		"chart ref with space":        {func(c *AgentInstallConfig) { c.ChartRef = "vorp agent" }, "chartRef " + characters},
		"chart ref with shell":        {func(c *AgentInstallConfig) { c.ChartRef = "vorp-agent;rm" }, "chartRef " + characters},
		"chart ref as a flag":         {func(c *AgentInstallConfig) { c.ChartRef = "--post-renderer=x" }, "chartRef " + characters},
		"chart ref with glob":         {func(c *AgentInstallConfig) { c.ChartRef = "vorp-*" }, "chartRef " + characters},
		"chart ref with tilde":        {func(c *AgentInstallConfig) { c.ChartRef = "~/charts/vorp-agent" }, "chartRef " + characters},
		"chart ref with comment":      {func(c *AgentInstallConfig) { c.ChartRef = "vorp-agent#x" }, "chartRef " + characters},
		"chart ref too long": {
			func(c *AgentInstallConfig) { c.ChartRef = strings.Repeat("a", maxAgentInstallReferenceLength+1) }, "chartRef must not exceed",
		},
		"repository with bang":   {func(c *AgentInstallConfig) { c.ImageRepository = "example/scout!" }, "imageRepository " + characters},
		"tag without repository": {func(c *AgentInstallConfig) { c.ImageRepository = "" }, "imageRepository is required"},
		"image tag with quote":   {func(c *AgentInstallConfig) { c.ImageTag = "beta'rc" }, "imageTag " + characters},
		"tag with slash":         {func(c *AgentInstallConfig) { c.ImageTag = "beta/rc" }, "imageTag " + characters},
		"digest not sha256":      {func(c *AgentInstallConfig) { c.ImageDigest = "sha256:ABC" }, "imageDigest must be"},
		// The agent chart's contract: a DNS host, equal to the TLS server name.
		"host with space":               {control("agents example.com"), "control address host " + notDNS},
		"host with shell":               {tunnel("$(id).example.com"), "tunnel address host " + notDNS},
		"host not a DNS name":           {tunnel("Tunnel_Host"), "tunnel address host " + notDNS},
		"host is an IP":                 {control("192.0.2.10"), "control address host " + notIP},
		"host is IPv6":                  {tunnel("2001:db8::1"), "tunnel address host " + notIP},
		"server name differs from host": {func(c *AgentInstallConfig) { c.ControlServerName = "other.example.com" }, "control " + sameName},
		// Pull Secret names go into the copied command: Secret names only.
		"pull secret not a name":  {func(c *AgentInstallConfig) { c.ImagePullSecrets = []string{"Reg_Key"} }, secretName},
		"pull secret with shell":  {func(c *AgentInstallConfig) { c.ImagePullSecrets = []string{"reg;id"} }, secretName},
		"pull secret empty":       {func(c *AgentInstallConfig) { c.ImagePullSecrets = []string{""} }, secretName},
		"pull secret named twice": {func(c *AgentInstallConfig) { c.ImagePullSecrets = []string{"reg", "reg"} }, "is named twice"},
		"too many pull secrets": {
			func(c *AgentInstallConfig) { c.ImagePullSecrets = strings.Split("a b c d e f g h i", " ") }, "holds at most",
		},
	} {
		t.Run(name, func(t *testing.T) {
			install := validAgentInstall()
			tc.mutate(&install)
			if err := install.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want an error with %q", err, tc.want)
			}
		})
	}
	for _, accepted := range []func(*AgentInstallConfig){
		func(c *AgentInstallConfig) { c.ChartRef = "vorp-agent" },
		func(c *AgentInstallConfig) { c.ChartRef = "./charts/vorp-agent" },
		func(c *AgentInstallConfig) { c.ChartRef = "vortilis/vorp-agent" },
		func(c *AgentInstallConfig) { c.ImageRepository = "registry.example.com:5000/example/scout" },
		func(c *AgentInstallConfig) { c.ControlAddress = "agents.example.com:8443" },
		func(c *AgentInstallConfig) { c.ImagePullSecrets = []string{"registry-key", "mirror.key"} },
	} {
		install := validAgentInstall()
		accepted(&install)
		if err := install.Validate(); err != nil {
			t.Fatalf("legitimate reference rejected: %v", err)
		}
	}
}

func TestLoadAgentInstallFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "install.json")
	write := func(contents string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"controlAddress":" agents.example.com:443 ","controlServerName":"agents.example.com","chartRef":"vorp-agent","imageRepository":"example/scout","imagePullSecrets":[" reg "],"futureKey":1}`)
	install, err := LoadAgentInstallFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if install.ControlAddress != "agents.example.com:443" || install.ChartRef != "vorp-agent" || install.TunnelAddress != "" ||
		len(install.ImagePullSecrets) != 1 || install.ImagePullSecrets[0] != "reg" {
		t.Fatalf("install = %+v", install)
	}
	write(`{"controlAddress":"agents.example.com:443"}`)
	if _, err := LoadAgentInstallFile(path); err == nil {
		t.Fatal("half an endpoint accepted")
	}
	write(`not json`)
	if _, err := LoadAgentInstallFile(path); err == nil {
		t.Fatal("malformed JSON accepted")
	}
	write(`{"chartRef":"` + strings.Repeat("a", maxAgentInstallFileBytes) + `"}`)
	if _, err := LoadAgentInstallFile(path); err == nil || !strings.Contains(err.Error(), "exceed") {
		t.Fatalf("oversized file error = %v", err)
	}
	if _, err := LoadAgentInstallFile(filepath.Join(t.TempDir(), "absent.json")); !os.IsNotExist(err) {
		t.Fatalf("absent file error = %v", err)
	}
}

func TestLoadGatewayConfigFromEnv_AgentInstallFile(t *testing.T) {
	cfg, err := LoadGatewayConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AgentInstallFile != DefaultAgentInstallFile {
		t.Fatalf("default = %q", cfg.AgentInstallFile)
	}
	t.Setenv("SCOUT_GATEWAY_REGISTRY_NAMESPACE", "vorp-agent-registry")
	cfg, err = LoadGatewayConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.validateTunnelGateway(); err != nil {
		t.Fatalf("default install file rejected: %v", err)
	}
	t.Setenv("SCOUT_GATEWAY_AGENT_INSTALL_FILE", "relative.json")
	cfg, err = LoadGatewayConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.validateTunnelGateway(); err == nil || !strings.Contains(err.Error(), "SCOUT_GATEWAY_AGENT_INSTALL_FILE") {
		t.Fatalf("relative install file error = %v", err)
	}
}
