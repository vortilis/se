// setup_script_test.go runs setup.sh itself, with a curl that answers like
// the hub and the real kubectl, in a HOME of its own: the default run merges
// this hub's entries into the kubeconfig, keeps the user's own, and deletes a
// copy of the hub's kubeconfig an earlier run left in ~/.kube (tools reading
// every file there showed each cluster twice); --download-only saves the copy,
// which reads the token file (a token in another form than the hub's one line
// saves nothing), and leaves the kubeconfig alone, warning about entries
// merged before;
// --remove takes the entries and both files away, current context included;
// VORPILOT_SETUP chooses the same and an unknown option is refused. Every run
// approves a new token and revokes the earlier run's; --reuse-token keeps it.
// Skipped without sh or kubectl.
package kubeaccess

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const scriptHub = "https://hub.example.com"

// The hub's answer: one cluster under the hub, its context and user, the token
// on a line of its own as BuildKubeconfig writes it (fakeCurl puts in the
// token the request carried).
const hubKubeconfig = `apiVersion: v1
kind: Config
clusters:
- name: vp-dev
  cluster: {server: "https://hub.example.com/kube/dev"}
contexts:
- name: vp-dev
  context: {cluster: vp-dev, user: vp-hub-example-com}
users:
- name: vp-hub-example-com
  user:
    token: __TOKEN__
`

// The user's own kubeconfig: a cluster of theirs, current.
const ownKubeconfig = `apiVersion: v1
kind: Config
clusters:
- name: mine
  cluster: {server: "https://k8s.example.org"}
contexts:
- name: mine
  context: {cluster: mine, user: me}
users:
- name: me
  user: {token: t}
current-context: mine
`

// fakeCurl reads the token config from stdin like curl -K - and logs each
// request as "METHOD TOKEN" to $FAKE_LOG. A DELETE (the revocation) answers
// 204; anything else the hub's kubeconfig with that token (-o), its headers
// (-D) and 200 (-w).
const fakeCurl = `#!/bin/sh
token=$(sed -n 's/.*Bearer \([^"]*\)".*/\1/p')
out=""; headers=""; method=GET
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift ;;
    -D) headers="$2"; shift ;;
    -X) method="$2"; shift ;;
  esac
  shift
done
printf '%s %s\n' "$method" "$token" >>"$FAKE_LOG"
if [ "$method" = DELETE ]; then printf '204'; exit 0; fi
sed "s/__TOKEN__/$token/" "$FAKE_KUBECONFIG" >"$out"
printf 'HTTP/2 200\r\nx-vorpilot-user: alice\r\nx-vorpilot-name-prefix: vp-\r\n\r\n' >"$headers"
printf '200'
`

// fakeOpen stands in for open and xdg-open: the test never starts a browser,
// and the pages the script opened are in $FAKE_LOG.
const fakeOpen = `#!/bin/sh
printf 'OPEN %s\n' "$1" >>"$FAKE_LOG"
`

type scriptEnv struct {
	t      *testing.T
	home   string
	kube   string
	script string
	log    string
	env    []string
}

func newScriptEnv(t *testing.T) *scriptEnv {
	t.Helper()
	for _, tool := range []string{"sh", "kubectl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	kube := filepath.Join(home, ".kube")
	bin := filepath.Join(dir, "bin")
	for _, d := range []string{kube, bin} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(bin, "curl"), fakeCurl, 0o755)
	write(t, filepath.Join(bin, "open"), fakeOpen, 0o755)
	write(t, filepath.Join(bin, "xdg-open"), fakeOpen, 0o755)
	write(t, filepath.Join(dir, "hub.yaml"), hubKubeconfig, 0o600)
	script := filepath.Join(dir, "setup.sh")
	// No pause before the first poll: the fake hub approves at once.
	body := strings.Replace(setupShell, "POLL_SECONDS=2", "POLL_SECONDS=0", 1)
	write(t, script, strings.ReplaceAll(body, hubPlaceholder, scriptHub), 0o600)
	return &scriptEnv{t: t, home: home, kube: kube, script: script, log: filepath.Join(dir, "requests.log"), env: []string{
		"HOME=" + home,
		"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"FAKE_KUBECONFIG=" + filepath.Join(dir, "hub.yaml"),
		"FAKE_LOG=" + filepath.Join(dir, "requests.log"),
		// xdg-open is tried only with a display.
		"DISPLAY=:0",
	}}
}

// requests returns the requests and opened pages logged since the last call.
func (e *scriptEnv) requests() string {
	e.t.Helper()
	raw, err := os.ReadFile(e.log)
	if err != nil && !os.IsNotExist(err) {
		e.t.Fatal(err)
	}
	_ = os.Remove(e.log)
	return string(raw)
}

func write(t *testing.T, path, text string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), mode); err != nil {
		t.Fatal(err)
	}
}

// run runs the script with args (and extra environment), returning its
// output and whether it succeeded.
func (e *scriptEnv) run(extra []string, args ...string) (string, bool) {
	e.t.Helper()
	cmd := exec.Command("sh", append([]string{e.script}, args...)...)
	cmd.Env = append(append([]string{}, e.env...), extra...)
	out, err := cmd.CombinedOutput()
	return string(out), err == nil
}

// view is a jsonpath of the user's kubeconfig.
func (e *scriptEnv) view(jsonpath string) string {
	e.t.Helper()
	out, err := exec.Command("kubectl", "--kubeconfig", filepath.Join(e.kube, "config"), "config", "view", "-o", "jsonpath="+jsonpath).Output()
	if err != nil {
		e.t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

func exists(path string) bool { _, err := os.Stat(path); return err == nil }

func firstLine(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(strings.SplitN(string(raw), "\n", 2)[0])
}

func TestSetupScript_NewTokenEveryRun(t *testing.T) {
	e := newScriptEnv(t)
	token := filepath.Join(e.kube, "kubeconfig-hub.example.com.token")
	old := "vpt_00000000000000000000_secret"
	write(t, token, old+"\n", 0o600)

	// A plain run approves a new token in the browser, then revokes the old one.
	out, ok := e.run(nil)
	if !ok {
		t.Fatalf("merge failed:\n%s", out)
	}
	fresh := firstLine(t, token)
	if fresh == old || !strings.HasPrefix(fresh, "vpt_") {
		t.Fatalf("the token file holds %q, want a new token", fresh)
	}
	log := e.requests()
	if !strings.Contains(log, "OPEN "+scriptHub+"/oauth2/start?rd=%2Fkubectl-approve.html") || !strings.Contains(log, "GET "+fresh) {
		t.Fatalf("no approval of the new token:\n%s", log)
	}
	if !strings.Contains(log, "DELETE "+old) || strings.Contains(log, "GET "+old) || !strings.Contains(out, "Revoked the earlier run's token.") {
		t.Fatalf("the old token was not revoked alone:\n%s\n%s", log, out)
	}
	if !strings.Contains(out, "--reuse-token") {
		t.Fatalf("no hint about --reuse-token:\n%s", out)
	}

	// --reuse-token (or VORPILOT_REUSE_TOKEN=1) keeps the token: no page, no revocation.
	for _, run := range []struct {
		env  []string
		args []string
	}{{nil, []string{"--reuse-token"}}, {[]string{"VORPILOT_REUSE_TOKEN=1"}, nil}} {
		if out, ok := e.run(run.env, run.args...); !ok {
			t.Fatalf("reuse failed:\n%s", out)
		}
		if got, log := firstLine(t, token), e.requests(); got != fresh || log != "GET "+fresh+"\n" {
			t.Fatalf("reuse changed the token (%q) or asked more than the kubeconfig:\n%s", got, log)
		}
	}
	if out, ok := e.run([]string{"VORPILOT_REUSE_TOKEN=yes"}); ok || !strings.Contains(out, "VORPILOT_REUSE_TOKEN is 1 or empty") {
		t.Fatalf("a bad VORPILOT_REUSE_TOKEN:\n%s", out)
	}
}

// Files an earlier version named vorpilot-<hub>.*: a merge revokes the token in
// them and deletes both, --download-only leaves them, --remove deletes them.
func TestSetupScript_OldFileNames(t *testing.T) {
	e := newScriptEnv(t)
	legacyOwn := filepath.Join(e.kube, "vorpilot-hub.example.com.yaml")
	legacyToken := filepath.Join(e.kube, "vorpilot-hub.example.com.token")
	legacy := "vpt_11111111111111111111_secret"
	write(t, legacyToken, legacy+"\n", 0o600)
	write(t, legacyOwn, "apiVersion: v1\nkind: Config\n", 0o600)

	if out, ok := e.run(nil, "--download-only"); !ok || !exists(legacyToken) || !exists(legacyOwn) ||
		strings.Contains(e.requests(), "DELETE "+legacy) {
		t.Fatalf("--download-only touched the old files:\n%s", out)
	}
	out, ok := e.run(nil)
	if !ok {
		t.Fatalf("merge failed:\n%s", out)
	}
	if exists(legacyToken) || exists(legacyOwn) || !strings.Contains(e.requests(), "DELETE "+legacy) {
		t.Fatalf("the merge left the old files or kept their token:\n%s", out)
	}

	write(t, legacyToken, legacy+"\n", 0o600)
	write(t, legacyOwn, "apiVersion: v1\nkind: Config\n", 0o600)
	if out, ok := e.run(nil, "--remove"); !ok || exists(legacyToken) || exists(legacyOwn) {
		t.Fatalf("--remove left the old files:\n%s", out)
	}
}

func TestSetupScript_Modes(t *testing.T) {
	e := newScriptEnv(t)
	own := filepath.Join(e.kube, "kubeconfig-hub.example.com.yaml")
	token := filepath.Join(e.kube, "kubeconfig-hub.example.com.token")
	write(t, filepath.Join(e.kube, "config"), ownKubeconfig, 0o600)
	// An earlier run's token and its copy of the hub's kubeconfig.
	write(t, token, "vpt_00000000000000000000_secret\n", 0o600)
	write(t, own, hubKubeconfig, 0o600)

	out, ok := e.run(nil)
	if !ok {
		t.Fatalf("merge failed:\n%s", out)
	}
	if got := e.view(`{range .contexts[*]}{.name}{" "}{end}`); got != "mine vp-dev" {
		t.Fatalf("contexts after merge: %q\n%s", got, out)
	}
	if got := e.view(`{.users[?(@.name=="vp-hub-example-com")].user.tokenFile}`); got != token {
		t.Fatalf("the hub's user reads %q, want the token file", got)
	}
	if exists(own) || !exists(token) || !strings.Contains(out, "Deleted "+own) {
		t.Fatalf("merge keeps the token file only (copy exists: %v):\n%s", exists(own), out)
	}

	out, ok = e.run(nil, "--download-only")
	if !ok || !exists(own) || !strings.Contains(out, "also holds this hub's contexts from an earlier run: vp-dev") {
		t.Fatalf("download-only:\n%s", out)
	}
	if got := e.view(`{range .contexts[*]}{.name}{" "}{end}`); got != "mine vp-dev" {
		t.Fatalf("download-only changed the kubeconfig: %q", got)
	}
	// The saved copy reads the token file: the secret is on the machine once.
	saved, err := exec.Command("kubectl", "--kubeconfig", own, "config", "view", "--raw", "-o", "jsonpath={.users[0].user.tokenFile}|{.users[0].user.token}").Output()
	if err != nil || string(saved) != token+"|" {
		t.Fatalf("the copy's user: %q, %v", saved, err)
	}
	if raw, _ := os.ReadFile(own); strings.Contains(string(raw), firstLine(t, token)) {
		t.Fatalf("the copy holds the token:\n%s", raw)
	}
	// A token in another form than the one line the hub writes stops the run
	// before the copy is saved; the token file stays.
	flow := filepath.Join(t.TempDir(), "flow.yaml")
	write(t, flow, strings.Replace(hubKubeconfig, "user:\n    token: __TOKEN__", "user: {token: __TOKEN__}", 1), 0o600)
	if err := os.Remove(own); err != nil {
		t.Fatal(err)
	}
	out, ok = e.run([]string{"FAKE_KUBECONFIG=" + flow}, "--download-only")
	if ok || !strings.Contains(out, "unexpected form") || exists(own) || !exists(token) {
		t.Fatalf("a token in flow style (copy exists: %v):\n%s", exists(own), out)
	}

	if out, ok := e.run(nil, "--bogus"); ok || !strings.Contains(out, "unknown option --bogus") {
		t.Fatalf("an unknown option:\n%s", out)
	}
	if out, ok := e.run([]string{"VORPILOT_SETUP=sideways"}); ok || !strings.Contains(out, "VORPILOT_SETUP is merge, download or remove") {
		t.Fatalf("a bad VORPILOT_SETUP:\n%s", out)
	}

	// The hub's context is current: --remove takes it away and unsets it.
	if err := exec.Command("kubectl", "--kubeconfig", filepath.Join(e.kube, "config"), "config", "use-context", "vp-dev").Run(); err != nil {
		t.Fatal(err)
	}
	out, ok = e.run([]string{"VORPILOT_SETUP=remove"})
	if !ok {
		t.Fatalf("remove failed:\n%s", out)
	}
	if got := e.view(`{range .contexts[*]}{.name}{" "}{end}{range .clusters[*]}{.name}{" "}{end}{range .users[*]}{.name}{" "}{end}`); got != "mine mine me" {
		t.Fatalf("after remove: %q\n%s", got, out)
	}
	if got := e.view(`{.current-context}`); got != "" || !strings.Contains(out, "current context vp-dev was this hub's") {
		t.Fatalf("current context %q after remove:\n%s", got, out)
	}
	if exists(own) || exists(token) {
		t.Fatalf("remove left the files:\n%s", out)
	}
}

// Only a merge makes a kubeconfig where there is none: the other two promise to
// leave it alone.
func TestSetupScript_MakesAKubeconfigOnlyToMerge(t *testing.T) {
	for name, tc := range map[string]struct {
		args []string
		made bool
	}{
		"download": {[]string{"--download-only"}, false},
		"remove":   {[]string{"--remove"}, false},
		"merge":    {nil, true},
	} {
		t.Run(name, func(t *testing.T) {
			e := newScriptEnv(t)
			target := filepath.Join(t.TempDir(), "sub", "config")
			out, ok := e.run([]string{"KUBECONFIG=" + target}, tc.args...)
			if !ok {
				t.Fatalf("failed:\n%s", out)
			}
			if exists(target) != tc.made || exists(filepath.Dir(target)) != tc.made {
				t.Errorf("kubeconfig made: %v, want %v\n%s", exists(target), tc.made, out)
			}
		})
	}
}
