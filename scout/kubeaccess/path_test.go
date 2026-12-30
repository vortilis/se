// path_test.go verifies the proxy URL: the cid segment decodes to the exact
// cluster id (ARNs with ':' and '/'), dot segments are refused escaped or
// not, the rest of the path and the query reach the cluster as they came, and
// the cluster server's own path prefix is kept.
package kubeaccess

import (
	"net/url"
	"testing"
)

func TestParseKubePath(t *testing.T) {
	arn := "arn:aws:eks:eu-west-1:123456789012:cluster/prod"
	cid := EncodeClusterID(arn)
	cases := map[string]struct {
		path      string
		clusterID string
		apiPath   string
		ok        bool
	}{
		"ARN cluster":            {"/kube/" + cid + "/api/v1/namespaces", arn, "/api/v1/namespaces", true},
		"URL ends at the cid":    {"/kube/" + cid, arn, "/", true},
		"escaped API path kept":  {"/kube/" + cid + "/api/v1/namespaces/a/services/b:80/proxy/x%2Fy", arn, "/api/v1/namespaces/a/services/b:80/proxy/x%2Fy", true},
		"no prefix":              {"/kubex/" + cid + "/api", "", "", false},
		"empty cid":              {"/kube//api", "", "", false},
		"padded cid":             {"/kube/" + cid + "==/api", "", "", false},
		"escaped cid":            {"/kube/%61%62/api", "", "", false},
		"not base64":             {"/kube/***/api", "", "", false},
		"control character":      {"/kube/" + EncodeClusterID("a\nb") + "/api", "", "", false},
		"dot dot":                {"/kube/" + cid + "/../" + EncodeClusterID("other") + "/api", "", "", false},
		"escaped dot dot":        {"/kube/" + cid + "/%2e%2E/api", "", "", false},
		"single dot":             {"/kube/" + cid + "/./api", "", "", false},
		"escaped slashes":        {"/kube/" + cid + "/api/v1/x%2F..%2f..%2Fother", "", "", false},
		"dots and slash escaped": {"/kube/" + cid + "/api/%2e%2e%2Fother", "", "", false},
		"dots in a name":         {"/kube/" + cid + "/api/v1/namespaces/a/configmaps/a..b%2F...", arn, "/api/v1/namespaces/a/configmaps/a..b%2F...", true},
		"bad escape":             {"/kube/" + cid + "/api/%zz", "", "", false},
	}
	for name, tc := range cases {
		got, err := parseKubePath(tc.path)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok=%v", name, err, tc.ok)
			continue
		}
		if tc.ok && (got.clusterID != tc.clusterID || got.rawAPIPath != tc.apiPath) {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}

func TestTargetURL_KeepsServerPrefixAndQuery(t *testing.T) {
	server, _ := url.Parse("https://rancher.example/k8s/clusters/c-abc/")
	path, err := parseKubePath("/kube/" + EncodeClusterID("c-abc") + "/api/v1/namespaces/a/pods/b/exec")
	if err != nil {
		t.Fatal(err)
	}
	target, err := targetURL(server, path, "command=sh&stdin=true")
	if err != nil {
		t.Fatal(err)
	}
	if got := target.String(); got != "https://rancher.example/k8s/clusters/c-abc/api/v1/namespaces/a/pods/b/exec?command=sh&stdin=true" {
		t.Fatalf("target = %s", got)
	}
}
