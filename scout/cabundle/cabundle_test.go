// cabundle_test.go covers the strict parsing of the operator's CA file and the
// atomic, read-only output of Build.
package cabundle

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testCertificatePEM(t *testing.T, name string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestBuildAppendsCustomCertificatesToTheSystemBundle(t *testing.T) {
	dir := t.TempDir()
	systemCert := testCertificatePEM(t, "public root")
	first, second := testCertificatePEM(t, "private one"), testCertificatePEM(t, "private two")
	system := writeFile(t, dir, "system.crt", strings.TrimSuffix(systemCert, "\n")) // no final newline
	// CRLF line ends and blank lines between blocks are allowed.
	custom := writeFile(t, dir, "custom.crt", "\n"+strings.ReplaceAll(first, "\n", "\r\n")+"\n\n"+second+"\n")
	out := filepath.Join(dir, "ca.crt")

	count, err := Build(system, custom, out)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if count != 2 {
		t.Fatalf("count = %d, want 2", count)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if want := systemCert + first + second; string(data) != want {
		t.Fatalf("bundle =\n%s\nwant\n%s", data, want)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		t.Fatal("the bundle does not load as a certificate pool")
	}
	info, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o444 {
		t.Fatalf("mode = %v, want 0444", info.Mode().Perm())
	}
}

func TestBuildRefusesAnythingButCompleteCertificates(t *testing.T) {
	cert := testCertificatePEM(t, "private")
	begin, end := "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"
	cases := map[string]struct {
		custom string
		want   string
	}{
		"empty file":         {custom: "", want: "holds no certificate"},
		"whitespace only":    {custom: " \n\t\n", want: "holds no certificate"},
		"text before":        {custom: "my CA\n" + cert, want: "unexpected content before certificate 1"},
		"byte order mark":    {custom: "\xef\xbb\xbf" + cert, want: "unexpected content before certificate 1"},
		"text between":       {custom: cert + "junk\n" + cert, want: "unexpected content after certificate 1"},
		"text after":         {custom: cert + "trailer", want: "unexpected content after certificate 1"},
		"unterminated block": {custom: cert + begin + "\nMIIB\n", want: "certificate 2 has no END CERTIFICATE line"},
		"body not base64":    {custom: begin + "\nnot-base64\n" + end + "\n", want: "certificate 1 is not a valid PEM block"},
		"end without begin":  {custom: cert + end + "\n", want: "unexpected content after certificate 1"},
		"private key":        {custom: "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n", want: `block 1 is "PRIVATE KEY"`},
		"not a certificate":  {custom: begin + "\nAAAA\n" + end + "\n", want: "certificate 1 does not parse"},
		"pem headers":        {custom: strings.Replace(cert, begin+"\n", begin+"\nProc-Type: 4,CRL\n\n", 1), want: "certificate 1 carries PEM headers"},
		// A broken block before a good one: pem.Decode alone would skip to the
		// good one and the file would pass with a certificate fewer.
		"bad base64, then a good one": {custom: begin + "\nnot-base64\n" + end + "\n" + cert, want: "certificate 1 is not a valid PEM block"},
		"no END, then a good one":     {custom: begin + "\nMIIB\n" + cert, want: "certificate 1 has no END line before the next BEGIN"},
		"text on the END line":        {custom: strings.TrimSuffix(cert, "\n") + "junk\n" + cert, want: "certificate 1: text after its END line"},
		"another type in END":         {custom: strings.Replace(cert, end, "-----END X509 CRL-----", 1) + cert, want: "certificate 1 has no END line before the next BEGIN"},
		"typo in BEGIN":               {custom: strings.Replace(cert, begin, "-----BEGIN CERTIFICAT-----", 1) + cert, want: `block 1 is "CERTIFICAT"`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			system := writeFile(t, dir, "system.crt", cert)
			custom := writeFile(t, dir, "custom.crt", tc.custom)
			out := filepath.Join(dir, "ca.crt")
			_, err := Build(system, custom, out)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.want)
			}
			if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
				t.Fatalf("a refused bundle must not be written: %v", statErr)
			}
		})
	}
}

func TestBuildNeedsTheSystemAndCustomFiles(t *testing.T) {
	dir := t.TempDir()
	cert := writeFile(t, dir, "cert.crt", testCertificatePEM(t, "private"))
	empty := writeFile(t, dir, "empty.crt", "\n")
	missing := filepath.Join(dir, "missing.crt")
	out := filepath.Join(dir, "ca.crt")
	for name, tc := range map[string]struct{ system, custom, want string }{
		"system missing": {missing, cert, "system CA bundle"},
		"system empty":   {empty, cert, "system CA bundle " + empty + " is empty"},
		"custom missing": {cert, missing, "custom CA bundle"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Build(tc.system, tc.custom, out); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestBuildReplacesTheOutputWholeAndLeavesNoTemporaryFile(t *testing.T) {
	dir := t.TempDir()
	cert := testCertificatePEM(t, "private")
	system := writeFile(t, dir, "system.crt", cert)
	custom := writeFile(t, dir, "custom.crt", cert)
	outDir := filepath.Join(dir, "out")
	if err := os.Mkdir(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	out := writeFile(t, outDir, "ca.crt", "old")
	if err := os.Chmod(out, 0o444); err != nil { // a previous run's read-only result
		t.Fatal(err)
	}
	if _, err := Build(system, custom, out); err != nil {
		t.Fatalf("Build over an existing read-only bundle: %v", err)
	}
	entries, err := os.ReadDir(outDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "ca.crt" {
		t.Fatalf("output directory holds %v, want only ca.crt", entries)
	}
	if _, err := Build(system, custom, filepath.Join(dir, "absent", "ca.crt")); err == nil {
		t.Fatal("an output directory that does not exist must fail")
	}
}

func TestRunFromEnvNeedsItsPaths(t *testing.T) {
	t.Setenv(envCustom, "")
	t.Setenv(envOut, "")
	if code := RunFromEnv(); code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	dir := t.TempDir()
	cert := testCertificatePEM(t, "private")
	t.Setenv(envSystem, writeFile(t, dir, "system.crt", cert))
	t.Setenv(envCustom, writeFile(t, dir, "custom.crt", cert))
	t.Setenv(envOut, filepath.Join(dir, "ca.crt"))
	if code := RunFromEnv(); code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
}
