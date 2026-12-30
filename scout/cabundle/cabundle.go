// Package cabundle builds the internal Envoy's trust bundle: the system CA
// bundle of the Scout image followed by the operator's CA certificates
// (oidc.caBundle), so Envoy trusts a private identity provider without losing
// the public roots. It runs as the Scout process role "ca-bundle" in an init
// container on the Scout image — the Envoy image is distroless and has no shell
// to do it. The operator's file must hold only complete PEM certificates that
// parse; anything else stops the pod with a message instead of an Envoy that
// silently trusts less than intended. The result is written atomically
// (temporary file, then rename) and read-only.
package cabundle

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"vortilis.com/vorpilot/internal/config"
)

// Role is the Scout process role that builds the bundle and exits.
const Role config.ProcessRole = "ca-bundle"

// Environment of the role; the chart sets the custom and output paths.
const (
	envSystem = "SCOUT_CA_BUNDLE_SYSTEM"
	envCustom = "SCOUT_CA_BUNDLE_CUSTOM"
	envOut    = "SCOUT_CA_BUNDLE_OUT"

	defaultSystem = "/etc/ssl/certs/ca-certificates.crt"
)

// RunFromEnv builds the bundle from the role's environment and returns the
// process exit code: 0 on success, 1 with the reason logged otherwise.
func RunFromEnv() int {
	system := os.Getenv(envSystem)
	if system == "" {
		system = defaultSystem
	}
	custom, out := os.Getenv(envCustom), os.Getenv(envOut)
	if custom == "" || out == "" {
		log.Printf("CA bundle: %s and %s are required", envCustom, envOut)
		return 1
	}
	count, err := Build(system, custom, out)
	if err != nil {
		log.Printf("CA bundle: %v", err)
		return 1
	}
	log.Printf("CA bundle: wrote %s (system bundle + custom certificates: %d)", out, count)
	return 0
}

// Build writes system followed by the certificates of custom to out and
// returns how many custom certificates it added. The system bundle is copied as
// is (the image's own file, only required to be non-empty); custom is parsed
// strictly by parseCertificates. out appears complete or not at all.
func Build(system, custom, out string) (int, error) {
	systemPEM, err := readNonEmpty(system, "system CA bundle")
	if err != nil {
		return 0, err
	}
	customPEM, err := os.ReadFile(custom)
	if err != nil {
		return 0, fmt.Errorf("custom CA bundle: %w", err)
	}
	certificates, err := parseCertificates(customPEM)
	if err != nil {
		return 0, fmt.Errorf("custom CA bundle %s: %w", custom, err)
	}

	var bundle bytes.Buffer
	bundle.Write(systemPEM)
	if !bytes.HasSuffix(systemPEM, []byte("\n")) {
		bundle.WriteByte('\n')
	}
	for _, block := range certificates {
		bundle.Write(pem.EncodeToMemory(block))
	}
	if err := writeAtomic(out, bundle.Bytes(), 0o444); err != nil {
		return 0, err
	}
	return len(certificates), nil
}

func readNonEmpty(path, what string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("%s %s is empty", what, path)
	}
	return data, nil
}

var (
	beginMarker            = []byte("-----BEGIN ")
	beginCertificateMarker = []byte("-----BEGIN CERTIFICATE-----")
	endCertificateMarker   = []byte("-----END CERTIFICATE-----")
)

// parseCertificates returns the PEM blocks of data, each a CERTIFICATE without
// PEM headers that x509 parses. Only whitespace may sit between and around
// blocks. The bounds of every block are found here, not by pem.Decode: on a
// block it cannot decode (no END line, a body that is not base64, text after
// END, another type in END) pem.Decode moves on to the next block, so a file
// with a broken certificate before a good one would shrink to the good one
// without an error. Headers are refused because Envoy's TLS library rejects the
// whole trust file over them.
func parseCertificates(data []byte) ([]*pem.Block, error) {
	var blocks []*pem.Block
	rest := data
	for {
		rest = bytes.TrimLeft(rest, " \t\r\n")
		if len(rest) == 0 {
			break
		}
		n := len(blocks) + 1
		if !bytes.HasPrefix(rest, beginMarker) {
			if n == 1 {
				return nil, errors.New("unexpected content before certificate 1 (text, or a byte order mark?): only PEM certificates are allowed")
			}
			return nil, fmt.Errorf("unexpected content after certificate %d: only PEM certificates are allowed", n-1)
		}
		if !bytes.HasPrefix(rest, beginCertificateMarker) {
			kind, _, _ := bytes.Cut(rest[len(beginMarker):], []byte("-----"))
			return nil, fmt.Errorf("block %d is %q, not a CERTIFICATE", n, kind)
		}
		end := bytes.Index(rest, endCertificateMarker)
		if end < 0 {
			return nil, fmt.Errorf("certificate %d has no END CERTIFICATE line", n)
		}
		segment := rest[:end+len(endCertificateMarker)]
		after := rest[len(segment):]
		if len(after) > 0 && after[0] != '\n' && after[0] != '\r' {
			return nil, fmt.Errorf("certificate %d: text after its END line", n)
		}
		if bytes.Count(segment, beginMarker) != 1 {
			return nil, fmt.Errorf("certificate %d has no END line before the next BEGIN", n)
		}
		block, tail := pem.Decode(segment)
		if block == nil || len(bytes.TrimSpace(tail)) != 0 {
			return nil, fmt.Errorf("certificate %d is not a valid PEM block (its body is not base64)", n)
		}
		if len(block.Headers) > 0 {
			return nil, fmt.Errorf("certificate %d carries PEM headers; only the base64 body is allowed", n)
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return nil, fmt.Errorf("certificate %d does not parse: %w", n, err)
		}
		blocks = append(blocks, block)
		rest = after
	}
	if len(blocks) == 0 {
		return nil, errors.New("holds no certificate")
	}
	return blocks, nil
}

// writeAtomic writes data to a temporary file next to path and renames it over
// path, so a reader sees the old file or the complete new one.
func writeAtomic(path string, data []byte, mode os.FileMode) (err error) {
	temporary, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("output: %w", err)
	}
	defer func() {
		if err != nil {
			_ = os.Remove(temporary.Name())
		}
	}()
	if _, err = temporary.Write(data); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("output: %w", err)
	}
	if err = temporary.Close(); err != nil {
		return fmt.Errorf("output: %w", err)
	}
	if err = os.Chmod(temporary.Name(), mode); err != nil {
		return fmt.Errorf("output: %w", err)
	}
	if err = os.Rename(temporary.Name(), path); err != nil {
		return fmt.Errorf("output: %w", err)
	}
	return nil
}
