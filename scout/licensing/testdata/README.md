# Licensing test data

- `valid.lic`: an opaque block in the shape of a license file, for the tests that only
  move, encrypt and watch files. No code can verify it. Tests about a license's content
  use `activeLicense()` (helpers_test.go) through a mock provider instead.
- `cert_staging_key.pem`: a note signed with the staging platform's private key.
  `TestPlatformKey_AcceptsItsOwnTierOnly` checks that only a staging build accepts it.
  It licenses nothing.

## License file format

```
-----BEGIN LICENSE FILE-----
<base64 JSON envelope, 76-char lines>
-----END LICENSE FILE-----
```

Envelope: `{ "enc": "<base64 payload>", "sig": "<base64 Ed25519 sig>", "alg": "base64+ed25519" }`

Verification: `verifyEnvelopeSignature` (envelope.go) with the embedded platform key;
the payload is read by `RemoteProvider.decodePayload` (remote_provider.go). Unit tests
mint their own certificates with `signTestLicense` (remote_provider_test.go) and a
throwaway key pair.
