# Licensing Keys

## Platform Public Keys

The Ed25519 public key (PEM-encoded PKIX) a build verifies every license signature
with. Each license platform signs with a key of its own, and a build carries only the
key of the platform it talks to:

- `polar_public.pem`: production, the default build;
- `polar_public_staging.pem`: a build with the `vorpilot_staging` tag.

A license from one platform is refused by a build of the other, also when it is
imported as a file. The private keys are on the platforms.

## Embedded AES Key

`embedded.key` is a 32-byte symmetric key for AES-256-GCM encryption of the stored
license file (`.polar`). Combined with the installation's salt (`storage.key`, kept
beside the file) via HKDF-SHA256 to derive the actual encryption key.

It is not a secret: it is in every binary and in this directory. A license is valid
because the platform signed it, not because this file is encrypted. The key stays as it
is, because a hub could not read its stored license after a change and would have to be
activated again.
