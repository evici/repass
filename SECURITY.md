# Security policy

## Reporting a vulnerability

Please report security issues privately through GitHub: on the repository's **Security** tab, choose **Report a vulnerability**. Don't open a public issue.

Include what you found, how to reproduce it, and the version or commit you tested. You'll get an acknowledgement within a few days and a fix or a plan once the issue is confirmed.

## Supported versions

Only the latest release gets security fixes.

## Verifying a release

Release binaries and the container image carry GitHub build provenance (releases after v0.1.5):

```
gh attestation verify repass_<version>_linux_amd64.tar.gz --repo evici/repass \
  --signer-workflow evici/repass/.github/workflows/release.yml
gh attestation verify oci://ghcr.io/evici/repass:<version> --repo evici/repass \
  --signer-workflow evici/repass/.github/workflows/release.yml
```
