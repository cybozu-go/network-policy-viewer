Release procedure
=================

This document describes how to release a new version.

## Versioning

Follow [semantic versioning 2.0.0][semver] to choose the new version number.

## Bump version

Releases are made by GitHub Actions when a change to [TAG](../TAG) is merged into the `main` branch.
The version comes only from this file. The `vX.Y.Z` git tag is created by the release for reference and is
not used to decide anything, so do not push it by hand.

1. Write the new version (`X.Y.Z`, without "v") to `TAG` in a pull request.
2. Merge the pull request.

When the change reaches `main`, the [release workflow](../.github/workflows/release.yaml) first checks with
[hack/release-check](../hack/release-check/main.go) whether `ghcr.io/cybozu-go/cilium-agent-proxy:<TAG>` is
already published, and releases only if it is not, so a published image tag is never pushed again. If the
check cannot tell, the workflow fails. The release builds and pushes the cilium-agent-proxy image, signs it
with [cosign][] (keyless), and creates a GitHub release with the `npv` binary and its signature, which
creates the `vX.Y.Z` tag on the merge commit.

The image and the tarball are built and signed in one job, and the GitHub release is created in a separate
job, the only one that can write to the repository.

If a job fails, use "Re-run failed jobs". It runs the failed jobs again with the earlier check: a failed build
pushes the same version again, and a failed GitHub release is created from the tarball already built.
"Re-run all jobs" checks again and skips a version that was already pushed, including its GitHub release.

Do not push the `vX.Y.Z` tag by hand. If it already exists at another commit, the GitHub release fails
after the image is pushed. Delete the tag and use "Re-run failed jobs" within a day, while the tarball
uploaded by the build job is kept.

You can check the signature of an image with cosign v3 or later, without logging in.
cosign v2 does not find signatures made by cosign v3, which the release workflow uses:

```console
$ cosign verify ghcr.io/cybozu-go/cilium-agent-proxy:$VERSION \
    --certificate-identity https://github.com/cybozu-go/network-policy-viewer/.github/workflows/release.yaml@refs/heads/main \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The `npv` tarball of a release is signed by the same workflow. Download it and its Sigstore bundle
`npv_v${VERSION}_amd64.tar.gz.sigstore.json` from the release, then:

```console
$ cosign verify-blob npv_v${VERSION}_amd64.tar.gz \
    --bundle npv_v${VERSION}_amd64.tar.gz.sigstore.json \
    --certificate-identity https://github.com/cybozu-go/network-policy-viewer/.github/workflows/release.yaml@refs/heads/main \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

[semver]: https://semver.org/spec/v2.0.0.html
[cosign]: https://docs.sigstore.dev/cosign/signing/overview/
