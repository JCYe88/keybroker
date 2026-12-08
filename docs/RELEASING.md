# Releasing keybroker

Release steps for Joey, in order. The repository never publishes a release on
its own: the workflow builds a draft and stops, and everything below happens
by hand.

1. **Tag the release.**

   ```bash
   git checkout main && git pull
   git tag v0.1.0
   git push origin v0.1.0
   ```

   Only plain `vMAJOR.MINOR.PATCH` (optional `-suffix`) tags release; the
   workflow refuses anything else.

2. **Wait for the workflow.** GitHub → Actions → "release". The `test` job
   runs the checks first on Linux, macOS and Windows, then the `release` job
   builds six archives (`keybroker_v0.1.0_darwin_amd64.tar.gz`,
   `..._darwin_arm64.tar.gz`, `..._linux_amd64.tar.gz`,
   `..._linux_arm64.tar.gz`, `keybroker_v0.1.0_windows_amd64.zip`,
   `..._windows_arm64.zip`), writes `SHA256SUMS`, attests each archive with
   GitHub build provenance, and creates the draft release. If a step fails,
   nothing is published; fix forward with a new tag.

3. **Verify one archive before publishing.** Download one archive and
   `SHA256SUMS` from the draft, then check the checksum and the attestation:

   ```bash
   sha256sum -c --ignore-missing SHA256SUMS
   gh attestation verify keybroker_v0.1.0_linux_amd64.tar.gz --repo JCYe88/keybroker
   ```

   On Windows (PowerShell), the equivalent for a zip archive:

   ```powershell
   Get-FileHash -Algorithm SHA256 .\keybroker_v0.1.0_windows_amd64.zip
   gh attestation verify .\keybroker_v0.1.0_windows_amd64.zip --repo JCYe88/keybroker
   ```

   The check must pass and name a workflow in JCYe88/keybroker. By default it
   checks that the file was built by a workflow of that repository, not which
   tag it came from. If it fails, do not publish; investigate first. The
   Windows `.exe` is not code-signed; the attestation plus SHA256SUMS are how
   users check it.

4. **Publish the draft.** On the release page, click "Publish release".

5. **Update the Homebrew tap by hand.** In `JCYe88/homebrew-keybroker`, edit
   `Formula/keybroker.rb` (template: `packaging/homebrew/keybroker.rb` in this
   repo): set `version` to the tag without the `v`, and replace the four
   `SHA256_*` placeholders with the matching lines from `SHA256SUMS` (the
   darwin and linux ones; the tap has no Windows formula). Then
   commit and push the tap:

   ```bash
   git add Formula/keybroker.rb
   git commit -m "keybroker v0.1.0"
   git push
   ```

## What each check proves

* `sha256sum -c --ignore-missing SHA256SUMS`: the archive you downloaded is
  byte-for-byte the file on the release page.
* `gh attestation verify`: the archive was built by this repository's release
  workflow on GitHub's runners. The check does not prove which commit or tag
  was built. The attestation output lists the workflow ref (for example
  `release.yml@refs/tags/v0.1.0`); compare it with the tag you are releasing.
  Checksums alone cannot prove this; a tampered release page could carry a
  matching tampered SHA256SUMS.
