# Red Dokebi desktop releases

Source, release automation, and signed checksums for the Windows and macOS Red
Dokebi desktop client.

## Downloads

Installable assets are published on the
[GitHub Releases](https://github.com/allmnet/red-dokebi-releases/releases/latest)
page. Every asset is accompanied by a SHA-256 entry in `SHA256SUMS.txt`.

### Windows

Download `Red-Dokebi-Windows-x64.zip`, extract it, and run `Red Dokebi.exe`.

The in-app **Update** button checks this repository for a newer stable release.

### macOS

```bash
brew tap allmnet/red-dokebi
brew install --cask red-dokebi
brew upgrade --cask red-dokebi
```

## Release process

1. Update versions in the Electron and Rust manifests.
2. Run `cargo test` in `rust-core`.
3. Run `npm test` in `electron`.
4. Push a semantic tag such as `v0.1.0`.
5. `.github/workflows/release-desktop.yml` builds Windows x64 and macOS arm64/x64
   archives, publishes `SHA256SUMS.txt`, and notifies the Homebrew tap.

The optional `HOMEBREW_TAP_TOKEN` repository secret must be a fine-grained token
with `Contents: write` access to `allmnet/homebrew-red-dokebi`.

