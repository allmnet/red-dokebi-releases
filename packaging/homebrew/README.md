# Red Dokebi Homebrew tap

The macOS release is distributed as a Homebrew Cask. Users need the signed
`Red-Dokebi-macOS-arm64.zip` or `Red-Dokebi-macOS-x64.zip` release asset and then
install with:

```bash
brew tap allmnet/red-dokebi
brew install --cask red-dokebi
```

The `allmnet/red-dokebi-releases` release workflow generates signed-off
checksums for both macOS architectures. The matching Cask in
`allmnet/homebrew-red-dokebi` is updated by the release automation.
