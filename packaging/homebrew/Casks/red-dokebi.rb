cask "red-dokebi" do
  arch arm: "arm64", intel: "x64"
  version "0.1.0"
  sha256 :no_check

  url "https://github.com/allmnet/red-dokebi-releases/releases/download/v#{version}/Red-Dokebi-macOS-#{arch}.zip"
  name "Red Dokebi"
  desc "Authorized, non-destructive security testing client"
  homepage "https://red.dokebi.org"

  app "Red Dokebi.app"
  binary "#{appdir}/Red Dokebi.app/Contents/Resources/bin/red-dokebi-core"
  depends_on macos: ">= :ventura"
  depends_on formula: "curl"

  caveats <<~EOS
    Red Dokebi only runs authorized, in-scope security tests.
    The bundled Rust worker re-enforces scope, capability, and impact limits.
  EOS
end
