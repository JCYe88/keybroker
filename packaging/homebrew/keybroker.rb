# Homebrew formula TEMPLATE for keybroker.
#
# Where it goes: copy this file into the tap repository at
#   JCYe88/homebrew-keybroker
# as Formula/keybroker.rb (the tap repo is the only place Homebrew installs
# keybroker from; this copy in the main repo is a reference, not a published
# formula).
#
# Filled BY HAND: after every release, Joey replaces VERSION and the four
# SHA256_* placeholders with values taken from the SHA256SUMS file on the
# release page, then commits the tap. There is no automation and no token;
# see docs/RELEASING.md for the steps.
class Keybroker < Formula
  desc "Let AI agents use API keys without seeing them"
  homepage "https://github.com/JCYe88/keybroker"
  version "VERSION"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/JCYe88/keybroker/releases/download/v#{version}/keybroker_v#{version}_darwin_arm64.tar.gz"
      sha256 "SHA256_DARWIN_ARM64"
    end
    on_intel do
      url "https://github.com/JCYe88/keybroker/releases/download/v#{version}/keybroker_v#{version}_darwin_amd64.tar.gz"
      sha256 "SHA256_DARWIN_AMD64"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/JCYe88/keybroker/releases/download/v#{version}/keybroker_v#{version}_linux_arm64.tar.gz"
      sha256 "SHA256_LINUX_ARM64"
    end
    on_intel do
      url "https://github.com/JCYe88/keybroker/releases/download/v#{version}/keybroker_v#{version}_linux_amd64.tar.gz"
      sha256 "SHA256_LINUX_AMD64"
    end
  end

  def install
    bin.install "keybroker"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/keybroker version")
  end
end
