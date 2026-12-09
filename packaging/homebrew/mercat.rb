class Mercat < Formula
  desc "Token-optimized, firewall-gated Indian food, grocery, shopping & dine-in MCP hub"
  homepage "https://github.com/airalabs-hq/mercat"
  version "0.2.0"

  on_macos do
    on_arm do
      url "https://github.com/airalabs-hq/mercat/releases/download/v#{version}/mercat_darwin_arm64.tar.gz"
      sha256 "SHA256_DARWIN_ARM64"
    end
    on_intel do
      url "https://github.com/airalabs-hq/mercat/releases/download/v#{version}/mercat_darwin_amd64.tar.gz"
      sha256 "SHA256_DARWIN_AMD64"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/airalabs-hq/mercat/releases/download/v#{version}/mercat_linux_arm64.tar.gz"
      sha256 "SHA256_LINUX_ARM64"
    end
    on_intel do
      url "https://github.com/airalabs-hq/mercat/releases/download/v#{version}/mercat_linux_amd64.tar.gz"
      sha256 "SHA256_LINUX_AMD64"
    end
  end

  def install
    bin.install "mercat"
  end

  def caveats
    <<~EOS
      Wire your local AI agents automatically:
        mercat connect --agent auto

      Then connect official commerce providers over OAuth 2.1 PKCE:
        mercat connect swiggy
        mercat connect zomato
        mercat connect zepto
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/mercat version")
  end
end
