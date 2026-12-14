class ImpacketRs < Formula
  desc "High-performance pure-Rust redesign of Impacket protocols and AD tools"
  homepage "https://github.com/nestho/impacket-rs"
  version "0.12.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/nestho/impacket-rs/releases/download/v#{version}/impacket-rs-v#{version}-macos-arm64.dmg"
    else
      url "https://github.com/nestho/impacket-rs/releases/download/v#{version}/impacket-rs-v#{version}-macos-x86_64.dmg"
    end
  end

  def install
    bin.install "impacket-rs"
  end

  test do
    assert_match "impacket-rs", shell_output("#{bin}/impacket-rs --help")
  end
end
