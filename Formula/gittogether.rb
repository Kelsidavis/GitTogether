class Gittogether < Formula
  desc "Encrypted chat over git repositories"
  homepage "https://github.com/Kelsidavis/GitTogether"
  url "https://github.com/Kelsidavis/GitTogether/archive/refs/tags/v0.1.0.tar.gz"
  sha256 "<SHA256>"
  license "MIT"

  depends_on "rust" => :build

  def install
    system "cargo", "build", "--release"
    bin.install "target/release/gittogether"
  end

  test do
    assert_match "gittogether", shell_output("#{bin}/gittogether --version")
  end
end
