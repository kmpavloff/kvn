// Package version holds the kvn version and the pinned xray-core release.
package version

// Version is the kvn version; release builds set it with
// -ldflags "-X kvn/internal/version.Version=...".
var Version = "0.1.0-dev"

// Xray is the pinned xray-core release installed on nodes.
const Xray = "26.11.9"

// XrayAsset describes the release archive for one Linux architecture.
type XrayAsset struct {
	Name   string
	SHA256 string
}

// XrayAssets maps GOARCH to the release archive. The digests are pinned
// here (taken from the GitHub release's asset digests, cross-checked with
// the release's .dgst files) so a tampered download is rejected even if
// the release page itself is modified.
var XrayAssets = map[string]XrayAsset{
	"amd64": {"Xray-linux-64.zip", "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82"},
	"arm64": {"Xray-linux-arm64-v8a.zip", "64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be"},
}

// XrayURL returns the download URL of a release asset.
func XrayURL(asset string) string {
	return "https://github.com/XTLS/Xray-core/releases/download/v" + Xray + "/" + asset
}
