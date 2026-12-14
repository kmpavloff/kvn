// Package version holds the kvn version and the pinned xray-core release.
package version

// Version is the kvn version; release builds set it with
// -ldflags "-X kvn/internal/version.Version=...".
var Version = "0.1.0-dev"

// Xray is the pinned xray-core release installed on nodes.
const Xray = "26.11.9"

// XrayAsset describes the release archive for one platform.
type XrayAsset struct {
	// Name is the release asset name, e.g. Xray-linux-64.zip.
	Name string
	// SHA256 is the digest of the archive.
	SHA256 string
	// BinarySHA256 is the digest of the "xray" executable inside the
	// archive: what is uploaded to and checked on a node. Empty for
	// archives that are not delivered to nodes.
	BinarySHA256 string
}

// XrayAssets maps a node GOARCH to the release archive. The archive digests
// are pinned here (taken from the GitHub release's asset digests,
// cross-checked with the release's .dgst files) so a tampered download is
// rejected even if the release page itself is modified. The binary digests
// were computed from the verified archives ("unzip -p ARCHIVE xray |
// sha256sum"); TestPinnedBinaries in internal/xraydist checks them against
// the archives when KVN_XRAY_CACHE holds them.
var XrayAssets = map[string]XrayAsset{
	"amd64": {
		Name:         "Xray-linux-64.zip",
		SHA256:       "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82",
		BinarySHA256: "e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d",
	},
	"arm64": {
		Name:         "Xray-linux-arm64-v8a.zip",
		SHA256:       "64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be",
		BinarySHA256: "c2d1e66a130556d32089adcf38202fcb6f9027e41fb456cc2cda9a5fabdc093a",
	},
}

// XrayURL returns the download URL of a release asset.
func XrayURL(asset string) string {
	return "https://github.com/XTLS/Xray-core/releases/download/v" + Xray + "/" + asset
}
