// Package update keeps the name of the release server override; the desktop
// updater it held is gone (this app is Android only, and updates by opening
// the release's APK).
package update

// ServerEnv names a release server to use instead of GitHub, for trying
// with a local test release: it serves <server>/releases/download/v<version>/<file>.
const ServerEnv = "ARMAN_VPN_UPDATE_SERVER"
