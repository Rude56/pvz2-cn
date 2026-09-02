# Current GitHub release

- Release: `v1.4.2-zh-cn`
- Package: `com.ea.game.pvz2_rfl`
- GitHub release: `https://github.com/bgColorGray/pvz2-cn/releases/tag/v1.4.2-zh-cn`
- APK URL: `https://github.com/bgColorGray/pvz2-cn/releases/download/v1.4.2-zh-cn/PvZ2-Reflourished-1.4.2-github-release.apk`
- APK SHA-256: `096a6e9812f9685594f525c4c14d59b03f45348bdbe997739ca9a4fd06e0b06e`
- APK size: `35120485` bytes
- OBB URL: `https://github.com/bgColorGray/pvz2-cn/releases/download/v1.4.2-zh-cn/main.675.com.ea.game.pvz2_rfl.obb`
- OBB SHA-256: `f13498fab2aaeb143efe9efb0bc15311c70c0444d4e3537a266fd3a6b3bef880`
- OBB size: `1342164992` bytes
- Signing certificate SHA-256: `1e08a903aef9c3a721510b64ec764d01d3d094eb954161b62544ea8f187b5953`

This build downloads its OBB from the GitHub Release asset. In all-Boost mode, plants without a stored Garden or diamond Boost now fall back to their own single Boost type when a level starts. The two reused Boost controls retain their original English labels because native Chinese label replacement caused the settings screen to terminate.

The existing `www.bgcol.cn:23323` deployment remains available as a separate fallback, but this APK is intentionally configured to use GitHub for its OBB download.

Large APK, OBB, CDN, device backup, generated reverse-engineering output, bundled tools, and credentials are intentionally excluded from Git.
