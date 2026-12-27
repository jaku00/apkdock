# Security

## Reporting a problem

Please report security problems privately with GitHub's **Report a vulnerability** button
(Security tab → Advisories) instead of an open issue. You get an answer within a week.

## Design

apkdock is meant for a **home or office network**. Do not publish its port to the internet.

- **Signing key pinning:** the first APK of each package pins its signing certificate. APKs signed with another key
  are rejected, from GitHub and from uploads alike. Unpinning is an admin action.
- **Admin page:** password in `ADMIN_PASSWORD` (the example value `change-me` keeps the admin page disabled).
  Sessions are signed cookies (`HttpOnly`, `SameSite=Strict`) that expire after 30 days; changing the password ends
  all sessions. After 5 wrong passwords from one address, logins from it wait 15 minutes.
- **Browser protections:** cross-site POSTs are refused (Origin check), the page sends a strict
  Content-Security-Policy, `X-Frame-Options: DENY` and `nosniff`.
- **Public endpoints:** `/api/latest`, `/api/apps`, `/apk/...` and `/healthz` need no login, because devices use
  them. The device list (`/api/devices`) needs a login. Device reports are size-limited and the list is capped.
- **Untrusted files:** APKs are parsed with size limits (no zip bombs, no endless loops on damaged manifests),
  downloads from GitHub are capped at `MAX_UPLOAD_MB`, and a damaged `config.json` is restored from its backup
  instead of silently resetting the pins.
- **GitHub token:** optional; sent only to `api.github.com`, not to the storage host GitHub redirects downloads to.

Transport is plain HTTP on the local network. Integrity of an update does not depend on it: devices check the
SHA-256, and Android itself refuses an update signed with a different key. For HTTPS put apkdock behind a reverse
proxy (for example Synology's) with a certificate.
