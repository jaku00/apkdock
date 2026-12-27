# apkdock

**A tiny self-hosted update server for your own Android apps.**
Run it in Docker on your NAS, point your devices at it, and ship updates without a USB cable or an app store.

*Suomeksi: [docs/README.fi.md](docs/README.fi.md)*

- **One container, many apps:** APKs are served by package name, so every app you build can use the same server.
- **Two ways in:** follow the GitHub Releases of your repositories, or drag an APK onto the admin page.
- **Signing key pinning:** the first APK of each package pins its signing certificate. APKs signed with another key
  are rejected, so a wrongly signed release can never leave your devices stuck on an update they cannot install.
- **Devices list:** devices report their name and version when they check, so you see at a glance who is up to date.
- **Changelogs:** release notes from GitHub (or typed at upload) are passed to the devices.
- **Small and boring:** Python standard library only, no database, data in plain JSON files. English and Finnish UI.

> apkdock only *offers* updates. Installing them is up to the app on the device: for example a kiosk app that is
> Device Owner can install silently with `PackageInstaller`, any other app shows Android's install dialog.

## Quick start

```bash
docker run -d --name apkdock -p 8090:8080 \
  -e ADMIN_PASSWORD=change-me \
  -e GITHUB_REPOS=owner/your-app \
  -v /path/to/apkdock-data:/data \
  ghcr.io/jaku00/apkdock:latest
```

Open `http://<host>:8090`, log in and upload an APK, or wait for the first GitHub check.

### Synology (Container Manager)

1. Create the folder `docker/apkdock` in File Station.
2. Container Manager → **Project** → **Create**: name `apkdock`, path `docker/apkdock`,
   source *Create docker-compose.yml*, paste [`compose.yaml`](compose.yaml).
3. Change `ADMIN_PASSWORD`, the host port and, if needed, the data path. Start the project.

If the image cannot be pulled, Container Manager builds it from this repository (`build:` line in `compose.yaml`).

## Configuration

| Variable | Default | |
|---|---|---|
| `ADMIN_PASSWORD` | – | Admin page password. Without it the admin page is disabled; the device API still works. |
| `GITHUB_REPOS` | – | Repositories to follow, `owner/repo`, comma separated. After the first start the list is managed on the admin page. |
| `GITHUB_TOKEN` | – | Only for private repositories or a higher API rate limit (60 requests/hour without a token). |
| `POLL_MINUTES` | `60` | How often GitHub is checked (minimum 5). |
| `KEEP_VERSIONS` | `5` | Versions kept per app. |
| `MAX_UPLOAD_MB` | `200` | Largest accepted upload. |
| `DEFAULT_LANG` | `en` | UI language when the browser sends none we know (`en`, `fi`). |
| `PORT` / `DATA_DIR` | `8080` / `/data` | Inside the container. |

From GitHub, apkdock takes the APK files of the newest release that is not a draft or pre-release.
The release description becomes the changelog.

## Security

Keep apkdock on your local network. Summary (details in [SECURITY.md](SECURITY.md)):
signing keys are pinned per package, the admin page needs `ADMIN_PASSWORD` (10+ characters; the example value
`change-me` keeps it disabled), sessions expire after 30 days, repeated wrong passwords are slowed down,
cross-site requests are refused, and the device list needs a login.

## Troubleshooting

The GitHub row on the admin page explains failed checks:

| Message | What to do |
|---|---|
| *name lookup failed* | The container has no working DNS (common on Synology). Set `dns:` in `compose.yaml` to your router's IP and/or `1.1.1.1`, then restart the project. |
| *did not answer in time* | Check the NAS internet connection. apkdock retries on the next round. |
| *repository not found* | Check the `owner/repo` name. Private repositories need `GITHUB_TOKEN`. |
| *refused the request (HTTP 403/429)* | GitHub API limit (60/hour without a token) or an invalid token. Wait or set `GITHUB_TOKEN`. |
| *Docker warns "The X variable is not set"* | A `$` in a compose value is read as a variable. Write `$$` instead of `$`, e.g. in `ADMIN_PASSWORD`. |

## Device API

| Request | Response |
|---|---|
| `GET /api/latest?package=<name>` | `{"package", "versionCode", "versionName", "sha256", "size", "signer", "notes", "url"}`, or `404` for an unknown package |
| `GET /apk/<package>/<file>.apk` | The APK (`url` above is relative to the server) |
| `GET /api/apps` | All apps and versions |
| `GET /api/devices` | Devices that have reported in |
| `GET /healthz` | `ok` |

Optional parameters on `/api/latest` put the device on the devices list:
`device` (stable id, e.g. `ANDROID_ID`), `name`, `version` (installed versionCode), `versionName`.

Devices can also report their health, shown under the device on the admin page: `free` (MB of free storage),
`uptime` (seconds since boot), `appUptime` (seconds since the app started), `crash` (time of the last crash,
`yyyy-MM-dd HH:mm:ss`) and `info` (a short app-specific text, e.g. `286 photos`).

```
GET /api/latest?package=com.example.app&device=3f2a9c&name=Living%20room&version=20100&versionName=2.1.0
```

A client should:

1. compare `versionCode` with its own and offer the update only if it is higher,
2. download `url`, check the file's SHA-256 against `sha256`, and check that the APK has the same package name and
   signing certificate as the installed app (important for a Device Owner app, which installs without asking),
3. install it with `PackageInstaller` (silent for a Device Owner app, otherwise Android asks),
4. clean up abandoned install sessions on start.

A complete Java example lives in [MotionFrame](https://github.com/jaku00/motionframe) (`Updater.java`).

## Security notes

- Use it inside your home or office network. Do not expose it to the internet.
- The device API is unauthenticated on purpose. Integrity does not depend on the network: Android only installs an
  update signed with the same key as the installed app, and apkdock refuses APKs with a different key than the pinned one.
- If an app really changes its signing key, remove the pin on the admin page (*Key*). The next stored APK pins the new key.

## Development

```bash
python -m unittest discover -s tests -v      # tests use the signed sample APKs in tests/fixtures
DATA_DIR=./data ADMIN_PASSWORD=dev python -m apkdock
```

Translations live in [`apkdock/i18n`](apkdock/i18n): copy `en.json` to `<language>.json` and translate the values.
Pull requests are welcome.

## License

[MIT](LICENSE) © 2026 Janek Zukovits
