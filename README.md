# Falcon SIEM Connector container (unofficial)

> **Unofficial project, not affiliated with or endorsed by CrowdStrike.**
> This repository does **not** contain CrowdStrike software. You need your own
> licensed copy of the Falcon SIEM Connector package, downloaded from your
> Falcon console. Build the image yourself and keep it in a **private**
> registry: the connector is licensed to you and must not be redistributed.

A small, hardened container build for the CrowdStrike Falcon SIEM Connector
(`cs.falconhoseclient`), tested with package 2.32.1.

- **No secrets in the image.** The configuration is rendered at start-up from
  the package defaults plus environment variables, into a `0600` file on tmpfs.
- **Least privilege.** Runs as UID 10001 with a read-only root filesystem and
  no capabilities. The connector is PID 1, opens no listening ports and stops
  cleanly on `SIGTERM`.
- **Supported base.** Ubuntu 24.04 LTS, one of the releases CrowdStrike lists
  for the connector, never `latest`.

## Build

1. In the Falcon console, open **Support and resources → Tool downloads** and
   download the latest *Falcon SIEM Connector for Ubuntu* package
   (`crowdstrike-cs-falconhoseclient_<version>_amd64.deb`). Copy it next to the
   `Dockerfile`; `*.deb` is git-ignored.
2. Build, tagging the image with the connector version:

   ```sh
   docker build --build-arg PACKAGE_SHA256=<sha256 from the console> \
     -t falcon-siem-connector:<version> .
   ```

The package is amd64-only; on arm64 hosts (e.g. Apple Silicon) Docker builds
and runs it through emulation. Use a package that includes
`EppDetectionSummaryEvent` (2.32.1 does): older ones deliver no endpoint
detections, and the container logs a warning.

## Run

The API client needs the **Event streams: Read** scope. Put the settings in
`falcon.env` (git-ignored):

```sh
FALCON_API_BASE_URL=https://api.eu-1.crowdstrike.com
FALCON_CLIENT_ID=<client id>
FALCON_CLIENT_SECRET=<client secret>
FALCON_SYSLOG_HOST=<siem host>
FALCON_SYSLOG_PROTOCOL=tcp
```

```sh
docker run -d --name falcon-siem-connector --env-file falcon.env --restart unless-stopped \
  --read-only --tmpfs /run/falcon:uid=10001,gid=10001,mode=0700 \
  --cap-drop ALL --security-opt no-new-privileges \
  -v falcon-data:/var/log/crowdstrike/falconhoseclient \
  falcon-siem-connector:<version>
```

Environment variables are visible to anyone who can run `docker inspect`; in
production prefer the `*_FILE` variants with Docker or Kubernetes secrets. For
Kubernetes see [`kubernetes.yaml`](kubernetes.yaml).

## Configuration

| Variable | Default | Description |
|---|---|---|
| `FALCON_API_BASE_URL` | required | API base URL of your cloud, e.g. `https://api.crowdstrike.com` (US-1), `https://api.us-2.crowdstrike.com`, `https://api.eu-1.crowdstrike.com`. Must use `https://`. |
| `FALCON_CLIENT_ID` or `FALCON_CLIENT_ID_FILE` | required | API client ID, or a file containing it. |
| `FALCON_CLIENT_SECRET` or `FALCON_CLIENT_SECRET_FILE` | required | API client secret, or a file containing it. |
| `FALCON_FORMAT` | `cef` | `cef`, `leef` or `json`: the package default config to start from. |
| `FALCON_SYSLOG_HOST` | unset | Enables syslog forwarding to this host. Without it, events are only written to the output file. |
| `FALCON_SYSLOG_PORT` | `514` | Syslog port. |
| `FALCON_SYSLOG_PROTOCOL` | `udp` | `udp` or `tcp`. |
| `FALCON_APP_ID` | package default | Stream consumer name; set it to keep the one of an existing deployment. |
| `FALCON_HTTP_PROXY` | unset | Proxy for the connection to the Falcon API. |

For anything else, mount INI fragments as `/etc/falcon-siem-connector/conf.d/*.cfg`
(e.g. from a ConfigMap). They are merged in name order over the package
defaults: existing keys are replaced, new keys and sections are added.
Environment variables win over them. For example, to keep less on disk and use
SHA-256 instead of MD5 in the CEF endpoint detections:

```ini
[Output_File_Rotation]
max_size = 100
max_backups = 3

[Logging]
verbose_log = false
max_size = 100
max_backups = 3

[EppDetectionSummaryEvent]
fileHash = event.SHA256String
```

## Data and logs

`/var/log/crowdstrike/falconhoseclient` holds the stream offsets, the output
file and the connector log. Keep it on a persistent volume, or every restart
replays the stream and the SIEM receives duplicates; run a single instance per
API client. The connector logs to stdout and, in more detail, to
`cs.falconhoseclient.log` in that directory: with `verbose_log = true` (the
package default) that file also contains the events.

## Notes

- With TCP syslog the connector checks the target only at start-up and, if it
  is unreachable, stays up without forwarding anything. The entrypoint checks
  the target first and exits if it does not answer, so run the container with a
  restart policy (Kubernetes restarts it on its own).
- On Apple Silicon the image runs under Rosetta: with a read-only root
  filesystem, `docker exec` of some commands can fail with "Failed to create
  temporary file". Add `--tmpfs /tmp` when testing there.

- `EppDetectionSummaryEvent` severity uses CrowdStrike's 0–100 scale, not
  CEF's 0–10: normalise it in the SIEM if needed.
- Pin the base image digest (`docker buildx imagetools inspect ubuntu:24.04 |
  grep -m1 Digest`, then `FROM ... ubuntu:24.04@sha256:<digest>`). Dependabot
  then opens a pull request for each rebuilt image. Move to a newer Ubuntu LTS
  by hand, once CrowdStrike supports it for the connector.
- Image scanners may report CVEs inside the CrowdStrike binary; only
  CrowdStrike can fix those, so keep the package current.

## License

The files in this repository are released under the [Apache License 2.0](LICENSE).
The CrowdStrike Falcon SIEM Connector is proprietary software licensed by
CrowdStrike under its own terms and is not covered by this license.
CrowdStrike and CrowdStrike Falcon are trademarks of CrowdStrike, Inc.
