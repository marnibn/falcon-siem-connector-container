# Unofficial container image for the CrowdStrike Falcon SIEM Connector.
#
# The CrowdStrike package is NOT part of this repository: download
# crowdstrike-cs-falconhoseclient_<version>_amd64.deb from your own Falcon
# console, put it next to this Dockerfile and build. Keep the image in a
# private registry: the connector is licensed to you, not redistributable.

# Ubuntu LTS release supported by the connector package (2.32.1 lists 22.04
# and 24.04), never "latest". Pin the digest as well (ubuntu:24.04@sha256:...)
# and let Dependabot propose digest updates.
# The connector is amd64-only; the fixed platform also lets arm64 hosts
# (e.g. Apple Silicon) build and run it through emulation.
# hadolint ignore=DL3029
FROM --platform=linux/amd64 ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391

SHELL ["/bin/bash", "-euo", "pipefail", "-c"]

# Optional SHA-256 of the .deb, checked before installing it.
ARG PACKAGE_SHA256=""

# ca-certificates: trust roots for the TLS connection to the Falcon API.
# hadolint ignore=DL3008
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# The build context is bind-mounted, so the .deb never lands in an image layer.
# The package postinst only registers a systemd unit: a no-op in a container.
RUN --mount=type=bind,target=/tmp/ctx \
    set -- /tmp/ctx/crowdstrike-cs-falconhoseclient_*_amd64.deb; \
    if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then \
      echo "Put exactly one crowdstrike-cs-falconhoseclient_<version>_amd64.deb next to the Dockerfile" >&2; \
      exit 1; \
    fi; \
    if [ -n "$PACKAGE_SHA256" ]; then echo "$PACKAGE_SHA256  $1" | sha256sum -c -; fi; \
    dpkg -i "$1"

# Fixed numeric UID/GID so that Kubernetes can enforce runAsNonRoot.
RUN groupadd --system --gid 10001 falcon \
 && useradd --system --uid 10001 --gid falcon --home-dir /nonexistent \
      --no-create-home --shell /usr/sbin/nologin falcon \
 && chown falcon:falcon /var/log/crowdstrike/falconhoseclient \
 && chmod 0750 /var/log/crowdstrike/falconhoseclient \
 && mkdir -p /run/falcon \
 && chown falcon:falcon /run/falcon \
 && chmod 0700 /run/falcon

COPY --chmod=0755 entrypoint.sh /usr/local/bin/entrypoint.sh

USER 10001:10001
WORKDIR /var/log/crowdstrike/falconhoseclient
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
