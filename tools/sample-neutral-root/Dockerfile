# The image of the public sample's capture under its neutral root (GitLab#3118); built by `node tools/sample-neutral-root.mjs image` from this
# commit's files. It is the image GitLab's heavy jobs use, prepared the same way, with the toolchain copied under /harvey-sample/ so that every
# path a run records (its toolchain search path included) lies under the root report-template/sample-manifest.json declares.
FROM node:24.19.0-bookworm
COPY ci/gitlab/bootstrap-runtime.sh ci/gitlab/install-mechanical-binaries.sh ci/gitlab/fetch-release-asset.sh /harvey-setup/
RUN /harvey-setup/bootstrap-runtime.sh \
  && DEBIAN_FRONTEND=noninteractive apt-get install --no-install-recommends --yes socat \
  && rm -rf /var/lib/apt/lists/*
# Node, npm and corepack under the root, root-owned and not writable by others, as readiness containment requires of an image toolchain.
RUN mkdir -p /harvey-sample/toolchain \
  && cp -a /usr/local/bin /usr/local/lib /usr/local/include /usr/local/share /harvey-sample/toolchain/ \
  && /harvey-sample/toolchain/bin/corepack enable --install-directory /harvey-sample/toolchain/bin pnpm
RUN HARVEY_TOOL_BIN=/harvey-sample/toolchain/tools/bin /harvey-setup/install-mechanical-binaries.sh
COPY tools/sample-neutral-root/entrypoint.sh /harvey-sample/entrypoint.sh
ENTRYPOINT ["/harvey-sample/entrypoint.sh"]
