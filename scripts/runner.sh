#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Run only on a fresh, disposable GitHub-hosted Ubuntu runner.
set -euo pipefail

if [[ ${GITHUB_ACTIONS:-} != true || ${RUNNER_ENVIRONMENT:-} != github-hosted ||
      ${RUNNER_OS:-} != Linux || ${RUNNER_ARCH:-} != X64 ||
      ${GITHUB_EVENT_NAME:-} != workflow_dispatch || ${GITHUB_REF:-} != refs/heads/main ||
      ${GITHUB_REPOSITORY:-} != Ghopp3r/SukiSU-GrapheneOS ||
      ${ImageOS:-} != ubuntu24 || ${USER:-} != runner ]]; then
  echo 'Only the GitHub-hosted ubuntu-24.04 workflow can prepare a runner.' >&2
  exit 1
fi

df -h "$RUNNER_TEMP"
free -h
echo "CPUs: $(nproc)"
awk '/^MemTotal:/ { exit ($2 >= 13500000 ? 0 : 1) }' /proc/meminfo

# These fixed, unused SDK paths belong to the disposable VM. Never touch the workspace.
sudo rm -rf -- /usr/share/dotnet /usr/local/lib/android /opt/ghc /usr/local/.ghcup \
  /opt/hostedtoolcache/CodeQL /usr/local/share/boost /usr/local/share/chromium \
  /usr/local/graalvm /usr/share/swift /usr/local/aws-cli /usr/local/aws-sam-cli
sudo apt-get -o Acquire::Retries=3 update -qq
sudo apt-get -o Acquire::Retries=3 install -y --no-install-recommends \
  bc binutils bison ca-certificates cpio flex git libelf-dev libssl-dev lz4 kmod \
  openssh-client openssl python3 repo rsync zstd
df -h "$RUNNER_TEMP"
