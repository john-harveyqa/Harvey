#!/usr/bin/env bash
set -euo pipefail

# Root-level system libraries for heavy:journey-runners (GitLab #1867): the real Cypress Electron
# binary and the Chrome for Testing that WebdriverIO downloads. Run once per job container, after
# `pnpm install` (a second run in the same container fails: Playwright's apt step meets the trixie source).
#
# 1. Chrome for Testing needs the shared libraries Playwright's Chromium needs, and Cypress adds its
#    own documented set plus xvfb (it starts a virtual display when DISPLAY is unset).
pnpm exec playwright install-deps chromium
DEBIAN_FRONTEND=noninteractive apt-get install --no-install-recommends --yes \
  xvfb xauth libgtk-3-0 libgbm1 libnotify4 libnss3 libxss1 libasound2 libxtst6

# 2. Cypress 16.2.0's native addon (resources/app/packages/server/lib/modes/addon/addon-native.node)
#    needs GLIBCXX_3.4.32, which is GCC 13's libstdc++; the Debian bookworm image ships GCC 12's
#    (3.4.30), so `cypress run` died on loading it. trixie's libstdc++6 requires libc6 >= 2.38, so apt
#    upgrades libc6 with it; the job container is discarded afterwards. The step below runs only while
#    the image's own libstdc++ lacks the symbol, so a newer image makes it a no-op.
#
# REASON: the node:24.19.0-bookworm image's libstdc++ lacks GLIBCXX_3.4.32, which Cypress 16.2.0's native addon requires.
# KIND: empirical
# PROVENANCE: MEASURED 2026-11-10
# FALSIFIER: command -v ldconfig >/dev/null || exit 127; l=$(ldconfig -p | awk '/libstdc\+\+\.so\.6 /{print $NF; exit}'); test -n "$l" || exit 127; grep -qa GLIBCXX_3.4.32 "$l"
libstdcxx=$(ldconfig -p | awk '/libstdc\+\+\.so\.6 / { print $NF; exit }')
test -n "$libstdcxx" || { printf 'No libstdc++.so.6 found by ldconfig\n' >&2; exit 1; }
if ! grep -qa GLIBCXX_3.4.32 "$libstdcxx"; then
  printf 'deb http://deb.debian.org/debian trixie main\n' > /etc/apt/sources.list.d/trixie.list
  printf 'Package: *\nPin: release n=trixie\nPin-Priority: 100\n' > /etc/apt/preferences.d/trixie
  apt-get update -o Acquire::Retries=3
  DEBIAN_FRONTEND=noninteractive apt-get install -t trixie --no-install-recommends --yes libstdc++6
  # The reviewed base is GCC 14.2.0; a base that moves is a capability change to look at, not to absorb.
  case "$(dpkg-query -W -f='${Version}' libstdc++6)" in
    14.2.0-*) ;;
    *) printf 'Reviewed trixie libstdc++6 base is 14.2.0 but apt installed %s\n' "$(dpkg-query -W -f='${Version}' libstdc++6)" >&2; exit 1 ;;
  esac
  libstdcxx=$(ldconfig -p | awk '/libstdc\+\+\.so\.6 / { print $NF; exit }')
  grep -qa GLIBCXX_3.4.32 "$libstdcxx"
fi
printf 'Journey-runner libraries installed; %s provides GLIBCXX_3.4.32\n' "$libstdcxx"
