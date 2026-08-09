#!/bin/bash
# Appended to the generated .deb postinst by electron-builder (build.linux.deb.afterInstall).
# Also safe to run standalone as root:  sudo bash build/linux/after-install.sh
#
# Why this exists
# ---------------
# Ubuntu 24.04+ ships kernel.apparmor_restrict_unprivileged_userns=1. electron-builder's
# stock postinst decides whether chrome-sandbox needs the setuid bit by running
# `unshare --user true` -- which SUCCEEDS on those kernels, so it leaves chrome-sandbox at
# 0755. AppArmor then denies CAP_SYS_ADMIN *inside* the new namespace, Chromium falls back
# to the SUID helper, finds it non-setuid, and aborts before any window ever appears:
#
#   FATAL:setuid_sandbox_host.cc(163)] The SUID sandbox helper binary was found,
#   but is not configured correctly.
#
# `chmod 4755 chrome-sandbox` is the fix Chromium's own error message suggests, but it is
# NOT usable here: this app installs to "/opt/Profy Glitch", and the SUID sandbox host
# word-splits its exec path on the space, producing a second, worse crash --
#
#   LaunchProcess: failed to execvp: /opt/Profy
#   FATAL:zygote_host_impl_linux.cc(207)] Check failed: . : Invalid argument (22)
#
# -- where the main process survives but no renderer can ever spawn. So the SUID path is
# off the table while the install directory contains a space.
#
# The remaining option is the one Ubuntu itself uses for Electron apps: a named AppArmor
# profile that grants `userns`, letting the modern namespace sandbox work and leaving
# chrome-sandbox unprivileged. See /etc/apparmor.d/code, which is why VS Code launches.
#
# This keeps the sandbox ON. It is not `--no-sandbox`.

PG_BINARY='/opt/Profy Glitch/profy-glitch'
PG_SANDBOX='/opt/Profy Glitch/chrome-sandbox'
PG_AA_PROFILE='/etc/apparmor.d/profy-glitch'
PG_LINK='/usr/bin/profy-glitch'

# `afterInstall` REPLACES electron-builder's stock postinst rather than appending to it,
# so the one useful thing that script did -- the /usr/bin launcher symlink, the same way
# VS Code ships /usr/bin/code -- has to be recreated here. Removed again by afterRemove.
ln -sf "$PG_BINARY" "$PG_LINK"

# Nothing to do on kernels without the userns restriction.
[ "$(sysctl -n kernel.apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)" = "1" ] || exit 0

if [ -d /etc/apparmor.d ] && command -v apparmor_parser >/dev/null 2>&1; then
    cat > "$PG_AA_PROFILE" <<PROFILE
# Profy Glitch -- allows everything; exists only to give the app a name instead of the
# "unconfined" label and to grant the user-namespace access Chromium's sandbox needs on
# kernels with apparmor_restrict_unprivileged_userns=1. Same shape as Ubuntu's stock
# /etc/apparmor.d/code profile for VS Code.
abi <abi/4.0>,
include <tunables/global>

profile profy-glitch "${PG_BINARY}" flags=(unconfined) {
  userns,
  "${PG_BINARY}" mr,

  # Site-specific additions and overrides. See local/README for details.
  include if exists <local/profy-glitch>
}
PROFILE

    apparmor_parser -r -T -W "$PG_AA_PROFILE" || {
        echo "profy-glitch: WARNING: failed to load AppArmor profile $PG_AA_PROFILE" >&2
        rm -f "$PG_AA_PROFILE"
    }
fi

# The namespace sandbox is what we want used. Leave the SUID helper unprivileged so
# Chromium does not prefer it -- it cannot work from a path containing a space anyway.
chown root:root "$PG_SANDBOX" 2>/dev/null || true
chmod 0755 "$PG_SANDBOX" 2>/dev/null || true
