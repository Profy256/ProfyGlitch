#!/bin/bash
# Used as the .deb postrm (build.deb.afterRemove). Undoes the two things after-install.sh
# creates outside /opt, both of which dpkg does not know about and so cannot clean up
# itself: the /usr/bin launcher symlink and the AppArmor profile.
#
# dpkg calls postrm with the action as $1. On an upgrade the OLD package's postrm runs
# BEFORE the new package's postinst, so tearing these down on "upgrade" would still leave
# a working install -- but it would needlessly unload the AppArmor profile mid-upgrade.
# Only act on a real removal.

PG_LINK='/usr/bin/profy-glitch'
PG_AA_PROFILE='/etc/apparmor.d/profy-glitch'

case "$1" in
    remove|purge|abort-install|abort-upgrade) ;;
    *) exit 0 ;;
esac

# Only our own symlink, never a file someone else put there.
if [ -L "$PG_LINK" ] && [ "$(readlink "$PG_LINK")" = '/opt/Profy Glitch/profy-glitch' ]; then
    rm -f "$PG_LINK"
fi

if [ -f "$PG_AA_PROFILE" ]; then
    command -v apparmor_parser >/dev/null 2>&1 && apparmor_parser -R "$PG_AA_PROFILE" 2>/dev/null
    rm -f "$PG_AA_PROFILE"
fi

exit 0
