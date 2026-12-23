#!/bin/sh

# Removal leaves a running mount mounted; the guide has the service stopped and disabled first.
# Only when the package is removed, not upgraded: rpm passes the number of versions left installed, 0 on
# removal and 1 on upgrade; deb passes remove or purge. On upgrade, postinstall has already reloaded.
if [ "$1" = "0" ] || [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
	systemctl daemon-reload || true
fi
