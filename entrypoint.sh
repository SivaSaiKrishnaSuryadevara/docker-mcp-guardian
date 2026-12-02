#!/bin/sh
# Start as root only long enough to read the group that owns the mounted Docker socket,
# then drop to the unprivileged guardian user with that group and no capabilities.
# Hosts assign the socket different GIDs (999, 991, 0 on Docker Desktop), so a GID baked
# in at build time does not work everywhere. If the container was started with --user,
# this script is not root and simply runs the server as that user.
set -eu

if [ "$(id -u)" != "0" ]; then
    exec python /app/server.py "$@"
fi

sock="${DOCKER_HOST:-unix:///var/run/docker.sock}"
sock="${sock#unix://}"
groups="${APP_GID}"
if [ -S "$sock" ]; then
    groups="${APP_GID},$(stat -c %g "$sock")"
fi

if ! setpriv --reuid="${APP_UID}" --regid="${APP_GID}" --clear-groups true 2>/dev/null; then
    echo "docker-mcp-guardian: cannot drop to UID ${APP_UID} (capabilities dropped?)." \
         "Start the container with --user ${APP_UID}:${APP_GID} --group-add <socket GID> instead." >&2
    exit 1
fi

exec setpriv --reuid="${APP_UID}" --regid="${APP_GID}" --groups="${groups}" \
    --inh-caps=-all --bounding-set=-all --no-new-privs \
    python /app/server.py "$@"
