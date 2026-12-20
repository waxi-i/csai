#!/usr/bin/env bash
# CSAI container entry point: prepare persistent dirs, seed config on first start, run the server.
set -euo pipefail

APP_ROOT="${CSAI_ROOT:-/app}"
cd "$APP_ROOT"

# Any non-flag argument that is not the server binary is executed as a command,
# e.g. `docker compose run --rm csai bash`.
if [ "$#" -gt 0 ]; then
    case "$1" in
        -*|csai|./csai|/usr/local/bin/csai) ;;
        *) exec "$@" ;;
    esac
fi

mkdir -p config data chat_uploads log tmp

# config.yaml lives in the config volume. A symlink at /app/config.yaml keeps
# config-relative paths (tools/, skills/, roles/, agents/) under /app and lets the
# settings page save atomically inside the volume instead of through a file mount.
if [ ! -f config/config.yaml ]; then
    cp config.example.yaml config/config.yaml
    # The image ships a prebuilt worker; never rebuild it with npm at runtime.
    sed -i "s#^\(  worker_path:\).*#\1 \"$APP_ROOT/runtime/pi/dist/worker.js\"#" config/config.yaml
    chmod 600 config/config.yaml
    echo "[entrypoint] created config/config.yaml from config.example.yaml" >&2
fi
ln -sfn "$APP_ROOT/config/config.yaml" "$APP_ROOT/config.yaml"

# Mirror stdout/stderr into the log volume (first boot prints the admin password once)
# without a pipeline, so the server stays a direct child and receives SIGTERM.
exec > >(tee -a log/server.log) 2>&1
exec /usr/local/bin/csai -config "$APP_ROOT/config.yaml" "$@"
