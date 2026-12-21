#!/usr/bin/env bash
# 容器入口：确保持久化目录存在，首次启动生成配置，然后启动服务。
set -euo pipefail
cd /app
mkdir -p config data chat_uploads log tmp

if [ ! -f config/config.yaml ]; then
    cp config.example.yaml config/config.yaml
    # 镜像里已预编译 Pi worker，运行时不要再 npm 构建
    sed -i 's#^\(  worker_path:\).*#\1 "/app/runtime/pi/dist/worker.js"#' config/config.yaml
    chmod 600 config/config.yaml
fi
# 软链让 tools/skills/roles 等相对路径仍以 /app 为准，且设置页保存时写入卷内
ln -sfn /app/config/config.yaml config.yaml

exec /usr/local/bin/csai -config /app/config.yaml "$@"
