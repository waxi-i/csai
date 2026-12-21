#!/usr/bin/env bash
# 把旧安装目录的数据迁移进 Docker 卷。
#   用法: docker/migrate.sh /path/to/旧安装目录 [--custom-dirs roles,skills,agents,knowledge_base,tools]
# 要求: 旧服务已停止（数据库 WAL 已落盘）。
set -euo pipefail

OLD=${1:?用法: $0 /旧安装目录 [--custom-dirs roles,skills,...]}
OLD="$(cd "$OLD" && pwd)"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CUSTOM=""
[ "${2:-}" = "--custom-dirs" ] && CUSTOM="${3:?--custom-dirs 需要目录列表}"
cd "$ROOT"

[ -f "$OLD/data/conversations.db" ] || { echo "找不到 $OLD/data/conversations.db" >&2; exit 1; }
if [ -s "$OLD/data/conversations.db-wal" ]; then
    echo "旧库还有未落盘的 WAL（conversations.db-wal 非空）：请先停掉旧服务再迁移" >&2
    exit 1
fi

# 先让 compose 创建容器和卷，但不启动；灌完数据再起。
docker compose create >/dev/null
docker compose stop >/dev/null 2>&1 || true

copy_dir() { # src_dir -> volume
    docker run --rm -v "$2":/dst -v "$1":/src:ro alpine sh -c \
        'cp -a /src/. /dst/ && chown -R 10001:10001 /dst/ && chmod 700 /dst && chmod 600 /dst/conversations.db 2>/dev/null || true'
}

echo "→ data/（数据库、证书、附件、会话）"
copy_dir "$OLD/data" csai_data
[ -d "$OLD/chat_uploads" ] && { echo "→ chat_uploads/"; copy_dir "$OLD/chat_uploads" csai_uploads; }

if [ -f "$OLD/config.yaml" ]; then
    echo "→ config.yaml（API key、渠道等沿用；端口/路径归一化到容器内）"
    # 容器内布局固定：监听 0.0.0.0:8080，数据库与会话在 /app/data。只改这几个键，
    # 其余（含注释）原样保留；再检查有没有别的绝对路径指向旧安装目录。
    norm="$(mktemp)"
    awk '
        /^[^ #][^:]*:/ { section = $1 }
        section == "server:"        && /^  host:/        { print "  host: 0.0.0.0"; next }
        section == "server:"        && /^  port:/        { print "  port: 8080"; next }
        section == "database:"      && /^  path:/        { print "  path: data/conversations.db"; next }
        section == "agent_runtime:" && /^  session_dir:/ { print "  session_dir: data/pi-sessions"; next }
        section == "agent_runtime:" && /^  worker_path:/ { print "  worker_path: \"/app/runtime/pi/dist/worker.js\""; next }
        { print }
    ' "$OLD/config.yaml" > "$norm"
    if grep -qF "$OLD" "$norm"; then
        echo "  ⚠ 旧配置里还有指向 $OLD 的路径，请在容器内改为 /app/... 后再启动：" >&2
        grep -nF "$OLD" "$norm" >&2
    fi
    docker run --rm -v csai_config:/dst -v "$norm":/src/config.yaml:ro alpine sh -c \
        'cp /src/config.yaml /dst/config.yaml && chown 10001:10001 /dst/config.yaml && chmod 600 /dst/config.yaml'
    rm -f "$norm"
fi

# roles/skills/agents/knowledge_base：你在界面上改过的内容以旧为准（覆盖仓库文件）
# tools：仓库版本含本 fork 的安全修复，以仓库为准，只补旧目录里多出来的文件
for d in ${CUSTOM//,/ }; do
    [ -d "$OLD/$d" ] || { echo "  跳过 $d（旧目录没有）"; continue; }
    echo "→ 仓库目录 $d/"
    if [ "$d" = "tools" ]; then
        cp -an "$OLD/$d/." "$ROOT/$d/"
    else
        rm -rf "$ROOT/$d" && cp -a "$OLD/$d" "$ROOT/$d"
    fi
    echo "  已覆盖 $d/，启动前需要 docker compose build"
done

echo
echo "完成。启动："
echo "  docker compose up -d --build && docker compose logs -f csai"
echo "用旧的 admin 账号密码登录；config.yaml 里请确认 update.repo 指向你自己的仓库。"
