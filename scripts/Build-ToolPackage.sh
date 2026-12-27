#!/usr/bin/env bash
set -euo pipefail

usage() {
    echo "用法: $0 <db-query|host-diag> [output-dir]" >&2
    exit 1
}

if [[ $# -lt 1 || $# -gt 2 ]]; then
    usage
fi

TOOL_NAME="$1"
OUTPUT_DIR="${2:-}"

case "$TOOL_NAME" in
    db-query)
        PKG_NAME="remoteops-db-tool"
        ;;
    host-diag)
        PKG_NAME="remoteops-host-tool"
        ;;
    *)
        echo "不支持的工具名：$TOOL_NAME（仅支持 db-query 或 host-diag）" >&2
        usage
        ;;
esac

if ! command -v python3 >/dev/null 2>&1; then
    echo "缺少 python3，无法生成 Tool Center ZIP 包与清单。" >&2
    exit 1
fi

HOST_OS="$(uname -s)"
if [[ "$HOST_OS" != "Linux" ]]; then
    echo "本脚本仅支持在 Linux 宿主上执行（当前内核：$HOST_OS）。" >&2
    exit 1
fi

RAW_ARCH="$(uname -m)"
case "$RAW_ARCH" in
    x86_64|amd64)
        TOOL_ARCH="x86_64"
        ;;
    aarch64|arm64)
        TOOL_ARCH="aarch64"
        ;;
    *)
        echo "不支持的 Linux 架构：$RAW_ARCH（仅支持 x86_64 与 aarch64）" >&2
        exit 1
        ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

pushd "$REPO_ROOT" >/dev/null
trap 'popd >/dev/null' EXIT

cargo test --locked --manifest-path Cargo.toml
cargo build --release --locked -p "$PKG_NAME"

VERSION="$(
    cargo metadata --locked --no-deps --format-version 1 | python3 -c '
import json, sys
pkg_name = sys.argv[1]
meta = json.load(sys.stdin)
for pkg in meta.get("packages", []):
    if pkg.get("name") == pkg_name:
        print(pkg["version"])
        sys.exit(0)
sys.exit(f"未在 cargo metadata 中找到包：{pkg_name}")
' "$PKG_NAME"
)"

EXE_PATH="$REPO_ROOT/target/release/$PKG_NAME"
if [[ ! -f "$EXE_PATH" ]]; then
    echo "构建产物不存在：$EXE_PATH" >&2
    exit 1
fi

LICENSE_PATH="$REPO_ROOT/LICENSE"
if [[ ! -f "$LICENSE_PATH" ]]; then
    echo "许可证文件不存在：$LICENSE_PATH" >&2
    exit 1
fi

if [[ -z "$OUTPUT_DIR" ]]; then
    OUTPUT_DIR="$REPO_ROOT/dist/${TOOL_NAME}-${VERSION}-linux-${TOOL_ARCH}"
fi

rm -rf "$OUTPUT_DIR"
STAGE_DIR="$OUTPUT_DIR/package"
BIN_DIR="$STAGE_DIR/bin"
mkdir -p "$BIN_DIR"

STAGED_EXE="$BIN_DIR/$PKG_NAME"
cp "$EXE_PATH" "$STAGED_EXE"
chmod 0755 "$STAGED_EXE"
cp "$LICENSE_PATH" "$STAGE_DIR/LICENSE"

ZIP_FILE="${TOOL_NAME}-${VERSION}-linux-${TOOL_ARCH}.zip"
ZIP_PATH="$OUTPUT_DIR/$ZIP_FILE"
MANIFEST_PATH="$OUTPUT_DIR/package-manifest.json"

python3 - "$TOOL_NAME" "$PKG_NAME" "$VERSION" "$TOOL_ARCH" "$STAGED_EXE" "$STAGE_DIR/LICENSE" "$ZIP_PATH" "$MANIFEST_PATH" <<'PY'
import hashlib
import json
import os
import sys
import time
import zipfile

tool_id, pkg_name, version, tool_arch, staged_exe, license_path, zip_path, manifest_path = sys.argv[1:9]


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def add_file_with_mode(zf: zipfile.ZipFile, src_path: str, arcname: str, unix_mode: int) -> None:
    st = os.stat(src_path)
    dt = time.localtime(st.st_mtime)[:6]
    if dt[0] < 1980:
        dt = (1980, 1, 1, 0, 0, 0)
    info = zipfile.ZipInfo(filename=arcname, date_time=dt)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3  # Unix，确保解压器识别 external_attr 中的 POSIX 权限位
    info.external_attr = (0o100000 | (unix_mode & 0o7777)) << 16
    with open(src_path, "rb") as f:
        zf.writestr(info, f.read(), compress_type=zipfile.ZIP_DEFLATED)


with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
    add_file_with_mode(zf, staged_exe, f"bin/{pkg_name}", 0o755)
    add_file_with_mode(zf, license_path, "LICENSE", 0o644)

manifest = {
    "tool_id": tool_id,
    "version": version,
    "os": "linux",
    "arch": tool_arch,
    "interface": "stdio_mcp",
    "executable": f"bin/{pkg_name}",
    "zip_file": os.path.basename(zip_path),
    "zip_size": os.path.getsize(zip_path),
    "zip_sha256": sha256_file(zip_path),
    "exe_size": os.path.getsize(staged_exe),
    "exe_sha256": sha256_file(staged_exe),
    "signed": False,
}

manifest_json = json.dumps(manifest, indent=2) + "\n"
with open(manifest_path, "w", encoding="utf-8", newline="\n") as f:
    f.write(manifest_json)

print(manifest_json, end="")
PY
