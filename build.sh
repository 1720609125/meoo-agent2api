#!/usr/bin/env bash
# 构建 meoo-agent2api 并打包为 Agent2API 可导入的 ZIP：
#   dist/<pack.id>-<pack.version>-wasm32-unknown-unknown.zip (+ 同名 .sha256)
set -euo pipefail
cd "$(dirname "$0")"
export PATH="$HOME/.cargo/bin:$PATH"

cargo build --release --target wasm32-unknown-unknown

python3 - <<'PY'
import hashlib, json, os, zipfile
from pathlib import Path

root = Path(".")
manifest = json.loads((root / "pack.json").read_text(encoding="utf-8"))
pid, version = manifest["id"], manifest["version"]
target = "wasm32-unknown-unknown"
entry = manifest["entry"][target]
wasm = root / "target" / target / "release" / "meoo.wasm"
if not wasm.is_file():
    raise SystemExit(f"未找到 wasm 产物：{wasm}")
dist = root / "dist"
dist.mkdir(exist_ok=True)
name = f"{pid}-{version}-{target}.zip"
out = dist / name

def add(archive: zipfile.ZipFile, arcname: str, data: bytes) -> None:
    info = zipfile.ZipInfo(arcname, date_time=(1980, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o644 << 16
    archive.writestr(info, data)

with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as archive:
    # pack.json 重新序列化为无 BOM、两空格缩进的严格 JSON
    add(archive, "pack.json", (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    add(archive, "wasm.json", (root / "wasm.json").read_bytes())
    add(archive, entry, wasm.read_bytes())
    for path in sorted((root / "assets").iterdir()):
        if path.is_file():
            add(archive, f"assets/{path.name}", path.read_bytes())

data = out.read_bytes()
digest = hashlib.sha256(data).hexdigest()
(dist / f"{name}.sha256").write_text(f"{digest}  {name}\n", encoding="utf-8")
print(f"已构建：{out}（{len(data)} 字节，未签名的本地开发包）")
print(f"SHA256：{digest}")
PY