"""把 stage 目录打成 DsPlayer 市场服务包（zip）。

用法：python -I scripts/pack.py <stage目录> <输出zip> <workDir>

- 条目时间戳固定为 1980-01-01，产物 md5 可复现。
- 只用 Python zipfile（7-Zip 会写额外属性，DsPlayer 校验异常）。
- 校验硬约定：根部必须有 server.json，且存在与 workDir 同名的目录层。
"""

import os
import sys
import zipfile

FIXED_TIME = (1980, 1, 1, 0, 0, 0)


def main() -> int:
    stage, out, work_dir = sys.argv[1], sys.argv[2], sys.argv[3]
    if not os.path.isfile(os.path.join(stage, "server.json")):
        print("[pack] 阻断：stage 根部缺 server.json")
        return 1
    if not os.path.isdir(os.path.join(stage, work_dir)):
        print(f"[pack] 阻断：stage 根部缺与 workDir 同名的目录 {work_dir}/")
        return 1

    entries = []
    for base, _dirs, files in os.walk(stage):
        for name in sorted(files):
            full = os.path.join(base, name)
            arc = os.path.relpath(full, stage).replace(os.sep, "/")
            entries.append((arc, full))
    entries.sort()

    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    if os.path.exists(out):
        os.remove(out)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for arc, full in entries:
            info = zipfile.ZipInfo(arc, date_time=FIXED_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            # 0x800：UTF-8 文件名标志位
            info.flag_bits |= 0x800
            with open(full, "rb") as fh:
                zf.writestr(info, fh.read())
    print(f"[pack] {len(entries)} 个文件 → {out}")
    for arc, _ in entries:
        print(f"       {arc}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
