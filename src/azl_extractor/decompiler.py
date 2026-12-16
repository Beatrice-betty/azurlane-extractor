"""基于 AzurLaneTools/ljd 的多进程 LuaJIT 字节码反编译封装。"""

from __future__ import annotations

import os
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from azl_extractor.bc_convert import convert_az_bytecode

_LJD_READY = False


def _ensure_ljd() -> None:
    global _LJD_READY
    if _LJD_READY:
        return

    # 敏感词前缀树（word_sublist）等深层嵌套表需要更高的 Python 递归上限
    if sys.getrecursionlimit() < 10000:
        sys.setrecursionlimit(10000)

    # 支持从仓库内 third_party/ljd 加载，也支持已安装到 site-packages 的 ljd
    repo_root = Path(__file__).resolve().parents[2]
    third_party_ljd = repo_root / "third_party" / "ljd"
    if third_party_ljd.exists() and str(third_party_ljd) not in sys.path:
        sys.path.insert(0, str(third_party_ljd))

    import ljd.lua.writer
    import ljd.tools

    # 保持表键使用标准 ASCII 标识符规则（与上游输出逐字节对齐），
    # 仅在全局符号出现非 ASCII 字符（例如策划误打中文引号）时回退为 _G["..."]，避免触发 AssertionError
    if not getattr(ljd.lua.writer.Visitor, "_azl_patched", False):
        _orig_visit_table_element = ljd.lua.writer.Visitor.visit_table_element

        def _safe_visit_table_element(self, node):
            if self._is_global(node) and not self._is_valid_name(node.key):
                self._skip(node.table)
                self._write("_G[")
                self._visit(node.key)
                self._write("]")
                return
            return _orig_visit_table_element(self, node)

        ljd.lua.writer.Visitor.visit_table_element = _safe_visit_table_element
        ljd.lua.writer.Visitor._azl_patched = True

    ljd.tools.set_luajit_version(21)
    _LJD_READY = True


def decompile_az_bytes(raw_az_bc: bytes) -> str:
    """将单个碧蓝 9.8.x LuaJIT 字节码转换为可读 Lua 源码字符串。"""
    _ensure_ljd()
    import ljd.tools

    std_bc = convert_az_bytecode(raw_az_bc)
    text = ljd.tools.process_bytes(std_bc)
    return text.replace("\r\n", "\n")


def _worker_decompile_one(task: tuple[str, bytes]) -> tuple[str, str | None, str | None]:
    rel_path, raw_bytes = task
    try:
        return rel_path, decompile_az_bytes(raw_bytes), None
    except Exception as exc:
        return rel_path, None, f"{type(exc).__name__}: {exc}"


def _worker_decompile_chunk(task: tuple[int, bytes]) -> tuple[int, str | None, str | None]:
    idx, raw_bytes = task
    try:
        return idx, decompile_az_bytes(raw_bytes), None
    except Exception as exc:
        return idx, None, f"{type(exc).__name__}: {exc}"


def decompile_batch(
    items: list[tuple[str, bytes]],
    workers: int | None = None,
) -> tuple[dict[str, str], dict[str, str]]:
    """并行反编译一批 `(rel_path, raw_az_bytes)`，返回 `(成功字典, 失败字典)`。"""
    if not items:
        return {}, {}

    max_workers = workers or max(1, min(os.cpu_count() or 2, 16))
    results: dict[str, str] = {}
    errors: dict[str, str] = {}

    if max_workers == 1 or len(items) <= 4:
        for item in items:
            rel_path, text, err = _worker_decompile_one(item)
            if err is None and text is not None:
                results[rel_path] = text
            else:
                errors[rel_path] = err or "unknown error"
        return results, errors

    # 按字节数从大到小排序（LPT 调度），避免大文件落在最后拖慢并行尾部耗时
    ordered_items = sorted(items, key=lambda x: len(x[1]), reverse=True)
    chunksize = 1 if len(ordered_items) <= 2000 else max(1, min(16, len(ordered_items) // (max_workers * 16)))
    with ProcessPoolExecutor(max_workers=max_workers) as pool:
        for rel_path, text, err in pool.map(_worker_decompile_one, ordered_items, chunksize=chunksize):
            if err is None and text is not None:
                results[rel_path] = text
            else:
                errors[rel_path] = err or "unknown error"

    return results, errors


def decompile_proto_stream_chunks(
    chunks: list[bytes],
    workers: int | None = None,
) -> tuple[list[str], list[tuple[int, str]]]:
    """并行反编译 sharecfgdata 切分出的全部 proto 块，保持原始顺序。"""
    if not chunks:
        return [], []

    max_workers = workers or max(1, min(os.cpu_count() or 2, 16))
    indexed = list(enumerate(chunks))
    texts: list[str | None] = [None] * len(chunks)
    errors: list[tuple[int, str]] = []

    if max_workers == 1 or len(chunks) <= 8:
        for item in indexed:
            idx, text, err = _worker_decompile_chunk(item)
            if err is None and text is not None:
                texts[idx] = text.strip()
            else:
                errors.append((idx, err or "unknown error"))
    else:
        chunksize = max(1, min(32, len(chunks) // (max_workers * 4) or 1))
        with ProcessPoolExecutor(max_workers=max_workers) as pool:
            for idx, text, err in pool.map(_worker_decompile_chunk, indexed, chunksize=chunksize):
                if err is None and text is not None:
                    texts[idx] = text.strip()
                else:
                    errors.append((idx, err or "unknown error"))

    ordered = [t for t in texts if t is not None]
    return ordered, errors
