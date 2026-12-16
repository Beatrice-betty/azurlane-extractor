"""国服（CN）Lua 脚本全自动增量提取与仓库更新流水线。"""

from __future__ import annotations

import gzip
import hashlib
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import UnityPy

from azl_extractor.ab_decrypt import decrypt_assetbundle
from azl_extractor.bc_convert import split_sharecfgdata_protos
from azl_extractor.decompiler import decompile_batch, decompile_proto_stream_chunks
from azl_extractor.gateway import (
    AssetEntry,
    GatewayInfo,
    download_cn_asset,
    fetch_cn_hashes_csv,
    filter_script_entries,
    parse_hashes_csv,
    query_cn_gateway,
)

CONTAINER_PREFIX = "assets/luabuilds/android/normal/"

_SVG_TEMPLATE = (
    '<svg xmlns="http://www.w3.org/2000/svg" width="78" height="20" role="img" aria-label="CN: {ver}">'
    "<title>CN: {ver}</title>"
    '<filter id="blur"><feGaussianBlur stdDeviation="16"/></filter>'
    '<linearGradient id="s" x2="0" y2="100%">'
    '<stop offset="0" stop-color="#bbb" stop-opacity=".1"/>'
    '<stop offset="1" stop-opacity=".1"/>'
    "</linearGradient>"
    '<clipPath id="r"><rect width="78" height="20" rx="3"/></clipPath>'
    '<g clip-path="url(#r)">'
    '<rect width="25" height="20" fill="#555"/>'
    '<rect x="25" width="53" height="20" fill="#4b0"/>'
    '<rect width="78" height="20" fill="url(#s)"/>'
    "</g>"
    '<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" '
    'text-rendering="geometricPrecision" font-size="110">'
    '<g transform="scale(.1)">'
    '<g aria-hidden="true" fill="#010101">'
    '<text x="135" y="150" fill-opacity=".8" filter="url(#blur)" textLength="150">CN</text>'
    '<text x="135" y="150" fill-opacity=".3" filter="url(#blur)" textLength="150">CN</text>'
    "</g>"
    '<text x="135" y="140" textLength="150">CN</text>'
    "</g>"
    '<g transform="scale(.1)">'
    '<g aria-hidden="true" fill="#010101">'
    '<text x="505" y="150" fill-opacity=".8" filter="url(#blur)" textLength="430">{ver}</text>'
    '<text x="505" y="150" fill-opacity=".3" filter="url(#blur)" textLength="430">{ver}</text>'
    "</g>"
    '<text x="505" y="140" textLength="430">{ver}</text>'
    "</g>"
    "</g>"
    "</svg>"
)


@dataclass
class SyncReport:
    """一次国服同步更新的执行摘要。"""

    old_version: str
    new_version: str
    changed: bool
    scripts_updated: int
    scripts_skipped: int
    scripts_failed: int
    sharecfgdata_updated: int
    sharecfgdata_skipped: int
    sharecfgdata_failed: int
    elapsed_seconds: float
    commit_message: str | None


def load_state(state_path: Path) -> dict:
    if not state_path.exists():
        return {"version": "", "az_hash": "", "apk_url": "", "bundle_md5": {}, "script_file_md5": {}}
    if state_path.suffix == ".gz":
        with gzip.open(state_path, "rt", encoding="utf-8") as f:
            return json.load(f)
    return json.loads(state_path.read_text(encoding="utf-8"))


def save_state(state_path: Path, state: dict) -> None:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(state, ensure_ascii=False, separators=(",", ":"))
    if state_path.suffix == ".gz":
        with gzip.open(state_path, "wt", encoding="utf-8", compresslevel=6) as f:
            f.write(payload)
    else:
        state_path.write_text(payload, encoding="utf-8")


def _extract_rel_path(container_key: str) -> str | None:
    key = container_key.lower()
    if key.startswith(CONTAINER_PREFIX):
        rel = key[len(CONTAINER_PREFIX):]
    else:
        rel = key
    if rel.endswith(".bytes"):
        rel = rel[:-6]
    if not rel.endswith(".lua"):
        return None
    return rel


def _read_current_version(repo_dir: Path, state: dict) -> str:
    ver_file = repo_dir / "versions" / "CN.txt"
    if ver_file.exists():
        text = ver_file.read_text(encoding="utf-8").strip()
        if text:
            return text
    return state.get("version", "")


def _write_version_files(repo_dir: Path, version: str) -> None:
    ver_dir = repo_dir / "versions"
    ver_dir.mkdir(parents=True, exist_ok=True)
    (ver_dir / "CN.txt").write_text(version, encoding="utf-8", newline="\n")
    (ver_dir / "CN.svg").write_text(_SVG_TEMPLATE.format(ver=version), encoding="utf-8", newline="\n")


def _unpack_scripts_bundle(dec_ab_bytes: bytes) -> dict[str, tuple[str, bytes]]:
    """解包明文 UnityFS 脚本包，返回 `{rel_lua_path: (raw_md5, raw_bytes)}`。"""
    env = UnityPy.load(dec_ab_bytes)
    files: dict[str, tuple[str, bytes]] = {}
    for container_key, obj in env.container.items():
        rel = _extract_rel_path(container_key)
        if not rel:
            continue
        data = obj.read()
        script = data.m_Script
        raw = script.encode("utf-8", "surrogateescape") if isinstance(script, str) else bytes(script)
        md5 = hashlib.md5(raw).hexdigest()
        files[rel] = (md5, raw)
    return files


def seed_cn_cache(
    repo_dir: Path,
    state_path: Path,
    use_scripts64: bool = False,
    log: Callable[[str], None] = print,
) -> dict:
    """用当前官方 CDN 上的脚本包 MD5 初始化增量缓存（适用于目标仓库已同步至当前版本时）。

    这样后续每次游戏热更时，只需反编译真正变化的几十～几百个文件，耗时从数十分钟降至 1 分钟内。
    """
    gw = query_cn_gateway()
    log(f"[seed] 国服网关版本: {gw.version} ({gw.az_hash})")
    csv_text = fetch_cn_hashes_csv(gw.az_hash)
    selected = filter_script_entries(parse_hashes_csv(csv_text), use_scripts64=use_scripts64)
    script_key = "scripts64" if "scripts64" in selected else "scripts32"

    log(f"[seed] 下载并解密 {script_key} ({selected[script_key].size / 1024 / 1024:.2f} MB)...")
    enc_ab = download_cn_asset(selected[script_key])
    dec_ab = decrypt_assetbundle(enc_ab)
    unpacked = _unpack_scripts_bundle(dec_ab)

    cn_dir = repo_dir / "CN"
    script_file_md5: dict[str, str] = {}
    matched = 0
    for rel, (md5, _) in unpacked.items():
        if (cn_dir / rel).exists():
            script_file_md5[rel] = md5
            matched += 1

    bundle_md5 = {k: v.md5 for k, v in selected.items()}
    state = {
        "version": gw.version,
        "az_hash": gw.az_hash,
        "apk_url": gw.apk_url,
        "bundle_md5": bundle_md5,
        "script_file_md5": script_file_md5,
    }
    save_state(state_path, state)
    log(f"[seed] 缓存已写入 {state_path}：共记录 {matched}/{len(unpacked)} 个脚本文件与 {len(bundle_md5)} 个资源包 MD5")
    return state


def sync_cn_lua(
    repo_dir: Path,
    state_path: Path,
    *,
    force: bool = False,
    use_scripts64: bool = False,
    workers: int | None = None,
    only_prefixes: tuple[str, ...] | None = None,
    include_sharecfgdata: bool = True,
    commit_msg_file: Path | None = None,
    log: Callable[[str], None] = print,
) -> SyncReport:
    """执行一次完整的国服 Lua 增量提取并写入目标仓库 `CN/` 目录。"""
    t0 = time.time()
    repo_dir = repo_dir.resolve()
    cn_dir = repo_dir / "CN"
    cn_dir.mkdir(parents=True, exist_ok=True)

    state = load_state(state_path)
    old_version = _read_current_version(repo_dir, state)

    gw: GatewayInfo = query_cn_gateway()
    log(f"[cn] 网关最新: {gw.version} | az_hash={gw.az_hash} | 本地版本={old_version or '(未知)'}")

    if not force and state.get("az_hash") == gw.az_hash and old_version == gw.version:
        log("[cn] az_hash 与本地缓存完全一致，跳过更新。")
        return SyncReport(
            old_version=old_version,
            new_version=gw.version,
            changed=False,
            scripts_updated=0,
            scripts_skipped=len(state.get("script_file_md5", {})),
            scripts_failed=0,
            sharecfgdata_updated=0,
            sharecfgdata_skipped=0,
            sharecfgdata_failed=0,
            elapsed_seconds=time.time() - t0,
            commit_message=None,
        )

    csv_text = fetch_cn_hashes_csv(gw.az_hash)
    selected: dict[str, AssetEntry] = filter_script_entries(
        parse_hashes_csv(csv_text),
        use_scripts64=use_scripts64,
    )
    script_key = "scripts64" if "scripts64" in selected else "scripts32"
    old_bundle_md5: dict[str, str] = state.get("bundle_md5", {})
    old_script_md5: dict[str, str] = state.get("script_file_md5", {})

    scripts_entry = selected[script_key]
    scripts_bundle_changed = force or (old_bundle_md5.get(script_key) != scripts_entry.md5)

    sharecfg_entries = {k: v for k, v in selected.items() if k.startswith("sharecfgdata/")}
    changed_sharecfg = {
        k: v
        for k, v in sharecfg_entries.items()
        if include_sharecfgdata
        and (
            force
            or old_bundle_md5.get(k) != v.md5
            or not (cn_dir / f"{k}.lua").exists()
        )
    }

    if not scripts_bundle_changed and not changed_sharecfg and old_version == gw.version:
        log("[cn] 脚本包与 sharecfgdata MD5 均未变化，更新 az_hash 缓存后退出。")
        state["az_hash"] = gw.az_hash
        state["apk_url"] = gw.apk_url
        save_state(state_path, state)
        return SyncReport(
            old_version=old_version,
            new_version=gw.version,
            changed=False,
            scripts_updated=0,
            scripts_skipped=len(old_script_md5),
            scripts_failed=0,
            sharecfgdata_updated=0,
            sharecfgdata_skipped=len(sharecfg_entries),
            sharecfgdata_failed=0,
            elapsed_seconds=time.time() - t0,
            commit_message=None,
        )

    scripts_updated = 0
    scripts_skipped = 0
    scripts_failed = 0
    new_script_md5 = dict(old_script_md5)

    # 1. 处理主脚本包 scripts32/scripts64
    if scripts_bundle_changed:
        log(
            f"[cn] 下载 {script_key} ({scripts_entry.size / 1024 / 1024:.2f} MB, "
            f"md5={scripts_entry.md5[:10]}...)..."
        )
        t_dl = time.time()
        enc_ab = download_cn_asset(scripts_entry)
        dec_ab = decrypt_assetbundle(enc_ab)
        log(f"[cn] 下载并解密完成 ({time.time() - t_dl:.2f}s)，正在解包 UnityFS...")

        t_up = time.time()
        unpacked = _unpack_scripts_bundle(dec_ab)
        log(f"[cn] 解包完成：{len(unpacked)} 个脚本文件 ({time.time() - t_up:.2f}s)")

        todo: list[tuple[str, bytes]] = []
        todo_md5: dict[str, str] = {}
        for rel, (md5, raw) in unpacked.items():
            if only_prefixes and not any(rel.startswith(p) for p in only_prefixes):
                scripts_skipped += 1
                continue
            dst = cn_dir / rel
            if not force and old_script_md5.get(rel) == md5 and dst.exists():
                scripts_skipped += 1
                continue
            todo.append((rel, raw))
            todo_md5[rel] = md5

        log(f"[cn] 增量筛选完成：需反编译 {len(todo)} 个，跳过未变 {scripts_skipped} 个")
        if todo:
            t_dec = time.time()
            results, errors = decompile_batch(todo, workers=workers)
            for rel, lua_text in results.items():
                dst = cn_dir / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text(lua_text, encoding="utf-8", newline="\n")
                new_script_md5[rel] = todo_md5[rel]
                scripts_updated += 1
            for rel, err in errors.items():
                log(f"[cn][WARN] 反编译失败 {rel}: {err}")
                scripts_failed += 1
            log(
                f"[cn] 主脚本反编译完成：成功 {scripts_updated}，失败 {scripts_failed} "
                f"({time.time() - t_dec:.2f}s)"
            )
    else:
        scripts_skipped = len(old_script_md5)
        log(f"[cn] {script_key} 未变化，跳过主脚本包。")

    # 2. 处理 sharecfgdata/* 流式配置表
    sc_updated = 0
    sc_skipped = len(sharecfg_entries) - len(changed_sharecfg)
    sc_failed = 0
    new_bundle_md5 = dict(old_bundle_md5)
    new_bundle_md5[script_key] = scripts_entry.md5

    if changed_sharecfg:
        log(f"[cn] 需更新 {len(changed_sharecfg)} 个 sharecfgdata 配置表（跳过未变 {sc_skipped} 个）...")
        for path, entry in sorted(changed_sharecfg.items()):
            t_sc = time.time()
            try:
                raw_stream = download_cn_asset(entry)
                chunks = split_sharecfgdata_protos(raw_stream)
                texts, errs = decompile_proto_stream_chunks(chunks, workers=workers)
                if errs:
                    log(f"[cn][WARN] {path} 有 {len(errs)}/{len(chunks)} 个分块反编译失败，首个错误: {errs[0]}")
                dst = cn_dir / f"{path}.lua"
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text("\n\n\n".join(texts) + "\n", encoding="utf-8", newline="\n")
                new_bundle_md5[path] = entry.md5
                sc_updated += 1
                log(f"[cn]   ✓ {path}.lua ({len(texts)} 条记录, {time.time() - t_sc:.2f}s)")
            except Exception as exc:
                sc_failed += 1
                log(f"[cn][WARN] 处理 {path} 失败: {type(exc).__name__}: {exc}")

    # 3. 写入版本文件与状态缓存
    has_any_change = (
        scripts_updated > 0
        or sc_updated > 0
        or old_version != gw.version
    )
    commit_msg: str | None = None
    if has_any_change:
        _write_version_files(repo_dir, gw.version)
        prev = old_version or gw.version
        commit_msg = f"update [CN]: {prev} -> {gw.version}"
        if commit_msg_file is not None:
            commit_msg_file.parent.mkdir(parents=True, exist_ok=True)
            commit_msg_file.write_text(commit_msg + "\n", encoding="utf-8", newline="\n")

    # 只有在没有指定局部前缀过滤时，才把全量 az_hash 与 bundle_md5 写入持久状态
    if only_prefixes is None:
        state["version"] = gw.version
        state["az_hash"] = gw.az_hash
        state["apk_url"] = gw.apk_url
        state["bundle_md5"] = new_bundle_md5
        state["script_file_md5"] = new_script_md5
        save_state(state_path, state)

    elapsed = time.time() - t0
    log(
        f"[cn] 同步完成 ({elapsed:.2f}s) | 版本 {old_version or '?'} -> {gw.version} | "
        f"脚本 +{scripts_updated}/跳过{scripts_skipped}/失败{scripts_failed} | "
        f"sharecfgdata +{sc_updated}/跳过{sc_skipped}/失败{sc_failed}"
    )

    return SyncReport(
        old_version=old_version,
        new_version=gw.version,
        changed=has_any_change,
        scripts_updated=scripts_updated,
        scripts_skipped=scripts_skipped,
        scripts_failed=scripts_failed,
        sharecfgdata_updated=sc_updated,
        sharecfgdata_skipped=sc_skipped,
        sharecfgdata_failed=sc_failed,
        elapsed_seconds=elapsed,
        commit_message=commit_msg,
    )
