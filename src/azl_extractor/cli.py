"""azl-extractor 命令行入口。"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from azl_extractor.gateway import (
    fetch_cn_hashes_csv,
    filter_script_entries,
    parse_hashes_csv,
    query_cn_gateway,
)
from azl_extractor.pipeline import seed_cn_cache, sync_cn_lua


def _cmd_check(args: argparse.Namespace) -> int:
    gw = query_cn_gateway()
    info: dict = {
        "version": gw.version,
        "az_hash": gw.az_hash,
        "apk_url": gw.apk_url,
    }
    if args.with_scripts:
        csv_text = fetch_cn_hashes_csv(gw.az_hash)
        selected = filter_script_entries(parse_hashes_csv(csv_text))
        info["scripts_count"] = len(selected)
        info["scripts32"] = selected["scripts32"].__dict__ if "scripts32" in selected else None
        info["sharecfgdata_count"] = sum(1 for k in selected if k.startswith("sharecfgdata/"))
    print(json.dumps(info, ensure_ascii=False, indent=2))
    return 0


def _cmd_seed(args: argparse.Namespace) -> int:
    seed_cn_cache(
        repo_dir=Path(args.repo),
        state_path=Path(args.state),
        use_scripts64=args.scripts64,
    )
    return 0


def _cmd_sync_cn(args: argparse.Namespace) -> int:
    only_prefixes = tuple(args.only_prefix) if args.only_prefix else None
    commit_msg_file = Path(args.commit_msg_file) if args.commit_msg_file else None
    report = sync_cn_lua(
        repo_dir=Path(args.repo),
        state_path=Path(args.state),
        force=args.force,
        use_scripts64=args.scripts64,
        workers=args.workers,
        only_prefixes=only_prefixes,
        include_sharecfgdata=not args.no_sharecfgdata,
        commit_msg_file=commit_msg_file,
    )
    if args.json:
        print(json.dumps(report.__dict__, ensure_ascii=False, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="azl-extractor",
        description="碧蓝航线国服（CN）热更 Lua 脚本自动提取与增量反编译工具",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="探测国服官方网关最新版本与资源清单")
    p_check.add_argument("--with-scripts", action="store_true", help="同时拉取 hashes.csv 查看脚本包信息")
    p_check.set_defaults(func=_cmd_check)

    p_seed = sub.add_parser("seed-cache", help="用当前 CDN 脚本包 MD5 初始化增量缓存（不重跑反编译）")
    p_seed.add_argument("--repo", required=True, help="目标 AzurLaneLuaScripts 仓库路径")
    p_seed.add_argument("--state", required=True, help="状态缓存文件路径（推荐 .json.gz）")
    p_seed.add_argument("--scripts64", action="store_true", help="使用 scripts64 而非 scripts32")
    p_seed.set_defaults(func=_cmd_seed)

    p_sync = sub.add_parser("sync-cn", help="增量拉取并反编译国服最新热更 Lua 到目标仓库")
    p_sync.add_argument("--repo", required=True, help="目标 AzurLaneLuaScripts 仓库路径")
    p_sync.add_argument("--state", required=True, help="状态缓存文件路径（推荐 .json.gz）")
    p_sync.add_argument("--force", action="store_true", help="忽略缓存强制重新下载并反编译")
    p_sync.add_argument("--scripts64", action="store_true", help="使用 scripts64 而非 scripts32")
    p_sync.add_argument("--workers", type=int, default=None, help="并行反编译进程数（默认自动按 CPU 核数）")
    p_sync.add_argument(
        "--only-prefix",
        action="append",
        help="仅反编译指定相对路径前缀（如 sharecfg/），可重复指定（调试用）",
    )
    p_sync.add_argument("--no-sharecfgdata", action="store_true", help="跳过 sharecfgdata/* 提取")
    p_sync.add_argument("--commit-msg-file", default=None, help="有变更时将提交信息写入该文件")
    p_sync.add_argument("--json", action="store_true", help="输出 JSON 格式汇总报告")
    p_sync.set_defaults(func=_cmd_sync_cn)

    return parser


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(line_buffering=True)
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
