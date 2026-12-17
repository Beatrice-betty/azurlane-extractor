"""azl-extractor 命令行入口（支持 CN / EN / JP / KR / TW 全五服）。"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from azl_extractor.gateway import (
    ALL_SERVERS,
    fetch_hashes_csv,
    filter_script_entries,
    normalize_server,
    parse_hashes_csv,
    query_gateway,
)
from azl_extractor.pipeline import default_state_path, seed_server_cache, sync_server_lua


def _parse_server_list(raw: str) -> list[str]:
    if raw.strip().upper() == "ALL":
        return list(ALL_SERVERS)
    servers: list[str] = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        srv = normalize_server(part)
        if srv not in servers:
            servers.append(srv)
    if not servers:
        raise ValueError("未指定有效服务器")
    return servers


def _resolve_state_path(args: argparse.Namespace, server: str, multi: bool) -> Path:
    if getattr(args, "state", None):
        if multi:
            raise ValueError("同时同步多个服务器时请使用 --state-dir，而非单个 --state 文件")
        return Path(args.state)
    state_dir = Path(args.state_dir)
    return default_state_path(state_dir, server)


def _cmd_check(args: argparse.Namespace) -> int:
    servers = _parse_server_list(args.server)
    results: dict[str, dict] = {}
    for srv in servers:
        gw = query_gateway(srv)
        info: dict = {
            "server": gw.server,
            "version": gw.version,
            "az_hash": gw.az_hash,
            "apk_url": gw.apk_url,
        }
        if args.with_scripts:
            csv_text = fetch_hashes_csv(srv, gw.az_hash)
            selected = filter_script_entries(parse_hashes_csv(csv_text))
            info["scripts_count"] = len(selected)
            info["scripts32"] = selected["scripts32"].__dict__ if "scripts32" in selected else None
            info["sharecfgdata_count"] = sum(1 for k in selected if k.startswith("sharecfgdata/"))
        results[srv] = info
    payload = results[servers[0]] if len(servers) == 1 else results
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


def _cmd_seed(args: argparse.Namespace) -> int:
    servers = _parse_server_list(args.server)
    multi = len(servers) > 1
    for srv in servers:
        state_path = _resolve_state_path(args, srv, multi)
        seed_server_cache(
            server=srv,
            repo_dir=Path(args.repo),
            state_path=state_path,
            use_scripts64=args.scripts64,
        )
    return 0


def _cmd_sync(args: argparse.Namespace) -> int:
    servers = _parse_server_list(args.server)
    multi = len(servers) > 1
    only_prefixes = tuple(args.only_prefix) if args.only_prefix else None
    commit_msg_file = Path(args.commit_msg_file) if args.commit_msg_file else None

    reports = []
    commit_lines: list[str] = []
    for srv in servers:
        state_path = _resolve_state_path(args, srv, multi)
        report = sync_server_lua(
            server=srv,
            repo_dir=Path(args.repo),
            state_path=state_path,
            force=args.force,
            auto_seed_on_match=not args.no_auto_seed,
            use_scripts64=args.scripts64,
            workers=args.workers,
            only_prefixes=only_prefixes,
            include_sharecfgdata=not args.no_sharecfgdata,
            commit_msg_file=None if multi else commit_msg_file,
        )
        reports.append(report)
        if report.commit_message:
            commit_lines.append(report.commit_message)

    if multi and commit_msg_file is not None and commit_lines:
        commit_msg_file.parent.mkdir(parents=True, exist_ok=True)
        if len(commit_lines) == 1:
            msg = commit_lines[0]
        else:
            title = "update [" + "/".join(r.server for r in reports if r.commit_message) + "]"
            msg = title + "\n\n" + "\n".join(commit_lines)
        commit_msg_file.write_text(msg + "\n", encoding="utf-8", newline="\n")

    if args.json:
        data = reports[0].__dict__ if len(reports) == 1 else [r.__dict__ for r in reports]
        print(json.dumps(data, ensure_ascii=False, indent=2))
    return 0


def _add_sync_options(p: argparse.ArgumentParser, default_server: str | None) -> None:
    if default_server is None:
        p.add_argument(
            "--server",
            default="ALL",
            help="目标服务器：CN / EN / JP / KR / TW / ALL，或逗号分隔（如 CN,EN,JP,TW）",
        )
    else:
        p.set_defaults(server=default_server)
    p.add_argument("--repo", required=True, help="目标 AzurLaneLuaScripts 仓库路径")
    p.add_argument("--state", default=None, help="单服状态缓存文件路径（与 --state-dir 二选一）")
    p.add_argument("--state-dir", default="cache", help="多服状态缓存目录（默认 ./cache）")
    p.add_argument("--force", action="store_true", help="忽略缓存强制重新下载并反编译")
    p.add_argument("--no-auto-seed", action="store_true", help="无缓存且版本一致时不自动 seed，强制反编译")
    p.add_argument("--scripts64", action="store_true", help="使用 scripts64 而非 scripts32")
    p.add_argument("--workers", type=int, default=None, help="并行反编译进程数（默认自动按 CPU 核数）")
    p.add_argument(
        "--only-prefix",
        action="append",
        help="仅反编译指定相对路径前缀（如 sharecfg/），可重复指定（调试用）",
    )
    p.add_argument("--no-sharecfgdata", action="store_true", help="跳过 sharecfgdata/* 提取")
    p.add_argument("--commit-msg-file", default=None, help="有变更时将提交信息写入该文件")
    p.add_argument("--json", action="store_true", help="输出 JSON 格式汇总报告")
    p.set_defaults(func=_cmd_sync)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="azl-extractor",
        description="碧蓝航线全区服（CN/EN/JP/KR/TW）热更 Lua 脚本自动提取与增量反编译工具",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="探测官方网关最新版本与资源清单")
    p_check.add_argument(
        "--server",
        default="ALL",
        help="目标服务器：CN / EN / JP / KR / TW / ALL，或逗号分隔（默认 ALL）",
    )
    p_check.add_argument("--with-scripts", action="store_true", help="同时拉取 hashes.csv 查看脚本包信息")
    p_check.set_defaults(func=_cmd_check)

    p_seed = sub.add_parser("seed-cache", help="用当前 CDN 脚本包 MD5 初始化增量缓存（不重跑反编译）")
    p_seed.add_argument(
        "--server",
        default="ALL",
        help="目标服务器：CN / EN / JP / KR / TW / ALL，或逗号分隔（默认 ALL）",
    )
    p_seed.add_argument("--repo", required=True, help="目标 AzurLaneLuaScripts 仓库路径")
    p_seed.add_argument("--state", default=None, help="单服状态缓存文件路径（与 --state-dir 二选一）")
    p_seed.add_argument("--state-dir", default="cache", help="多服状态缓存目录（默认 ./cache）")
    p_seed.add_argument("--scripts64", action="store_true", help="使用 scripts64 而非 scripts32")
    p_seed.set_defaults(func=_cmd_seed)

    p_sync = sub.add_parser("sync", help="增量拉取并反编译指定区服（或全部五服）最新热更 Lua")
    _add_sync_options(p_sync, default_server=None)

    # 向后兼容旧版 sync-cn 子命令
    p_sync_cn = sub.add_parser("sync-cn", help="sync --server CN 的快捷别名")
    _add_sync_options(p_sync_cn, default_server="CN")

    return parser


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(line_buffering=True)
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
