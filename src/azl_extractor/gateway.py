"""碧蓝航线全区服（CN / EN / JP / KR / TW）版本网关探测与 CDN 资源下载模块。"""

from __future__ import annotations

import hashlib
import re
import socket
import time
import urllib.request
from dataclasses import dataclass

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)


@dataclass(frozen=True)
class ServerConfig:
    """单个区服的网关与 CDN 连接配置。"""

    code: str
    gateways: tuple[tuple[str, int], ...]
    probe_hex: str
    cdn_bases: tuple[str, ...]


SERVERS: dict[str, ServerConfig] = {
    "CN": ServerConfig(
        code="CN",
        gateways=(
            ("line1-login-bili-blhx.bilibiligame.net", 80),
            ("203.107.54.123", 80),
        ),
        probe_hex="000a002a300000083d120130",
        cdn_bases=(
            "https://line3-patch-blhx.bilibiligame.net/android/",
            "https://line1-patch-blhx.bilibiligame.net/android/",
        ),
    ),
    "EN": ServerConfig(
        code="EN",
        gateways=(("blhxusgate.yo-star.com", 80),),
        probe_hex="000a002a3000000815120130",
        cdn_bases=("https://blhxusstatic.yo-star.com/android/",),
    ),
    "JP": ServerConfig(
        code="JP",
        gateways=(("blhxjploginapi.azurlane.jp", 80),),
        probe_hex="000a002a3000000815120130",
        cdn_bases=("https://blhxstatic.yo-star.com/android/",),
    ),
    "KR": ServerConfig(
        code="KR",
        gateways=(("bl-kr-gate.xdg.com", 80),),
        probe_hex="000a002a3000000815120130",
        cdn_bases=("http://blcdn.imtxwy.com/android/",),
    ),
    "TW": ServerConfig(
        code="TW",
        gateways=(("prod-all-login.azurlane.tw", 10080),),
        probe_hex="000a002a3000000815120130",
        cdn_bases=("http://blhxstatic.azurlane.tw/android/",),
    ),
}

ALL_SERVERS: tuple[str, ...] = ("CN", "EN", "JP", "KR", "TW")

_SERVER_ALIASES: dict[str, str] = {
    "cn": "CN",
    "zh-cn": "CN",
    "en": "EN",
    "en-us": "EN",
    "jp": "JP",
    "ja-jp": "JP",
    "kr": "KR",
    "ko-kr": "KR",
    "tw": "TW",
    "zh-tw": "TW",
}


@dataclass(frozen=True)
class GatewayInfo:
    """网关返回的最新版本与清单信息。"""

    server: str
    version: str
    az_hash: str
    apk_url: str
    hashes: dict[str, str]


@dataclass(frozen=True)
class AssetEntry:
    """hashes.csv 中的单条资源记录。"""

    path: str
    size: int
    md5: str


def normalize_server(server: str) -> str:
    """将区服代号或语言别名标准化为 `CN` / `EN` / `JP` / `KR` / `TW`。"""
    key = server.strip().lower()
    if key in _SERVER_ALIASES:
        return _SERVER_ALIASES[key]
    raise ValueError(f"不支持的服务器代号: {server!r}（支持: {', '.join(ALL_SERVERS)}）")


def get_server_config(server: str) -> ServerConfig:
    return SERVERS[normalize_server(server)]


def parse_az_version(az_hash: str) -> str:
    """从 `$azhash$9$8$166$1f730e90bbef6cef` 解析出 `9.8.166`。"""
    m = re.match(r"^\$azhash\$(\d+)\$(\d+)\$(\d+)\$", az_hash)
    if not m:
        raise ValueError(f"无法从 az_hash 解析版本号: {az_hash!r}")
    return f"{m.group(1)}.{m.group(2)}.{m.group(3)}"


def query_gateway(server: str = "CN", retry: int = 4, timeout: float = 15.0) -> GatewayInfo:
    """直连指定区服 TCP 网关，获取当前 APK 链接与全量资源清单哈希。"""
    cfg = get_server_config(server)
    payload = bytes.fromhex(cfg.probe_hex)
    last_err: Exception | None = None

    for attempt in range(retry):
        for host, port in cfg.gateways:
            try:
                with socket.create_connection((host, port), timeout=timeout) as sock:
                    sock.settimeout(timeout)
                    sock.sendall(payload)
                    chunks: list[bytes] = []
                    while True:
                        try:
                            part = sock.recv(4096)
                        except socket.timeout:
                            break
                        if not part:
                            break
                        chunks.append(part)
                        if len(part) < 4096:
                            break
                    raw = b"".join(chunks)

                text = raw.decode("utf-8", "ignore")
                apks = re.findall(r'(https?://\S+?)"', text)
                hash_matches = re.findall(r"\$([a-z0-9]+)hash([^\"\x00-\x1f]+)", text)
                hashes = {k: f"${k}hash{v}" for k, v in hash_matches}
                if "az" not in hashes:
                    raise RuntimeError(f"[{cfg.code}] 网关返回中缺少 az hash（原始长度 {len(raw)}）")

                az_hash = hashes["az"]
                return GatewayInfo(
                    server=cfg.code,
                    version=parse_az_version(az_hash),
                    az_hash=az_hash,
                    apk_url=apks[0] if apks else "",
                    hashes=hashes,
                )
            except Exception as exc:
                last_err = exc
        if attempt + 1 < retry:
            time.sleep(min(2 * (attempt + 1), 6))

    raise RuntimeError(f"查询 {cfg.code} 网关失败（重试 {retry} 次）: {last_err}") from last_err


def _http_get_bytes(url: str, referer: str, timeout: float = 60.0, retry: int = 4) -> bytes:
    headers = {
        "User-Agent": USER_AGENT,
        "Referer": referer,
    }
    last_err: Exception | None = None
    for attempt in range(retry):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read()
        except Exception as exc:
            last_err = exc
            if attempt + 1 < retry:
                time.sleep(min(2 * (attempt + 1), 6))
    raise RuntimeError(f"下载失败 {url}: {last_err}") from last_err


def fetch_hashes_csv(server: str, az_hash: str, timeout: float = 45.0) -> str:
    """下载指定区服的主资源清单 hashes.csv 文本。"""
    cfg = get_server_config(server)
    last_err: Exception | None = None
    for base in cfg.cdn_bases:
        url = f"{base}hash/{az_hash}"
        try:
            return _http_get_bytes(url, referer=base + "hash/", timeout=timeout).decode("utf-8")
        except Exception as exc:
            last_err = exc
    raise RuntimeError(f"[{cfg.code}] 下载 hashes.csv 失败: {last_err}") from last_err


def parse_hashes_csv(csv_text: str) -> dict[str, AssetEntry]:
    """解析 hashes.csv 为 `{asset_path: AssetEntry}` 字典。"""
    entries: dict[str, AssetEntry] = {}
    for line in csv_text.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(",")
        if len(parts) < 3:
            continue
        path, size_s, md5 = parts[0], parts[1], parts[2]
        try:
            size = int(size_s)
        except ValueError:
            size = 0
        entries[path] = AssetEntry(path=path, size=size, md5=md5)
    return entries


def filter_script_entries(entries: dict[str, AssetEntry], use_scripts64: bool = False) -> dict[str, AssetEntry]:
    """筛选出脚本包（scripts32/scripts64）与全部 sharecfgdata/* 条目。"""
    script_key = "scripts64" if use_scripts64 else "scripts32"
    selected: dict[str, AssetEntry] = {}
    if script_key in entries:
        selected[script_key] = entries[script_key]
    elif "scripts32" in entries:
        selected["scripts32"] = entries["scripts32"]
    elif "scripts64" in entries:
        selected["scripts64"] = entries["scripts64"]
    else:
        raise KeyError("hashes.csv 中未找到 scripts32 或 scripts64 条目")

    for path, entry in entries.items():
        if path.startswith("sharecfgdata/"):
            selected[path] = entry
    return selected


def download_asset(server: str, entry: AssetEntry, timeout: float = 90.0) -> bytes:
    """从指定区服 CDN 下载单个资源并校验 MD5。"""
    cfg = get_server_config(server)
    last_err: Exception | None = None
    for base in cfg.cdn_bases:
        url = f"{base}resource/{entry.md5}"
        try:
            data = _http_get_bytes(url, referer=base + "hash/", timeout=timeout)
            actual_md5 = hashlib.md5(data).hexdigest()
            if actual_md5.lower() != entry.md5.lower():
                raise ValueError(
                    f"[{cfg.code}] MD5 校验失败 ({entry.path}): 期望 {entry.md5}，实际 {actual_md5}"
                )
            return data
        except Exception as exc:
            last_err = exc
    raise RuntimeError(f"[{cfg.code}] 下载资源失败 {entry.path} ({entry.md5}): {last_err}") from last_err


# 向后兼容旧版国服单服接口
def query_cn_gateway(retry: int = 4, timeout: float = 15.0) -> GatewayInfo:
    return query_gateway("CN", retry=retry, timeout=timeout)


def fetch_cn_hashes_csv(az_hash: str, timeout: float = 45.0) -> str:
    return fetch_hashes_csv("CN", az_hash, timeout=timeout)


def download_cn_asset(entry: AssetEntry, timeout: float = 90.0) -> bytes:
    return download_asset("CN", entry, timeout=timeout)
