"""碧蓝航线 Unity AssetBundle 外层加密（DigitalSea_Scipio）解密模块。

优先自动编译并调用便携 C 共享库（约 0.05s 解密 40MB）；若环境无 C 编译器，
自动回退到纯 Python 实现，保证跨平台可用。
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import platform
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

_KEY_BYTES = bytes([
    0xBC, 0x4B, 0x77, 0x1D, 0xE8, 0xC0, 0x96, 0x00, 0x8C, 0xA2, 0x69, 0x00, 0xB9, 0xCB, 0xDA, 0x35,
    0xC2, 0xCE, 0x63, 0x00, 0xA5, 0x6B, 0x5A, 0x00, 0x2E, 0x71, 0x92, 0x14, 0x19, 0xDE, 0x92, 0x00,
    0x93, 0x62, 0x0B, 0x00, 0x46, 0x56, 0xDF, 0x03, 0xC2, 0x63, 0x50, 0x00, 0xD5, 0x93, 0x72, 0x00,
    0xA3, 0x5B, 0x5E, 0x00, 0xCB, 0xAF, 0xC3, 0x30, 0x76, 0xA6, 0x1C, 0x01, 0xAD, 0x4E, 0x78, 0x00,
    0x02, 0xB9, 0x4B, 0x00, 0x8C, 0xF4, 0x49, 0x00, 0x54, 0x39, 0x81, 0x05,
])
_KEY_U32 = struct.unpack("<19I", _KEY_BYTES)
_MASK32 = 0xFFFFFFFF
_DELTA = 117423365
_SUM2 = 234846730

_NATIVE_LIB: ctypes.CDLL | None = None
_NATIVE_TRIED = False


def _load_native_lib() -> ctypes.CDLL | None:
    global _NATIVE_LIB, _NATIVE_TRIED
    if _NATIVE_TRIED:
        return _NATIVE_LIB
    _NATIVE_TRIED = True

    c_src = Path(__file__).with_name("_uabdec.c")
    if not c_src.exists():
        return None

    compiler = shutil.which("gcc") or shutil.which("clang") or shutil.which("cc")
    if not compiler:
        return None

    src_hash = hashlib.sha256(c_src.read_bytes()).hexdigest()[:12]
    ext = ".dll" if platform.system() == "Windows" else (".dylib" if platform.system() == "Darwin" else ".so")
    cache_dir = Path(os.environ.get("AZL_EXTRACTOR_CACHE", tempfile.gettempdir())) / "azl_uabdec"
    cache_dir.mkdir(parents=True, exist_ok=True)
    lib_path = cache_dir / f"uabdec_{src_hash}{ext}"

    if not lib_path.exists():
        tmp_path = cache_dir / f"uabdec_{src_hash}_{os.getpid()}{ext}"
        cmd = [compiler, "-O3", "-shared"]
        if platform.system() != "Windows":
            cmd.append("-fPIC")
        cmd.extend([str(c_src), "-o", str(tmp_path)])
        try:
            subprocess.run(cmd, check=True, capture_output=True)
            tmp_path.replace(lib_path)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            return None

    try:
        lib = ctypes.CDLL(str(lib_path))
        lib.uab_decrypt.argtypes = [
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_size_t),
        ]
        lib.uab_decrypt.restype = ctypes.c_int
        lib.uab_free.argtypes = [ctypes.c_void_p]
        lib.uab_free.restype = None
        _NATIVE_LIB = lib
    except Exception:
        return None
    return _NATIVE_LIB


def decrypt_assetbundle_py(data: bytes) -> bytes:
    """纯 Python 兜底解密实现（与 _uabdec.c 逐位一致）。"""
    sz = len(data)
    if sz < 12:
        raise ValueError(f"AssetBundle 数据过短: {sz} bytes")

    wrapper_size = struct.unpack_from(">I", data, sz - 4)[0]
    if wrapper_size + 4 > sz:
        raise ValueError(f"无效的 wrapper_size={wrapper_size} (文件长度 {sz})")

    dec_size = sz - 4 - wrapper_size
    out = bytearray(dec_size)
    key = _KEY_U32
    k0, k1, k2, k3, k13 = key[0], key[1], key[2], key[3], key[13]

    offset = 0
    mode = 0
    if dec_size > 8:
        limit = dec_size - 8
        while offset < limit:
            v0, v1 = struct.unpack_from("<2I", data, offset)
            if mode == 0:
                s = _SUM2
                y = v0
                for _ in range(2):
                    e = (s >> 2) & 3
                    z = v0
                    v1 = (v1 - (((((z >> 5) ^ ((y << 2) & _MASK32)) + ((y >> 3) ^ ((z << 4) & _MASK32))) & _MASK32)
                                ^ (((s ^ y) + (key[e ^ 1] ^ z)) & _MASK32))) & _MASK32
                    y = z = v1
                    v0 = (v0 - (((((z >> 5) ^ ((y << 2) & _MASK32)) + ((y >> 3) ^ ((z << 4) & _MASK32))) & _MASK32)
                                ^ (((s ^ y) + (key[e] ^ z)) & _MASK32))) & _MASK32
                    y = v0
                    s = (s - _DELTA) & _MASK32
            elif mode == 1:
                s = _SUM2
                while s:
                    v1 = (v1 - (((k2 + ((v0 << 4) & _MASK32)) & _MASK32) ^ ((s + v0) & _MASK32) ^ ((k3 + (v0 >> 5)) & _MASK32))) & _MASK32
                    v0 = (v0 - (((k0 + ((v1 << 4) & _MASK32)) & _MASK32) ^ ((s + v1) & _MASK32) ^ ((k1 + (v1 >> 5)) & _MASK32))) & _MASK32
                    s = (s - _DELTA) & _MASK32
            elif mode == 2:
                v0 = (k13 ^ offset ^ v0) & _MASK32
                v1 = (k2 ^ offset ^ v1) & _MASK32
            else:
                s = _SUM2
                idx = 1
                for _ in range(2):
                    kidx = (s >> 11) & 3
                    v1 = (v1 - (((v0 + (((v0 << 4) & _MASK32) ^ (v0 >> 5))) & _MASK32) ^ ((s + key[kidx]) & _MASK32))) & _MASK32
                    v0 = (v0 - (((v1 + (((v1 << 4) & _MASK32) ^ (v1 >> 5))) & _MASK32) ^ ((s + key[idx] - _DELTA) & _MASK32))) & _MASK32
                    idx -= 1
                    s = (s - _DELTA) & _MASK32

            struct.pack_into("<2I", out, offset, v0, v1)
            mode = (mode + 1) & 3
            offset += 8

    if offset < dec_size:
        out[offset:dec_size] = data[offset:dec_size]
    return bytes(out)


def decrypt_assetbundle(data: bytes) -> bytes:
    """解密碧蓝航线加密的 Unity AssetBundle，返回明文 UnityFS 字节流。"""
    if data[:7] == b"UnityFS":
        return data

    lib = _load_native_lib()
    if lib is not None:
        out_ptr = ctypes.c_void_p()
        out_sz = ctypes.c_size_t()
        rc = lib.uab_decrypt(data, len(data), ctypes.byref(out_ptr), ctypes.byref(out_sz))
        if rc != 0:
            raise ValueError(f"uab_decrypt 失败，错误码: {rc}")
        try:
            result = ctypes.string_at(out_ptr.value, out_sz.value)
        finally:
            lib.uab_free(out_ptr)
    else:
        result = decrypt_assetbundle_py(data)

    if result[:7] != b"UnityFS":
        raise ValueError(
            f"解密后文件头不是 UnityFS（实际前 16 字节: {result[:16]!r}），"
            "游戏可能已更换 AssetBundle 加密算法或密钥。"
        )
    return result
