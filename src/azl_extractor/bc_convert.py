"""碧蓝航线 9.8.x 魔改 LuaJIT 字节码 → 标准 LuaJIT 2.1 字节码转换模块。

格式特征（已从国服 9.8.3 libtolua.so 的 lj_bcread_proto 与 lj_bc_mode 验证）：
1. 文件头与标准一致：`\\x1bLJ\\x02` + flags + (非 strip 时的 chunkname)
2. Proto 头前 4 字节为链式异或：`framesize = b0`, `flags = b0 ^ b1`, `numparams = flags ^ b2`, `sizeuv = numparams ^ b3`
3. Proto 计数顺序：`sizekn` 在 `sizekgc` 之前；且 section 顺序为 `bc -> uv -> knum -> kgc`
4. 指令解密：`b0` 按碧蓝自定义 98 条 VM 指令表还原为标准 LuaJIT 2.1 opcode；`b1 = ~b1 & 0xFF`；`b3 ^= (idx & 0xFF)`
5. 常量字符串解密（含模板表内字符串）：`byte[j] = ~(byte[j] ^ (j & 0xFF)) & 0xFF`
6. 模板表（kgc tp == 1）计数顺序：`nhash` 在 `narray` 之前
7. `sharecfgdata/*` 文件为多个原始 Proto 直接拼接的流式格式（不含 `\\x1bLJ\\x02\\x02` 文件头和末尾 `\\x00`）
"""

from __future__ import annotations

import struct

# 标准 LuaJIT 2.1 opcode 顺序（97 条，编号 0..96）
STD_OPS: tuple[str, ...] = (
    "ISLT", "ISGE", "ISLE", "ISGT",
    "ISEQV", "ISNEV", "ISEQS", "ISNES", "ISEQN", "ISNEN", "ISEQP", "ISNEP",
    "ISTC", "ISFC", "IST", "ISF", "ISTYPE", "ISNUM",
    "MOV", "NOT", "UNM", "LEN",
    "ADDVN", "SUBVN", "MULVN", "DIVVN", "MODVN",
    "ADDNV", "SUBNV", "MULNV", "DIVNV", "MODNV",
    "ADDVV", "SUBVV", "MULVV", "DIVVV", "MODVV",
    "POW", "CAT",
    "KSTR", "KCDATA", "KSHORT", "KNUM", "KPRI", "KNIL",
    "UGET", "USETV", "USETS", "USETN", "USETP", "UCLO", "FNEW",
    "TNEW", "TDUP", "GGET", "GSET",
    "TGETV", "TGETS", "TGETB", "TGETR",
    "TSETV", "TSETS", "TSETB", "TSETM", "TSETR",
    "CALLM", "CALL", "CALLMT", "CALLT", "ITERC", "ITERN", "VARG", "ISNEXT",
    "RETM", "RET", "RET0", "RET1",
    "FORI", "JFORI", "FORL", "IFORL", "JFORL",
    "ITERL", "IITERL", "JITERL", "LOOP", "ILOOP", "JLOOP", "JMP",
    "FUNCF", "IFUNCF", "JFUNCF", "FUNCV", "IFUNCV", "JFUNCV", "FUNCC", "FUNCCW",
)
STD_OP_ID: dict[str, int] = {name: i for i, name in enumerate(STD_OPS)}

# 碧蓝航线 9.8.x opcode 顺序（取自 lib_x86_64_libtolua.so @ 0x94b00）
AZ_OPS_9_8: tuple[str, ...] = (
    # 0x00..0x05
    "ISTC", "ISFC", "IST", "ISF", "ISTYPE", "ISNUM",
    # 0x06..0x0b
    "KSTR", "KCDATA", "KSHORT", "KNUM", "KPRI", "KNIL",
    # 0x0c..0x17
    "FORI", "JFORI", "FORL", "IFORL", "JFORL",
    "ITERL", "IITERL", "JITERL", "LOOP", "ILOOP", "JLOOP", "JMP",
    # 0x18..0x23
    "ISLT", "ISGE", "ISLE", "ISGT",
    "ISEQV", "ISNEV", "ISEQS", "ISNES", "ISEQN", "ISNEN", "ISEQP", "ISNEP",
    # 0x24..0x2b
    "CALLM", "CALL", "CALLMT", "CALLT", "ITERC", "ITERN", "VARG", "ISNEXT",
    # 0x2c..0x2f
    "MOV", "NOT", "UNM", "LEN",
    # 0x30..0x33
    "RETM", "RET", "RET0", "RET1",
    # 0x34..0x44
    "ADDVN", "SUBVN", "MULVN", "DIVVN", "MODVN",
    "ADDNV", "SUBNV", "MULNV", "DIVNV", "MODNV",
    "ADDVV", "SUBVV", "MULVV", "DIVVV", "MODVV",
    "POW", "CAT",
    # 0x45..0x4b
    "UGET", "USETV", "USETS", "USETN", "USETP", "UCLO", "FNEW",
    # 0x4c..0x59
    "TNEW", "TDUP", "GGET", "GSET",
    "TGETV", "TGETS", "TGETB", "TGETR", "TGETR",
    "TSETV", "TSETS", "TSETB", "TSETM", "TSETR",
    # 0x5a..0x61
    "FUNCF", "IFUNCF", "JFUNCF", "FUNCV", "IFUNCV", "JFUNCV", "FUNCC", "FUNCCW",
)
AZ_TO_STD: tuple[int, ...] = tuple(STD_OP_ID[name] for name in AZ_OPS_9_8)


def read_uleb128(buf: bytes | memoryview, pos: int) -> tuple[int, int]:
    v = buf[pos]
    pos += 1
    if v >= 0x80:
        v &= 0x7F
        shift = 0
        while True:
            b = buf[pos]
            pos += 1
            shift += 7
            v |= (b & 0x7F) << shift
            if b < 0x80:
                break
    return v, pos


def write_uleb128(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def read_uleb128_33(buf: bytes | memoryview, pos: int) -> tuple[int, bool, int]:
    """读取 LuaJIT knum 首个 uleb128_33（最低位标记是否为双精度浮点）。"""
    b0 = buf[pos]
    pos += 1
    isnum = bool(b0 & 1)
    v = b0 >> 1
    if v >= 0x40:
        v &= 0x3F
        shift = -1
        while True:
            b = buf[pos]
            pos += 1
            shift += 7
            v |= (b & 0x7F) << shift
            if b < 0x80:
                break
    return v, isnum, pos


def decrypt_lua_str(raw: bytes) -> bytes:
    """解密碧蓝 9.8.x LuaJIT 字节码中的字符串常量。"""
    return bytes((~(b ^ (i & 0xFF))) & 0xFF for i, b in enumerate(raw))


def _convert_ktabk(buf: bytes, pos: int, out: bytearray) -> int:
    tp, pos = read_uleb128(buf, pos)
    out.extend(write_uleb128(tp))
    if tp >= 5:
        slen = tp - 5
        out.extend(decrypt_lua_str(buf[pos:pos + slen]))
        pos += slen
    elif tp == 3:
        v, pos = read_uleb128(buf, pos)
        out.extend(write_uleb128(v))
    elif tp == 4:
        lo, pos = read_uleb128(buf, pos)
        hi, pos = read_uleb128(buf, pos)
        out.extend(write_uleb128(lo))
        out.extend(write_uleb128(hi))
    elif tp > 4:
        raise ValueError(f"未知 ktabk 类型: {tp}")
    return pos


def convert_az_bytecode(buf: bytes, op_map: tuple[int, ...] = AZ_TO_STD) -> bytes:
    """将单个碧蓝 9.8.x LuaJIT 字节码文件转换为标准 LuaJIT 2.1 字节码。"""
    if len(buf) < 5 or buf[:4] != b"\x1bLJ\x02":
        raise ValueError(f"非预期的 LuaJIT 2.1 字节码文件头: {buf[:8]!r}")

    pos = 4
    h_flags, pos = read_uleb128(buf, pos)
    out = bytearray(b"\x1bLJ\x02")
    out.extend(write_uleb128(h_flags))

    is_stripped = bool(h_flags & 2)
    if not is_stripped:
        clen, pos = read_uleb128(buf, pos)
        out.extend(write_uleb128(clen))
        out.extend(buf[pos:pos + clen])
        pos += clen

    op_limit = len(op_map)
    while pos < len(buf):
        plen, pos = read_uleb128(buf, pos)
        if plen == 0:
            out.append(0)
            break
        proto_end = pos + plen
        if proto_end > len(buf):
            raise ValueError(f"Proto 越界: end={proto_end} > len={len(buf)}")

        raw0 = buf[pos]
        raw1 = buf[pos + 1]
        raw2 = buf[pos + 2]
        raw3 = buf[pos + 3]
        pos += 4

        framesize = raw0
        flags = framesize ^ raw1
        numparams = flags ^ raw2
        sizeuv = numparams ^ raw3

        sizekn, pos = read_uleb128(buf, pos)
        sizekgc, pos = read_uleb128(buf, pos)
        sizebc_m1, pos = read_uleb128(buf, pos)

        if not is_stripped:
            raise NotImplementedError("暂未遇到非 stripped 字节码，需核对调试信息段格式")

        pout = bytearray()
        pout.append(flags)
        pout.append(numparams)
        pout.append(framesize)
        pout.append(sizeuv)
        pout.extend(write_uleb128(sizekgc))
        pout.extend(write_uleb128(sizekn))
        pout.extend(write_uleb128(sizebc_m1))

        # 1. 指令流
        bc_len = sizebc_m1 * 4
        bc_bytes = bytearray(buf[pos:pos + bc_len])
        pos += bc_len
        for i in range(sizebc_m1):
            off = i * 4
            az_op = bc_bytes[off]
            if az_op >= op_limit:
                raise ValueError(f"未知指令码 0x{az_op:02x}")
            bc_bytes[off] = op_map[az_op]
            bc_bytes[off + 1] = (~bc_bytes[off + 1]) & 0xFF
            bc_bytes[off + 3] ^= i & 0xFF
        pout.extend(bc_bytes)

        # 2. Upvalue 引用
        uv_len = sizeuv * 2
        pout.extend(buf[pos:pos + uv_len])
        pos += uv_len

        # 3. 数值常量 knum（碧蓝在 kgc 之前，标准 LuaJIT 在 kgc 之后）
        knum_start = pos
        for _ in range(sizekn):
            _, isnum, pos = read_uleb128_33(buf, pos)
            if isnum:
                _, pos = read_uleb128(buf, pos)
        knum_bytes = buf[knum_start:pos]

        # 4. GC 常量 kgc
        kgc_out = bytearray()
        for _ in range(sizekgc):
            tp, pos = read_uleb128(buf, pos)
            kgc_out.extend(write_uleb128(tp))
            if tp >= 5:
                slen = tp - 5
                kgc_out.extend(decrypt_lua_str(buf[pos:pos + slen]))
                pos += slen
            elif tp == 1:
                nhash, pos = read_uleb128(buf, pos)
                narray, pos = read_uleb128(buf, pos)
                kgc_out.extend(write_uleb128(narray))
                kgc_out.extend(write_uleb128(nhash))
                for _ in range(narray):
                    pos = _convert_ktabk(buf, pos, kgc_out)
                for _ in range(nhash):
                    pos = _convert_ktabk(buf, pos, kgc_out)
                    pos = _convert_ktabk(buf, pos, kgc_out)
            elif tp == 0:
                pass
            elif tp in (2, 3):
                lo, pos = read_uleb128(buf, pos)
                hi, pos = read_uleb128(buf, pos)
                kgc_out.extend(write_uleb128(lo))
                kgc_out.extend(write_uleb128(hi))
            elif tp == 4:
                for _ in range(4):
                    v, pos = read_uleb128(buf, pos)
                    kgc_out.extend(write_uleb128(v))
            else:
                raise ValueError(f"未知 kgc 类型: {tp}")

        if pos != proto_end:
            raise ValueError(f"Proto 长度不匹配: pos={pos}, expected={proto_end}")

        pout.extend(kgc_out)
        pout.extend(knum_bytes)

        out.extend(write_uleb128(len(pout)))
        out.extend(pout)

    return bytes(out)


def split_sharecfgdata_protos(raw: bytes) -> list[bytes]:
    """将 sharecfgdata/* 的流式字节码切分为单个完整的碧蓝字节码块列表。"""
    chunks: list[bytes] = []
    pos = 0
    total = len(raw)
    while pos < total:
        plen, next_pos = read_uleb128(raw, pos)
        if plen == 0:
            break
        end = next_pos + plen
        if end > total:
            raise ValueError(f"sharecfgdata proto 越界: end={end} > total={total}")
        chunks.append(b"\x1bLJ\x02\x02" + raw[pos:end] + b"\x00")
        pos = end
    return chunks


def verify_tolua_opcode_signature(so_bytes: bytes) -> int | None:
    """在 libtolua.so 中查找当前 9.8.x 的 lj_bc_mode 签名偏移，用于检测大版本是否重排指令表。"""
    # KSTR..KNIL 的低 11 位特征序列（与 MM__MAX 无关）
    kstr_low11 = (0x501, 0x701, 0x381, 0x481, 0x401, 0x102)
    vals = struct.unpack_from(f"<{len(so_bytes) // 2}H", so_bytes, 0)
    for i in range(6, len(vals) - 91):
        if tuple(vals[i + k] & 0x7FF for k in range(6)) == kstr_low11:
            return (i - 6) * 2
    return None
