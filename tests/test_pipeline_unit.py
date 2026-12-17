"""azurlane-extractor 核心单元测试。"""

from __future__ import annotations

import unittest

from azl_extractor.ab_decrypt import decrypt_assetbundle_py
from azl_extractor.bc_convert import (
    AZ_TO_STD,
    STD_OP_ID,
    convert_az_bytecode,
    decrypt_lua_str,
    read_uleb128,
    split_sharecfgdata_protos,
    write_uleb128,
)
from azl_extractor.gateway import (
    ALL_SERVERS,
    filter_script_entries,
    get_server_config,
    normalize_server,
    parse_az_version,
    parse_hashes_csv,
)


class TestExtractorCore(unittest.TestCase):
    def test_server_normalization_and_configs(self) -> None:
        self.assertEqual(normalize_server("cn"), "CN")
        self.assertEqual(normalize_server("zh-CN"), "CN")
        self.assertEqual(normalize_server("en-US"), "EN")
        self.assertEqual(normalize_server("ja-JP"), "JP")
        self.assertEqual(normalize_server("ko-KR"), "KR")
        self.assertEqual(normalize_server("zh-TW"), "TW")
        for srv in ALL_SERVERS:
            cfg = get_server_config(srv)
            self.assertEqual(cfg.code, srv)
            self.assertTrue(cfg.gateways)
            self.assertTrue(cfg.cdn_bases)
        with self.assertRaises(ValueError):
            normalize_server("XX")

    def test_parse_az_version(self) -> None:
        self.assertEqual(parse_az_version("$azhash$9$8$166$1f730e90bbef6cef"), "9.8.166")
        with self.assertRaises(ValueError):
            parse_az_version("invalid")

    def test_parse_and_filter_hashes_csv(self) -> None:
        csv_text = (
            "scripts32,40871888,c5011d6f151208974e48a7918e2591d4\n"
            "scripts64,40919052,45ae11913d05647eea2d5b09868832c1\n"
            "sharecfgdata/chapter_template,4660630,db182cc7bca59a34ce811a31f2b57fa5\n"
            "char/test,100,deadbeef\n"
        )
        entries = parse_hashes_csv(csv_text)
        self.assertEqual(len(entries), 4)
        selected = filter_script_entries(entries)
        self.assertEqual(set(selected.keys()), {"scripts32", "sharecfgdata/chapter_template"})

    def test_uleb128_roundtrip(self) -> None:
        for v in (0, 1, 127, 128, 300, 16384, 65535, 1234567):
            enc = write_uleb128(v)
            dec, pos = read_uleb128(enc, 0)
            self.assertEqual(dec, v)
            self.assertEqual(pos, len(enc))

    def test_decrypt_lua_str(self) -> None:
        # "0" -> 0x30 ^ 0xFF = 0xCF
        self.assertEqual(decrypt_lua_str(bytes([0xCF])), b"0")
        # "TEST_MOVE_CARD"
        enc = bytes.fromhex("abbbaea8a4b7b6aeb2a9b6b5a1b6")
        self.assertEqual(decrypt_lua_str(enc), b"TEST_MOVE_CARD")

    def test_opcode_table_anchors(self) -> None:
        # 已在 9.8.166 localconfig/hotfix 中实测验证的关键指令映射
        self.assertEqual(AZ_TO_STD[0x06], STD_OP_ID["KSTR"])
        self.assertEqual(AZ_TO_STD[0x08], STD_OP_ID["KSHORT"])
        self.assertEqual(AZ_TO_STD[0x0A], STD_OP_ID["KPRI"])
        self.assertEqual(AZ_TO_STD[0x4E], STD_OP_ID["GGET"])
        self.assertEqual(AZ_TO_STD[0x4F], STD_OP_ID["GSET"])
        self.assertEqual(AZ_TO_STD[0x32], STD_OP_ID["RET0"])

    def test_split_sharecfgdata_protos(self) -> None:
        p1 = b"\x03ABC"
        p2 = b"\x02XY"
        chunks = split_sharecfgdata_protos(p1 + p2)
        self.assertEqual(chunks, [b"\x1bLJ\x02\x02\x03ABC\x00", b"\x1bLJ\x02\x02\x02XY\x00"])

    def test_convert_az_bytecode_rejects_bad_header(self) -> None:
        with self.assertRaises(ValueError):
            convert_az_bytecode(b"BAD!")

    def test_decrypt_assetbundle_py_rejects_short_data(self) -> None:
        with self.assertRaises(ValueError):
            decrypt_assetbundle_py(b"short")


if __name__ == "__main__":
    unittest.main()
