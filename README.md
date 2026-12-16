# azurlane-extractor

碧蓝航线国服（CN）热更 Lua 脚本自动提取与增量反编译工具，专为配合 `AzurLaneLuaScripts` 与 ALAS 活动适配打造。

## 核心特点

- **直连国服官方网关与 CDN**：无需开模拟器或下载数 GB 的完整游戏包，仅拉取 `scripts32`（约 40 MB）和发生变化的 `sharecfgdata/*` 流式配置表。
- **全开源跨平台解包链路**：
  1. `DigitalSea_Scipio` AssetBundle 解密（自动编译便携 C 共享库，40 MB 仅需约 0.05 秒，无编译器时自动回退纯 Python）；
  2. `UnityPy` 解包 `UnityFS` 内的全部脚本字节码；
  3. 碧蓝 9.8.x 魔改 LuaJIT 字节码还原为标准 LuaJIT 2.1 字节码（支持主脚本与流式 `sharecfgdata/*`）；
  4. 内置 `AzurLaneTools/ljd` 多进程并行反编译，并修复了 LuaJIT UTF-8 标识符兼容问题。
- **MD5 增量缓存加速**：记录每个脚本文件的字节码 MD5，平时活动热更只反编译有变动的几十～几百个文件，**整轮更新仅需约 15～60 秒**。
- **双轨维护**：国服（`CN/`）高频自提，其他区服（`EN/JP/KR/TW`）继续定时同步上游 `AzurLaneTools/AzurLaneLuaScripts`。

## 快速使用（本机一键）

```powershell
# 1. 创建环境并安装
uv venv --python 3.12 .venv
uv pip install --python .venv\Scripts\python.exe -e .

# 2. 探测国服官方网关最新版本号与脚本包信息
.venv\Scripts\azl-extractor.exe check --with-scripts

# 3. 增量同步国服最新 Lua 到本地 AzurLaneLuaScripts 仓库
.venv\Scripts\azl-extractor.exe sync-cn `
  --repo F:\GitHub\AzurLaneLuaScripts `
  --state F:\GitHub\azurlane-extractor\cache\cn_state.json.gz
```

首次使用如果目标 `AzurLaneLuaScripts` 仓库已经和当前最新国服版本一致，可以先用 `seed-cache` 初始化 MD5 缓存（跳过首次全量 4.7 万文件反编译）：

```powershell
.venv\Scripts\azl-extractor.exe seed-cache `
  --repo F:\GitHub\AzurLaneLuaScripts `
  --state F:\GitHub\azurlane-extractor\cache\cn_state.json.gz
```

## GitHub Actions 自动机器人部署

仓库内的 `workflows_template/update-cn.yml` 为完整双轨工作流模板，将其复制到你的 `AzurLaneLuaScripts/.github/workflows/update.yml` 后：
- 每 15 分钟自动探测一次国服网关（无更新约 3 秒退出）；
- 检测到国服热更立即自动下载、增量反编译并推送 `CN/`、`versions/CN.txt`、`versions/CN.svg`；
- 同时从上游 `AzurLaneTools/AzurLaneLuaScripts` 同步 `EN/JP/KR/TW`（互不冲突）。

## 许可证说明

- 本工具本体代码采用 MIT 许可证。
- `third_party/ljd/` 来自 [AzurLaneTools/ljd](https://github.com/AzurLaneTools/ljd)，遵循其原始 GPLv3 许可证（详见 `third_party/ljd/LICENSE`）。
