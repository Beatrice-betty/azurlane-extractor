# azurlane-extractor

碧蓝航线全区服（**CN / EN / JP / KR / TW**）热更 Lua 脚本自动提取与增量反编译工具，彻底摆脱上游 `AzurLaneTools` 闭源机器人延迟，专为配合 `AzurLaneLuaScripts` 与 ALAS 活动适配打造。

## 核心特点

- **全五服直连官方网关与 CDN**：支持 `CN`、`EN`、`JP`、`KR`、`TW`，无需开模拟器或下载数 GB 的完整游戏包，仅拉取 `scripts32`（约 37～40 MB）和发生变化的 `sharecfgdata/*` 流式配置表。
- **全开源跨平台解包链路**：
  1. `DigitalSea_Scipio` AssetBundle 解密（自动编译便携 C 共享库，40 MB 仅需约 0.05 秒，无编译器时自动回退纯 Python）；
  2. `UnityPy` 解包 `UnityFS` 内的全部脚本字节码；
  3. 碧蓝魔改 LuaJIT 字节码还原为标准 LuaJIT 2.1 字节码（支持主脚本与流式 `sharecfgdata/*`）；
  4. 内置 `AzurLaneTools/ljd` 多进程并行反编译，修复了非 ASCII 全局符号触发 `AssertionError`（如 CN 9.8.166 `activity_template.lua`）与深层敏感词表递归超限问题，同时保持与上游逐字节一致的格式。
- **MD5 增量缓存加速**：按区服记录 4.7 万个脚本的字节码 MD5，平时活动热更只反编译有变动的几十～几百个文件。

## 快速使用（本机一键）

```powershell
# 1. 创建环境并安装
uv venv --python 3.12 .venv
uv pip install --python .venv\Scripts\python.exe -e .

# 2. 一次探测全部五服官方网关最新版本（约 1 秒）
.venv\Scripts\azl-extractor.exe check --server ALL

# 3. 增量同步指定服（或全部五服）最新热更 Lua 到本地 AzurLaneLuaScripts
.venv\Scripts\azl-extractor.exe sync `
  --server CN `
  --repo F:\GitHub\AzurLaneLuaScripts `
  --state-dir F:\GitHub\azurlane-extractor\cache

# 同步全部五服：
.venv\Scripts\azl-extractor.exe sync `
  --server ALL `
  --repo F:\GitHub\AzurLaneLuaScripts `
  --state-dir F:\GitHub\azurlane-extractor\cache
```

首次使用若本地 `AzurLaneLuaScripts` 仓库版本已和官网一致，程序会自动执行 `seed-cache`（单服约 10～35 秒）初始化 MD5 缓存，跳过无意义的 4.7 万文件冷反编译。

## GitHub Actions 自动机器人部署

仓库内的 `workflows_template/update-all.yml` 为全五服单任务自动化工作流模板：
- **周三、周四维护高峰窗口**（北京时间 13:07～21:52）每 **15 分钟**自动巡检全部五服，开服/放包第一时间入库；
- **其余日期**（周一/二/五/六/日）仅在北京时间 **15:15、16:15、17:15** 各巡检一次，克制不浪费；
- **随时一键手动触发**（`Run workflow` 可指定单服如 `CN` 或 `ALL`），或在本地直接运行 `azl-extractor sync` 供 ALAS 立刻提取活动地图。

## 许可证说明

- 本工具本体代码采用 MIT 许可证。
- `third_party/ljd/` 来自 [AzurLaneTools/ljd](https://github.com/AzurLaneTools/ljd)，遵循其原始 GPLv3 许可证（详见 `third_party/ljd/LICENSE`）。
