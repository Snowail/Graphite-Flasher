# Graphite Flasher

Graphite 的独立本地刷机与设备备份向导。浏览器界面提供原厂、现有
OpenWrt/ImmortalWrt 与 Graphite U-Boot 恢复三种入口；管理账号由设备所有者自行提供。
支持核验设备布局、原厂备份、校准与身份分区、匹配发行包、恢复模式及首次配置交接。

## 当前公开版本：备份、安装准备与精确 FIP 更新

- Windows、macOS、Linux：图形界面、独立直连接口检查、支持机型的备份与发行包预检。
- 标准 Nokia XG-040G-MD：已在隔离样机完成原厂→Graphite 流程的工程验证。
  原厂自动迁移需进一步硬件登记；现已提供已安装系统的精确 FIP-only 引导更新命令行。
- 已有 Graphite 固件：请在固件的「备份与更新」升级系统。
- 精确已安装系统引导更新通过固定 SSH 主机密钥和同一局域网运行，使用专用命令行。
  原厂自动迁移与其原生写入平台仍独立登记，当前保留原门禁。

## 使用

安装 Python 3.10+，从项目目录双击 Windows 的 `Graphite-Flasher.cmd`，
或在 macOS / Linux 运行 `sh start.command`。正式签名包预检需
`python3 -m pip install -r requirements-release.txt`。
助手只在本机监听；关闭启动窗口退出。详情见 [中文操作指南](GUIDE.zh-CN.md)；
开发者见 [发行登记](PRODUCTION-RELEASE.md)。

相关项目： [Graphite 固件](https://github.com/Snowail/PonWrt-Graphite) ·
[Graphite U-Boot](https://github.com/Snowail/Graphite-U-Boot)

## 开发测试

```sh
python3 -m unittest discover -s tests -v
```
原厂采集器和迁移 helper 对应源码分别见 `collector/source/`、
`bootstrap-src/`，第三方 GPL-2.0-only 许可见各目录。


## 许可证

本项目（包括 Python、HTML、文档和测试源码）按 GPL-2.0-only 许可发布。
完整许可证见 [LICENSE](LICENSE)，第三方归属和独立组件许可见 [NOTICE](NOTICE.md)。


## 已安装系统的 Graphite U-Boot 更新

标准 Nokia XG-040G-MD 现提供精确 FIP-only 更新。使用 upgrade_uboot.py
默认只执行备份和预检；匹配已实测引导组合后，增加 --execute 并明确确认，
仅更新静态 FIP 卷。原 BL2、校准、身份和系统保持原样。详见
[现有系统安装与引导更新](EXISTING-OPENWRT.md)。

发行公钥：[release-keys/flasher-ed25519-public.raw](release-keys/flasher-ed25519-public.raw)，
SHA256 ad04b813e7e1b6536dd8f1877c03d2c157d86e909180100450c7902365371076。
