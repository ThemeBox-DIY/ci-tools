# PayMon TS（巨魔版·赞赏到账监控）

原越狱版 `paymon.py`（deb + launchd 守护）的**巨魔（TrollStore）单 App 移植版**：
无越狱环境下，用一个 App 实现"轮询通知库 → 识别赞赏到账 → 上报 wcg-bot → 自动充值"。

## 结构
- `main.swift` — App 全部源码（Swift 单文件）
- `Info.plist` / `PayMon.entitlements` — 打包配置（含 no-sandbox 权限，用于读取系统通知库）
- `Icon60@2x.png` / `Icon60@3x.png` — 图标
- `.github/workflows/build-paytroll.yml` — 云端编译（GitHub macOS runner → 未签名 IPA）

## 编译
推送到仓库后手动跑 workflow（或 push 触发），产物 `PayMon.ipa` 在 Actions artifact。

## 安装（TrollStore）
1. 下载 `PayMon.ipa` → 用 TrollStore 打开安装
2. 打开 App → 监控开关 ON（默认自动建"基线"，旧通知不会误触发）
3. 后台保活默认开（静默音频）——离开 App 后仍持续监听
4. 重启手机后需手动打开一次 App（无越狱无开机自启）

## 测试
- 试运行（dryRun）打开时只匹配不上报，看日志即可验证识别
- 真实测试：给自己赞赏码付一笔小金额 → 日志出现「🆕 新到账」→「✔ 上报成功」
- 「复制诊断」把日志发回排查

## 注意
- 读取的是系统"已送达通知"库（/var/mobile/Library/UserNotifications），与通知中心保持一致
- 含上报密钥（x-pay-key），IPA 请勿公开传播
- iOS 26 适配：微信容器 UUID 与通知库目录自动发现，无需手工填写

（由 Minis 生成 · 2027-01-02 · Ubuntu 交叉编译版）
