# WXPayMon（注入微信版）· 赞赏到账监控 v1.0

原越狱版 paymon.py 的**“注入微信”移植版**：以 dylib 形式经 TrollFools 注入微信，
在微信进程内监控「赞赏到账」通知并上报 wcg-bot 自动充值。

## 原理（全部公开/系统 API，无需越狱权限）
1. **定时扫描**：`getDeliveredNotifications`（微信自己的已送达通知，公开 API）
2. **实时钩子**：挂钩 `UNUserNotificationCenter` 的通知创建 / 清除方法
3. **匹配**：三条到账正则（二维码赞赏到账X元 / 个人收款码到账¥X / 收款到账通知 ¥X）
4. **去重**：通知ID基线（首启建基线，旧通知不触发；持久化 800 条）
5. **上报**：POST `wcg-bot.themebox.ccwu.cc/autopay/notify`（x-pay-key）
6. **日志**：本地 `Documents/wxpaymon.log` + 远程 `/tb-blog`（wxpm.* 事件，便于远端排障）

## 配置（可选）
微信沙盒内 `Documents/wxpaymon.json`：
```json
{"url":"https://wcg-bot.themebox.ccwu.cc/autopay/notify","key":"<pay-key>","dryRun":false,"remoteLog":true,"interval":8}
```

## 安装
1. TrollFools → 选择「微信」→ 注入 `WXPayMon.dylib`
2. 杀掉微信重开（首批运行会建基线）
3. 保持微信通知开启 + **显示消息详情**（否则读不到金额）

## 限制（与旧系统同级）
- 通知必须真实送达（勿关微信通知）；预览隐藏时读不到金额
- 极端情况（通知被清 + 微信未醒过）可能漏 → 手补
- 重启手机后无需操作（跟随微信进程自动加载）

（由 Minis 生成 · 2027-01-03）
