// WXPayMon.m — v1.0 — 注入微信的「赞赏到账监控」（TrollFools dylib）
// 机制（全部使用公开/系统 API，无需越狱权限）：
//   1) 定时扫描「本 App（微信）在通知中心已送达的通知」getDeliveredNotifications
//   2) 挂钩 UNUserNotificationCenter 的通知创建 / 清除方法，实时捕获
//   3) 命中「到账」文案 → 解析金额 → 通知ID去重 → POST 上报 wcg-bot /autopay/notify（x-pay-key）
//   4) 日志：本地文件 + 远程（/tb-blog，便于远程排障）
// 编译：见 .github/workflows/build-wxpaymon.yml（Ubuntu 交叉编译 + ldid）
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <UserNotifications/UserNotifications.h>
#import <objc/runtime.h>
#import <stdarg.h>

static NSString *const kVer = @"1.0";
static NSString *const kDefURL = @"https://wcg-bot.themebox.ccwu.cc/autopay/notify";
static NSString *const kDefKey = @"8fb453038d620509736e10d3693abf386ab4a7992fec721b";
static NSString *const kLogURL = @"https://t.themebox.ccwu.cc/tb-blog?key=tbrelay-7f3a9c";

static dispatch_queue_t gQ = NULL;
static NSString *gLogPath = NULL;
static NSString *gStatePath = NULL;
static NSMutableDictionary *gCfg = nil;
static NSMutableArray *gSeen = nil;
static NSMutableDictionary *gSeenIdx = nil;
static NSMutableSet *gPending = nil;
static BOOL gSeeded = NO;
static BOOL gScanning = NO;
static NSTimeInterval gLastRemLog = 0;

#pragma mark - 日志

static void wxlog(NSString *fmt, ...) {
    @autoreleasepool {
        va_list ap; va_start(ap, fmt);
        NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
        va_end(ap);
        NSString *line = [NSString stringWithFormat:@"%@ %@\n", [NSDate date], s];
        if (gLogPath) {
            NSFileHandle *h = [NSFileHandle fileHandleForWritingAtPath:gLogPath];
            if (h) {
                @try { [h seekToEndOfFile]; [h writeData:[line dataUsingEncoding:NSUTF8StringEncoding]]; [h closeFile]; }
                @catch (NSException *e) {}
            } else {
                [line writeToFile:gLogPath atomically:YES encoding:NSUTF8StringEncoding error:NULL];
            }
        }
    }
}

static void remlog(NSString *ev, NSDictionary *data) {
    @autoreleasepool {
        if (!gCfg || ![gCfg[@"remoteLog"] boolValue]) return;
        NSTimeInterval now = [NSDate date].timeIntervalSince1970;
        if (now - gLastRemLog < 2.0) return;
        gLastRemLog = now;
        NSMutableDictionary *d = [(data ?: @{}) mutableCopy];
        d[@"v"] = kVer;
        d[@"bid"] = [NSBundle mainBundle].bundleIdentifier ?: @"";
        NSDictionary *body = @{@"action": [@"wxpm." stringByAppendingString:ev], @"data": d};
        NSURL *u = [NSURL URLWithString:kLogURL];
        if (!u) return;
        NSMutableURLRequest *r = [NSMutableURLRequest requestWithURL:u];
        r.HTTPMethod = @"POST";
        r.timeoutInterval = 15;
        [r setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
        r.HTTPBody = [NSJSONSerialization dataWithJSONObject:body options:0 error:NULL];
        NSURLSessionDataTask *t = [[NSURLSession sharedSession] dataTaskWithRequest:r
            completionHandler:^(NSData *d2, NSURLResponse *rp, NSError *e2) {}];
        [t resume];
    }
}

#pragma mark - 状态 / 配置

static void saveState(void) {
    if (!gStatePath) return;
    if (gSeen.count > 800) [gSeen removeObjectsInRange:NSMakeRange(0, gSeen.count - 800)];
    NSDictionary *j = @{@"seen": gSeen, @"seeded": @(gSeeded)};
    NSData *d = [NSJSONSerialization dataWithJSONObject:j options:0 error:NULL];
    [d writeToFile:gStatePath atomically:YES];
}

static void markSeen(NSString *ident) {
    if (!ident.length) return;
    if (!gSeenIdx[ident]) { gSeenIdx[ident] = @1; [gSeen addObject:ident]; }
}

static void loadAll(void) {
    NSString *home = NSHomeDirectory();
    gLogPath = [home stringByAppendingPathComponent:@"Documents/wxpaymon.log"];
    gStatePath = [home stringByAppendingPathComponent:@"Library/Caches/wxpaymon_state.json"];
    gSeen = [NSMutableArray array];
    gSeenIdx = [NSMutableDictionary dictionary];
    NSData *d = [NSData dataWithContentsOfFile:gStatePath];
    if (d) {
        id j = [NSJSONSerialization JSONObjectWithData:d options:0 error:NULL];
        if ([j isKindOfClass:NSDictionary.class]) {
            id arr = ((NSDictionary *)j)[@"seen"];
            if ([arr isKindOfClass:NSArray.class]) {
                for (id x in arr) {
                    if ([x isKindOfClass:NSString.class]) { gSeenIdx[x] = @1; [gSeen addObject:x]; }
                }
            }
            gSeeded = [((NSDictionary *)j)[@"seeded"] boolValue];
        }
    }
    NSMutableDictionary *c = [@{
        @"url": kDefURL,
        @"key": kDefKey,
        @"dryRun": @NO,
        @"remoteLog": @YES,
        @"interval": @8
    } mutableCopy];
    NSData *cd = [NSData dataWithContentsOfFile:[home stringByAppendingPathComponent:@"Documents/wxpaymon.json"]];
    if (cd) {
        id j = [NSJSONSerialization JSONObjectWithData:cd options:0 error:NULL];
        if ([j isKindOfClass:NSDictionary.class]) [c addEntriesFromDictionary:j];
    }
    gCfg = c;
}

#pragma mark - 金额识别

static NSArray *wxpmPatterns(void) {
    static NSArray *p = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        p = @[
            @"二维码赞赏到账\\s*([0-9.]+)\\s*元",
            @"个人收款码到账\\s*[¥￥]\\s*([0-9.]+)",
            @"收款到账通知\\s*[¥￥]?\\s*([0-9.]+)"
        ];
    });
    return p;
}

static double amountIn(NSString *text) {
    if (!text.length) return -1;
    for (NSString *ps in wxpmPatterns()) {
        NSRegularExpression *re = [NSRegularExpression regularExpressionWithPattern:ps options:0 error:NULL];
        if (!re) continue;
        NSTextCheckingResult *m = [re firstMatchInString:text options:0 range:NSMakeRange(0, text.length)];
        if (m && m.numberOfRanges > 1) {
            NSString *g = [text substringWithRange:[m rangeAtIndex:1]];
            double v = [g doubleValue];
            if (v > 0) return v;
        }
    }
    return -1;
}

static BOOL looksLikePayText(NSString *text) {
    if (!text.length) return NO;
    return ([text rangeOfString:@"到账"].location != NSNotFound) ||
           ([text rangeOfString:@"收款"].location != NSNotFound) ||
           ([text rangeOfString:@"赞赏"].location != NSNotFound);
}

#pragma mark - 上报

static void postPays(NSArray *pays, void (^done)(BOOL ok, NSString *info)) {
    NSURL *u = [NSURL URLWithString:gCfg[@"url"]];
    if (!u) { done(NO, @"URL 无效"); return; }
    NSMutableURLRequest *r = [NSMutableURLRequest requestWithURL:u];
    r.HTTPMethod = @"POST";
    r.timeoutInterval = 25;
    [r setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    [r setValue:gCfg[@"key"] forHTTPHeaderField:@"x-pay-key"];
    [r setValue:[@"wxpaymon/" stringByAppendingString:kVer] forHTTPHeaderField:@"User-Agent"];
    NSDictionary *body = @{@"pays": pays, @"at": @((long)[NSDate date].timeIntervalSince1970)};
    r.HTTPBody = [NSJSONSerialization dataWithJSONObject:body options:0 error:NULL];
    NSURLSessionDataTask *t = [[NSURLSession sharedSession] dataTaskWithRequest:r
        completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
            NSInteger code = [(NSHTTPURLResponse *)resp statusCode];
            NSString *txt = data ? ([[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] ?: @"") : @"";
            if (!err && code == 200) {
                done(YES, txt.length > 200 ? [txt substringToIndex:200] : txt);
            } else {
                done(NO, err ? err.localizedDescription :
                     [NSString stringWithFormat:@"HTTP %ld %@", (long)code, txt.length > 140 ? [txt substringToIndex:140] : @""]);
            }
        }];
    [t resume];
}

#pragma mark - 核心：处理一条“通知”

static void considerPay(NSString *ident, NSString *text, NSTimeInterval when) {
    if (!ident.length || !text.length) return;
    if (gSeenIdx[ident] || [gPending containsObject:ident]) return;
    if (!gSeeded) { markSeen(ident); saveState(); return; } // 基线期先吞掉
    double amt = amountIn(text);
    if (amt <= 0) return;
    [gPending addObject:ident];
    NSString *stext = text.length > 120 ? [text substringToIndex:120] : text;
    NSDictionary *pay = @{
        @"id": ident,
        @"text": text,
        @"amt": @(amt),
        @"t": @(when > 0 ? when : [NSDate date].timeIntervalSince1970)
    };
    wxlog(@"NEW ¥%.2f | %@ | %@", amt, stext, ident);
    remlog(@"new", @{@"amt": @(amt), @"id": ident, @"text": stext});
    if ([gCfg[@"dryRun"] boolValue]) {
        markSeen(ident);
        [gPending removeObject:ident];
        saveState();
        wxlog(@"dryRun: 未上报");
        return;
    }
    postPays(@[pay], ^(BOOL ok, NSString *info) {
        dispatch_async(gQ, ^{
            [gPending removeObject:ident];
            if (ok) {
                markSeen(ident);
                saveState();
                wxlog(@"POST OK: %@", info);
                remlog(@"ok", @{@"info": info});
            } else {
                wxlog(@"POST FAIL（下轮自动重试）: %@", info);
                remlog(@"fail", @{@"info": info});
            }
        });
    });
}

#pragma mark - 扫描

static void scan(NSString *why) {
    if (gScanning) return;
    gScanning = YES;
    UNUserNotificationCenter *c = [UNUserNotificationCenter currentNotificationCenter];
    if (!c) { gScanning = NO; return; }
    [c getDeliveredNotificationsWithCompletionHandler:^(NSArray<UNNotification *> *notes) {
        dispatch_async(gQ, ^{
            gScanning = NO;
            NSInteger matched = 0;
            for (UNNotification *n in notes) {
                @try {
                    UNNotificationRequest *req = n.request;
                    UNNotificationContent *ct = req.content;
                    NSString *text = [NSString stringWithFormat:@"%@ %@ %@", ct.title ?: @"", ct.subtitle ?: @"", ct.body ?: @""];
                    if (!looksLikePayText(text)) continue;
                    if (amountIn(text) <= 0) continue;
                    matched++;
                    if (!gSeeded) {
                        markSeen(req.identifier);
                    } else {
                        considerPay(req.identifier, text, n.date.timeIntervalSince1970);
                    }
                } @catch (NSException *e) {}
            }
            if (!gSeeded) {
                gSeeded = YES;
                saveState();
                wxlog(@"基线完成：当前通知 %lu 条（命中 %ld 条已忽略）", (unsigned long)notes.count, (long)matched);
                remlog(@"seed", @{@"n": @(matched)});
            } else if (matched > 0) {
                wxlog(@"scan(%@): 通知 %lu 条，命中 %ld 条", why, (unsigned long)notes.count, (long)matched);
            }
        });
    }];
}

#pragma mark - 钩子（通知创建 / 清除）

static IMP gOrigAdd = NULL;
static IMP gOrigRmIds = NULL;
static IMP gOrigRmAll = NULL;

static void hookAdd(id self, SEL _cmd, id req, id completion) {
    if (gOrigAdd) ((void (*)(id, SEL, id, id))gOrigAdd)(self, _cmd, req, completion);
    @try {
        UNNotificationRequest *r = (UNNotificationRequest *)req;
        UNNotificationContent *ct = r.content;
        NSString *text = [NSString stringWithFormat:@"%@ %@ %@", ct.title ?: @"", ct.subtitle ?: @"", ct.body ?: @""];
        if (looksLikePayText(text) && amountIn(text) > 0) {
            NSString *ident = r.identifier;
            NSTimeInterval d = [NSDate date].timeIntervalSince1970;
            dispatch_async(gQ, ^{ considerPay(ident, text, d); });
        }
    } @catch (NSException *e) {}
}

static void hookRmIds(id self, SEL _cmd, id ids) {
    @try { dispatch_async(gQ, ^{ scan(@"pre-rm"); }); } @catch (NSException *e) {}
    if (gOrigRmIds) ((void (*)(id, SEL, id))gOrigRmIds)(self, _cmd, ids);
}

static void hookRmAll(id self, SEL _cmd) {
    @try { dispatch_async(gQ, ^{ scan(@"pre-rmall"); }); } @catch (NSException *e) {}
    if (gOrigRmAll) ((void (*)(id, SEL))gOrigRmAll)(self, _cmd);
}

static void installHooks(void) {
    Class c = NSClassFromString(@"UNUserNotificationCenter");
    if (!c) { wxlog(@"hook 失败: UNUserNotificationCenter 不存在"); return; }
    Method m1 = class_getInstanceMethod(c, NSSelectorFromString(@"addNotificationRequest:withCompletionHandler:"));
    if (m1) gOrigAdd = method_setImplementation(m1, (IMP)hookAdd);
    Method m2 = class_getInstanceMethod(c, NSSelectorFromString(@"removeDeliveredNotificationsWithIdentifiers:"));
    if (m2) gOrigRmIds = method_setImplementation(m2, (IMP)hookRmIds);
    Method m3 = class_getInstanceMethod(c, NSSelectorFromString(@"removeAllDeliveredNotifications"));
    if (m3) gOrigRmAll = method_setImplementation(m3, (IMP)hookRmAll);
    wxlog(@"hooks: add=%d rmIds=%d rmAll=%d", gOrigAdd != NULL, gOrigRmIds != NULL, gOrigRmAll != NULL);
}

#pragma mark - 入口

__attribute__((constructor)) static void wxpm_init(void) {
    @autoreleasepool {
        @try {
            NSBundle *mb = [NSBundle mainBundle];
            NSString *bid = mb.bundleIdentifier ?: @"";
            if ([[mb bundlePath].pathExtension isEqualToString:@"appex"]) return; // 跳过扩展进程
            if (!([bid hasPrefix:@"com.tencent.xin"] || [bid hasPrefix:@"com.tencent.wx"])) return;
            gQ = dispatch_queue_create("wxpm.q", DISPATCH_QUEUE_SERIAL);
            gPending = [NSMutableSet set];
            loadAll();
            installHooks();
            wxlog(@"WXPayMon %@ 已加载 | %@", kVer, bid);
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                @try {
                    remlog(@"boot", @{
                        @"ios": [[UIDevice currentDevice] systemVersion] ?: @"",
                        @"model": [[UIDevice currentDevice] model] ?: @""
                    });
                    [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidBecomeActiveNotification
                        object:nil queue:[NSOperationQueue mainQueue]
                        usingBlock:^(NSNotification *n) {
                            dispatch_async(gQ, ^{ scan(@"active"); });
                        }];
                    dispatch_source_t t = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, gQ);
                    double iv = [gCfg[@"interval"] doubleValue];
                    if (iv < 4) iv = 8;
                    dispatch_source_set_timer(t,
                        dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)),
                        (uint64_t)(iv * NSEC_PER_SEC),
                        (uint64_t)(1.0 * NSEC_PER_SEC));
                    static int cnt = 0;
                    dispatch_source_set_event_handler(t, ^{
                        cnt++;
                        if (cnt % 150 == 0) remlog(@"hb", @{@"seen": @(gSeen.count), @"seeded": @(gSeeded)});
                        scan(@"tick");
                    });
                    dispatch_resume(t);
                } @catch (NSException *e) {}
            });
        } @catch (NSException *e) {}
    }
}
