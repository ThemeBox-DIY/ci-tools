// main.m — WCG PayMon (TrollStore Edition) v2.0 — Objective-C (Ubuntu cross-build)
// 赞赏到账监控 → 自动充值上报。原越狱版 paymon.py 的移植：轮询通知库 → 匹配到账 → 上报 wcg-bot
#import <UIKit/UIKit.h>
#import <AVFoundation/AVFoundation.h>
#import <Foundation/Foundation.h>

#pragma mark - Log

@interface PLog : NSObject
+ (instancetype)shared;
- (void)line:(NSString *)m;
- (NSArray<NSString *> *)recent:(NSInteger)n;
@end

@implementation PLog {
    dispatch_queue_t _q;
    NSMutableArray<NSString *> *_buf;
    NSString *_path;
}
+ (instancetype)shared {
    static PLog *s; static dispatch_once_t once;
    dispatch_once(&once, ^{ s = [PLog new]; });
    return s;
}
- (instancetype)init {
    self = [super init];
    _q = dispatch_queue_create("paymon.log", DISPATCH_QUEUE_SERIAL);
    _buf = [NSMutableArray array];
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject ?: NSTemporaryDirectory();
    _path = [docs stringByAppendingPathComponent:@"paymon.log"];
    NSString *old = [NSString stringWithContentsOfFile:_path encoding:NSUTF8StringEncoding error:NULL];
    if (old.length) {
        NSArray *lines = [old componentsSeparatedByString:@"\n"];
        NSInteger start = MAX(0, (NSInteger)lines.count - 200);
        for (NSInteger i = start; i < (NSInteger)lines.count; i++) {
            if (((NSString *)lines[i]).length) [_buf addObject:lines[i]];
        }
    }
    return self;
}
- (void)line:(NSString *)m {
    NSDateFormatter *f = [NSDateFormatter new]; f.dateFormat = @"HH:mm:ss";
    NSString *s = [NSString stringWithFormat:@"%@ %@", [f stringFromDate:[NSDate date]], m];
    dispatch_async(_q, ^{
        [self->_buf addObject:s];
        while (self->_buf.count > 400) [self->_buf removeObjectAtIndex:0];
        NSString *line = [s stringByAppendingString:@"\n"];
        NSFileHandle *h = [NSFileHandle fileHandleForWritingAtPath:self->_path];
        if (h) {
            [h seekToEndOfFile];
            [h writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
            [h closeFile];
        } else {
            [line writeToFile:self->_path atomically:YES encoding:NSUTF8StringEncoding error:NULL];
        }
    });
}
- (NSArray<NSString *> *)recent:(NSInteger)n {
    __block NSArray *r = @[];
    dispatch_sync(_q, ^{
        NSInteger c = (NSInteger)self->_buf.count;
        NSInteger start = MAX(0, c - n);
        r = [self->_buf subarrayWithRange:NSMakeRange(start, c - start)];
    });
    return r;
}
@end

#pragma mark - Minimal binary plist parser (keyed archives with UIDs)

@interface BPRef : NSObject
@property (nonatomic) uint32_t idx;
+ (instancetype)ref:(uint32_t)i;
@end
@implementation BPRef
+ (instancetype)ref:(uint32_t)i { BPRef *r = [BPRef new]; r.idx = i; return r; }
@end

@interface BPDict : NSObject
@property (nonatomic, strong) NSArray<NSArray *> *pairs;
@end
@implementation BPDict
@end

typedef struct {
    const uint8_t *b;
    size_t n;
    uint32_t *offs;
    uint32_t cnt;
    int refSize;
    uint32_t top;
} BPCtx;

static uint64_t bpRd(const uint8_t *p, int len) {
    uint64_t v = 0;
    for (int i = 0; i < len && i < 8; i++) v = (v << 8) | p[i];
    return v;
}

static size_t bpLen(const uint8_t *b, size_t n, int lo, size_t *p) {
    if (lo < 0x0f) return (size_t)lo;
    if (*p >= n) return 0;
    uint8_t m = b[*p]; (*p) += 1;
    int ln = m & 0x0f;
    if (ln > 8 || *p + ln > n) return 0;
    size_t v = (size_t)bpRd(b + *p, ln);
    *p += ln;
    return v;
}

static id bpObjRaw(BPCtx *c, uint32_t idx, NSMutableDictionary *memo, int depth);

static id bpResolve(BPCtx *c, id v, NSMutableDictionary *memo, int depth) {
    if (depth > 80 || !v) return nil;
    if ([v isKindOfClass:BPRef.class]) return bpResolve(c, bpObjRaw(c, ((BPRef *)v).idx, memo, depth + 1), memo, depth + 1);
    if ([v isKindOfClass:NSArray.class]) {
        NSMutableArray *o = [NSMutableArray array];
        for (id e in (NSArray *)v) {
            id r = bpResolve(c, e, memo, depth + 1);
            [o addObject:r ?: NSNull.null];
        }
        return o;
    }
    if ([v isKindOfClass:BPDict.class]) {
        NSMutableDictionary *d = [NSMutableDictionary dictionary];
        for (NSArray *pair in ((BPDict *)v).pairs) {
            id k = bpResolve(c, pair[0], memo, depth + 1);
            id val = bpResolve(c, pair[1], memo, depth + 1);
            if ([k isKindOfClass:NSString.class]) d[k] = (val ?: NSNull.null);
        }
        return d;
    }
    return v;
}

static id bpObjRaw(BPCtx *c, uint32_t idx, NSMutableDictionary *memo, int depth) {
    if (depth > 80 || idx >= c->cnt) return nil;
    NSNumber *key = @(idx);
    id got = memo[key]; if (got) return got;
    size_t p = c->offs[idx];
    if (p >= c->n) return nil;
    uint8_t marker = c->b[p]; p += 1;
    int hi = marker >> 4, lo = marker & 0x0f;
    id out = nil;
    switch (hi) {
        case 0x0:
            if (lo == 0x8) out = @NO; else if (lo == 0x9) out = @YES;
            break;
        case 0x1:
            out = @((int64_t)bpRd(c->b + p, MIN(lo, 8)));
            break;
        case 0x2: {
            if (lo == 4) { uint32_t u = (uint32_t)bpRd(c->b + p, 4); float f; memcpy(&f, &u, 4); out = @((double)f); }
            else if (lo == 8) { uint64_t u = bpRd(c->b + p, 8); double d; memcpy(&d, &u, 8); out = @(d); }
            else out = @0.0;
            break; }
        case 0x3:
            if (lo == 8) {
                uint64_t u = bpRd(c->b + p, 8); double d; memcpy(&d, &u, 8);
                out = [NSDate dateWithTimeIntervalSince1970:d + 978307200];
            }
            break;
        case 0x4: {
            size_t q = p; size_t ln = bpLen(c->b, c->n, lo, &q);
            size_t end = MIN(q + ln, c->n);
            if (q <= end) out = [NSData dataWithBytes:c->b + q length:end - q];
            break; }
        case 0x5: {
            size_t q = p; size_t ln = bpLen(c->b, c->n, lo, &q);
            size_t end = MIN(q + ln, c->n);
            out = (q <= end) ? ([[NSString alloc] initWithBytes:c->b + q length:end - q encoding:NSASCIIStringEncoding] ?: @"") : @"";
            break; }
        case 0x6: {
            size_t q = p; size_t ln = bpLen(c->b, c->n, lo, &q);
            size_t end = MIN(q + ln * 2, c->n);
            out = (q <= end) ? ([[NSString alloc] initWithBytes:c->b + q length:end - q encoding:NSUTF16BigEndianStringEncoding] ?: @"") : @"";
            break; }
        case 0x7: {
            size_t q = p; size_t ln = bpLen(c->b, c->n, lo, &q);
            size_t end = MIN(q + ln, c->n);
            out = (q <= end) ? ([[NSString alloc] initWithBytes:c->b + q length:end - q encoding:NSUTF8StringEncoding] ?: @"") : @"";
            break; }
        case 0x8:
            out = [BPRef ref:(uint32_t)bpRd(c->b + p, lo + 1)];
            break;
        case 0xa:
        case 0xc: {
            size_t q = p; size_t ln = bpLen(c->b, c->n, lo, &q);
            NSMutableArray *arr = [NSMutableArray array];
            for (size_t i = 0; i < ln && q + c->refSize <= c->n; i++) {
                [arr addObject:[BPRef ref:(uint32_t)bpRd(c->b + q, c->refSize)]];
                q += c->refSize;
            }
            out = arr;
            break; }
        case 0xd: {
            size_t q = p; size_t ln = bpLen(c->b, c->n, lo, &q);
            NSMutableArray *pairs = [NSMutableArray array];
            for (size_t i = 0; i < ln && q + c->refSize * 2 <= c->n; i++) {
                uint32_t kr = (uint32_t)bpRd(c->b + q, c->refSize); q += c->refSize;
                uint32_t vr = (uint32_t)bpRd(c->b + q, c->refSize); q += c->refSize;
                [pairs addObject:@[[BPRef ref:kr], [BPRef ref:vr]]];
            }
            BPDict *bd = [BPDict new]; bd.pairs = pairs;
            out = bd;
            break; }
        default:
            out = nil;
    }
    if (out) memo[key] = out;
    return out;
}

static id parseAnyPlist(NSData *data) {
    if (!data) return nil;
    const uint8_t *b = data.bytes;
    size_t n = data.length;
    if (n > 40 && b[0] == 0x62 && b[1] == 0x70 && b[2] == 0x6c && b[3] == 0x69 && b[4] == 0x73 && b[5] == 0x74) {
        size_t t = n - 32;
        int offIntSize = b[t + 6];
        int refSize = b[t + 7];
        uint32_t cnt = (uint32_t)bpRd(b + t + 8, 8);
        uint32_t top = (uint32_t)bpRd(b + t + 16, 8);
        uint64_t offTable = bpRd(b + t + 24, 8);
        if (cnt == 0 || cnt > 2000000 || offIntSize < 1 || offIntSize > 8 || refSize < 1 || refSize > 8 || offTable == 0 || offTable >= t) return nil;
        uint32_t *offs = malloc(sizeof(uint32_t) * cnt);
        if (!offs) return nil;
        size_t p = (size_t)offTable;
        for (uint32_t i = 0; i < cnt; i++) {
            if (p + offIntSize > t) { free(offs); return nil; }
            offs[i] = (uint32_t)bpRd(b + p, offIntSize);
            p += offIntSize;
        }
        BPCtx c; c.b = b; c.n = n; c.offs = offs; c.cnt = cnt; c.refSize = refSize; c.top = top;
        NSMutableDictionary *memo = [NSMutableDictionary dictionary];
        id root = bpResolve(&c, bpObjRaw(&c, top, memo, 0), memo, 0);
        free(offs);
        return root;
    }
    return [NSPropertyListSerialization propertyListWithData:data options:0 format:NULL error:NULL];
}

#pragma mark - Notification store scanning

static NSString *strOf(id v) {
    if (!v) return @"";
    if ([v isKindOfClass:NSString.class]) return v;
    if ([v isKindOfClass:NSNull.class]) return @"";
    return [NSString stringWithFormat:@"%@", v];
}

static void walkFind(id o, NSMutableArray *recs) {
    if (!o) return;
    if ([o isKindOfClass:NSDictionary.class]) {
        NSDictionary *d = (NSDictionary *)o;
        if (d[@"AppNotificationMessage"]) [recs addObject:d];
        for (id v in d.allValues) walkFind(v, recs);
    } else if ([o isKindOfClass:NSArray.class]) {
        for (id v in (NSArray *)o) walkFind(v, recs);
    }
}

static NSArray<NSRegularExpression *> *payPatterns(void) {
    static NSArray *pats; static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSMutableArray *a = [NSMutableArray array];
        NSArray *srcs = @[@"二维码赞赏到账([0-9.]+)元", @"个人收款码到账[¥￥]([0-9.]+)", @"收款到账通知\\s*[¥￥]([0-9.]+)"];
        for (NSString *s in srcs) {
            NSRegularExpression *re = [NSRegularExpression regularExpressionWithPattern:s options:0 error:NULL];
            if (re) [a addObject:re];
        }
        pats = a;
    });
    return pats;
}

static NSArray<NSDictionary *> *parsePaysFromStore(NSString *path, NSString *cid) {
    NSMutableArray *out = [NSMutableArray array];
    NSData *data = [NSData dataWithContentsOfFile:path];
    if (!data) return out;
    id root = parseAnyPlist(data);
    if (!root) return out;
    NSMutableArray *recs = [NSMutableArray array];
    walkFind(root, recs);
    for (id r in recs) {
        if (![r isKindOfClass:NSDictionary.class]) continue;
        NSDictionary *d = (NSDictionary *)r;
        NSString *msg = strOf(d[@"AppNotificationMessage"]);
        if (!msg.length) continue;
        if (cid.length) {
            NSString *rc = @"";
            id ui = d[@"UNNotificationUserInfo"];
            if ([ui isKindOfClass:NSDictionary.class]) rc = strOf(((NSDictionary *)ui)[@"crane_sourceContainerID"]);
            if (![rc isEqualToString:cid]) continue;
        } else {
            if (([msg rangeOfString:@"微信"].location == NSNotFound) &&
                ([msg rangeOfString:@"收款"].location == NSNotFound) &&
                ([msg rangeOfString:@"赞赏"].location == NSNotFound)) continue;
        }
        BOOL found = NO; double amt = 0;
        for (NSRegularExpression *re in payPatterns()) {
            NSTextCheckingResult *m = [re firstMatchInString:msg options:0 range:NSMakeRange(0, msg.length)];
            if (m && m.numberOfRanges > 1) {
                NSString *g = [msg substringWithRange:[m rangeAtIndex:1]];
                amt = [g doubleValue];
                found = YES;
                break;
            }
        }
        if (!found) continue;
        NSString *ident = strOf(d[@"AppNotificationIdentifier"]);
        double t = 0;
        id cd = d[@"AppNotificationCreationDate"];
        if ([cd isKindOfClass:NSDictionary.class]) {
            id nt = ((NSDictionary *)cd)[@"NS.time"];
            if ([nt isKindOfClass:NSNumber.class]) t = [nt doubleValue] + 978307200;
        } else if ([cd isKindOfClass:NSDate.class]) {
            t = [(NSDate *)cd timeIntervalSince1970];
        }
        [out addObject:@{@"id": ident ?: @"", @"text": msg, @"amt": @(amt), @"t": @(t)}];
    }
    return out;
}

static NSArray<NSArray<NSString *> *> *scanStoreFiles(void) {
    NSMutableArray *out = [NSMutableArray array];
    NSMutableSet *seen = [NSMutableSet set];
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray *roots = @[@"/var/mobile/Library/UserNotifications",
                       @"/private/var/mobile/Library/UserNotifications",
                       @"/var/mobile/Library/NotificationCenter"];
    for (NSString *root in roots) {
        NSArray *names = [fm contentsOfDirectoryAtPath:root error:NULL];
        if (!names) continue;
        for (NSString *n in names) {
            NSString *p0 = [root stringByAppendingPathComponent:n];
            BOOL isDir = NO;
            if (![fm fileExistsAtPath:p0 isDirectory:&isDir]) continue;
            if (isDir) {
                NSArray *fs = [fm contentsOfDirectoryAtPath:p0 error:NULL] ?: @[];
                for (NSString *f in fs) {
                    if (![f hasSuffix:@".plist"]) continue;
                    NSString *p = [p0 stringByAppendingPathComponent:f];
                    if (![seen containsObject:p]) {
                        [seen addObject:p];
                        [out addObject:@[[n stringByAppendingFormat:@"/%@", f], p]];
                    }
                }
            } else if ([n hasSuffix:@".plist"]) {
                if (![seen containsObject:p0]) {
                    [seen addObject:p0];
                    [out addObject:@[n, p0]];
                }
            }
        }
    }
    return out;
}

static NSString *findWeChatContainer(void) {
    NSString *base = @"/var/mobile/Containers/Data/Application";
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray *uuids = [fm contentsOfDirectoryAtPath:base error:NULL];
    if (!uuids) return nil;
    for (NSString *u in uuids) {
        NSString *meta = [base stringByAppendingPathComponent:u];
        meta = [meta stringByAppendingPathComponent:@".com.apple.mobile_container_manager.metadata.plist"];
        NSData *d = [NSData dataWithContentsOfFile:meta];
        if (!d) continue;
        id pl = [NSPropertyListSerialization propertyListWithData:d options:0 format:NULL error:NULL];
        if ([pl isKindOfClass:NSDictionary.class] && [strOf(((NSDictionary *)pl)[@"MCMMetadataIdentifier"]) isEqualToString:@"com.tencent.xin"]) {
            return u;
        }
    }
    return nil;
}

#pragma mark - State

@interface PState : NSObject
+ (instancetype)shared;
- (NSArray<NSString *> *)seen;
- (BOOL)seeded;
- (void)seed:(NSArray<NSString *> *)ids;
- (void)addSeen:(NSArray<NSString *> *)ids;
@end

@implementation PState
+ (instancetype)shared {
    static PState *s; static dispatch_once_t once;
    dispatch_once(&once, ^{ s = [PState new]; });
    return s;
}
- (NSArray<NSString *> *)seen { return [[NSUserDefaults standardUserDefaults] arrayForKey:@"pseen"] ?: @[]; }
- (BOOL)seeded { return [[NSUserDefaults standardUserDefaults] boolForKey:@"pseeded"]; }
- (void)persist:(NSArray *)seen {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    [ud setObject:seen forKey:@"pseen"];
    [ud synchronize];
}
- (void)seed:(NSArray<NSString *> *)ids {
    NSMutableArray *s = [NSMutableArray array];
    NSInteger start = MAX(0, (NSInteger)ids.count - 500);
    for (NSInteger i = start; i < (NSInteger)ids.count; i++) [s addObject:ids[i]];
    [self persist:s];
    [[NSUserDefaults standardUserDefaults] setBool:YES forKey:@"pseeded"];
    [[NSUserDefaults standardUserDefaults] synchronize];
}
- (void)addSeen:(NSArray<NSString *> *)ids {
    NSMutableArray *s = [[self seen] mutableCopy];
    [s addObjectsFromArray:ids];
    while (s.count > 500) [s removeObjectAtIndex:0];
    [self persist:s];
}
@end

#pragma mark - Keep-alive (silent audio)

@interface PKeeper : NSObject
+ (instancetype)shared;
@property (nonatomic, readonly) BOOL on;
- (void)start;
- (void)stop;
@end

@implementation PKeeper {
    AVAudioPlayer *_player;
    BOOL _on;
}
+ (instancetype)shared {
    static PKeeper *s; static dispatch_once_t once;
    dispatch_once(&once, ^{ s = [PKeeper new]; });
    return s;
}
- (instancetype)init {
    self = [super init];
    [[NSNotificationCenter defaultCenter] addObserverForName:AVAudioSessionInterruptionNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *n) {
        if (!self->_on) return;
        NSNumber *typ = n.userInfo[AVAudioSessionInterruptionTypeKey];
        if (typ && typ.unsignedIntegerValue == AVAudioSessionInterruptionTypeEnded) {
            [self->_player play];
            [[PLog shared] line:@"keepalive: 中断恢复"];
        }
    }];
    return self;
}
- (BOOL)on { return _on; }
- (void)start {
    if (_on) return;
    NSError *err = nil;
    AVAudioSession *s = [AVAudioSession sharedInstance];
    [s setCategory:AVAudioSessionCategoryPlayback withOptions:AVAudioSessionCategoryOptionMixWithOthers error:&err];
    [s setActive:YES error:&err];
    if (!_player) {
        _player = [[AVAudioPlayer alloc] initWithData:[PKeeper silentWav] error:&err];
    }
    _player.numberOfLoops = -1;
    _player.volume = 0;
    [_player play];
    _on = YES;
    [[PLog shared] line:@"keepalive ON（后台保活）"];
}
- (void)stop {
    [_player stop];
    _on = NO;
    [[AVAudioSession sharedInstance] setActive:NO error:NULL];
    [[PLog shared] line:@"keepalive OFF"];
}
+ (NSData *)silentWav {
    int sampleRate = 8000, seconds = 2, channels = 1, bits = 16;
    int byteRate = sampleRate * channels * bits / 8;
    int dataSize = sampleRate * seconds * channels * bits / 8;
    NSMutableData *d = [NSMutableData data];
    #define APPSTR(x) [d appendData:[x dataUsingEncoding:NSASCIIStringEncoding]]
    #define APPLE32(v) do { uint32_t _x = (uint32_t)(v); [d appendBytes:&_x length:4]; } while (0)
    #define APPLE16(v) do { uint16_t _x = (uint16_t)(v); [d appendBytes:&_x length:2]; } while (0)
    APPSTR(@"RIFF"); APPLE32(36 + dataSize); APPSTR(@"WAVE");
    APPSTR(@"fmt "); APPLE32(16); APPLE16(1); APPLE16(channels); APPLE32(sampleRate); APPLE32(byteRate); APPLE16(channels * bits / 8); APPLE16(bits);
    APPSTR(@"data"); APPLE32(dataSize);
    [d increaseLengthBy:dataSize];
    #undef APPSTR
    #undef APPLE32
    #undef APPLE16
    return d;
}
@end

#pragma mark - Reporter

static void reportPays(NSArray<NSDictionary *> *pays, NSString *url, NSString *key, void (^done)(BOOL ok, NSString *info)) {
    NSURL *u = [NSURL URLWithString:url];
    if (!u) { done(NO, @"URL 无效"); return; }
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:u];
    req.HTTPMethod = @"POST";
    req.timeoutInterval = 25;
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    [req setValue:key forHTTPHeaderField:@"x-pay-key"];
    [req setValue:@"paymon-ts/2.0" forHTTPHeaderField:@"User-Agent"];
    NSDictionary *body = @{@"pays": pays, @"at": @((long)[NSDate date].timeIntervalSince1970)};
    req.HTTPBody = [NSJSONSerialization dataWithJSONObject:body options:0 error:NULL];
    NSURLSessionDataTask *task = [[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        if (err) { done(NO, err.localizedDescription); return; }
        NSInteger code = ((NSHTTPURLResponse *)resp).statusCode;
        NSString *text = data ? ([[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] ?: @"") : @"";
        if (code == 200) done(YES, text.length ? [text substringToIndex:MIN(200, text.length)] : @"ok");
        else done(NO, [NSString stringWithFormat:@"HTTP %ld %@", (long)code, text.length ? [text substringToIndex:MIN(140, text.length)] : @""]);
    }];
    [task resume];
}

#pragma mark - Monitor

@interface PMonitor : NSObject
@property (nonatomic) BOOL running;
@property (nonatomic, copy) NSString *url;
@property (nonatomic, copy) NSString *key;
@property (nonatomic, copy) NSString *container;
@property (nonatomic) BOOL dryRun;
@property (nonatomic) double interval;
@property (nonatomic) BOOL startOnLaunch;
@property (nonatomic, copy) NSString *lastScan;
@property (nonatomic, copy) NSString *lastNew;
+ (instancetype)shared;
- (void)saveCfg;
- (void)start;
- (void)stop;
- (void)scanNow;
@end

@implementation PMonitor {
    dispatch_queue_t _q;
    dispatch_source_t _timer;
    NSInteger _ticks;
}
+ (instancetype)shared {
    static PMonitor *s; static dispatch_once_t once;
    dispatch_once(&once, ^{ s = [PMonitor new]; });
    return s;
}
- (instancetype)init {
    self = [super init];
    _q = dispatch_queue_create("paymon.monitor", DISPATCH_QUEUE_SERIAL);
    _lastScan = @"—";
    _lastNew = @"—";
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    _url = [ud stringForKey:@"cfg.url"] ?: @"https://wcg-bot.themebox.ccwu.cc/autopay/notify";
    _key = [ud stringForKey:@"cfg.key"] ?: @"8fb453038d620509736e10d3693abf386ab4a7992fec721b";
    _container = [ud stringForKey:@"cfg.container"] ?: @"";
    _dryRun = [ud boolForKey:@"cfg.dryRun"];
    _interval = [ud objectForKey:@"cfg.interval"] ? [ud doubleForKey:@"cfg.interval"] : 8.0;
    _startOnLaunch = [ud boolForKey:@"cfg.startOnLaunch"];
    return self;
}
- (void)saveCfg {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    [ud setObject:self.url forKey:@"cfg.url"];
    [ud setObject:self.key forKey:@"cfg.key"];
    [ud setObject:self.container forKey:@"cfg.container"];
    [ud setBool:self.dryRun forKey:@"cfg.dryRun"];
    [ud setDouble:self.interval forKey:@"cfg.interval"];
    [ud setBool:self.startOnLaunch forKey:@"cfg.startOnLaunch"];
    [ud synchronize];
}
- (void)start {
    if (self.running) return;
    self.running = YES;
    [[PLog shared] line:[NSString stringWithFormat:@"▶ 监控启动 | interval=%ds | dryRun=%@", (int)self.interval, self.dryRun ? @"YES" : @"NO"]];
    __weak typeof(self) ws = self;
    dispatch_async(_q, ^{
        typeof(self) ss = ws; if (!ss) return;
        if (ss.container.length == 0) {
            NSString *cid = findWeChatContainer();
            if (cid) {
                ss.container = cid;
                [ss saveCfg];
                [[PLog shared] line:[NSString stringWithFormat:@"微信容器自动发现: %@", cid]];
            }
        }
        [ss seedNow];
    });
    _timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, _q);
    uint64_t iv = (uint64_t)(MAX(5.0, self.interval) * NSEC_PER_SEC);
    dispatch_source_set_timer(_timer, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)), iv, (uint64_t)(0.5 * NSEC_PER_SEC));
    dispatch_source_set_event_handler(_timer, ^{ [ws tick]; });
    dispatch_resume(_timer);
}
- (void)stop {
    self.running = NO;
    if (_timer) { dispatch_source_cancel(_timer); _timer = nil; }
    [[PLog shared] line:@"⏸ 监控停止"];
}
- (void)scanNow { __weak typeof(self) ws = self; dispatch_async(_q, ^{ [ws tick]; }); }
- (void)seedNow {
    if ([[PState shared] seeded]) return;
    NSString *cid = self.container.length ? self.container : nil;
    NSMutableDictionary *uniq = [NSMutableDictionary dictionary];
    for (NSArray *sp in scanStoreFiles()) {
        for (NSDictionary *r in parsePaysFromStore(sp[1], cid)) {
            if ([r[@"id"] length]) { if (!uniq[r[@"id"]]) uniq[r[@"id"]] = r; }
        }
    }
    [[PState shared] seed:uniq.allKeys];
    [[PLog shared] line:[NSString stringWithFormat:@"✓ 基线完成: 忽略已有 %lu 条（旧通知不会触发）", (unsigned long)uniq.count]];
}
- (void)tick {
    if (!self.running) return;
    NSString *cid = self.container.length ? self.container : nil;
    NSArray *stores = scanStoreFiles();
    NSMutableArray *all = [NSMutableArray array];
    NSMutableArray *stats = [NSMutableArray array];
    for (NSArray *sp in stores) {
        NSArray *pays = parsePaysFromStore(sp[1], cid);
        if (pays.count) [stats addObject:[NSString stringWithFormat:@"%@:%lu", [sp[0] substringToIndex:MIN(14, [sp[0] length])], (unsigned long)pays.count]];
        [all addObjectsFromArray:pays];
    }
    self.lastScan = [NSString stringWithFormat:@"库:%lu个 [%@] 匹配%lu条", (unsigned long)stores.count, [stats componentsJoinedByString:@","], (unsigned long)all.count];
    _ticks += 1;
    NSMutableDictionary *uniq = [NSMutableDictionary dictionary];
    for (NSDictionary *p in all) {
        if ([p[@"id"] length] && !uniq[p[@"id"]]) uniq[p[@"id"]] = p;
    }
    NSArray *items = uniq.allValues;
    NSArray *seen = [[PState shared] seen];
    if (![[PState shared] seeded]) {
        NSMutableArray *ids = [NSMutableArray array];
        for (NSDictionary *p in items) if ([p[@"id"] length]) [ids addObject:p[@"id"]];
        [[PState shared] seed:ids];
        [[PLog shared] line:[NSString stringWithFormat:@"✓ 基线完成: 忽略已有 %lu 条", (unsigned long)ids.count]];
        return;
    }
    if (_ticks % 40 == 0) [[PLog shared] line:[NSString stringWithFormat:@"心跳 | 已见%lu条 | 匹配%lu条", (unsigned long)seen.count, (unsigned long)all.count]];
    NSMutableArray *newItems = [NSMutableArray array];
    for (NSDictionary *p in items) {
        if ([p[@"id"] length] && ![seen containsObject:p[@"id"]]) [newItems addObject:p];
    }
    if (!newItems.count) return;
    NSMutableArray *previews = [NSMutableArray array];
    for (NSDictionary *p in newItems) {
        NSString *t = strOf(p[@"text"]);
        [previews addObject:[NSString stringWithFormat:@"¥%@ %@", p[@"amt"], [t substringToIndex:MIN(46, t.length)]]];
    }
    self.lastNew = [previews componentsJoinedByString:@" | "];
    [[PLog shared] line:[NSString stringWithFormat:@"🆕 新到账 %lu 条: %@", (unsigned long)newItems.count, self.lastNew]];
    if (self.dryRun) {
        NSMutableArray *ids = [NSMutableArray array];
        for (NSDictionary *p in newItems) [ids addObject:p[@"id"]];
        [[PState shared] addSeen:ids];
        [[PLog shared] line:@"dryRun: 未上报（已标记为已见）"];
        return;
    }
    NSMutableArray *ids = [NSMutableArray array];
    for (NSDictionary *p in newItems) [ids addObject:p[@"id"]];
    NSString *url = self.url, *key = self.key;
    __weak typeof(self) ws = self;
    reportPays(newItems, url, key, ^(BOOL ok, NSString *info) {
        dispatch_async(ws->_q, ^{
            if (ok) {
                [[PState shared] addSeen:ids];
                [[PLog shared] line:[NSString stringWithFormat:@"✔ 上报成功: %@", info]];
            } else {
                [[PLog shared] line:[NSString stringWithFormat:@"✘ 上报失败（下轮重试）: %@", info]];
            }
        });
    });
}
@end

#pragma mark - UI

@interface VC : UIViewController
@end

@implementation VC {
    UISwitch *_monSwitch, *_keepSwitch, *_drySwitch, *_startSwitch;
    UITextField *_urlField, *_keyField, *_cidField;
    UILabel *_status;
    UITextView *_out;
}
- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.systemBackgroundColor;
    UIScrollView *scroll = [UIScrollView new];
    scroll.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:scroll];
    UIStackView *stack = [UIStackView new];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 9;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [scroll addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[
        [scroll.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor],
        [scroll.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [scroll.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [scroll.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
        [stack.topAnchor constraintEqualToAnchor:scroll.topAnchor constant:10],
        [stack.leadingAnchor constraintEqualToAnchor:scroll.leadingAnchor constant:14],
        [stack.trailingAnchor constraintEqualToAnchor:scroll.trailingAnchor constant:-14],
        [stack.bottomAnchor constraintEqualToAnchor:scroll.bottomAnchor constant:-24],
        [stack.widthAnchor constraintEqualToAnchor:scroll.widthAnchor constant:-28],
    ]];

    UILabel *title = [UILabel new];
    title.text = @"WCG PayMon · 赞赏到账监控（巨魔版）";
    title.font = [UIFont systemFontOfSize:17 weight:UIFontWeightBold];
    [stack addArrangedSubview:title];

    _status = [UILabel new];
    _status.font = [UIFont systemFontOfSize:13];
    _status.numberOfLines = 4;
    _status.textColor = UIColor.secondaryLabelColor;
    [stack addArrangedSubview:_status];

    _monSwitch = [UISwitch new];
    _keepSwitch = [UISwitch new];
    _drySwitch = [UISwitch new];
    _startSwitch = [UISwitch new];
    [stack addArrangedSubview:[self row:@"监控开关" control:_monSwitch]];
    [stack addArrangedSubview:[self row:@"后台保活（静默音频）" control:_keepSwitch]];
    [stack addArrangedSubview:[self row:@"试运行（匹配但不上报）" control:_drySwitch]];
    [stack addArrangedSubview:[self row:@"启动App自动开始" control:_startSwitch]];

    _urlField = [self field:PMonitor.shared.url];
    [stack addArrangedSubview:[self hint:@"上报地址"]];
    [stack addArrangedSubview:_urlField];
    _keyField = [self field:PMonitor.shared.key];
    [stack addArrangedSubview:[self hint:@"上报密钥（x-pay-key）"]];
    [stack addArrangedSubview:_keyField];
    _cidField = [self field:PMonitor.shared.container];
    _cidField.placeholder = @"留空自动发现（微信容器UUID）";
    [stack addArrangedSubview:[self hint:@"微信容器ID"]];
    [stack addArrangedSubview:_cidField];

    UIStackView *r1 = [UIStackView new];
    r1.axis = UILayoutConstraintAxisHorizontal; r1.spacing = 10; r1.distribution = UIStackViewDistributionFillEqually;
    [r1 addArrangedSubview:[self btn:@"扫描一次" action:@selector(actScan)]];
    [r1 addArrangedSubview:[self btn:@"保存配置" action:@selector(actSave)]];
    UIStackView *r2 = [UIStackView new];
    r2.axis = UILayoutConstraintAxisHorizontal; r2.spacing = 10; r2.distribution = UIStackViewDistributionFillEqually;
    [r2 addArrangedSubview:[self btn:@"清空日志" action:@selector(actClear)]];
    [r2 addArrangedSubview:[self btn:@"复制诊断" action:@selector(actCopy)]];
    [stack addArrangedSubview:r1];
    [stack addArrangedSubview:r2];

    _out = [UITextView new];
    _out.editable = NO;
    _out.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
    _out.backgroundColor = UIColor.secondarySystemBackgroundColor;
    _out.layer.cornerRadius = 8;
    [_out.heightAnchor constraintGreaterThanOrEqualToConstant:330].active = YES;
    [stack addArrangedSubview:_out];

    [_monSwitch addTarget:self action:@selector(actMon) forControlEvents:UIControlEventValueChanged];
    [_keepSwitch addTarget:self action:@selector(actKeep) forControlEvents:UIControlEventValueChanged];
    [_drySwitch addTarget:self action:@selector(actDry) forControlEvents:UIControlEventValueChanged];
    [_startSwitch addTarget:self action:@selector(actStart) forControlEvents:UIControlEventValueChanged];

    PMonitor *m = PMonitor.shared;
    _drySwitch.on = m.dryRun;
    _keepSwitch.on = YES;
    _startSwitch.on = m.startOnLaunch;

    __weak typeof(self) ws = self;
    [NSTimer scheduledTimerWithTimeInterval:2.0 repeats:YES block:^(NSTimer *t) { [ws refresh]; }];
    [self refresh];
    if (m.startOnLaunch && !m.running) {
        _monSwitch.on = YES;
        [self startMon];
    }
}
- (UIStackView *)row:(NSString *)t control:(UIView *)c {
    UILabel *l = [UILabel new]; l.text = t; l.font = [UIFont systemFontOfSize:15];
    [l setContentHuggingPriority:UILayoutPriorityDefaultLow forAxis:UILayoutConstraintAxisHorizontal];
    UIStackView *s = [[UIStackView alloc] initWithArrangedSubviews:@[l, c]];
    s.axis = UILayoutConstraintAxisHorizontal; s.alignment = UIStackViewAlignmentCenter; s.spacing = 10;
    [c setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
    return s;
}
- (UILabel *)hint:(NSString *)t {
    UILabel *l = [UILabel new]; l.text = t; l.font = [UIFont systemFontOfSize:11]; l.textColor = UIColor.tertiaryLabelColor;
    return l;
}
- (UITextField *)field:(NSString *)t {
    UITextField *f = [UITextField new];
    f.text = t;
    f.font = [UIFont systemFontOfSize:13];
    f.borderStyle = UITextBorderStyleRoundedRect;
    f.autocapitalizationType = UITextAutocapitalizationTypeNone;
    f.autocorrectionType = UITextAutocorrectionTypeNo;
    return f;
}
- (UIButton *)btn:(NSString *)t action:(SEL)a {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
    [b setTitle:t forState:UIControlStateNormal];
    b.titleLabel.font = [UIFont systemFontOfSize:15 weight:UIFontWeightSemibold];
    b.backgroundColor = UIColor.secondarySystemBackgroundColor;
    b.layer.cornerRadius = 9;
    [b.heightAnchor constraintEqualToConstant:40].active = YES;
    [b addTarget:self action:a forControlEvents:UIControlEventTouchUpInside];
    return b;
}
- (void)startMon {
    [PMonitor.shared start];
    if (_keepSwitch.on) [PKeeper.shared start];
}
- (void)stopMon {
    [PMonitor.shared stop];
    [PKeeper.shared stop];
}
- (void)actMon { if (_monSwitch.on) [self startMon]; else [self stopMon]; }
- (void)actKeep {
    if (_keepSwitch.on && PMonitor.shared.running) [PKeeper.shared start];
    else [PKeeper.shared stop];
}
- (void)actDry {
    PMonitor.shared.dryRun = _drySwitch.on;
    [PMonitor.shared saveCfg];
    [[PLog shared] line:[NSString stringWithFormat:@"dryRun = %@", _drySwitch.on ? @"YES" : @"NO"]];
}
- (void)actStart {
    PMonitor.shared.startOnLaunch = _startSwitch.on;
    [PMonitor.shared saveCfg];
}
- (void)actScan {
    if (!PMonitor.shared.running) [[PLog shared] line:@"提示: 监控未开启，扫描一次仅即时执行一轮"];
    [PMonitor.shared scanNow];
    [[PLog shared] line:@"手动扫描触发"];
}
- (void)actSave {
    PMonitor *m = PMonitor.shared;
    if (_urlField.text.length) m.url = _urlField.text;
    if (_keyField.text.length) m.key = _keyField.text;
    m.container = [_cidField.text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet] ?: @"";
    [m saveCfg];
    [[PLog shared] line:[NSString stringWithFormat:@"配置已保存 | container=%@", m.container.length ? m.container : @"(自动)"]];
}
- (void)actClear { [[PLog shared] line:@"—— 日志清空 ——"]; }
- (void)actCopy {
    PMonitor *m = PMonitor.shared;
    NSArray *seen = [[PState shared] seen];
    NSMutableArray *lines = [NSMutableArray array];
    [lines addObject:@"PayMon TS 诊断"];
    [lines addObject:[NSString stringWithFormat:@"running=%@ keepalive=%@ dryRun=%@", m.running ? @"YES" : @"NO", PKeeper.shared.on ? @"YES" : @"NO", m.dryRun ? @"YES" : @"NO"]];
    [lines addObject:[NSString stringWithFormat:@"container=%@", m.container]];
    [lines addObject:[NSString stringWithFormat:@"seeded=%@ seen=%lu", [[PState shared] seeded] ? @"YES" : @"NO", (unsigned long)seen.count]];
    [lines addObject:[NSString stringWithFormat:@"scan=%@", m.lastScan]];
    [lines addObject:[NSString stringWithFormat:@"lastNew=%@", m.lastNew]];
    [lines addObject:@"--- log ---"];
    [lines addObjectsFromArray:[[PLog shared] recent:120]];
    [UIPasteboard generalPasteboard].string = [lines componentsJoinedByString:@"\n"];
    [[PLog shared] line:@"诊断信息已复制到剪贴板"];
}
- (void)refresh {
    PMonitor *m = PMonitor.shared;
    NSArray *seen = [[PState shared] seen];
    _status.text = [NSString stringWithFormat:@"%@ · keepalive:%@ · 已见%lu条 · 基线:%@\n上次扫描: %@\n最近新到账: %@",
                    m.running ? @"● 监控中" : @"○ 已停止",
                    PKeeper.shared.on ? @"on" : @"off",
                    (unsigned long)seen.count,
                    [[PState shared] seeded] ? @"已建" : @"未建",
                    m.lastScan,
                    m.lastNew.length > 80 ? [m.lastNew substringToIndex:80] : m.lastNew];
    NSString *t = [[[PLog shared] recent:120] componentsJoinedByString:@"\n"];
    if (![_out.text isEqualToString:t]) {
        _out.text = t;
        if (t.length) [_out scrollRangeToVisible:NSMakeRange(t.length - 1, 1)];
    }
}
@end

#pragma mark - App entry

@interface AppDelegate : UIResponder <UIApplicationDelegate>
@property (nonatomic, strong) UIWindow *window;
@end

@implementation AppDelegate
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary<UIApplicationLaunchOptionsKey, id> *)launchOptions {
    self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    self.window.rootViewController = [VC new];
    [self.window makeKeyAndVisible];
    [[PLog shared] line:@"PayMon TS v2.0 启动"];
    return YES;
}
@end

int main(int argc, char *argv[]) {
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, NSStringFromClass([AppDelegate class]));
    }
}
