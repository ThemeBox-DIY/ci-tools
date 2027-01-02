// main.swift — WCG PayMon (TrollStore Edition) v2.0
// 赞赏到账监控 → 自动充值上报（巨魔单 App 版）
// 原越狱版 paymon.py 的 Swift 移植：轮询通知库 → 匹配到账 → 上报 wcg-bot
import UIKit
import Foundation
import AVFoundation

// MARK: - Log

final class Log {
    static let shared = Log()
    private let q = DispatchQueue(label: "paymon.log")
    private var buf: [String] = []
    private let path: String
    private init() {
        let docs = NSSearchPathForDirectoriesInDomains(.documentDirectory, .userDomainMask, true).first ?? NSTemporaryDirectory()
        path = docs + "/paymon.log"
        if let data = try? String(contentsOfFile: path, encoding: .utf8) {
            let lines = data.split(separator: "\n").map(String.init)
            buf = Array(lines.suffix(200))
        }
    }
    func line(_ m: String) {
        let f = DateFormatter(); f.dateFormat = "HH:mm:ss"
        let s = f.string(from: Date()) + " " + m
        q.async {
            self.buf.append(s)
            if self.buf.count > 400 { self.buf.removeFirst(self.buf.count - 400) }
            let line = s + "\n"
            if let h = FileHandle(forWritingAtPath: self.path) {
                h.seekToEndOfFile(); h.write(line.data(using: .utf8)!); h.closeFile()
            } else {
                try? line.write(toFile: self.path, atomically: true, encoding: .utf8)
            }
        }
    }
    func recent(_ n: Int) -> [String] { q.sync { Array(buf.suffix(n)) } }
}

// MARK: - Minimal binary plist parser (supports keyed archives with UIDs)

struct BRef { let index: Int }
struct PairList { let pairs: [(Any, Any)] }

final class BPlister {
    private let bytes: [UInt8]
    private var offsets: [Int] = []
    private var refSize: Int = 1
    private var topObject: Int = 0
    private var memo: [Int: Any] = [:]

    init?(data: Data) {
        bytes = [UInt8](data)
        guard bytes.count > 40 else { return nil }
        guard bytes[0] == 0x62, bytes[1] == 0x70, bytes[2] == 0x6c, bytes[3] == 0x69, bytes[4] == 0x73, bytes[5] == 0x74 else { return nil }
        let t = bytes.count - 32
        let offIntSize = Int(bytes[t + 6])
        refSize = Int(bytes[t + 7])
        let count = Int(truncatingIfNeeded: readU64(t + 8))
        topObject = Int(truncatingIfNeeded: readU64(t + 16))
        let offTable = Int(truncatingIfNeeded: readU64(t + 24))
        guard count > 0, count < 2_000_000, offIntSize > 0, offIntSize <= 8, refSize > 0, refSize <= 8, offTable > 0, offTable < t else { return nil }
        offsets.reserveCapacity(count)
        var p = offTable
        for _ in 0..<count {
            guard p + offIntSize <= t else { return nil }
            var v = 0
            for i in 0..<offIntSize { v = (v << 8) | Int(bytes[p + i]) }
            offsets.append(v); p += offIntSize
        }
    }

    private func readU64(_ at: Int) -> UInt64 {
        var v: UInt64 = 0
        for i in 0..<8 { v = (v << 8) | UInt64(bytes[at + i]) }
        return v
    }
    private func readSized(_ at: Int, _ size: Int) -> Int {
        var v = 0
        for i in 0..<min(size, 8) { v = (v << 8) | Int(bytes[at + i]) }
        return v
    }
    private func readLength(_ lo: Int, _ p: inout Int) -> Int {
        if lo < 0x0f { return lo }
        guard p < bytes.count else { return 0 }
        let m = Int(bytes[p]); p += 1
        let n = m & 0x0f
        guard n <= 8, p + n <= bytes.count else { return 0 }
        let v = readSized(p, n); p += n
        return v
    }

    func root() -> Any? { return resolved(obj(topObject), 0) }

    func obj(_ idx: Int) -> Any? {
        if let m = memo[idx] { return m }
        guard idx >= 0, idx < offsets.count else { return nil }
        var p = offsets[idx]
        guard p < bytes.count else { return nil }
        let marker = Int(bytes[p]); p += 1
        let hi = marker >> 4, lo = marker & 0x0f
        var out: Any? = nil
        switch hi {
        case 0x0:
            if lo == 0x8 { out = false } else if lo == 0x9 { out = true }
        case 0x1:
            out = readSized(p, lo)
        case 0x2:
            if lo == 4 { out = Double(Float(bitPattern: UInt32(truncatingIfNeeded: readSized(p, 4)))) }
            else if lo == 8 { out = Double(bitPattern: UInt64(truncatingIfNeeded: readSized(p, 8))) }
            else { out = 0.0 }
        case 0x3:
            if lo == 8 {
                var v: UInt64 = 0
                for i in 0..<8 { v = (v << 8) | UInt64(bytes[p + i]) }
                out = Date(timeIntervalSince1970: Double(bitPattern: v) + 978307200)
            }
        case 0x4:
            let n = readLength(lo, &p)
            let end = min(p + n, bytes.count)
            if p <= end { out = Data(bytes[p..<end]) }
        case 0x5:
            let n = readLength(lo, &p)
            let end = min(p + n, bytes.count)
            if p <= end { out = String(bytes: bytes[p..<end], encoding: .ascii) ?? "" }
        case 0x6:
            let n = readLength(lo, &p)
            var u16: [UInt16] = []; u16.reserveCapacity(n)
            var q = p
            for _ in 0..<n {
                if q + 1 < bytes.count { u16.append((UInt16(bytes[q]) << 8) | UInt16(bytes[q + 1])) }
                q += 2
            }
            out = String(decoding: u16, as: UTF16.self)
        case 0x7:
            let n = readLength(lo, &p)
            let end = min(p + n, bytes.count)
            if p <= end { out = String(bytes: bytes[p..<end], encoding: .utf8) ?? "" }
        case 0x8:
            out = BRef(index: readSized(p, lo + 1))
        case 0xa, 0xc:
            let n = readLength(lo, &p)
            var arr: [Any] = []; arr.reserveCapacity(n)
            var q = p
            for _ in 0..<n { arr.append(BRef(index: readSized(q, refSize))); q += refSize }
            out = arr
        case 0xd:
            let n = readLength(lo, &p)
            var pairs: [(Any, Any)] = []; pairs.reserveCapacity(n)
            var q = p
            for _ in 0..<n {
                let kr = readSized(q, refSize); q += refSize
                let vr = readSized(q, refSize); q += refSize
                pairs.append((BRef(index: kr), BRef(index: vr)))
            }
            out = PairList(pairs: pairs)
        default:
            out = nil
        }
        if let o = out { memo[idx] = o }
        return out
    }

    func resolved(_ v: Any?, _ depth: Int) -> Any? {
        guard depth < 80, let v = v else { return nil }
        if let r = v as? BRef { return resolved(obj(r.index), depth + 1) }
        if let a = v as? [Any] {
            var o: [Any] = []; o.reserveCapacity(a.count)
            for e in a { o.append(resolved(e, depth + 1) ?? NSNull()) }
            return o
        }
        if let pl = v as? PairList {
            var d: [String: Any] = [:]
            for (k, val) in pl.pairs {
                if let ks = resolved(k, depth + 1) as? String { d[ks] = resolved(val, depth + 1) }
            }
            return d
        }
        return v
    }
}

// MARK: - Notification store scanning

struct PayRecord {
    let id: String
    let text: String
    let amt: Double
    let t: Double
}

let payPatterns: [NSRegularExpression] = [
    "二维码赞赏到账([0-9.]+)元",
    "个人收款码到账[¥￥]([0-9.]+)",
    "收款到账通知\\s*[¥￥]([0-9.]+)"
].compactMap { try? NSRegularExpression(pattern: $0) }

func strOf(_ v: Any?) -> String {
    if let s = v as? String { return s }
    if let s = v { return String(describing: s) }
    return ""
}

func walkFind(_ o: Any?, into recs: inout [Any]) {
    guard let o = o else { return }
    if let d = o as? [String: Any] {
        if d["AppNotificationMessage"] != nil { recs.append(d) }
        for (_, v) in d { walkFind(v, into: &recs) }
    } else if let a = o as? [Any] {
        for v in a { walkFind(v, into: &recs) }
    }
}

func parsePaysFromStore(_ path: String, containerID: String?) -> [PayRecord] {
    var out: [PayRecord] = []
    guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)) else { return out }
    var rootAny: Any? = nil
    if let bp = BPlister(data: data) { rootAny = bp.root() }
    else if let pl = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) { rootAny = pl }
    guard let root = rootAny else { return out }
    var recs: [Any] = []
    walkFind(root, into: &recs)
    for r in recs {
        guard let d = r as? [String: Any] else { continue }
        let msg = strOf(d["AppNotificationMessage"])
        guard !msg.isEmpty else { continue }
        if let cid = containerID, !cid.isEmpty {
            var rc = ""
            if let ui = d["UNNotificationUserInfo"] as? [String: Any] { rc = strOf(ui["crane_sourceContainerID"]) }
            if rc != cid { continue }
        } else if !msg.contains("微信") && !msg.contains("收款") && !msg.contains("赞赏") {
            continue
        }
        var amt: Double? = nil
        let ns = msg as NSString
        for p in payPatterns {
            if let m = p.firstMatch(in: msg, options: [], range: NSRange(location: 0, length: ns.length)), m.numberOfRanges > 1 {
                amt = Double(ns.substring(with: m.range(at: 1)))
                if amt != nil { break }
            }
        }
        guard let amount = amt else { continue }
        let ident = strOf(d["AppNotificationIdentifier"])
        var t: Double = 0
        if let cd = d["AppNotificationCreationDate"] as? [String: Any], let nt = cd["NS.time"] as? Double {
            t = nt + 978307200
        } else if let cd = d["AppNotificationCreationDate"] as? Date {
            t = cd.timeIntervalSince1970
        }
        out.append(PayRecord(id: ident, text: msg, amt: amount, t: t))
    }
    return out
}

func scanStoreFiles() -> [(String, String)] {
    var out: [(String, String)] = []
    var seen = Set<String>()
    let fm = FileManager.default
    let roots = [
        "/var/mobile/Library/UserNotifications",
        "/private/var/mobile/Library/UserNotifications",
        "/var/mobile/Library/NotificationCenter"
    ]
    for root in roots {
        guard let names = try? fm.contentsOfDirectory(atPath: root) else { continue }
        for n in names {
            let p0 = root + "/" + n
            var isDir: ObjCBool = false
            guard fm.fileExists(atPath: p0, isDirectory: &isDir) else { continue }
            if isDir.boolValue {
                if let fs = try? fm.contentsOfDirectory(atPath: p0) {
                    for f in fs where f.hasSuffix(".plist") {
                        let p = p0 + "/" + f
                        if !seen.contains(p) { seen.insert(p); out.append((n + "/" + f, p)) }
                    }
                }
            } else if n.hasSuffix(".plist") {
                if !seen.contains(p0) { seen.insert(p0); out.append((n, p0)) }
            }
        }
    }
    return out
}

func findWeChatContainer() -> String? {
    let base = "/var/mobile/Containers/Data/Application"
    let fm = FileManager.default
    guard let uuids = try? fm.contentsOfDirectory(atPath: base) else { return nil }
    for u in uuids {
        let meta = base + "/" + u + "/.com.apple.mobile_container_manager.metadata.plist"
        guard let d = try? Data(contentsOf: URL(fileURLWithPath: meta)) else { continue }
        guard let any = try? PropertyListSerialization.propertyList(from: d, options: [], format: nil), let pl = any as? [String: Any] else { continue }
        if (pl["MCMMetadataIdentifier"] as? String) == "com.tencent.xin" { return u }
    }
    return nil
}

// MARK: - State (seen notification ids)

final class State {
    static let shared = State()
    private let path: String
    private let q = DispatchQueue(label: "paymon.state")
    private var _seen: [String] = []
    private var _seeded = false
    private init() {
        let docs = NSSearchPathForDirectoriesInDomains(.documentDirectory, .userDomainMask, true).first ?? NSTemporaryDirectory()
        path = docs + "/paymon_state.json"
        if let d = try? Data(contentsOf: URL(fileURLWithPath: path)), let j = try? JSONSerialization.jsonObject(with: d) as? [String: Any] {
            _seen = (j["seen"] as? [String]) ?? []
            _seeded = (j["seeded"] as? Bool) ?? false
        }
    }
    func snapshot() -> (seen: [String], seeded: Bool) { q.sync { (_seen, _seeded) } }
    func seed(_ ids: [String]) { q.sync { _seen = Array(ids.suffix(500)); _seeded = true; persistLocked() } }
    func addSeen(_ ids: [String]) { q.sync { _seen.append(contentsOf: ids); if _seen.count > 500 { _seen = Array(_seen.suffix(500)) }; persistLocked() } }
    private func persistLocked() {
        let j: [String: Any] = ["seen": _seen, "seeded": _seeded]
        if let d = try? JSONSerialization.data(withJSONObject: j) { try? d.write(to: URL(fileURLWithPath: path)) }
    }
}

// MARK: - Keep-alive (silent audio)

final class Keeper {
    static let shared = Keeper()
    private var player: AVAudioPlayer?
    private(set) var on = false
    private init() {
        NotificationCenter.default.addObserver(forName: AVAudioSession.interruptionNotification, object: nil, queue: .main) { [weak self] n in
            guard let self = self, self.on else { return }
            if let raw = n.userInfo?[AVAudioSessionInterruptionTypeKey] as? UInt,
               let t = AVAudioSession.InterruptionType(rawValue: raw), t == .ended {
                self.player?.play()
                Log.shared.line("keepalive: 中断恢复")
            }
        }
    }
    func start() {
        guard !on else { return }
        do {
            let s = AVAudioSession.sharedInstance()
            try s.setCategory(.playback, options: [.mixWithOthers])
            try s.setActive(true)
            if player == nil { player = try AVAudioPlayer(data: Keeper.silentWav()) }
            player?.numberOfLoops = -1
            player?.volume = 0
            player?.play()
            on = true
            Log.shared.line("keepalive ON（后台保活）")
        } catch { Log.shared.line("keepalive err: \(error.localizedDescription)") }
    }
    func stop() {
        player?.stop()
        on = false
        try? AVAudioSession.sharedInstance().setActive(false)
        Log.shared.line("keepalive OFF")
    }
    static func silentWav() -> Data {
        let sampleRate = 8000, seconds = 2, channels = 1, bits = 16
        let byteRate = sampleRate * channels * bits / 8
        let dataSize = sampleRate * seconds * channels * bits / 8
        var d = Data()
        func appendStr(_ s: String) { d.append(contentsOf: Array(s.utf8)) }
        func le32(_ v: Int) { var x = UInt32(truncatingIfNeeded: v).littleEndian; withUnsafeBytes(of: &x) { d.append(contentsOf: $0) } }
        func le16(_ v: Int) { var x = UInt16(truncatingIfNeeded: v).littleEndian; withUnsafeBytes(of: &x) { d.append(contentsOf: $0) } }
        appendStr("RIFF"); le32(36 + dataSize); appendStr("WAVE")
        appendStr("fmt "); le32(16); le16(1); le16(channels); le32(sampleRate); le32(byteRate); le16(channels * bits / 8); le16(bits)
        appendStr("data"); le32(dataSize)
        d.append(Data(count: dataSize))
        return d
    }
}

// MARK: - Reporter

func reportPays(_ pays: [PayRecord], url: String, key: String, completion: @escaping (Bool, String) -> Void) {
    guard let u = URL(string: url) else { completion(false, "URL 无效"); return }
    var req = URLRequest(url: u)
    req.httpMethod = "POST"
    req.timeoutInterval = 25
    req.setValue("application/json", forHTTPHeaderField: "Content-Type")
    req.setValue(key, forHTTPHeaderField: "x-pay-key")
    req.setValue("paymon-ts/2.0", forHTTPHeaderField: "User-Agent")
    let arr: [[String: Any]] = pays.map { ["id": $0.id, "text": $0.text, "amt": $0.amt, "t": $0.t] }
    let body: [String: Any] = ["pays": arr, "at": Int(Date().timeIntervalSince1970)]
    req.httpBody = try? JSONSerialization.data(withJSONObject: body)
    URLSession.shared.dataTask(with: req) { data, resp, err in
        if let err = err { completion(false, err.localizedDescription); return }
        let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
        let text = data.flatMap { String(data: $0, encoding: .utf8) } ?? ""
        if code == 200 { completion(true, text.isEmpty ? "ok" : String(text.prefix(200))) }
        else { completion(false, "HTTP \(code) \(text.prefix(140))") }
    }.resume()
}

// MARK: - Config + Monitor

struct MonConfig: Codable {
    var url: String
    var key: String
    var container: String
    var dryRun: Bool
    var interval: Double
    var startOnLaunch: Bool
}

enum CfgStore {
    static let ukey = "paymon.cfg.v2"
    static func load() -> MonConfig {
        if let d = UserDefaults.standard.data(forKey: ukey), let c = try? JSONDecoder().decode(MonConfig.self, from: d) { return c }
        return MonConfig(url: "https://wcg-bot.themebox.ccwu.cc/autopay/notify",
                         key: "8fb453038d620509736e10d3693abf386ab4a7992fec721b",
                         container: "",
                         dryRun: false,
                         interval: 8,
                         startOnLaunch: false)
    }
    static func save(_ c: MonConfig) {
        if let d = try? JSONEncoder().encode(c) { UserDefaults.standard.set(d, forKey: ukey) }
    }
}

final class Monitor {
    static let shared = Monitor()
    let queue = DispatchQueue(label: "paymon.monitor")
    private var timer: DispatchSourceTimer?
    private(set) var running = false
    var cfg = CfgStore.load()

    private(set) var lastScan = "—"
    private(set) var lastFound = 0
    private(set) var lastNew = "—"
    private var ticks = 0

    func saveCfg() { CfgStore.save(cfg) }

    func start() {
        guard !running else { return }
        running = true
        Log.shared.line("▶ 监控启动 | interval=\(Int(cfg.interval))s | dryRun=\(cfg.dryRun)")
        queue.async { [weak self] in
            guard let self = self else { return }
            if self.cfg.container.isEmpty, let cid = findWeChatContainer() {
                self.cfg.container = cid
                self.saveCfg()
                Log.shared.line("微信容器自动发现: \(cid)")
            }
            self.seedNow()
        }
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + 1.5, repeating: max(5, cfg.interval))
        t.setEventHandler { [weak self] in self?.tick() }
        t.resume()
        timer = t
    }

    func stop() {
        running = false
        timer?.cancel(); timer = nil
        Log.shared.line("⏸ 监控停止")
    }

    func scanNow() { queue.async { [weak self] in self?.tick() } }

    private func seedNow() {
        let st = State.shared.snapshot()
        guard !st.seeded else { return }
        let cid: String? = cfg.container.isEmpty ? nil : cfg.container
        var uniq: [String: PayRecord] = [:]
        for (_, p) in scanStoreFiles() {
            for r in parsePaysFromStore(p, containerID: cid) where !r.id.isEmpty { uniq[r.id] = uniq[r.id] ?? r }
        }
        State.shared.seed(Array(uniq.keys))
        Log.shared.line("✓ 基线完成: 忽略已有 \(uniq.count) 条（旧通知不会触发）")
    }

    private func tick() {
        guard running else { return }
        let cid: String? = cfg.container.isEmpty ? nil : cfg.container
        let stores = scanStoreFiles()
        var all: [PayRecord] = []
        var stats: [String] = []
        for (name, path) in stores {
            let pays = parsePaysFromStore(path, containerID: cid)
            if !pays.isEmpty { stats.append("\(name.prefix(14)):\(pays.count)") }
            all += pays
        }
        lastFound = all.count
        lastScan = "库:\(stores.count)个 [\(stats.joined(separator: ","))] 匹配\(all.count)条"
        ticks += 1
        var uniq: [String: PayRecord] = [:]
        for p in all where !p.id.isEmpty { uniq[p.id] = uniq[p.id] ?? p }
        let items = Array(uniq.values)
        let st = State.shared.snapshot()
        if !st.seeded {
            State.shared.seed(items.map { $0.id })
            Log.shared.line("✓ 基线完成: 忽略已有 \(items.count) 条")
            return
        }
        if ticks % 40 == 0 { Log.shared.line("心跳 | 已见\(st.seen.count)条 | 匹配\(all.count)条") }
        let newItems = items.filter { !st.seen.contains($0.id) }
        guard !newItems.isEmpty else { return }
        let preview = newItems.map { "¥\($0.amt) \(String($0.text.prefix(46)))" }.joined(separator: " | ")
        lastNew = preview
        Log.shared.line("🆕 新到账 \(newItems.count) 条: \(preview)")
        if cfg.dryRun {
            State.shared.addSeen(newItems.map { $0.id })
            Log.shared.line("dryRun: 未上报（已标记为已见）")
            return
        }
        let ids = newItems.map { $0.id }
        reportPays(newItems, url: cfg.url, key: cfg.key) { [weak self] ok, info in
            guard let self = self else { return }
            self.queue.async {
                if ok {
                    State.shared.addSeen(ids)
                    Log.shared.line("✔ 上报成功: \(info)")
                } else {
                    Log.shared.line("✘ 上报失败（下轮重试）: \(info)")
                }
            }
        }
    }
}

// MARK: - UI

final class VC: UIViewController {
    private let monSwitch = UISwitch()
    private let keepSwitch = UISwitch()
    private let drySwitch = UISwitch()
    private let startSwitch = UISwitch()
    private let urlField = UITextField()
    private let keyField = UITextField()
    private let cidField = UITextField()
    private let status = UILabel()
    private let out = UITextView()

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemBackground
        let scroll = UIScrollView()
        scroll.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(scroll)
        let stack = UIStackView()
        stack.axis = .vertical
        stack.spacing = 9
        stack.translatesAutoresizingMaskIntoConstraints = false
        scroll.addSubview(stack)
        NSLayoutConstraint.activate([
            scroll.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor),
            scroll.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            scroll.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            scroll.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            stack.topAnchor.constraint(equalTo: scroll.topAnchor, constant: 10),
            stack.leadingAnchor.constraint(equalTo: scroll.leadingAnchor, constant: 14),
            stack.trailingAnchor.constraint(equalTo: scroll.trailingAnchor, constant: -14),
            stack.bottomAnchor.constraint(equalTo: scroll.bottomAnchor, constant: -24),
            stack.widthAnchor.constraint(equalTo: scroll.widthAnchor, constant: -28)
        ])

        let title = UILabel()
        title.text = "WCG PayMon · 赞赏到账监控（巨魔版）"
        title.font = .systemFont(ofSize: 17, weight: .bold)
        stack.addArrangedSubview(title)

        status.font = .systemFont(ofSize: 13)
        status.numberOfLines = 3
        status.textColor = .secondaryLabel
        stack.addArrangedSubview(status)

        stack.addArrangedSubview(row("监控开关", monSwitch))
        stack.addArrangedSubview(row("后台保活（静默音频）", keepSwitch))
        stack.addArrangedSubview(row("试运行（匹配但不上报）", drySwitch))
        stack.addArrangedSubview(row("启动App自动开始", startSwitch))

        urlField.text = Monitor.shared.cfg.url
        urlField.font = .systemFont(ofSize: 13)
        urlField.borderStyle = .roundedRect
        urlField.autocapitalizationType = .none
        urlField.autocorrectionType = .no
        stack.addArrangedSubview(hint("上报地址"))
        stack.addArrangedSubview(urlField)

        keyField.text = Monitor.shared.cfg.key
        keyField.font = .systemFont(ofSize: 13)
        keyField.borderStyle = .roundedRect
        keyField.autocapitalizationType = .none
        keyField.autocorrectionType = .no
        stack.addArrangedSubview(hint("上报密钥（x-pay-key）"))
        stack.addArrangedSubview(keyField)

        cidField.text = Monitor.shared.cfg.container
        cidField.font = .systemFont(ofSize: 13)
        cidField.borderStyle = .roundedRect
        cidField.autocapitalizationType = .none
        cidField.autocorrectionType = .no
        cidField.placeholder = "留空自动发现（微信容器UUID）"
        stack.addArrangedSubview(hint("微信容器ID"))
        stack.addArrangedSubview(cidField)

        let b1 = btn("扫描一次", #selector(actScan))
        let b2 = btn("保存配置", #selector(actSave))
        let b3 = btn("清空日志", #selector(actClear))
        let b4 = btn("复制诊断", #selector(actCopy))
        let r1 = UIStackView(arrangedSubviews: [b1, b2])
        r1.axis = .horizontal; r1.spacing = 10; r1.distribution = .fillEqually
        let r2 = UIStackView(arrangedSubviews: [b3, b4])
        r2.axis = .horizontal; r2.spacing = 10; r2.distribution = .fillEqually
        stack.addArrangedSubview(r1)
        stack.addArrangedSubview(r2)

        out.isEditable = false
        out.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        out.backgroundColor = .secondarySystemBackground
        out.layer.cornerRadius = 8
        out.heightAnchor.constraint(greaterThanOrEqualToConstant: 330).isActive = true
        stack.addArrangedSubview(out)

        monSwitch.addTarget(self, action: #selector(actMon), for: .valueChanged)
        keepSwitch.addTarget(self, action: #selector(actKeep), for: .valueChanged)
        drySwitch.addTarget(self, action: #selector(actDry), for: .valueChanged)
        startSwitch.addTarget(self, action: #selector(actStart), for: .valueChanged)

        let cfg = Monitor.shared.cfg
        drySwitch.isOn = cfg.dryRun
        keepSwitch.isOn = true
        startSwitch.isOn = cfg.startOnLaunch

        Timer.scheduledTimer(withTimeInterval: 2.0, repeats: true) { [weak self] _ in self?.refresh() }
        refresh()
        if cfg.startOnLaunch && !Monitor.shared.running {
            monSwitch.isOn = true
            startMon()
        }
    }

    private func row(_ t: String, _ c: UIView) -> UIStackView {
        let l = UILabel(); l.text = t; l.font = .systemFont(ofSize: 15)
        l.setContentHuggingPriority(.defaultLow, for: .horizontal)
        let s = UIStackView(arrangedSubviews: [l, c])
        s.axis = .horizontal; s.alignment = .center; s.spacing = 10
        c.setContentHuggingPriority(.required, for: .horizontal)
        return s
    }
    private func hint(_ t: String) -> UILabel {
        let l = UILabel(); l.text = t; l.font = .systemFont(ofSize: 11); l.textColor = .tertiaryLabel
        return l
    }
    private func btn(_ t: String, _ a: Selector) -> UIButton {
        let b = UIButton(type: .system)
        b.setTitle(t, for: .normal)
        b.titleLabel?.font = .systemFont(ofSize: 15, weight: .semibold)
        b.backgroundColor = .secondarySystemBackground
        b.layer.cornerRadius = 9
        b.heightAnchor.constraint(equalToConstant: 40).isActive = true
        b.addTarget(self, action: a, for: .touchUpInside)
        return b
    }

    @objc private func actMon() {
        if monSwitch.isOn { startMon() } else { stopMon() }
    }
    private func startMon() {
        Monitor.shared.start()
        if keepSwitch.isOn { Keeper.shared.start() }
    }
    private func stopMon() {
        Monitor.shared.stop()
        Keeper.shared.stop()
    }
    @objc private func actKeep() {
        if keepSwitch.isOn && Monitor.shared.running { Keeper.shared.start() } else { Keeper.shared.stop() }
    }
    @objc private func actDry() {
        Monitor.shared.cfg.dryRun = drySwitch.isOn
        Monitor.shared.saveCfg()
        Log.shared.line("dryRun = \(drySwitch.isOn)")
    }
    @objc private func actStart() {
        Monitor.shared.cfg.startOnLaunch = startSwitch.isOn
        Monitor.shared.saveCfg()
    }
    @objc private func actScan() {
        if !Monitor.shared.running { Log.shared.line("提示: 监控未开启，扫描一次仅即时执行一轮") }
        Monitor.shared.scanNow()
        Log.shared.line("手动扫描触发")
    }
    @objc private func actSave() {
        var c = Monitor.shared.cfg
        if let t = urlField.text, !t.isEmpty { c.url = t }
        if let t = keyField.text, !t.isEmpty { c.key = t }
        c.container = (cidField.text ?? "").trimmingCharacters(in: .whitespaces)
        Monitor.shared.cfg = c
        Monitor.shared.saveCfg()
        Log.shared.line("配置已保存 | container=\(c.container.isEmpty ? "(自动)" : c.container)")
    }
    @objc private func actClear() {
        Log.shared.line("—— 日志清空 ——")
    }
    @objc private func actCopy() {
        var lines: [String] = []
        let st = State.shared.snapshot()
        let m = Monitor.shared
        lines.append("PayMon TS 诊断")
        lines.append("running=\(m.running) keepalive=\(Keeper.shared.on) dryRun=\(m.cfg.dryRun)")
        lines.append("container=\(m.cfg.container)")
        lines.append("seeded=\(st.seeded) seen=\(st.seen.count)")
        lines.append("scan=\(m.lastScan)")
        lines.append("lastNew=\(m.lastNew)")
        lines.append("--- log ---")
        lines.append(contentsOf: Log.shared.recent(120))
        UIPasteboard.general.string = lines.joined(separator: "\n")
        Log.shared.line("诊断信息已复制到剪贴板")
    }

    private func refresh() {
        let m = Monitor.shared
        let st = State.shared.snapshot()
        status.text = (m.running ? "● 监控中" : "○ 已停止") + " · keepalive:\(Keeper.shared.on ? "on" : "off") · 已见\(st.seen.count)条 · 基线:\(st.seeded ? "已建" : "未建")\n上次扫描: \(m.lastScan)\n最近新到账: \(String(m.lastNew.prefix(80)))"
        let t = Log.shared.recent(120).joined(separator: "\n")
        if out.text != t {
            out.text = t
            let len = (t as NSString).length
            if len > 0 { out.scrollRangeToVisible(NSRange(location: len - 1, length: 1)) }
        }
    }
}

// MARK: - App

final class AppDelegate: UIResponder, UIApplicationDelegate {
    var window: UIWindow?
    func application(_ application: UIApplication, didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        let w = UIWindow(frame: UIScreen.main.bounds)
        w.rootViewController = VC()
        w.makeKeyAndVisible()
        window = w
        Log.shared.line("PayMon TS v2.0 启动")
        return true
    }
}

UIApplicationMain(CommandLine.argc, CommandLine.unsafeArgv, nil, NSStringFromClass(AppDelegate.self))
