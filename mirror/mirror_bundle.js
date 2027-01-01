const fs = require('fs');
const TB_VERSION = "3.0.6";
const TB_KEY_CONST_HEX = "446f44af3922cc868f00211ca914bf3f990378a224dd72ce574415b5430bda0c";
const TB_SIG_LABEL = "theme-box/request-signature/v1";
const TB_WRAP_LABEL = "theme-box/response-wrap\u0000";
const TB_RESP_AAD_LABEL = "theme-box/response-aad\u0000";
const TB_RCPT_WRAP_LABEL = "theme-box/receipt-wrap\u0000";
const TB_RCPT_AAD_LABEL = "theme-box/receipt-aad\u0000";

const P256 = (() => {
  const p = BigInt("0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
  const b = BigInt("0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b");
  const gx = BigInt("0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296");
  const gy = BigInt("0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5");
  const n = BigInt("0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
  const mod = (a) => { a %= p; return a < 0n ? a + p : a; };
  const invMod = (a, m) => {                    // 扩展欧几里得
    let [r0, r1] = [mod(a), m], [s0, s1] = [1n, 0n];
    while (r1 !== 0n) {
      const q = r0 / r1;
      [r0, r1] = [r1, r0 - q * r1];
      [s0, s1] = [s1, s0 - q * s1];
    }
    return ((s0 % m) + m) % m;
  };
  const add = (p1, p2) => {                     // 仿射加法，None = 无穷远点
    if (!p1) return p2;
    if (!p2) return p1;
    const [x1, y1] = p1, [x2, y2] = p2;
    if (x1 === x2) {
      if ((y1 + y2) % p === 0n) return null;
      const l = ((3n * x1 * x1 + p - 3n) % p) * invMod(2n * y1, p) % p;
      const x3 = (l * l - 2n * x1) % p;
      return [((x3 % p) + p) % p, ((l * (x1 - x3) - y1) % p + p) % p];
    }
    const l = ((y2 - y1) % p + p) % p * invMod(((x2 - x1) % p + p) % p, p) % p;
    const x3 = ((l * l - x1 - x2) % p + p) % p;
    return [x3, ((l * (x1 - x3) - y1) % p + p) % p];
  };
  const mul = (k, pt) => {                      // double-and-add
    let r = null, q = pt;
    while (k > 0n) {
      if (k & 1n) r = add(r, q);
      q = add(q, q);
      k >>= 1n;
    }
    return r;
  };
  const onCurve = (x, y) => mod(y * y - (x * x * x + p - 3n * x + b)) === 0n;
  const pubFromD = (d) => {
    const q = mul(d, [gx, gy]);
    const out = new Uint8Array(65);
    out[0] = 4;
    const xs = q[0].toString(16).padStart(64, "0");
    const ys = q[1].toString(16).padStart(64, "0");
    out.set(hexToBytes(xs), 1);
    out.set(hexToBytes(ys), 33);
    return out;
  };
  const ecdh = (d, peer65) => {                 // -> 32B X 坐标
    if (peer65.length !== 65 || peer65[0] !== 4) throw new Error("bad peer public key");
    const x = BigInt("0x" + bytesToHex(peer65.subarray(1, 33)));
    const y = BigInt("0x" + bytesToHex(peer65.subarray(33, 65)));
    if (!onCurve(x, y)) throw new Error("peer public key not on curve");
    const s = mul(d, [x, y]);
    if (!s) throw new Error("ecdh: point at infinity");
    return hexToBytes(s[0].toString(16).padStart(64, "0"));
  };
  return { p, b, gx, gy, n, add, mul, invMod, mod, onCurve, pubFromD, ecdh };
})();
function aes256GcmDecrypt(key32, nonce12, ctWithTag, aad) {
  if (ctWithTag.length < 16) throw new Error("GCM: 密文长度不足");
  const w = aes256Schedule(key32);
  const ctLen = ctWithTag.length - 16;
  const ct = ctWithTag.subarray(0, ctLen);
  const tag = ctWithTag.subarray(ctLen);
  const H = aes256EncryptBlock(w, new Uint8Array(16)).slice(0, 16);
  const calc = _gcmTag(w, H, nonce12, aad, ct);
  let ok = 0;
  for (let i = 0; i < 16; i++) ok |= calc[i] ^ tag[i];
  if (ok !== 0) throw new Error("GCM 标签校验失败（密钥或绑定不匹配）");
  return aes256CtrXorW(w, nonce12, ct, 2);
}
/* ------------------------------ 字节工具 ------------------------------ */
function hexToBytes(h) {
  h = String(h).replace(/[^0-9a-fA-F]/g, "");
  const o = new Uint8Array(h.length >> 1);
  for (let i = 0; i < o.length; i++) o[i] = parseInt(h.substr(i * 2, 2), 16);
  return o;
}
function bytesToHex(b) {
  let s = "";
  for (let i = 0; i < b.length; i++) s += (b[i] < 16 ? "0" : "") + b[i].toString(16);
  return s;
}
function utf8Bytes(s) {
  const o = [];
  for (let i = 0; i < s.length; i++) {
    let c = s.charCodeAt(i);
    if (c < 0x80) o.push(c);
    else if (c < 0x800) o.push(0xc0 | (c >> 6), 0x80 | (c & 63));
    else if (c >= 0xd800 && c < 0xdc00 && i + 1 < s.length) {
      const c2 = s.charCodeAt(++i);
      const cp = 0x10000 + ((c - 0xd800) << 10) + (c2 - 0xdc00);
      o.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 63), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63));
    } else o.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
  }
  return new Uint8Array(o);
}
function utf8String(b) {
  let s = "";
  let i = 0;
  while (i < b.length) {
    const c = b[i++];
    if (c < 0x80) s += String.fromCharCode(c);
    else if (c < 0xe0) s += String.fromCharCode(((c & 31) << 6) | (b[i++] & 63));
    else if (c < 0xf0) s += String.fromCharCode(((c & 15) << 12) | ((b[i++] & 63) << 6) | (b[i++] & 63));
    else {
      const cp = ((c & 7) << 18) | ((b[i++] & 63) << 12) | ((b[i++] & 63) << 6) | (b[i++] & 63);
      const x = cp - 0x10000;
      s += String.fromCharCode(0xd800 + (x >> 10), 0xdc00 + (x & 1023));
    }
  }
  return s;
}
const B64_T = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_I = (() => {
  const m = new Int16Array(128).fill(-1);
  for (let i = 0; i < 64; i++) m[B64_T.charCodeAt(i)] = i;
  return m;
})();
function bytesToB64(b) {
  let s = "";
  for (let i = 0; i < b.length; i += 3) {
    const n = (b[i] << 16) | ((i + 1 < b.length ? b[i + 1] : 0) << 8) | (i + 2 < b.length ? b[i + 2] : 0);
    s += B64_T[(n >> 18) & 63] + B64_T[(n >> 12) & 63] +
         (i + 1 < b.length ? B64_T[(n >> 6) & 63] : "=") +
         (i + 2 < b.length ? B64_T[n & 63] : "=");
  }
  return s;
}
function b64ToBytes(s) {
  s = String(s).replace(/\s+/g, "");
  const out = [];
  for (let i = 0; i < s.length; i += 4) {
    const n = (B64_I[s.charCodeAt(i)] << 18) | (B64_I[s.charCodeAt(i + 1)] << 12) |
              ((B64_I[s.charCodeAt(i + 2)] < 0 ? 0 : B64_I[s.charCodeAt(i + 2)]) << 6) |
              (B64_I[s.charCodeAt(i + 3)] < 0 ? 0 : B64_I[s.charCodeAt(i + 3)]);
    out.push((n >> 16) & 255);
    if (s[i + 2] !== "=") out.push((n >> 8) & 255);
    if (s[i + 3] !== "=") out.push(n & 255);
  }
  return new Uint8Array(out);
}
function u32be(n) {
  return new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
}
function concatBytes(...arrs) {
  let len = 0;
  for (const a of arrs) len += a.length;
  const o = new Uint8Array(len);
  let off = 0;
  for (const a of arrs) { o.set(a, off); off += a.length; }
  return o;
}
function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/* ------------------------------ SHA-256 ------------------------------ */
/* K/H 常量按定义用 BigInt 整数根精确算出（前 64 个质数的立方根/平方根小数部分前 32 位） */
function _iroot(n, k) {           // floor(n ** (1/k))，精确
  if (n < 2n) return n;
  let x = 1n << BigInt(Math.ceil(n.toString(2).length / k) + 1);
  for (let i = 0; i < 200; i++) {
    const y = ((BigInt(k - 1) * x + n / x ** BigInt(k - 1)) / BigInt(k));
    if (y >= x) break;
    x = y;
  }
  while ((x + 1n) ** BigInt(k) <= n) x += 1n;
  while (x ** BigInt(k) > n) x -= 1n;
  return x;
}
const _SHA_PRIMES = (() => {
  const p = [];
  for (let n = 2; p.length < 80; n++) {
    let isP = true;
    for (let d = 2; d * d <= n; d++) if (n % d === 0) { isP = false; break; }
    if (isP) p.push(n);
  }
  return p;
})();
const _SHA_K = (() => {
  const K = new Uint32Array(64);
  for (let i = 0; i < 64; i++) K[i] = Number(_iroot(BigInt(_SHA_PRIMES[i]) << 96n, 3) & 0xffffffffn);
  return K;
})();
const _SHA_H0 = (() => {
  const H = new Uint32Array(8);
  for (let i = 0; i < 8; i++) H[i] = Number(_iroot(BigInt(_SHA_PRIMES[i]) << 64n, 2) & 0xffffffffn);
  return H;
})();


function hmacSha256(key, msg) {
  const k = key.length > 64 ? sha256(key) : key;
  const ipad = new Uint8Array(64 + msg.length);
  const opad = new Uint8Array(64 + 32);
  for (let i = 0; i < 64; i++) {
    const b = i < k.length ? k[i] : 0;
    ipad[i] = b ^ 0x36;
    opad[i] = b ^ 0x5c;
  }
  ipad.set(msg, 64);
  opad.set(sha256(ipad), 64);
  return sha256(opad);
}

/* ------------------------------ AES-256 ------------------------------ */
const _SBOX = (() => {
  const s = new Uint8Array(256);
  const inv = new Uint8Array(256);
  const exp = new Uint8Array(256), log = new Uint8Array(256);
  const xt = (a) => ((a << 1) ^ ((a & 0x80) ? 0x1b : 0)) & 0xff;
  let g = 1;
  for (let i = 0; i < 255; i++) { exp[i] = g; log[g] = i; g = (xt(g) ^ g) & 0xff; }
  for (let a = 1; a < 256; a++) inv[a] = exp[(255 - log[a]) % 255];
  const rot = (x, n) => ((x << n) | (x >>> (8 - n))) & 0xff;
  for (let a = 0; a < 256; a++) {
    const b = inv[a];
    s[a] = (b ^ rot(b, 1) ^ rot(b, 2) ^ rot(b, 3) ^ rot(b, 4) ^ 0x63) & 0xff;
  }
  return s;
})();

function aes256ExpandKey(key) {                      // 32B key -> 60 轮密钥字
  const w = new Uint32Array(60);
  for (let i = 0; i < 8; i++) w[i] = ((key[4 * i] << 24) | (key[4 * i + 1] << 16) | (key[4 * i + 2] << 8) | key[4 * i + 3]) >>> 0;
  let rcon = 1;
  for (let i = 8; i < 60; i++) {
    let t = w[i - 1];
    if (i % 8 === 0) {
      t = ((t << 8) | (t >>> 24)) >>> 0;             // RotWord
      t = ((_SBOX[(t >>> 24) & 255] << 24) | (_SBOX[(t >>> 16) & 255] << 16) |
           (_SBOX[(t >>> 8) & 255] << 8) | _SBOX[t & 255]) >>> 0;   // SubWord
      t = (t ^ (rcon << 24)) >>> 0;
      rcon = ((rcon << 1) ^ ((rcon & 0x80) ? 0x1b : 0)) & 0xff;
    } else if (i % 8 === 4) {
      t = ((_SBOX[(t >>> 24) & 255] << 24) | (_SBOX[(t >>> 16) & 255] << 16) |
           (_SBOX[(t >>> 8) & 255] << 8) | _SBOX[t & 255]) >>> 0;
    }
    w[i] = (w[i - 8] ^ t) >>> 0;
  }
  return w;
}

/* T 表实现（SubBytes+ShiftRows+MixColumns 合并成 4 次查表），比逐字节版快约 5 倍 */
const _TE = (() => {
  const xt = (x) => ((x << 1) ^ ((x & 0x80) ? 0x1b : 0)) & 0xff;
  const t = [new Uint32Array(256), new Uint32Array(256), new Uint32Array(256), new Uint32Array(256)];
  for (let x = 0; x < 256; x++) {
    const s = _SBOX[x], s2 = xt(s), s3 = s2 ^ s;
    t[0][x] = ((s2 << 24) | (s << 16) | (s << 8) | s3) >>> 0;
    t[1][x] = ((s3 << 24) | (s2 << 16) | (s << 8) | s) >>> 0;
    t[2][x] = ((s << 24) | (s3 << 16) | (s2 << 8) | s) >>> 0;
    t[3][x] = ((s << 24) | (s << 16) | (s3 << 8) | s2) >>> 0;
  }
  return t;
})();
const _BLKOUT = new Uint8Array(16);

function aes256EncryptBlock(w, block) {
  const T0 = _TE[0], T1 = _TE[1], T2 = _TE[2], T3 = _TE[3], S = _SBOX;
  let s0 = ((((block[0] << 24) | (block[1] << 16) | (block[2] << 8) | block[3]) >>> 0) ^ w[0]) >>> 0;
  let s1 = ((((block[4] << 24) | (block[5] << 16) | (block[6] << 8) | block[7]) >>> 0) ^ w[1]) >>> 0;
  let s2 = ((((block[8] << 24) | (block[9] << 16) | (block[10] << 8) | block[11]) >>> 0) ^ w[2]) >>> 0;
  let s3 = ((((block[12] << 24) | (block[13] << 16) | (block[14] << 8) | block[15]) >>> 0) ^ w[3]) >>> 0;
  let a0, a1, a2, a3;
  for (let r = 1, k = 4; r < 14; r++, k += 4) {
    a0 = (T0[(s0 >>> 24) & 255] ^ T1[(s1 >>> 16) & 255] ^ T2[(s2 >>> 8) & 255] ^ T3[s3 & 255] ^ w[k]) >>> 0;
    a1 = (T0[(s1 >>> 24) & 255] ^ T1[(s2 >>> 16) & 255] ^ T2[(s3 >>> 8) & 255] ^ T3[s0 & 255] ^ w[k + 1]) >>> 0;
    a2 = (T0[(s2 >>> 24) & 255] ^ T1[(s3 >>> 16) & 255] ^ T2[(s0 >>> 8) & 255] ^ T3[s1 & 255] ^ w[k + 2]) >>> 0;
    a3 = (T0[(s3 >>> 24) & 255] ^ T1[(s0 >>> 16) & 255] ^ T2[(s1 >>> 8) & 255] ^ T3[s2 & 255] ^ w[k + 3]) >>> 0;
    s0 = a0; s1 = a1; s2 = a2; s3 = a3;
  }
  const o = _BLKOUT;
  o[0] = S[(s0 >>> 24) & 255] ^ ((w[56] >>> 24) & 255);
  o[1] = S[(s1 >>> 16) & 255] ^ ((w[56] >>> 16) & 255);
  o[2] = S[(s2 >>> 8) & 255]  ^ ((w[56] >>> 8) & 255);
  o[3] = S[s3 & 255]          ^ (w[56] & 255);
  o[4] = S[(s1 >>> 24) & 255] ^ ((w[57] >>> 24) & 255);
  o[5] = S[(s2 >>> 16) & 255] ^ ((w[57] >>> 16) & 255);
  o[6] = S[(s3 >>> 8) & 255]  ^ ((w[57] >>> 8) & 255);
  o[7] = S[s0 & 255]          ^ (w[57] & 255);
  o[8] = S[(s2 >>> 24) & 255] ^ ((w[58] >>> 24) & 255);
  o[9] = S[(s3 >>> 16) & 255] ^ ((w[58] >>> 16) & 255);
  o[10] = S[(s0 >>> 8) & 255] ^ ((w[58] >>> 8) & 255);
  o[11] = S[s1 & 255]         ^ (w[58] & 255);
  o[12] = S[(s3 >>> 24) & 255] ^ ((w[59] >>> 24) & 255);
  o[13] = S[(s0 >>> 16) & 255] ^ ((w[59] >>> 16) & 255);
  o[14] = S[(s1 >>> 8) & 255]  ^ ((w[59] >>> 8) & 255);
  o[15] = S[s2 & 255]          ^ (w[59] & 255);
  return o;
}

/* AES-256-CTR：counter = nonce(12B) || u32be(i)，i 从 start(默认 2) 开始 */
function aes256CtrXor(key32, nonce12, ct, start) {
  const w = aes256ExpandKey(key32);
  const ctr = new Uint8Array(16);
  ctr.set(nonce12.subarray(0, 12), 0);
  const out = new Uint8Array(ct.length);
  let n = (start === undefined ? 2 : start) >>> 0;
  for (let off = 0; off < ct.length; off += 16) {
    ctr[12] = (n >>> 24) & 255; ctr[13] = (n >>> 16) & 255;
    ctr[14] = (n >>> 8) & 255; ctr[15] = n & 255;
    const ks = aes256EncryptBlock(w, ctr);
    const lim = Math.min(16, ct.length - off);
    for (let i = 0; i < lim; i++) out[off + i] = ct[off + i] ^ ks[i];
    n = (n + 1) >>> 0;
  }
  return out;
}

/* ---------- 主题库索引：已移除（v2.27 起「按作者」改为实时拉取源账号） ---------- */
const TB_DB_DEFLATE_B64_PARTS = [];
let _tbDB = null;
function tbLoadThemeDB() {
  if (_tbDB) return _tbDB;
  try {
    _tbDB = JSON.parse(utf8String(tbInflateRaw(b64ToBytes(TB_DB_DEFLATE_B64_PARTS.join("")), 1 << 20)));
  } catch (e) { _tbDB = []; }
  return _tbDB;
}
/* 主题库搜索：作者 / 名称 / themeId 任意片段（大小写不敏感）；返回 [[id,name,auth,parent], ...]
   整句无命中时自动拆词（≥2 字的片段任一命中）——支持直接粘贴购物文案/分享文本。 */
function tbDbSearch(kw) {
  const db = tbLoadThemeDB();
  const q0 = String(kw == null ? "" : kw).trim().toLowerCase();
  if (!q0) return [];
  const blob = function (r) { return (r[0] + "\n" + r[1] + "\n" + (r[2] || "") + "\n" + (r[3] || "")).toLowerCase(); };
  const hits = db.filter(function (r) { return blob(r).indexOf(q0) >= 0; });
  if (hits.length) return hits;
  const toks = q0.split(/[^\u4e00-\u9fa5a-z0-9]+/).filter(function (t) { return t.length >= 2; }).slice(0, 10);
  if (!toks.length) return [];
  const seen = {}; const out = [];
  for (const t of toks) {
    for (const r of db) {
      if (seen[r[0]]) continue;
      if (blob(r).indexOf(t) >= 0) { seen[r[0]] = 1; out.push(r); }
    }
  }
  return out;
}

/* ---------- 主题分享文案（gift）· deflate+b64 内嵌（v2.18；tbDbGift 解压查询） ---------- */
const TB_DB_GIFTS_B64 = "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";
let _tbGifts = null;
function tbDbGiftMap() {
  if (_tbGifts) return _tbGifts;
  try { _tbGifts = JSON.parse(utf8String(tbInflateRaw(b64ToBytes(TB_DB_GIFTS_B64), 1 << 20))); }
  catch (e) { _tbGifts = {}; }
  return _tbGifts;
}
function tbDbGift(id) { const m = tbDbGiftMap(); return (m && m[id]) || ""; }

/* ---------------------- AES-256 解密（等价逆密码） ---------------------- */
const _INV_SBOX = (() => {
  const s = new Uint8Array(256);
  for (let i = 0; i < 256; i++) s[_SBOX[i]] = i;
  return s;
})();
/* GF(2^8) 乘法（供逆表与密钥变换使用） */
function _gmul8(a, b) {
  let r = 0;
  while (b) {
    if (b & 1) r ^= a;
    a = ((a << 1) ^ ((a & 0x80) ? 0x1b : 0)) & 0xff;
    b >>= 1;
  }
  return r;
}
/* 解密 T 表（InvSubBytes+InvShiftRows+InvMixColumns 合并） */
const _TD = (() => {
  const mul = _gmul8;
  const t = [new Uint32Array(256), new Uint32Array(256), new Uint32Array(256), new Uint32Array(256)];
  for (let x = 0; x < 256; x++) {
    const s = _INV_SBOX[x];
    const s9 = mul(s, 9), sb = mul(s, 11), sd = mul(s, 13), se = mul(s, 14);
    t[0][x] = ((se << 24) | (s9 << 16) | (sd << 8) | sb) >>> 0;
    t[1][x] = ((sb << 24) | (se << 16) | (s9 << 8) | sd) >>> 0;
    t[2][x] = ((sd << 24) | (sb << 16) | (se << 8) | s9) >>> 0;
    t[3][x] = ((s9 << 24) | (sd << 16) | (sb << 8) | se) >>> 0;
  }
  return t;
})();
const _BLKOUTD = new Uint8Array(16);

/* 从 block 取 4 字节大端字 */
function blkW(b, off) {
  return ((b[off] << 24) | (b[off + 1] << 16) | (b[off + 2] << 8) | b[off + 3]) >>> 0;
}

function aes256DecryptBlock(w, block) {
  const T0 = _TD[0], T1 = _TD[1], T2 = _TD[2], T3 = _TD[3], IS = _INV_SBOX;
  let s0 = (blkW(block, 0) ^ w[56]) >>> 0;
  let s1 = (blkW(block, 4) ^ w[57]) >>> 0;
  let s2 = (blkW(block, 8) ^ w[58]) >>> 0;
  let s3 = (blkW(block, 12) ^ w[59]) >>> 0;
  let a0, a1, a2, a3;
  for (let r = 1, k = 52; r < 14; r++, k -= 4) {
    a0 = (T0[(s0 >>> 24) & 255] ^ T1[(s3 >>> 16) & 255] ^ T2[(s2 >>> 8) & 255] ^ T3[s1 & 255] ^ w[k]) >>> 0;
    a1 = (T0[(s1 >>> 24) & 255] ^ T1[(s0 >>> 16) & 255] ^ T2[(s3 >>> 8) & 255] ^ T3[s2 & 255] ^ w[k + 1]) >>> 0;
    a2 = (T0[(s2 >>> 24) & 255] ^ T1[(s1 >>> 16) & 255] ^ T2[(s0 >>> 8) & 255] ^ T3[s3 & 255] ^ w[k + 2]) >>> 0;
    a3 = (T0[(s3 >>> 24) & 255] ^ T1[(s2 >>> 16) & 255] ^ T2[(s1 >>> 8) & 255] ^ T3[s0 & 255] ^ w[k + 3]) >>> 0;
    s0 = a0; s1 = a1; s2 = a2; s3 = a3;
  }
  const o = _BLKOUTD;
  const k0 = w[0], k1 = w[1], k2 = w[2], k3 = w[3];
  o[0] = IS[(s0 >>> 24) & 255] ^ ((k0 >>> 24) & 255);
  o[1] = IS[(s3 >>> 16) & 255] ^ ((k0 >>> 16) & 255);
  o[2] = IS[(s2 >>> 8) & 255]  ^ ((k0 >>> 8) & 255);
  o[3] = IS[s1 & 255]          ^ (k0 & 255);
  o[4] = IS[(s1 >>> 24) & 255] ^ ((k1 >>> 24) & 255);
  o[5] = IS[(s0 >>> 16) & 255] ^ ((k1 >>> 16) & 255);
  o[6] = IS[(s3 >>> 8) & 255]  ^ ((k1 >>> 8) & 255);
  o[7] = IS[s2 & 255]          ^ (k1 & 255);
  o[8] = IS[(s2 >>> 24) & 255] ^ ((k2 >>> 24) & 255);
  o[9] = IS[(s1 >>> 16) & 255] ^ ((k2 >>> 16) & 255);
  o[10] = IS[(s0 >>> 8) & 255] ^ ((k2 >>> 8) & 255);
  o[11] = IS[s3 & 255]         ^ (k2 & 255);
  o[12] = IS[(s3 >>> 24) & 255] ^ ((k3 >>> 24) & 255);
  o[13] = IS[(s2 >>> 16) & 255] ^ ((k3 >>> 16) & 255);
  o[14] = IS[(s1 >>> 8) & 255]  ^ ((k3 >>> 8) & 255);
  o[15] = IS[s0 & 255]          ^ (k3 & 255);
  return o;
}

/* 轮密钥缓存（主题解密时同一把密钥要做几千次 CBC，避免重复扩展） */
const _TB_SCHED = new Map();
function aes256Schedule(key32) {
  const h = bytesToHex(key32);
  let w = _TB_SCHED.get(h);
  if (!w) { w = aes256ExpandKey(key32); if (_TB_SCHED.size > 8) _TB_SCHED.clear(); _TB_SCHED.set(h, w); }
  return w;
}

/* 解密用调度：等价逆密码要求中间轮密钥先做 InvMixColumns */
function aes256MixInvWord(x) {
  const b0 = (x >>> 24) & 255, b1 = (x >>> 16) & 255, b2 = (x >>> 8) & 255, b3 = x & 255;
  const r0 = (_gmul8(b0, 14) ^ _gmul8(b1, 11) ^ _gmul8(b2, 13) ^ _gmul8(b3, 9)) >>> 0;
  const r1 = (_gmul8(b0, 9) ^ _gmul8(b1, 14) ^ _gmul8(b2, 11) ^ _gmul8(b3, 13)) >>> 0;
  const r2 = (_gmul8(b0, 13) ^ _gmul8(b1, 9) ^ _gmul8(b2, 14) ^ _gmul8(b3, 11)) >>> 0;
  const r3 = (_gmul8(b0, 11) ^ _gmul8(b1, 13) ^ _gmul8(b2, 9) ^ _gmul8(b3, 14)) >>> 0;
  return ((r0 << 24) | (r1 << 16) | (r2 << 8) | r3) >>> 0;
}
const _TB_DSCHED = new Map();
function aes256DecSchedule(key32) {
  const h = bytesToHex(key32);
  let d = _TB_DSCHED.get(h);
  if (d) return d;
  const w = aes256Schedule(key32);
  d = w.slice();
  for (let i = 4; i < 56; i++) d[i] = aes256MixInvWord(w[i]);
  if (_TB_DSCHED.size > 8) _TB_DSCHED.clear();
  _TB_DSCHED.set(h, d);
  return d;
}

/* AES-256-CBC 解密（多块，不做去填充；wd 为解密调度） */
function aes256CbcDecryptW(wd, iv16, data) {
  const out = new Uint8Array(data.length);
  let prev = new Uint8Array(16); prev.set(iv16.subarray(0, 16));
  let next = new Uint8Array(16);
  for (let off = 0; off < data.length; off += 16) {
    next.set(data.subarray(off, off + 16));
    const dec = aes256DecryptBlock(wd, next);
    for (let i = 0; i < 16; i++) out[off + i] = dec[i] ^ prev[i];
    const swap = prev; prev = next; next = swap;
  }
  return out;
}
function aes256CbcDecrypt(key32, iv16, data) {
  return aes256CbcDecryptW(aes256DecSchedule(key32), iv16, data);
}

/* PKCS#7 去填充：合法时返回去填充结果，否则返回 null */
function pkcs7Unpad(buf) {
  if (buf.length === 0) return null;
  const pad = buf[buf.length - 1];
  if (pad < 1 || pad > 16 || pad > buf.length) return null;
  for (let i = buf.length - pad; i < buf.length; i++) if (buf[i] !== pad) return null;
  return buf.subarray(0, buf.length - pad);
}

/* ------------------------------ GCM 校验 ------------------------------ */
/* index.bin -> { manifest, indexHmacOk } */
function tbIndexParse(idx, key64) {
  if (!(idx.length > 0x35) || idx[0] !== 0x54 || idx[1] !== 0x49 || idx[2] !== 0x44 || idx[3] !== 0x58) {
    throw new Error("index.bin 头部无效（应为 TIDX）");
  }
  const iv = idx.slice(5, 21);
  const bodyLen = idx.length - 0x35 - ((idx.length - 0x35) % 16);
  const body = idx.subarray(0x35, 0x35 + bodyLen);
  let indexHmacOk = false;
  if (key64 && key64.length >= 64) {
    const calc = hmacSha256(key64.subarray(32, 64), concatBytes(iv, body));
    indexHmacOk = bytesEqual(calc, idx.subarray(0x15, 0x35));
  }
  const raw = aes256CbcDecrypt(key64.subarray(0, 32), iv, body);
  const pt = pkcs7Unpad(raw);
  if (!pt) throw new Error("index.bin 去填充失败（密钥不匹配？）");
  const manifest = JSON.parse(utf8String(pt));
  return { manifest: manifest, indexHmacOk: indexHmacOk };
}

function crc32(bytes) {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) c = _CRC_T[(c ^ bytes[i]) & 255] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
const _CRC_T = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    t[n] = c >>> 0;
  }
  return t;
})();
function tbZipCreate(files) {
  const parts = [], central = [];
  let total = 0;
  for (const f of files) {
    const nameB = utf8Bytes(f.name);
    const crc = crc32(f.data);
    const lh = new Uint8Array(30 + nameB.length);
    const lv = new DataView(lh.buffer);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true);
    lv.setUint16(6, 0x0800, true);
    lv.setUint16(8, 0, true);
    lv.setUint16(10, 0, true);
    lv.setUint16(12, 33, true);
    lv.setUint32(14, crc, true);
    lv.setUint32(18, f.data.length, true);
    lv.setUint32(22, f.data.length, true);
    lv.setUint16(26, nameB.length, true);
    lh.set(nameB, 30);
    parts.push(lh, f.data);
    const ch = new Uint8Array(46 + nameB.length);
    const cv = new DataView(ch.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 0x0314, true);
    cv.setUint16(6, 20, true);
    cv.setUint16(8, 0x0800, true);
    cv.setUint16(10, 0, true);
    cv.setUint16(12, 0, true);
    cv.setUint16(14, 33, true);
    cv.setUint32(16, crc, true);
    cv.setUint32(20, f.data.length, true);
    cv.setUint32(24, f.data.length, true);
    cv.setUint16(28, nameB.length, true);
    cv.setUint32(42, total, true);
    ch.set(nameB, 46);
    central.push(ch);
    total += lh.length + f.data.length;
  }
  let csize = 0;
  for (const c of central) csize += c.length;
  const all = new Uint8Array(total + csize + 22);
  let off = 0;
  for (const p of parts) { all.set(p, off); off += p.length; }
  for (const c of central) { all.set(c, off); off += c.length; }
  const ev = new DataView(all.buffer, all.byteOffset + off, 22);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(8, files.length, true);
  ev.setUint16(10, files.length, true);
  ev.setUint32(12, csize, true);
  ev.setUint32(16, total, true);
  return all;
}
function tbRandomBytes(n) {
  const out = new Uint8Array(n);
  if (typeof crypto !== "undefined" && crypto.getRandomValues) { crypto.getRandomValues(out); return out; }
  let seed = "";
  if (typeof UUID !== "undefined" && UUID.string) {
    while (seed.length < 96) seed += UUID.string();
  } else {
    while (seed.length < 96) seed += Math.random().toString(36) + Date.now().toString(36) + (tbNowUs()).toString(36);
  }
  let h = sha256(utf8Bytes(seed)), off = 0;
  while (off < n) {
    const take = Math.min(32, n - off);
    out.set(h.subarray(0, take), off);
    off += take;
    if (off < n) h = sha256(h);
  }
  return out;
}
function sha256(msg) {
  const H = new Uint32Array(_SHA_H0);
  const len = msg.length;
  const total = (((len + 9 + 63) >> 6) << 6);
  const m = new Uint8Array(total);
  m.set(msg);
  m[len] = 0x80;
  const dv = new DataView(m.buffer);
  const bits = len * 8;
  dv.setUint32(total - 4, bits >>> 0);
  dv.setUint32(total - 8, Math.floor(bits / 4294967296));
  const w = new Uint32Array(64);
  const rr = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;
  for (let off = 0; off < total; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4);
    for (let i = 16; i < 64; i++) {
      const a1 = w[i - 15], a2 = w[i - 2];
      const s0 = (rr(a1, 7) ^ rr(a1, 18) ^ (a1 >>> 3)) >>> 0;
      const s1 = (rr(a2, 17) ^ rr(a2, 19) ^ (a2 >>> 10)) >>> 0;
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
    for (let i = 0; i < 64; i++) {
      const S1 = (rr(e, 6) ^ rr(e, 11) ^ rr(e, 25)) >>> 0;
      const ch = ((e & f) ^ (~e & g)) >>> 0;
      const t1 = (h + S1 + ch + _SHA_K[i] + w[i]) >>> 0;
      const S0 = (rr(a, 2) ^ rr(a, 13) ^ rr(a, 22)) >>> 0;
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
  }
  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) ov.setUint32(i * 4, H[i]);
  return out;
}
function tbZipReadEntries(zip, wantBasenames) {
  const dv = new DataView(zip.buffer, zip.byteOffset, zip.byteLength);
  let eocd = -1;
  const minE = Math.max(0, zip.length - 65557);
  for (let i = zip.length - 22; i >= minE; i--) {
    if (zip[i] === 0x50 && zip[i + 1] === 0x4b && zip[i + 2] === 0x05 && zip[i + 3] === 0x06) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error("zip: 未找到 EOCD 记录");
  const count = dv.getUint16(eocd + 10, true);
  let off = dv.getUint32(eocd + 16, true);
  const want = new Set(wantBasenames);
  const out = {};
  for (let i = 0; i < count; i++) {
    if (dv.getUint32(off, true) !== 0x02014b50) throw new Error("zip: 中央目录损坏 @" + i);
    const method = dv.getUint16(off + 10, true);
    const csize = dv.getUint32(off + 20, true);
    const usize = dv.getUint32(off + 24, true);
    const nlen = dv.getUint16(off + 28, true);
    const elen = dv.getUint16(off + 30, true);
    const clen = dv.getUint16(off + 32, true);
    const lho = dv.getUint32(off + 42, true);
    const name = utf8String(zip.subarray(off + 46, off + 46 + nlen));
    const base = name.split("/").pop();
    if (want.has(base)) {
      const lnlen = dv.getUint16(lho + 26, true);
      const lelen = dv.getUint16(lho + 28, true);
      const dataStart = lho + 30 + lnlen + lelen;
      const comp = zip.subarray(dataStart, dataStart + csize);
      let bytes;
      if (method === 0) bytes = comp.slice();
      else if (method === 8) bytes = tbInflateRaw(comp, usize).slice();
      else throw new Error("zip: 不支持的压缩方法 " + method);
      if (usize && bytes.length !== usize) throw new Error("zip: 解压尺寸不符 " + base);
      out[base] = bytes;
    }
    off += 46 + nlen + elen + clen;
  }
  for (const w of wantBasenames) if (!out[w]) throw new Error("zip: 缺少 " + w);
  return out;
}
function tbZipReadAll(zip, skipBasenames, skipExts) {
  const dv = new DataView(zip.buffer, zip.byteOffset, zip.byteLength);
  let eocd = -1;
  const minE = Math.max(0, zip.length - 65557);
  for (let i = zip.length - 22; i >= minE; i--) {
    if (zip[i] === 0x50 && zip[i + 1] === 0x4b && zip[i + 2] === 0x05 && zip[i + 3] === 0x06) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error("zip: 未找到 EOCD 记录");
  const count = dv.getUint16(eocd + 10, true);
  let off = dv.getUint32(eocd + 16, true);
  const skip = new Set(skipBasenames || []);
  const extSkip = (skipExts || []).map(function (e) { return String(e).toLowerCase(); });
  const out = {};
  for (let i = 0; i < count; i++) {
    if (dv.getUint32(off, true) !== 0x02014b50) throw new Error("zip: 中央目录损坏 @" + i);
    const method = dv.getUint16(off + 10, true);
    const csize = dv.getUint32(off + 20, true);
    const usize = dv.getUint32(off + 24, true);
    const nlen = dv.getUint16(off + 28, true);
    const elen = dv.getUint16(off + 30, true);
    const clen = dv.getUint16(off + 32, true);
    const lho = dv.getUint32(off + 42, true);
    const name = utf8String(zip.subarray(off + 46, off + 46 + nlen));
    const base = name.split("/").pop();
    const isDir = name.charAt(name.length - 1) === "/";
    const lb = base.toLowerCase();
    let extHit = false;
    for (let k = 0; k < extSkip.length; k++) {
      const ex = extSkip[k];
      if (lb.length >= ex.length && lb.slice(-ex.length) === ex) { extHit = true; break; }
    }
    if (!isDir && base && !skip.has(base) && !extHit && !out[base] && name.indexOf("__MACOSX") < 0) {
      const lnlen = dv.getUint16(lho + 26, true);
      const lelen = dv.getUint16(lho + 28, true);
      const dataStart = lho + 30 + lnlen + lelen;
      const comp = zip.subarray(dataStart, dataStart + csize);
      let bytes;
      if (method === 0) bytes = comp.slice();
      else if (method === 8) bytes = tbInflateRaw(comp, usize).slice();
      else throw new Error("zip: 不支持的压缩方法 " + method);
      if (usize && bytes.length !== usize) throw new Error("zip: 解压尺寸不符 " + base);
      out[base] = bytes;
    }
    off += 46 + nlen + elen + clen;
  }
  return out;
}
function tbZipValid(bytes) {
  if (!bytes || bytes.length <= 1024) return false;
  if (bytes[0] !== 0x50 || bytes[1] !== 0x4b) return false;
  const n = bytes.length;
  const lo = Math.max(0, n - 65557);
  for (let i = n - 22; i >= lo; i--) {
    if (bytes[i] === 0x50 && bytes[i + 1] === 0x4b && bytes[i + 2] === 0x05 && bytes[i + 3] === 0x06) return true;
  }
  return false;
}
function tbInflateRaw(src, hintSize) {
  let inPos = 0, bitBuf = 0, bitCnt = 0;
  let out = new Uint8Array(Math.max(1 << 12, hintSize || src.length * 2));
  let outLen = 0;
  const grow = (need) => {
    if (outLen + need <= out.length) return;
    let cap = out.length;
    while (cap < outLen + need) cap *= 2;
    const nb = new Uint8Array(cap);
    nb.set(out.subarray(0, outLen));
    out = nb;
  };
  const bit = () => {
    if (bitCnt === 0) {
      if (inPos >= src.length) throw new Error("inflate: 数据截断");
      bitBuf = src[inPos++]; bitCnt = 8;
    }
    const v = bitBuf & 1; bitBuf >>= 1; bitCnt--;
    return v;
  };
  const bits = (n) => {
    let v = 0;
    for (let i = 0; i < n; i++) v |= bit() << i;
    return v;
  };
  const build = (lengths, n) => {
    const counts = new Uint16Array(16);
    for (let i = 0; i < n; i++) counts[lengths[i]]++;
    counts[0] = 0;
    const firstCode = new Uint16Array(16);
    const firstIdx = new Uint16Array(16);
    let code = 0, idx = 0;
    for (let len = 1; len <= 15; len++) {
      firstCode[len] = code; firstIdx[len] = idx;
      code = (code + counts[len]) << 1;
      idx += counts[len];
    }
    const symbols = new Uint16Array(idx);
    const offs = firstIdx.slice();
    for (let i = 0; i < n; i++) if (lengths[i]) symbols[offs[lengths[i]]++] = i;
    return { counts, firstCode, firstIdx, symbols };
  };
  const decode = (h) => {
    let code = 0;
    for (let len = 1; len <= 15; len++) {
      code = (code << 1) | bit();
      const c = code - h.firstCode[len];
      if (c >= 0 && c < h.counts[len]) return h.symbols[h.firstIdx[len] + c];
    }
    throw new Error("inflate: 非法霍夫曼码");
  };
  const LBASE = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
  const LEXT = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
  const DBASE = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
  const DEXT = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
  const fixedLit = (() => {
    const l = new Uint8Array(288);
    for (let i = 0; i < 144; i++) l[i] = 8;
    for (let i = 144; i < 256; i++) l[i] = 9;
    for (let i = 256; i < 280; i++) l[i] = 7;
    for (let i = 280; i < 288; i++) l[i] = 8;
    return build(l, 288);
  })();
  const fixedDist = build(new Uint8Array(32).fill(5), 32);
  let final = 0;
  do {
    final = bit();
    const btype = bits(2);
    if (btype === 0) {
      bitBuf = 0; bitCnt = 0;
      const len = src[inPos] | (src[inPos + 1] << 8);
      const nlen = src[inPos + 2] | (src[inPos + 3] << 8);
      if (((len ^ 0xffff) & 0xffff) !== nlen) throw new Error("inflate: stored 块校验失败");
      inPos += 4;
      grow(len);
      out.set(src.subarray(inPos, inPos + len), outLen);
      outLen += len; inPos += len;
      continue;
    }
    let lit, dist;
    if (btype === 1) { lit = fixedLit; dist = fixedDist; }
    else if (btype === 2) {
      const hlit = bits(5) + 257, hdist = bits(5) + 1, hclen = bits(4) + 4;
      const order = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
      const clen = new Uint8Array(19);
      for (let i = 0; i < hclen; i++) clen[order[i]] = bits(3);
      const ch = build(clen, 19);
      const lens = new Uint8Array(hlit + hdist);
      for (let i = 0; i < hlit + hdist;) {
        const sym = decode(ch);
        if (sym < 16) lens[i++] = sym;
        else if (sym === 16) { const r = 3 + bits(2), p = lens[i - 1]; for (let k = 0; k < r; k++) lens[i++] = p; }
        else if (sym === 17) { const r = 3 + bits(3); for (let k = 0; k < r; k++) lens[i++] = 0; }
        else { const r = 11 + bits(7); for (let k = 0; k < r; k++) lens[i++] = 0; }
      }
      lit = build(lens.subarray(0, hlit), hlit);
      dist = build(lens.subarray(hlit), hdist);
    } else {
      throw new Error("inflate: 非法块类型 " + btype);
    }
    for (;;) {
      const sym = decode(lit);
      if (sym < 256) { grow(1); out[outLen++] = sym; }
      else if (sym === 256) break;
      else {
        const li = sym - 257;
        if (li >= 29) throw new Error("inflate: 非法长度码 " + sym);
        const length = LBASE[li] + (LEXT[li] ? bits(LEXT[li]) : 0);
        const ds = decode(dist);
        if (ds >= 30) throw new Error("inflate: 非法距离码 " + ds);
        const distance = DBASE[ds] + (DEXT[ds] ? bits(DEXT[ds]) : 0);
        if (distance > outLen) throw new Error("inflate: 距离越界");
        grow(length);
        let from = outLen - distance;
        for (let k = 0; k < length; k++) out[outLen + k] = out[from + k];
        outLen += length;
      }
    }
  } while (!final);
  return out.subarray(0, outLen);
}
function tbGenDeviceKey() {                       // -> {d: BigInt, pub: 65B}
  let d;
  do { d = BigInt("0x" + bytesToHex(tbRandomBytes(32))) % (P256.n - 1n) + 1n; } while (d <= 0n);
  return { d: d, pub: P256.pubFromD(d) };
}

function tbDeviceKeyHash(pub65) { return bytesToB64(sha256(pub65)); }

function tbWxidHash(wxid) { return bytesToB64(sha256(utf8Bytes(wxid))); }

function tbDecryptInner(inner, d, pub65, wxid) {
  const ct = b64ToBytes(inner.ciphertext);
  const nonce = b64ToBytes(inner.nonce);
  const eph = b64ToBytes(inner.ephemeralPublicKey);
  const shared = P256.ecdh(d, eph);
  const K = tbWrapKey(shared, wxid, pub65, inner.requestNonce);
  let tagVerified = true;
  let pt;
  try {
    pt = aes256GcmDecrypt(K, nonce, ct, tbRespAad(shared, wxid, pub65, inner.requestNonce));
  } catch (e) {
    tagVerified = false;
    pt = aes256CtrXor(K, nonce, ct);
  }
  const text = utf8String(pt);
  const end = text.lastIndexOf("}");
  if (end < 0) throw new Error("解密结果不含 JSON（密钥不匹配？）");
  return { json: JSON.parse(text.slice(0, end + 1)), plaintext: text, tagVerified: tagVerified };
}

function tbParseInner(rawText) {
  let outer;
  try { outer = JSON.parse(rawText); } catch (e) { throw new Error("响应不是 JSON: " + rawText.slice(0, 120)); }
  if (outer.code !== undefined && outer.code !== 200) throw new Error("接口错误 code=" + outer.code + " " + (outer.msg || outer.message || ""));
  const env = outer.data !== undefined ? outer.data : outer.payload;
  if (env === undefined) throw new Error("响应缺少 data 字段");
  let inner = JSON.parse(utf8String(b64ToBytes(env)));
  if (inner.payload !== undefined) inner = JSON.parse(utf8String(b64ToBytes(inner.payload)));
  return inner;
}

function tbParseGrant(receiptB64) {
  const r = JSON.parse(utf8String(b64ToBytes(receiptB64)));
  if (!r.payload) throw new Error("收据缺少 payload 字段");
  return JSON.parse(utf8String(b64ToBytes(r.payload)));
}

function tbRequestSign(wxid, nonce, ts) {
  const k1 = hexToBytes(TB_KEY_CONST_HEX);
  for (let i = 0; i < k1.length; i++) k1[i] ^= 0xa7;
  const k2 = hmacSha256(k1, concatBytes(utf8Bytes(TB_SIG_LABEL), u32be(wxid.length), utf8Bytes(wxid)));
  const msg = TB_SIG_LABEL + "\n" +
              "wxid:" + wxid.length + ":" + wxid + "\n" +
              "nonce:" + nonce.length + ":" + nonce + "\n" +
              "timestamp:" + String(ts).length + ":" + ts + "\n";
  return bytesToHex(hmacSha256(k2, utf8Bytes(msg)));
}

function tbHeaders(wxid, xdev) {
  const ts = Math.floor(Date.now() / 1000);
  const nonce = tbUuid();
  return {
    "Content-Type": "application/json",
    "X-Platform": "iOS",
    "X-System": "17.3.1",
    "X-Model": "iPhone15,2",
    "X-Device": xdev || tbUuid(),
    "X-Version": TB_VERSION,
    "X-User": wxid,
    "X-Nonce": nonce,
    "X-Timestamp": String(ts),
    "X-Signature": tbRequestSign(wxid, nonce, ts),
  };
}

async function tbHttpList(wxid, httpPost, page) {
  const p = (page && page > 0) ? page : 1;
  return await httpPost("/theme/list", tbHeaders(wxid), {
    client: "themebox", requestId: String(Date.now()) + "-" + (p - 1), page: p, query: "", limit: 100,
  });
}

async function tbHttpRegister(wxid, pub65, httpPost) {
  return await httpPost("/register", tbHeaders(wxid), {
    client: "themebox", devicePublicKey: bytesToB64(pub65),
  });
}

async function tbGetDownloadUrl(wxid, themeId, key, httpPost) {
  const r = await httpPost("/download", tbHeaders(wxid), {
    client: "themebox", id: themeId, requestId: String(Date.now()) + "-0",
  });
  if (r.status !== 200) throw new Error("获取下载地址失败：" + tbHttpErrorText(r));
  const inner = tbParseInner(r.text);
  const dec = tbDecryptInner(inner, key.d, key.pub65 || key.pub, wxid);
  const url = dec.json.download || dec.json.url;
  if (!url) throw new Error("下载响应缺少 download 字段");
  return url;
}

function tbWrapKey(shared32, wxid, pub65, requestNonce) {
  return sha256(concatBytes(
    utf8Bytes(TB_WRAP_LABEL), shared32, sha256(utf8Bytes(wxid)), pub65,
    u32be(utf8Bytes(requestNonce).length), utf8Bytes(requestNonce)));
}

function tbUuid() {
  if (typeof UUID !== "undefined" && UUID.string) {
    try { return UUID.string().toUpperCase(); } catch (e) { /* fallthrough */ }
  }
  const b = tbRandomBytes(16);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = bytesToHex(b);
  return (h.slice(0, 8) + "-" + h.slice(8, 12) + "-" + h.slice(12, 16) + "-" + h.slice(16, 20) + "-" + h.slice(20)).toUpperCase();
}

function tbRespAad(shared, wxid, pub65, requestNonce) {
  const rn = utf8Bytes(requestNonce);
  return concatBytes(utf8Bytes(TB_RESP_AAD_LABEL), sha256(utf8Bytes(wxid)), sha256(pub65), u32be(rn.length), rn);
}
function tbGrantUnwrap(key, wxid, grant) {
  const pub65 = key.pub65 || key.pub;
  const eph = b64ToBytes(grant.ephemeralPublicKey);
  const shared = P256.ecdh(key.d, eph);
  const tid = utf8Bytes(grant.id);
  const wxidH = sha256(utf8Bytes(wxid));
  const devH = sha256(pub65);
  const K = sha256(concatBytes(utf8Bytes(TB_RCPT_WRAP_LABEL), shared, wxidH, pub65, u32be(tid.length), tid));
  const AAD = concatBytes(utf8Bytes(TB_RCPT_AAD_LABEL), wxidH, devH, u32be(tid.length), tid);
  const plain64 = aes256GcmDecrypt(K, b64ToBytes(grant.nonce), b64ToBytes(grant.wrappedKeys), AAD);
  if (plain64.length !== 64) throw new Error("收据解封长度异常：" + plain64.length);
  return { key64: plain64, shared: shared };
}


function _gcmTag(w, H, nonce12, aad, ct) {
  const Y = new Uint8Array(16);
  const blk = new Uint8Array(16);
  const feed = (data) => {
    for (let off = 0; off < data.length; off += 16) {
      const lim = Math.min(16, data.length - off);
      blk.fill(0);
      blk.set(data.subarray(off, off + lim));
      for (let i = 0; i < 16; i++) Y[i] ^= blk[i];
      const z = _gfMul128(Y, H);
      Y.set(z);
    }
  };
  feed(aad);
  feed(ct);
  const lenBlock = new Uint8Array(16);
  const lenDV = new DataView(lenBlock.buffer);
  lenDV.setUint32(0, Math.floor(aad.length * 8 / 4294967296));
  lenDV.setUint32(4, (aad.length * 8) >>> 0);
  lenDV.setUint32(8, Math.floor(ct.length * 8 / 4294967296));
  lenDV.setUint32(12, (ct.length * 8) >>> 0);
  for (let i = 0; i < 16; i++) Y[i] ^= lenBlock[i];
  const z = _gfMul128(Y, H);
  const j0 = new Uint8Array(16);
  j0.set(nonce12.subarray(0, 12), 0);
  j0[15] = 1;
  const mask = aes256EncryptBlock(w, j0).slice(0, 16);
  for (let i = 0; i < 16; i++) z[i] ^= mask[i];
  return z;
}

function _gfMul128(X, Y) {
  const Z = new Uint8Array(16);
  const V = new Uint8Array(Y);
  for (let i = 0; i < 128; i++) {
    if ((X[i >> 3] >> (7 - (i & 7))) & 1) {
      for (let j = 0; j < 16; j++) Z[j] ^= V[j];
    }
    const lsb = V[15] & 1;
    for (let j = 15; j > 0; j--) V[j] = ((V[j] >>> 1) | ((V[j - 1] & 1) << 7)) & 0xff;
    V[0] >>>= 1;
    if (lsb) V[0] ^= 0xe1;
  }
  return Z;
}

function aes256CtrXorW(w, nonce12, ct, start) {
  const ctr = new Uint8Array(16);
  ctr.set(nonce12.subarray(0, 12), 0);
  const out = new Uint8Array(ct.length);
  let n = (start === undefined ? 2 : start) >>> 0;
  for (let off = 0; off < ct.length; off += 16) {
    ctr[12] = (n >>> 24) & 255; ctr[13] = (n >>> 16) & 255;
    ctr[14] = (n >>> 8) & 255; ctr[15] = n & 255;
    const ks = aes256EncryptBlock(w, ctr).slice(0, 16);
    const lim = Math.min(16, ct.length - off);
    for (let i = 0; i < lim; i++) out[off + i] = ct[off + i] ^ ks[i];
    n = (n + 1) >>> 0;
  }
  return out;
}

// ===== boxmirror.js — 7账号盒子镜像（逐账号串行；新增/更新 → 授权 abki + 上传 GitHub） =====
// 运行在 boxpipe 云端流水线（与 siglib_clean.js 拼接为 mirror_bundle.js）
// 环境变量：SB_SVC / TB_ADMIN_TOKEN / GH_TOKEN / ONLY(可选，逗号分隔账号)
const BM_ORDER = ['qiqiaini92', 'bieberlover', 'wxid_d0f5whtpbxmy22', 'Liyf1992', 'wxid_tmisecpek6o419', 'wxid_lqe0qrb9t39o22', 'wxid_pdu3g5zp9wyg22'];
const BM_TARGET = 'wxid_abki5tsc68zg12';
const BM_OUR = 'https://tb-api-gw001.clp1015.workers.dev';
const BM_KEY = 'tbrelay-7f3a9c';
const BM_ADM = 'dbr-7f3a9c-bridge-2026';
const BM_SVC = process.env.SB_SVC || '';
const BM_GH = process.env.GH_TOKEN || '';
const BM_REPO = process.env.MIRROR_REPO || 'ThemeBox-DIY/ci-tools';
const BM_WALL_MS = 310 * 60 * 1000;
const BM_CHUNK_BYTES = 50000;
const BM_T0 = Date.now();
const BM_BOXKEYS = JSON.parse(fs.readFileSync('boxkeys.json', 'utf8'));

async function bmOur(path, opts) {
  const url = BM_OUR + path + (path.indexOf('?') >= 0 ? '&' : '?') + 'key=' + BM_KEY;
  return fetch(url, Object.assign({ signal: AbortSignal.timeout(120000) }, opts || {}));
}
async function bmStateGet(k) { try { const r = await bmOur('/tb-state?k=' + encodeURIComponent(k)); if (!r.ok) return null; return await r.json(); } catch (e) { return null; } }
async function bmStatePut(k, obj) { try { const r = await bmOur('/tb-state?k=' + encodeURIComponent(k), { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(obj) }); return r.ok; } catch (e) { return false; } }
async function bmCatalogVersions(kind) { try { const r = await bmOur('/tb-catalog-versions?kind=' + kind); const j = await r.json(); const m = new Map(); for (const x of (j.rows || [])) m.set(x.id, { version: x.version || '' }); return m; } catch (e) { return new Map(); } }
async function bmGrantsSet() { try { const r = await bmOur('/tb-grants-ids?wx=' + encodeURIComponent(BM_TARGET)); const j = await r.json(); return new Set(j.ids || []); } catch (e) { return null; } }
let BM_PATCH_BUF = [];
async function bmFlushPatch() { if (!BM_PATCH_BUF.length) return true; const rows = BM_PATCH_BUF.slice(); BM_PATCH_BUF = []; try { const r = await bmOur('/tb-catalog-patch', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ rows: rows }) }); return r.ok; } catch (e) { return false; } }

const BM_K = W => ({ d: BigInt('0x' + BM_BOXKEYS[W].dHex), pub: hexToBytes(BM_BOXKEYS[W].pubHex) });

function bmLog() { const a = Array.prototype.slice.call(arguments); console.log('[' + new Date().toISOString().slice(11, 19) + ']', a.join(' ')); }
const bmSleep = ms => new Promise(r => setTimeout(r, ms));
const bmSvcH = () => ({ 'Content-Type': 'application/json' });

function bmCmpVer(a, b) {
  const pa = String(a || '').split('.').map(x => parseInt(x, 10) || 0);
  const pb = String(b || '').split('.').map(x => parseInt(x, 10) || 0);
  const n = Math.max(pa.length, pb.length);
  for (let i = 0; i < n; i++) { const x = pa[i] || 0, y = pb[i] || 0; if (x !== y) return x - y; }
  return 0;
}

async function bmRest(path, opts) { return null; }

async function bmGhApi(path, opts) {
  for (let i = 0; i < 5; i++) {
    try {
      const r = await fetch('https://api.github.com' + path, Object.assign({ signal: AbortSignal.timeout(120000) }, opts, {
        headers: Object.assign({ Authorization: 'token ' + BM_GH, 'User-Agent': 'boxmirror', Accept: 'application/vnd.github+json' }, (opts && opts.headers) || {}),
      }));
      if (r.status === 204) return { ok: true, status: 204 };
      const t = await r.text();
      try { return { ok: r.status < 300, status: r.status, json: JSON.parse(t) }; } catch (e) { return { ok: r.status < 300, status: r.status, text: t }; }
    } catch (e) { await bmSleep(2500 * (i + 1)); }
  }
  return { ok: false, status: 0 };
}

// ---------- box 侧 ----------
async function bmBoxRaw(W, path, body, retries) {
  for (let i = 0; i <= (retries == null ? 3 : retries); i++) {
    try {
      const r = await fetch('https://box-api.25mao.com/api' + path, { method: 'POST', headers: tbHeaders(W), body: JSON.stringify(body), signal: AbortSignal.timeout(60000) });
      const t = await r.text();
      if (r.status === 200) return { status: 200, text: t };
      if (r.status === 429) { bmLog(W, path, '429 限流等待45s'); await bmSleep(45000); continue; }
      if (i >= 2) bmLog(W, path, 'HTTP', r.status, t.slice(0, 60));
    } catch (e) { if (i >= 2) bmLog(W, path, '网络错', String(e).slice(0, 50)); }
    await bmSleep(1200 * (i + 1));
  }
  return null;
}

async function bmRegister(W) {
  try {
    await bmBoxRaw(W, '/register', { client: 'themebox', devicePublicKey: bytesToB64(BM_K(W).pub) }, 1);
    return true;
  } catch (e) { return false; }
}

async function bmPullList(W, kind) {
  const k = BM_K(W); const want = tbDeviceKeyHash(k.pub);
  const out = [];
  for (let p = 1; p <= 300; p++) {
    let inner = null;
    for (let att = 0; att < 6 && !inner; att++) {
      const r = await bmBoxRaw(W, '/' + kind + '/list', { client: 'themebox', requestId: Date.now() + '-' + (p - 1), page: p, query: '', limit: 100 }, 3);
      if (!r) { await bmSleep(2000); continue; }
      try {
        const t = tbParseInner(r.text);
        if (t.deviceKeyHash && t.deviceKeyHash !== want) {
          await bmBoxRaw(W, '/register', { client: 'themebox', devicePublicKey: bytesToB64(k.pub) });
          await bmSleep(2500);
          continue;
        }
        inner = t;
      } catch (e) { bmLog(W, kind, 'p' + p, '解析错', String(e).slice(0, 60)); await bmSleep(1500); }
    }
    if (!inner) { bmLog(W, kind, 'p' + p, '放弃（已有' + out.length + '）'); break; }
    let j;
    try { j = tbDecryptInner(inner, k.d, k.pub, W).json; } catch (e) { bmLog(W, kind, 'p' + p, '解密失败'); break; }
    const arr = Array.isArray(j.data) ? j.data : [];
    out.push.apply(out, arr);
    const lastPage = parseInt(j.last_page, 10) || 1;
    bmLog(W, kind, 'p' + p + '/' + lastPage, '本页', arr.length, '累计', out.length);
    if (p >= lastPage || !arr.length) break;
    await bmSleep(350);
  }
  return out;
}

function bmFlatten(entries, kind, owner) {
  const items = [];
  const walk = (e, parent) => {
    if (!e || typeof e !== 'object') return;
    const id = e.themeId || e.bubbleId;
    if (id) items.push({ id: String(id), kind, parent: parent || null, name: String(e.name || ''), auth: String(e.auth || ''), version: String(e.version == null ? '' : e.version), dl: String(e.download || ''), gift: String(e.gift || ''), owner });
    for (const c of (e.themes || [])) walk(c, parent || (id ? String(id) : null));
  };
  for (const e of entries) walk(e, null);
  return items;
}

async function bmRefreshLink(W, id) {
  const k = BM_K(W);
  for (let att = 0; att < 2; att++) {
    const r = await bmBoxRaw(W, '/download', { client: 'themebox', id, requestId: Date.now() + '-' + att }, 1);
    if (r && r.status === 200) {
      try {
        const inner = tbParseInner(r.text);
        const want = tbDeviceKeyHash(k.pub);
        if (inner.deviceKeyHash && inner.deviceKeyHash !== want) {
          await bmBoxRaw(W, '/register', { client: 'themebox', devicePublicKey: bytesToB64(k.pub) });
          await bmSleep(2000);
          continue;
        }
        const j = tbDecryptInner(inner, k.d, k.pub, W).json;
        return j.download || j.url || '';
      } catch (e) { await bmSleep(1200); }
    } else { await bmSleep(1500); }
  }
  return '';
}

async function bmMint(W, id) {
  const k = BM_K(W);
  for (let att = 0; att < 4; att++) {
    const r = await bmBoxRaw(W, '/receipt', { client: 'themebox', id }, 2);
    if (r && r.status === 200) {
      try {
        const outer = JSON.parse(r.text);
        const rec = outer && outer.data && outer.data.receipt;
        if (!rec) throw new Error('no-receipt');
        let grant;
        if (typeof rec === 'string') grant = tbParseGrant(rec);
        else if (rec.payload) grant = JSON.parse(utf8String(b64ToBytes(rec.payload)));
        else grant = rec;
        const u = tbGrantUnwrap(k, W, grant);
        return bytesToHex(u.key64);
      } catch (e) {
        await bmBoxRaw(W, '/register', { client: 'themebox', devicePublicKey: bytesToB64(k.pub) });
        await bmSleep(3000);
      }
    } else { await bmSleep(2000 * (att + 1)); }
  }
  return null;
}

// ---------- DB 状态 ----------
async function bmFetchVersions(table, idcol) { try { return await bmCatalogVersions(table === 'tb_bubbles' ? 'bubble' : 'theme'); } catch (e) { return new Map(); } }

async function bmReadGhSet() {
  const v = await bmStateGet('gh_names');
  if (v) { if (Array.isArray(v.names)) return new Set(v.names); if (v.ids) return new Set(Object.keys(v.ids)); }
  return null;
}

async function bmReadGrants() { try { const s = await bmGrantsSet(); return s && s.size ? s : null; } catch (e) { return null; } }

async function bmInsertRow(it, key64) {
  try {
    const row = it.kind === 'theme'
      ? { theme_id: it.id, name: it.name, auth: it.auth, version: it.version || '', parent: it.parent || '', download: it.id + '.zip', gift: it.gift || '' }
      : { bubble_id: it.id, name: it.name, auth: it.auth, version: it.version || '', parent: it.parent || '', download: it.id + '.zip', gift: it.gift || '' };
    for (let _a = 0; _a < 2; _a++) {
      try {
        const r = await bmOur('/tb-catalog-add', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ key: BM_KEY, kind: it.kind, row: row, key64: key64 }) });
        if (r && r.ok) return true;
      } catch (_eI) {}
      await bmSleep(2500);
    }
    return false;
  } catch (e) { return false; }
}

async function bmAddGrantsBatch(ids) {
  const good = new Set();
  for (let i = 0; i < ids.length; i += 500) {
    const part = ids.slice(i, i + 500);
    try {
      const r = await bmOur('/dbr-adm', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ token: BM_ADM, op: 'grant_add', wxids: [BM_TARGET], ids: part, src: 'boxpipe' }) });
      const j = await r.json().catch(() => null);
      if (r.ok && j && j.code === 200) { for (const id of part) good.add(id); }
    } catch (e) {}
  }
  return good;
}

let BM_GRANTS_CACHE = null;
async function bmCheckGrants(ids) {
  const got = new Set();
  try { if (!BM_GRANTS_CACHE) BM_GRANTS_CACHE = await bmGrantsSet(); } catch (e) {}
  if (BM_GRANTS_CACHE) { for (const id of ids) { if (BM_GRANTS_CACHE.has(id)) got.add(id); } }
  return got;
}

async function bmPatchVersion(kind, id, v) {
  try { BM_PATCH_BUF.push({ key: BM_KEY, kind: kind, id: id, fields: { version: String(v || '') } }); if (BM_PATCH_BUF.length >= 30) await bmFlushPatch(); return true; } catch (e) { return false; }
}

// ---------- 派发 / 等待 ----------
function bmChunks(items, maxBytes) {
  const out = []; let cur = []; let curBytes = 2;
  for (const it of items) {
    const sz = Buffer.byteLength(JSON.stringify({ id: it.id, dl: it.dl, kind: it.kind })) + 1;
    if (cur.length && (curBytes + sz > maxBytes || cur.length >= 40)) { out.push(cur); cur = []; curBytes = 2; }
    cur.push(it); curBytes += sz;
  }
  if (cur.length) out.push(cur);
  return out;
}

async function bmWaitOthers() {
  for (let i = 0; i < 3; i++) {
    const r = await bmGhApi('/repos/' + BM_REPO + '/actions/workflows/import-packs.yml/runs?per_page=5');
    const act = ((r && r.json && r.json.workflow_runs) || []).some(x => x.status !== 'completed');
    if (!act) return;
    bmLog('等待其它 import 运行结束…');
    await bmSleep(40000);
  }
}

async function bmWaitRun(t0, capMs) {
  let runId = null;
  const cap = capMs || 75 * 60 * 1000;
  while (Date.now() - t0 < cap) {
    await bmSleep(runId ? 40000 : 12000);
    if (Date.now() - BM_T0 > BM_WALL_MS) { bmLog('waitRun: 总预算用完，放弃等待'); return { runId, conclusion: 'budget', failed: [] }; }
    if (!runId) {
      const r = await bmGhApi('/repos/' + BM_REPO + '/actions/workflows/import-packs.yml/runs?event=workflow_dispatch&per_page=20');
      const runs = (r && r.json && r.json.workflow_runs) || [];
      for (const run of runs) {
        const created = Date.parse(run.created_at);
        if (created >= t0 - 120000) { runId = run.id; break; }
      }
      if (!runId && Date.now() - t0 > 4 * 60 * 1000) return { runId: null, conclusion: 'nodispatch', failed: [] };
      if (!runId) continue;
    }
    const rr = await bmGhApi('/repos/' + BM_REPO + '/actions/runs/' + runId);
    const st = rr && rr.json && rr.json.status;
    if (st === 'completed') {
      const concl = rr.json.conclusion;
      const failed = []; let ok = null, fail = null;
      try {
        const execSync = require('child_process').execSync;
        const out = execSync('gh run view ' + runId + ' --repo ' + BM_REPO + ' --log 2>/dev/null || true', { encoding: 'utf8', maxBuffer: 40 * 1024 * 1024, env: Object.assign({}, process.env, { GH_TOKEN: BM_GH }) });
        for (const line of out.split('\n')) {
          const m1 = line.match(/FAILITEM (\S+) =>\s*(.*)$/);
          if (m1) failed.push(m1[1]);
          const m2 = line.match(/DONE ok=(\d+) fail=(\d+)/);
          if (m2) { ok = parseInt(m2[1], 10); fail = parseInt(m2[2], 10); }
        }
      } catch (e) { bmLog('日志解析失败（继续）', String(e).slice(0, 80)); }
      bmLog('run', runId, '完成:', concl, 'ok=' + ok, 'fail=' + fail);
      return { runId, conclusion: concl, failed, ok, fail };
    }
  }
  return { runId, conclusion: 'timeout', failed: [] };
}

async function bmDispatchChunk(chunk) {
  const pkgs = chunk.map(x => ({ id: x.id, dl: x.dl, kind: x.kind }));
  const payload = JSON.stringify({ packages: pkgs, targets: [BM_TARGET] });
  if (Buffer.byteLength(payload) > 58000) { bmLog('payload 超限', Buffer.byteLength(payload)); return null; }
  await bmWaitOthers();
  let okd = false;
  for (let att = 0; att < 3 && !okd; att++) {
    const r = await bmGhApi('/repos/' + BM_REPO + '/actions/workflows/import-packs.yml/dispatches', { method: 'POST', body: JSON.stringify({ ref: 'main', inputs: { payload } }) });
    okd = r.ok;
    if (!okd) { bmLog('派发失败', JSON.stringify(r).slice(0, 150)); await bmSleep(45000); }
  }
  if (!okd) return null;
  return await bmWaitRun(Date.now());
}

// ---------- 钥匙轮换 / 链接刷新 ----------
async function bmPersistBoxkeys() { try { return await bmStatePut('mirror-boxkeys', BM_BOXKEYS); } catch (e) { return false; } }

async function bmRotateKey(W) {
  const old = BM_BOXKEYS[W];
  const nk = tbGenDeviceKey();
  BM_BOXKEYS[W] = { dHex: nk.d.toString(16), pubHex: bytesToHex(nk.pub) };
  bmLog(W, '疑似钥匙失效 → 尝试更换设备钥匙…');
  await bmRegister(W);
  await bmSleep(1500);
  const k = BM_K(W); const want = tbDeviceKeyHash(k.pub);
  const r = await bmBoxRaw(W, '/theme/list', { client: 'themebox', requestId: Date.now() + '-rv', page: 1, query: '', limit: 100 }, 2);
  if (r && r.status === 200) {
    try {
      const inner = tbParseInner(r.text);
      if (inner.deviceKeyHash && inner.deviceKeyHash !== want) throw new Error('bind-mismatch');
      tbDecryptInner(inner, k.d, k.pub, W);
      bmLog(W, '新钥匙验证通过 ✓');
      const saved = await bmPersistBoxkeys();
      bmLog(W, '新钥匙回写', saved ? 'ok' : 'fail(下轮可能仍用旧钥)');
      return true;
    } catch (e) { bmLog(W, '新钥匙验证失败:', String(e).slice(0, 80)); }
  } else {
    bmLog(W, '新钥匙拉取失败:', r ? r.status : 'neterr');
  }
  BM_BOXKEYS[W] = old;
  bmLog(W, '已还原旧钥匙');
  return false;
}

async function bmRefreshChunkLinks(W, chunk) {
  const q = chunk.slice();
  let n = 0;
  async function w() {
    while (q.length) {
      const x = q.shift();
      const f = await bmRefreshLink(W, x.id);
      if (f) { x.dl = f; n++; }
      await bmSleep(120);
    }
  }
  await Promise.all([w(), w()]);
  return n;
}

async function bmRefreshFromList(W, chunk) {
  // 用"重拉列表"方式重签下载链接（列表自身携带每件的新下载URL，比逐项 /download 可靠）
  try {
    const map = {};
    for (const kind of ['theme', 'bubble']) {
      const entries = await bmPullList(W, kind);
      const items = bmFlatten(entries, kind, W);
      for (const it of items) { if (it.dl && it.id) map[it.id] = it.dl; }
    }
    let n = 0;
    for (const x of chunk) { if (map[x.id]) { x.dl = map[x.id]; n++; } }
    return n;
  } catch (e) { return 0; }
}

// ---------- 状态上报（供监控页读取） ----------
const BM_DONE = [];
const BM_ORDER_LIST = [];
async function bmStatus(obj) {
  try {
    try { await bmFlushPatch(); } catch (e) {}
    const v = Object.assign({ order: BM_ORDER_LIST.slice(), done: BM_DONE.slice() }, obj, { at: new Date().toISOString(), runId: process.env.GITHUB_RUN_ID || obj.runId || '' });
    await bmStatePut('mirror', v);
  } catch (e) {}
}

// ---------- 主流程 ----------
(async () => {
  bmLog('== box-mirror 开始 ==');
  const only = (process.env.ONLY || '').split(',').map(s => s.trim()).filter(Boolean);
  let accounts = (function(){ try { const _ks = Object.keys(BM_BOXKEYS); return _ks.filter(w => BM_ORDER.indexOf(w) >= 0).concat(_ks.filter(w => BM_ORDER.indexOf(w) < 0)); } catch (e) { return BM_ORDER.filter(w => BM_BOXKEYS[w]); } })();
  if (only.length) accounts = accounts.filter(w => only.indexOf(w) >= 0);
  BM_ORDER_LIST.push.apply(BM_ORDER_LIST, accounts);
  bmLog('账号（逐个串行）:', accounts.join(' , '));
  await bmStatus({ state: 'running', startedAt: new Date(BM_T0).toISOString(), order: accounts, current: null, done: [], note: 'starting' });

  const verT = await bmFetchVersions('tb_themes', 'theme_id');
  const verB = await bmFetchVersions('tb_bubbles', 'bubble_id');
  const dbs = { theme: verT, bubble: verB };
  let ghSet = await bmReadGhSet();
  const grantSet = await bmReadGrants();
  if (!verT || !verB || verT.size < 100 || verB.size < 100 || !ghSet || ghSet.size < 100 || !grantSet || grantSet.size < 100) {
    bmLog('初始状态读取异常：主题库=' + (verT ? verT.size : 'X') + ' 气泡库=' + (verB ? verB.size : 'X') + ' gh=' + (ghSet ? ghSet.size : 'X') + ' 授权=' + (grantSet ? grantSet.size : 'X') + '，退出（避免重复处理）');
    process.exit(1);
  }
  bmLog('初始: 主题库=' + verT.size + ' 气泡库=' + verB.size + ' gh=' + ghSet.size + ' 授权=' + grantSet.size);

  const processed = new Set();
  const tot = { neu: 0, upd: 0, ship: 0, skip: 0, fail: 0, nolink: 0, mintfail: 0 };

  for (const W of accounts) {
    if (Date.now() - BM_T0 > BM_WALL_MS) { bmLog('预算用完，停止（剩余账号下轮继续）'); break; }
    bmLog('═══ 账号', W, '═══');
    await bmStatus({ state: 'running', current: W, note: 'register+pull' });
    await bmRegister(W);
    await bmSleep(400);

    let items = [];
    for (const kind of ['theme', 'bubble']) {
      try {
        const entries = await bmPullList(W, kind);
        items.push.apply(items, bmFlatten(entries, kind, W));
      } catch (e) { bmLog(W, kind, '拉取失败:', String(e).slice(0, 100)); }
    }
    if (!items.length) {
      const rot = await bmRotateKey(W);
      if (rot) {
        items = [];
        for (const kind of ['theme', 'bubble']) {
          try {
            const entries = await bmPullList(W, kind);
            items.push.apply(items, bmFlatten(entries, kind, W));
          } catch (e) { bmLog(W, kind, '拉取失败(2):', String(e).slice(0, 100)); }
        }
      }
    }
    if (!items.length) { bmLog(W, '无条目，跳过'); BM_DONE.push(W); continue; }

    // ---- 扫描分类（实时对比 DB/GH/版本）----
    const batch = [];
    let nSkip = 0, nNew = 0, nUpd = 0, nNoLink = 0, nMint = 0;
    const pendingGrant = [];
    for (const it of items) {
      if (processed.has(it.id)) { nSkip++; continue; }
      const m = dbs[it.kind];
      const row = m.get(it.id);
      const inGH = ghSet.has(it.id + '.zip');
      const upd = row && bmCmpVer(it.version, row.version) > 0;
      if (row && inGH && !upd) {
        if (!grantSet.has(it.id)) pendingGrant.push(it.id);
        processed.add(it.id);
        nSkip++;
        continue;
      }
      let dl = it.dl;
      if (!dl) { dl = await bmRefreshLink(W, it.id); }
      if (!dl) { nNoLink++; bmLog(W, it.id, '无下载链接（留待下轮）'); continue; }
      if (!row) {
        const key64 = await bmMint(W, it.id);
        if (!key64) { nMint++; bmLog(W, it.id, '铸签失败（留待下轮）'); continue; }
        const _insOk = await bmInsertRow(it, key64);
        if (!_insOk) { bmLog(W, it.id, '登记失败（留待下轮）'); await bmSleep(300); continue; }
        m.set(it.id, { version: it.version || '' });
        nNew++;
        await bmSleep(300);
      } else if (upd) { nUpd++; }
      batch.push({ id: it.id, kind: it.kind, dl: dl, upd: !!upd, v: it.version || '' });
      await bmSleep(120);
    }
    if (pendingGrant.length) {
      const good = await bmAddGrantsBatch(pendingGrant);
      for (const id of good) grantSet.add(id);
      bmLog(W, '补授权（跳过件）', good.size, '件');
    }
    bmLog(W, '扫描: 新=' + nNew + ' 更新=' + nUpd + ' 需传=' + batch.length + ' 跳过=' + nSkip + ' 无链=' + nNoLink + ' 铸签败=' + nMint);
    tot.neu += nNew; tot.upd += nUpd; tot.skip += nSkip; tot.nolink += nNoLink; tot.mintfail += nMint;
    await bmStatus({ state: 'running', current: W, scan: { neu: nNew, upd: nUpd, need: batch.length, skip: nSkip, nolink: nNoLink, mintfail: nMint }, totals: tot, note: 'scanned' });
    if (!batch.length) { await bmSleep(1500); continue; }

    // ---- 分批派发（每批完成即核对 gh_names/授权/版本 → 实时状态）----
    const chunks = bmChunks(batch, BM_CHUNK_BYTES);
    bmLog(W, '分批:', chunks.length, '批');
    for (let ci = 0; ci < chunks.length; ci++) {
      if (Date.now() - BM_T0 > BM_WALL_MS) { bmLog('预算用完，剩余批次留待下轮'); break; }
      const chunk = chunks[ci];
      bmLog(W, '批次', (ci + 1) + '/' + chunks.length, '刷新下载链接…');
      const rnL = await bmRefreshFromList(W, chunk).catch(() => 0);
      const rnI = await bmRefreshChunkLinks(W, chunk).catch(() => 0);
      const rn = Math.max(rnL, rnI);
      bmLog(W, '批次', (ci + 1) + '/' + chunks.length, '派发', chunk.length, '件（列表重签', rnL + '/' + chunk.length, '· 单项重签', rnI + '/' + chunk.length + '）…');
      const res = await bmDispatchChunk(chunk);
      if (!res || (res.conclusion !== 'success' && res.conclusion !== 'failure')) {
        bmLog(W, '批次', ci + 1, '未完成（' + (res ? res.conclusion : 'dispatchfail') + '），留待下轮');
        continue;
      }
      const fresh = await bmReadGhSet();
      const fs2 = fresh || ghSet;
      if (!fresh) bmLog('gh_names 重读失败，降级用旧集');
      const doneIds = []; const notDone = [];
      for (const x of chunk) { (fs2.has(x.id + '.zip') ? doneIds : notDone).push(x); }
      if (doneIds.length) {
        const got = await bmCheckGrants(doneIds.map(x => x.id));
        const miss = doneIds.map(x => x.id).filter(id => !got.has(id));
        if (miss.length) {
          const good2 = await bmAddGrantsBatch(miss);
          for (const id of good2) grantSet.add(id);
          bmLog(W, '批次授权补齐', good2.size, '/' + miss.length);
        }
        for (const x of doneIds) { processed.add(x.id); grantSet.add(x.id); fs2.add(x.id + '.zip'); }
      }
      let vn = 0;
      for (const x of doneIds) {
        if (!x.upd) continue;
        const okv = await bmPatchVersion(x.kind, x.id, x.v);
        const mm = dbs[x.kind].get(x.id);
        if (okv && mm) { mm.version = x.v; vn++; }
      }
      ghSet = fs2;
      tot.ship += doneIds.length; tot.fail += notDone.length;
      bmLog(W, '批次', ci + 1, '结论:', res.conclusion, '| 完成', doneIds.length, '未成', notDone.length, '版本更新', vn);
      await bmStatus({ state: 'running', current: W, lastChunk: { idx: ci + 1, total: chunks.length, done: doneIds.length, notDone: notDone.length, vupd: vn }, totals: tot, note: 'chunk-done' });
      if (notDone.length) {
        bmLog(W, '未成件(前25):', notDone.slice(0, 25).map(x => x.id).join(','));
        // 自动重试一次：重签链接后重新派发
        try {
          await bmRefreshFromList(W, notDone).catch(() => 0);
          await bmRefreshChunkLinks(W, notDone).catch(() => 0);
          await bmSleep(2000);
          const res2 = await bmDispatchChunk(notDone);
          if (res2 && (res2.conclusion === 'success' || res2.conclusion === 'failure')) {
            const fresh2 = await bmReadGhSet();
            const fs3 = fresh2 || fs2;
            const done2 = []; const nd2 = [];
            for (const x of notDone) { (fs3.has(x.id + '.zip') ? done2 : nd2).push(x); }
            if (done2.length) {
              const got2 = await bmCheckGrants(done2.map(x => x.id));
              const miss2 = done2.map(x => x.id).filter(id => !got2.has(id));
              if (miss2.length) { const good3 = await bmAddGrantsBatch(miss2); for (const id of good3) grantSet.add(id); }
              for (const x of done2) { processed.add(x.id); grantSet.add(x.id); fs3.add(x.id + '.zip'); }
            }
            ghSet = fs3;
            tot.ship += done2.length;
            tot.fail = tot.fail - (notDone.length - nd2.length);
            bmLog(W, '批次', ci + 1, '重试结果: 补成', done2.length, '仍剩', nd2.length);
          }
        } catch (e) { bmLog(W, '重试异常', String(e).slice(0, 80)); }
      }
      await bmSleep(3000);
    }
    BM_DONE.push(W);
    await bmSleep(2000);
  }

  bmLog('== box-mirror 完成 == 新=' + tot.neu + ' 更新=' + tot.upd + ' 上传完成=' + tot.ship + ' 跳过=' + tot.skip + ' 未成=' + tot.fail + ' 无链=' + tot.nolink + ' 铸签败=' + tot.mintfail);
  await bmStatus({ state: 'done', current: null, finishedAt: new Date().toISOString(), totals: tot, note: 'all-done' });
})().catch(async e => { console.log('FATAL', e && e.stack ? e.stack.slice(0, 800) : String(e).slice(0, 300)); try { await bmStatus({ state: 'error', current: null, error: String(e).slice(0, 200) }); } catch (x) { /* ignore */ } process.exit(1); });
