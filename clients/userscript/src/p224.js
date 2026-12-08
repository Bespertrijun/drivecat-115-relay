'use strict';
// NIST P-224 椭圆曲线（仿射坐标 + BigInt）。WebCrypto 只支持 P-256/384/521，115 用的是 P-224。
// 不追求常数时间：私钥是每次页面会话临时生成的 ECDH 密钥，只用于 115 上传接口的传输加密。

const { bigToBytes, bytesToBig } = require('./bytes');

const P = (1n << 224n) - (1n << 96n) + 1n;
const A = P - 3n;
const B = 0xb4050a850c04b3abf54132565044b0b7d7bfd8ba270b39432355ffb4n;
const N = 0xffffffffffffffffffffffffffff16a2e0b8f03e13dd29455c5c2a3dn;
const G = Object.freeze({
  x: 0xb70e0cbd6bb4bf7f321390b94a03c1d356c21122343280d6115c1d21n,
  y: 0xbd376388b5f723fb4c22dfe6cd4375a05a07476444d5819985007e34n,
});
const BYTES = 28;

function mod(a) {
  const r = a % P;
  return r < 0n ? r + P : r;
}

function inv(a) {
  // 扩展欧几里得
  let [r0, r1] = [mod(a), P];
  let [s0, s1] = [1n, 0n];
  if (r0 === 0n) throw new Error('inverse of zero');
  while (r1 !== 0n) {
    const q = r0 / r1;
    [r0, r1] = [r1, r0 - q * r1];
    [s0, s1] = [s1, s0 - q * s1];
  }
  return mod(s0);
}

function isOnCurve(pt) {
  if (!pt) return false;
  const { x, y } = pt;
  if (x < 0n || x >= P || y < 0n || y >= P) return false;
  return mod(y * y - (x * x * x + A * x + B)) === 0n;
}

function double(pt) {
  if (!pt || pt.y === 0n) return null;
  const l = mod((3n * pt.x * pt.x + A) * inv(2n * pt.y));
  const x = mod(l * l - 2n * pt.x);
  return { x, y: mod(l * (pt.x - x) - pt.y) };
}

function add(p1, p2) {
  if (!p1) return p2;
  if (!p2) return p1;
  if (p1.x === p2.x) {
    if (mod(p1.y + p2.y) === 0n) return null;
    return double(p1);
  }
  const l = mod((p2.y - p1.y) * inv(p2.x - p1.x));
  const x = mod(l * l - p1.x - p2.x);
  return { x, y: mod(l * (p1.x - x) - p1.y) };
}

/** k·pt，null 表示无穷远点。 */
function multiply(k, pt) {
  let acc = null;
  for (let i = BigInt(k.toString(2).length) - 1n; i >= 0n; i--) {
    acc = double(acc);
    if ((k >> i) & 1n) acc = add(acc, pt);
  }
  return acc;
}

/** 解析 04||X||Y 非压缩点并校验在曲线上。 */
function decodeUncompressed(bytes) {
  if (bytes.length !== 1 + 2 * BYTES || bytes[0] !== 0x04) throw new Error('bad uncompressed point');
  const pt = { x: bytesToBig(bytes.subarray(1, 1 + BYTES)), y: bytesToBig(bytes.subarray(1 + BYTES)) };
  if (!isOnCurve(pt)) throw new Error('point not on P-224');
  return pt;
}

/** 02/03||X 压缩点（29 字节）。 */
function encodeCompressed(pt) {
  const out = new Uint8Array(1 + BYTES);
  out[0] = 0x02 | Number(pt.y & 1n);
  out.set(bigToBytes(pt.x, BYTES), 1);
  return out;
}

/** 用 randomBytes(n) 生成 [1, N-1] 内的私钥（多取 8 字节使取模偏差可忽略）。 */
function randomScalar(randomBytes) {
  const raw = bytesToBig(randomBytes(BYTES + 8));
  return (raw % (N - 1n)) + 1n;
}

module.exports = {
  P, A, B, N, G, BYTES,
  isOnCurve, add, double, multiply, decodeUncompressed, encodeCompressed, randomScalar,
};
