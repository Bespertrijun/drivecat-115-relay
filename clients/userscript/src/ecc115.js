'use strict';
// 115 上传接口的 ECC 传输加密，与 DriveCat 的实现逐项一致：
//   ECDH(P-224, 115 服务器公钥) → 共享密钥 x 坐标(28B)：前 16B 为 AES key，后 16B 为 IV；
//   encodeToken → k_ec 查询参数；encode → AES-128-CBC(零填充) 请求体；decode → 响应解密 + LZ4 解压。

const { fromHex, utf8Encode, b64Encode, concatBytes, readU32LE, writeU32LE, bigToBytes, bytesToBig } = require('./bytes');
const p224 = require('./p224');
const { aesCbcEncrypt, aesCbcDecrypt } = require('./aes');
const { crc32 } = require('./crc32');
const { blockUncompress } = require('./lz4');

const SERVER_KEY = fromHex(
  '0457a29257cd2320e5d6d143322fa4bb8a3cf9d3cc623ef5edac62b7678a89c9'
  + '1a83ba800d6129f522d034c895dd2465243addc250953beeba',
);
const CRC_SALT = utf8Encode('^j>WD3Kr?J2gLFjD4W2y@');
const BLOCK_OUT = 8192;
const MAX_OUTPUT = 16 * 1024 * 1024;

function defaultRandomBytes(n) {
  const out = new Uint8Array(n);
  globalThis.crypto.getRandomValues(out);
  return out;
}

class EccCipher {
  /**
   * @param {object} [opts]
   * @param {bigint|Uint8Array} [opts.privateKey] 仅测试用：固定 ECDH 私钥
   * @param {(n:number)=>Uint8Array} [opts.randomBytes] 随机源（测试时注入）
   */
  constructor(opts = {}) {
    this.randomBytes = opts.randomBytes || defaultRandomBytes;
    let d = opts.privateKey;
    if (d instanceof Uint8Array) d = bytesToBig(d);
    if (d === undefined || d === null) d = p224.randomScalar(this.randomBytes);
    if (typeof d !== 'bigint' || d <= 0n || d >= p224.N) throw new Error('invalid P-224 private key');

    const pub = p224.multiply(d, p224.G);
    const compressed = p224.encodeCompressed(pub); // 29 字节
    this.pubKey = new Uint8Array(compressed.length + 1); // 前面补一个 0，共 30 字节
    this.pubKey.set(compressed, 1);

    const shared = p224.multiply(d, p224.decodeUncompressed(SERVER_KEY));
    if (!shared) throw new Error('invalid shared secret');
    const secret = bigToBytes(shared.x, p224.BYTES);
    this.aesKey = secret.slice(0, 16);
    this.aesIv = secret.slice(secret.length - 16);
  }

  /** k_ec 参数：48 字节 → 标准 Base64。 */
  encodeToken(timestamp) {
    if (!Number.isInteger(timestamp) || timestamp < 0 || timestamp > 0xffffffff) {
      throw new Error('timestamp out of range');
    }
    const buf = new Uint8Array(48);
    buf.set(this.pubKey.subarray(0, 15), 0);
    buf.set(this.pubKey.subarray(15), 24);
    buf[16] = 115;
    buf[40] = 1;
    writeU32LE(buf, 20, timestamp);
    const [r1, r2] = this.randomBytes(2);
    for (let i = 0; i < 44; i++) buf[i] ^= i < 24 ? r1 : r2;
    writeU32LE(buf, 44, crc32(concatBytes(CRC_SALT, buf.subarray(0, 44))));
    return b64Encode(buf);
  }

  /** 请求体加密：末尾补 0 到 16 的倍数（已对齐则不补）后 AES-128-CBC。 */
  encode(input) {
    const pad = (16 - (input.length % 16)) % 16;
    const plain = new Uint8Array(input.length + pad);
    plain.set(input);
    return aesCbcEncrypt(this.aesKey, this.aesIv, plain);
  }

  /** 响应解密：校验尾部 12 字节 CRC，AES-CBC 解密后按 8 KiB 输出块做 LZ4 解压。 */
  decode(input) {
    const cryptosize = input.length - 12;
    if (cryptosize < 12) throw new Error('Invalid EC data: too short');
    const tail = input.slice(cryptosize);
    const checksum = crc32(concatBytes(CRC_SALT, tail.subarray(0, 8)));
    if (checksum !== readU32LE(tail, 8)) throw new Error('Invalid EC data: checksum mismatch');
    for (let i = 0; i < 4; i++) tail[i] ^= tail[7];
    let remaining = readU32LE(tail, 0);
    if (remaining > MAX_OUTPUT) throw new Error('Invalid EC data: output too large');

    const plain = aesCbcDecrypt(this.aesKey, this.aesIv, input.subarray(0, cryptosize));
    // 与 Go 版（elevengo）一致：每个压缩块解到输出的下一个 8 KiB 窗口。
    // Python 版在输出超过 8 KiB 时会因 bytearray 切片拷贝只返回最后一段，115 的
    // initupload 响应远小于 8 KiB，单块情况下两者逐字节一致。
    const output = new Uint8Array(remaining);
    let src = 0;
    let pos = 0;
    while (remaining > 0) {
      const bufSize = Math.min(remaining, BLOCK_OUT);
      if (src + 2 > plain.length) throw new Error('Invalid EC data: truncated block header');
      const srcSize = plain[src] | (plain[src + 1] << 8);
      blockUncompress(plain.subarray(src + 2, src + 2 + srcSize), output.subarray(pos));
      src += srcSize + 2;
      pos += bufSize;
      remaining -= bufSize;
    }
    return output;
  }
}

module.exports = { EccCipher, SERVER_KEY, CRC_SALT };
