'use strict';
// LZ4 风格的块解压，与 DriveCat 的实现逐行一致：
// 读到越界时停止（不抛错），由上层的 JSON 解析发现数据损坏。
// 唯一差异：匹配偏移指向缓冲区之前（DriveCat 那边会因负下标回绕读到垃圾）时这里直接抛错。

/**
 * @param {Uint8Array} src 压缩块
 * @param {Uint8Array} dst 输出窗口（就地写入）
 * @returns {number} 写入 dst 的字节数
 */
function blockUncompress(src, dst) {
  let si = 0;
  let di = 0;
  const sl = src.length;
  const dl = dst.length;

  // 返回 -1 表示读越界（对应 Python 的 err 标志）
  function readExtraLength() {
    let length = 0;
    for (;;) {
      if (si >= sl) return -1;
      const v = src[si++];
      length += v;
      if (v !== 0xff) return length;
    }
  }

  for (;;) {
    if (si >= sl) break;
    const token = src[si++];
    let literalLen = token >> 4;
    let matchLen = 4 + (token & 0x0f);

    if (literalLen > 0) {
      if (literalLen === 0x0f) {
        const extra = readExtraLength();
        if (extra < 0) break;
        literalLen += extra;
      }
      if (si + literalLen > sl) break;
      if (di + literalLen > dl) break;
      dst.set(src.subarray(si, si + literalLen), di);
      si += literalLen;
      di += literalLen;
    }

    if (si >= sl) break;

    if (si + 2 > sl) break;
    const offset = src[si] | (src[si + 1] << 8);
    si += 2;

    if (matchLen === 0x13) {
      const extra = readExtraLength();
      if (extra < 0) break;
      matchLen += extra;
    }

    if (di + matchLen > dl) break;
    const start = di - offset;
    if (offset === 0 || start < 0) throw new Error('lz4: invalid match offset');
    // 逐字节复制，允许重叠（offset < matchLen 时是行程编码）
    for (let i = 0; i < matchLen; i++) dst[di + i] = dst[start + i];
    di += matchLen;
  }
  return di;
}

module.exports = { blockUncompress };
