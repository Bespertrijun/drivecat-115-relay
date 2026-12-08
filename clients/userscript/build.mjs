#!/usr/bin/env node
// 把 src/*.js（CommonJS 模块）拼成单文件油猴脚本 dist/dc115-rapid.user.js。无 npm 依赖。
//   node build.mjs            构建
//   node build.mjs --check    只检查 dist 是否与源码一致（不一致退出码 1）
import { readFileSync, writeFileSync, readdirSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const SRC = join(HERE, 'src');
export const OUT = join(HERE, 'dist', 'dc115-rapid.user.js');

/**
 * @param {object} [opts]
 * @param {boolean} [opts.testHook] 测试用：不启动界面，而是把内部 require 挂到 globalThis.__dc115_require
 */
export function build({ testHook = false } = {}) {
  const meta = readFileSync(join(SRC, 'metadata.txt'), 'utf8').trim();
  const files = readdirSync(SRC).filter((f) => f.endsWith('.js')).sort();
  const names = new Set(files.map((f) => f.slice(0, -3)));
  const defs = files.map((file) => {
    const name = file.slice(0, -3);
    const source = readFileSync(join(SRC, file), 'utf8');
    if (/^\s*(import|export)\s/m.test(source)) throw new Error(`${file}: 只能用 CommonJS（require / module.exports）`);
    for (const m of source.matchAll(/require\((['"])([^'"]+)\1\)/g)) {
      const dep = m[2].replace(/^\.\//, '').replace(/\.js$/, '');
      if (!names.has(dep)) throw new Error(`${file}: 找不到依赖 ${m[2]}`);
    }
    return `${JSON.stringify(name)}: function (module, exports, require) {\n${source.trimEnd()}\n},`;
  });
  const start = testHook
    ? 'globalThis.__dc115_require = __require;'
    : "__require('main').boot();";
  return `${meta}

/* 由 build.mjs 从 src/ 生成，请勿直接编辑。 */
(function () {
'use strict';
var __defs = {
${defs.join('\n')}
};
var __cache = {};
function __require(id) {
  var key = String(id).replace(/^\\.\\//, '').replace(/\\.js$/, '');
  if (__cache[key]) return __cache[key].exports;
  var def = __defs[key];
  if (!def) throw new Error('dc115: module not found: ' + id);
  var module = { exports: {} };
  __cache[key] = module;
  def.call(module.exports, module, module.exports, __require);
  return module.exports;
}
${start}
})();
`;
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const output = build();
  if (process.argv.includes('--check')) {
    let current = '';
    try {
      current = readFileSync(OUT, 'utf8');
    } catch (e) {
      current = '';
    }
    if (current !== output) {
      console.error('dist/dc115-rapid.user.js 与 src/ 不一致，请运行 node build.mjs');
      process.exit(1);
    }
    console.log('dist is up to date');
  } else {
    mkdirSync(dirname(OUT), { recursive: true });
    writeFileSync(OUT, output);
    console.log(`wrote ${OUT} (${output.length} chars)`);
  }
}
