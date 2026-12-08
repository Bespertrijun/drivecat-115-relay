'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');

const { buildTree, Selection, formatSize } = require('../src/tree');

const manifest = {
  items: [
    { id: '1', path: 'Show/S1/E02.mkv', size: 200, sha1: 'a'.repeat(40), preid: '' },
    { id: '2', path: 'Show/S1/E10.mkv', size: 300, sha1: 'b'.repeat(40), preid: '' },
    { id: '3', path: 'Show/S2/E01.mkv', size: 400, sha1: 'c'.repeat(40), preid: '' },
    { id: '4', path: 'readme.txt', size: 5, sha1: 'd'.repeat(40), preid: '' },
  ],
  empty_dirs: ['Show/Extras', 'Empty/Nested'],
};

test('tree structure: dirs first, natural sort, sizes, empty-dir leaves', () => {
  const tree = buildTree(manifest);
  assert.deepEqual(tree.root.sorted.map((n) => n.name), ['Empty', 'Show', 'readme.txt']);
  const show = tree.dirs.get('Show');
  assert.deepEqual(show.sorted.map((n) => n.name), ['Extras', 'S1', 'S2']);
  assert.deepEqual(tree.dirs.get('Show/S1').sorted.map((n) => n.name), ['E02.mkv', 'E10.mkv']);
  assert.equal(show.size, 900);
  assert.equal(show.fileCount, 3);
  assert.equal(tree.leafCount, 6); // 4 个文件 + Show/Extras + Empty/Nested
  assert.equal(tree.dirs.get('Empty').key, undefined); // 有子项的目录不是叶子
});

test('selection: folder toggles, tri-state, summary', () => {
  const tree = buildTree(manifest);
  const sel = new Selection(tree);
  sel.setAll(true);
  assert.equal(sel.state(tree.root), 'all');
  assert.deepEqual(sel.summary(), { files: 4, size: 905, dirs: 2 });
  sel.set(tree.dirs.get('Show/S1'), false);
  assert.equal(sel.state(tree.dirs.get('Show')), 'some');
  assert.equal(sel.state(tree.dirs.get('Show/S1')), 'none');
  assert.deepEqual(sel.selectedItems().map((i) => i.id), ['3', '4']);
  sel.set(tree.dirs.get('Show/Extras'), false);
  assert.deepEqual(sel.selectedEmptyDirs(), ['Empty/Nested']);
  assert.equal(sel.state(tree.dirs.get('Show/Extras')), 'none');
  sel.set(tree.dirs.get('Show'), true);
  assert.equal(sel.state(tree.dirs.get('Show')), 'all');
  sel.setAll(false);
  assert.deepEqual(sel.summary(), { files: 0, size: 0, dirs: 0 });
  assert.equal(sel.state(tree.root), 'none');
});

test('very deep (unvalidated) paths build iteratively without overflowing the stack', () => {
  const deep = Array.from({ length: 20000 }, (_, i) => `d${i}`).join('/');
  const tree = buildTree({ items: [{ id: '1', path: `${deep}/f.mkv`, size: 7 }, { id: '2', path: 'top.mkv', size: 1 }], empty_dirs: [`${deep}/e`] });
  assert.equal(tree.dirs.size, 20000 + 2); // 根 + 20000 层 + 空目录 e
  assert.equal(tree.root.size, 8);
  assert.equal(tree.root.fileCount, 2);
  assert.equal(tree.leafCount, 3);
  const leafDir = tree.dirs.get(deep);
  assert.deepEqual(leafDir.sorted.map((n) => n.name), ['e', 'f.mkv']);
  const sel = new Selection(tree);
  sel.setAll(true);
  assert.deepEqual(sel.summary(), { files: 2, size: 8, dirs: 1 });
  // 叶子顺序与递归版一致：目录在前、自然排序、深度优先
  const t2 = buildTree(manifest);
  assert.deepEqual(t2.root.leaves.map((l) => l.path), ['Empty/Nested', 'Show/Extras', 'Show/S1/E02.mkv', 'Show/S1/E10.mkv', 'Show/S2/E01.mkv', 'readme.txt']);
});

test('formatSize', () => {
  assert.equal(formatSize(0), '0 B');
  assert.equal(formatSize(1536), '1.50 KB');
  assert.equal(formatSize(4294967296), '4.00 GB');
});
