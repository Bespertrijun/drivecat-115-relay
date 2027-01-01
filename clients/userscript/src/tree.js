'use strict';
// 清单目录树 + 勾选模型（与 DOM 无关，便于测试）。
// 叶子 = 文件，或没有任何子项的空目录；目录节点的勾选状态由叶子推导（全选 / 部分 / 未选）。

function newDir(name, path, parent) {
  return {
    name, path, parent, isDir: true, children: new Map(), leaves: [],
    selCount: 0, selFiles: 0, selDirs: 0, selSize: 0, size: 0, fileCount: 0,
  };
}

/** 建树（全程迭代、不递归：即便是没校验过的超深路径也不会爆栈）。 */
function buildTree(manifest) {
  const root = newDir('', '', null);
  const dirs = new Map([['', root]]);

  function dirNode(path) {
    // 先往上找到最近的已有祖先，再自上而下补齐缺的目录
    const missing = [];
    let p = path;
    while (!dirs.has(p)) {
      missing.push(p);
      const i = p.lastIndexOf('/');
      p = i < 0 ? '' : p.slice(0, i);
    }
    let node = dirs.get(p);
    for (let k = missing.length - 1; k >= 0; k--) {
      const q = missing[k];
      const child = newDir(q.slice(q.lastIndexOf('/') + 1), q, node);
      node.children.set(child.name, child);
      dirs.set(q, child);
      node = child;
    }
    return node;
  }

  for (const item of manifest.items) {
    const i = item.path.lastIndexOf('/');
    const parent = dirNode(i < 0 ? '' : item.path.slice(0, i));
    const name = item.path.slice(i + 1);
    parent.children.set(name, {
      name, path: item.path, parent, isDir: false, item, key: `i:${item.id}`, selected: false, size: item.size,
    });
  }
  const emptyDirNodes = (manifest.empty_dirs || []).map((p) => dirNode(p));

  const collator = typeof Intl !== 'undefined' ? new Intl.Collator('zh', { numeric: true }) : null;
  const cmp = (a, b) => (collator ? collator.compare(a, b) : a < b ? -1 : a > b ? 1 : 0);

  // 先序列出所有目录并排好子项；倒序处理即「子目录先于父目录」，叶子顺序与递归版一致
  const order = [];
  for (const stack = [root]; stack.length;) {
    const node = stack.pop();
    node.sorted = [...node.children.values()].sort((a, b) => (a.isDir === b.isDir ? cmp(a.name, b.name) : a.isDir ? -1 : 1));
    order.push(node);
    for (const kid of node.sorted) if (kid.isDir) stack.push(kid);
  }
  for (let k = order.length - 1; k >= 0; k--) {
    const node = order[k];
    for (const kid of node.sorted) {
      if (kid.isDir) {
        for (const leaf of kid.leaves) node.leaves.push(leaf);
        node.size += kid.size;
        node.fileCount += kid.fileCount;
      } else {
        node.leaves.push(kid);
        node.size += kid.size;
        node.fileCount += 1;
      }
    }
    // 没有子项的目录（清单里的空目录）自身是叶子
    if (!node.sorted.length && node !== root) {
      node.key = `d:${node.path}`;
      node.selected = false;
      node.leaves.push(node);
    }
  }
  const leafCount = root.leaves.length;
  return { root, dirs, emptyDirNodes, leafCount };
}

class Selection {
  constructor(tree) {
    this.tree = tree;
  }

  _setLeaf(leaf, on) {
    if (leaf.selected === on) return;
    leaf.selected = on;
    const delta = on ? 1 : -1;
    const size = leaf.isDir ? 0 : leaf.size;
    const dFiles = leaf.isDir ? 0 : delta;
    const dDirs = leaf.isDir ? delta : 0;
    // 空目录叶子本身也是目录节点：它的 selCount / selDirs 计入自己
    for (let n = leaf.isDir ? leaf : leaf.parent; n; n = n.parent) {
      n.selCount += delta;
      n.selFiles += dFiles;
      n.selDirs += dDirs;
      n.selSize += delta * size;
    }
  }

  set(node, on) {
    if (node.isDir && node.leaves.length && node.leaves[0] !== node) {
      for (const leaf of node.leaves) this._setLeaf(leaf, on);
    } else {
      this._setLeaf(node, on);
    }
  }

  setAll(on) {
    this.set(this.tree.root, on);
  }

  /** 'all' | 'some' | 'none' */
  state(node) {
    if (!node.isDir) return node.selected ? 'all' : 'none';
    const total = node.leaves.length;
    if (!total || node.selCount === 0) return 'none';
    return node.selCount >= total ? 'all' : 'some';
  }

  selectedItems() {
    return this.tree.root.leaves.filter((l) => !l.isDir && l.selected).map((l) => l.item);
  }

  selectedEmptyDirs() {
    return this.tree.root.leaves.filter((l) => l.isDir && l.selected).map((l) => l.path);
  }

  summary() {
    const r = this.tree.root;
    return { files: r.selFiles, size: r.selSize, dirs: r.selDirs };
  }
}

function formatSize(bytes) {
  if (!Number.isFinite(bytes)) return '-';
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let v = bytes;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return i === 0 ? `${v} B` : `${v.toFixed(v >= 100 ? 0 : v >= 10 ? 1 : 2)} ${units[i]}`;
}

module.exports = { buildTree, Selection, formatSize };
