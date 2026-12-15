// DOM helpers shared by the preview page (app.mjs) and the group page
// (group_app.mjs). Manifest data is untrusted: text only ever goes in via
// textContent, never as markup. Tree building and formatting live in dc115.mjs.
import * as dc from './dc115.mjs';

/** createElement with an optional class and text (set via textContent). */
export function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}

/**
 * Render a dc.buildTree() result as <li> rows. Iterative (explicit work
 * list, no recursion): each directory's children go into its own <ul>, so
 * sibling order is kept whatever order the work list is processed in.
 */
export function renderTree(root, openAll) {
  const top = [];
  const work = [[root, 0, (li) => top.push(li)]];
  while (work.length) {
    const [dir, depth, add] = work.pop();
    const [dirs, files] = dc.sortedChildren(dir);
    for (const d of dirs) {
      if (d.count === 0 && d.dirs.size === 0) {
        const li = el('li', 'dir empty');
        li.append(el('span', 'name', d.name), el('span', 'meta', '空目录'));
        add(li);
        continue;
      }
      const li = el('li', 'dir');
      const details = el('details');
      details.open = openAll || depth === 0;
      const summary = el('summary');
      summary.append(el('span', 'name', d.name));
      const info = d.count === 0 ? '空目录' : `${d.count} 个文件 · ${dc.formatSize(d.size)}`;
      summary.append(el('span', 'meta', info));
      // A non-empty directory always has at least one child row.
      const sub = el('ul');
      details.append(summary, sub);
      li.append(details);
      add(li);
      work.push([d, depth + 1, (child) => sub.append(child)]);
    }
    for (const f of files) {
      const li = el('li', 'file');
      li.append(el('span', 'name', f.name), el('span', 'meta', dc.formatSize(f.size)));
      li.title = f.item.path;
      add(li);
    }
  }
  return top;
}
