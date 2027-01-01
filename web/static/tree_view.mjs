// DOM helpers shared by the preview page (app.mjs) and the group page
// (group_app.mjs). Manifest data is untrusted: text only ever goes in via
// textContent, never as markup. Tree building and formatting live in dc115.mjs.
import * as dc from './dc115.mjs';

const ROW_H = 30;
const OVERSCAN = 12;

/** createElement with an optional class and text (set via textContent). */
export function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}

/**
 * Mount a fixed-row-height virtual-scrolling file tree inside `container`
 * (an <ul>). Only rows within the scroll viewport plus overscan are ever
 * attached to the DOM, so 50,000+ file manifests open and toggle smoothly.
 * Uses CSSOM property assignments only (no setAttribute('style', ...)) to stay
 * compliant with strict `style-src 'self'` CSP.
 */
export function mountVirtualTree(container, root, openAll = false) {
  if (container._vtree) container._vtree.destroy();

  const sortedCache = new WeakMap();
  const childrenOf = (dir) => {
    let pair = sortedCache.get(dir);
    if (!pair) {
      pair = dc.sortedChildren(dir);
      sortedCache.set(dir, pair);
    }
    return pair;
  };
  const isExpandable = (d) => d.count > 0 || d.dirs.size > 0;

  const openSet = new Set();
  const collectAllOpen = () => {
    const stack = [root];
    while (stack.length) {
      const dir = stack.pop();
      for (const d of dir.dirs.values()) {
        if (isExpandable(d)) {
          openSet.add(d);
          stack.push(d);
        }
      }
    }
  };
  if (openAll) {
    collectAllOpen();
  } else {
    for (const d of root.dirs.values()) {
      if (isExpandable(d)) openSet.add(d);
    }
  }

  let visible = [];
  let gen = 0;
  let lastStart = -1;
  let lastEnd = -1;
  let lastGen = -1;
  let rafId = 0;
  let destroyed = false;

  const rebuildVisible = () => {
    visible = [];
    const stack = [];
    const pushChildren = (dir, depth, prefix) => {
      const [dirs, files] = childrenOf(dir);
      for (let i = files.length - 1; i >= 0; i--) {
        stack.push({ kind: 'file', node: files[i], depth });
      }
      for (let i = dirs.length - 1; i >= 0; i--) {
        const d = dirs[i];
        const path = prefix ? `${prefix}/${d.name}` : d.name;
        const kind = isExpandable(d) ? 'dir' : 'empty';
        stack.push({ kind, node: d, depth, path });
      }
    };
    pushChildren(root, 0, '');
    while (stack.length) {
      const row = stack.pop();
      visible.push(row);
      if (row.kind === 'dir' && openSet.has(row.node)) {
        pushChildren(row.node, row.depth + 1, row.path);
      }
    }
    gen++;
  };

  const spacer = el('li', 'vtree-spacer');
  const rowsEl = el('ul', 'vtree-rows');
  spacer.append(rowsEl);
  if (container.classList) container.classList.add('vtree');
  container.replaceChildren(spacer);

  const renderSlice = (force = false) => {
    if (destroyed) return;
    const totalH = visible.length * ROW_H;
    spacer.style.height = `${totalH}px`;
    const vh = container.clientHeight || 540;
    const maxTop = Math.max(0, totalH - vh);
    if ((container.scrollTop || 0) > maxTop) container.scrollTop = maxTop;
    const top = container.scrollTop || 0;
    const start = Math.max(0, Math.floor(top / ROW_H) - OVERSCAN);
    const end = Math.min(visible.length, Math.ceil((top + vh) / ROW_H) + OVERSCAN);
    if (!force && start === lastStart && end === lastEnd && gen === lastGen) return;
    lastStart = start;
    lastEnd = end;
    lastGen = gen;
    rowsEl.style.transform = `translateY(${start * ROW_H}px)`;

    const nodes = [];
    for (let i = start; i < end; i++) {
      const row = visible[i];
      let li;
      if (row.kind === 'dir') {
        const isOpen = openSet.has(row.node);
        li = el('li', isOpen ? 'vtree-row dir open' : 'vtree-row dir');
        li.setAttribute('data-idx', String(i));
        li.setAttribute('role', 'button');
        li.setAttribute('tabindex', '0');
        li.setAttribute('aria-expanded', isOpen ? 'true' : 'false');
        li.title = row.path;
        const info = row.node.count === 0 ? '空目录' : `${row.node.count} 个文件 · ${dc.formatSize(row.node.size)}`;
        li.append(el('span', 'name', row.node.name), el('span', 'meta', info));
      } else if (row.kind === 'empty') {
        li = el('li', 'vtree-row dir empty');
        li.title = row.path;
        li.append(el('span', 'name', row.node.name), el('span', 'meta', '空目录'));
      } else {
        li = el('li', 'vtree-row file');
        li.title = row.node.item.path;
        li.append(el('span', 'name', row.node.name), el('span', 'meta', dc.formatSize(row.node.size)));
      }
      li.style.paddingLeft = `${6 + row.depth * 18}px`;
      nodes.push(li);
    }
    rowsEl.replaceChildren(...nodes);
  };

  const scheduleRender = () => {
    if (destroyed) return;
    if (typeof globalThis.requestAnimationFrame !== 'function') {
      renderSlice(false);
      return;
    }
    if (rafId) return;
    rafId = globalThis.requestAnimationFrame(() => {
      rafId = 0;
      renderSlice(false);
    });
  };

  const toggleDirFromTarget = (startNode, refocus) => {
    let target = startNode;
    while (target && target !== rowsEl) {
      if (typeof target.getAttribute === 'function') {
        const raw = target.getAttribute('data-idx');
        if (raw !== null) {
          const idx = Number(raw);
          const row = visible[idx];
          if (row && row.kind === 'dir') {
            if (openSet.has(row.node)) openSet.delete(row.node);
            else openSet.add(row.node);
            rebuildVisible();
            renderSlice(true);
            if (refocus && typeof rowsEl.querySelector === 'function') {
              const nextEl = rowsEl.querySelector(`[data-idx="${idx}"]`);
              if (nextEl && typeof nextEl.focus === 'function') nextEl.focus();
            }
          }
          return true;
        }
      }
      target = target.parentElement || target.parentNode || null;
    }
    return false;
  };

  const onClick = (ev) => {
    toggleDirFromTarget(ev.target, false);
  };

  const onKeyDown = (ev) => {
    if (ev.key !== 'Enter' && ev.key !== ' ') return;
    if (toggleDirFromTarget(ev.target, true) && typeof ev.preventDefault === 'function') {
      ev.preventDefault();
    }
  };

  const onResize = () => renderSlice(true);

  rowsEl.addEventListener('click', onClick);
  rowsEl.addEventListener('keydown', onKeyDown);
  container.addEventListener('scroll', scheduleRender, { passive: true });
  if (typeof globalThis.addEventListener === 'function') {
    globalThis.addEventListener('resize', onResize, { passive: true });
  }

  rebuildVisible();
  container.scrollTop = 0;
  renderSlice(true);

  const ctrl = {
    expandAll() {
      if (destroyed) return;
      collectAllOpen();
      rebuildVisible();
      renderSlice(true);
    },
    collapseAll() {
      if (destroyed) return;
      openSet.clear();
      rebuildVisible();
      container.scrollTop = 0;
      renderSlice(true);
    },
    refresh() {
      renderSlice(true);
    },
    visibleCount() {
      return visible.length;
    },
    mountedCount() {
      return rowsEl.children.length;
    },
    destroy() {
      if (destroyed) return;
      destroyed = true;
      if (rafId && typeof globalThis.cancelAnimationFrame === 'function') {
        globalThis.cancelAnimationFrame(rafId);
        rafId = 0;
      }
      rowsEl.removeEventListener('click', onClick);
      rowsEl.removeEventListener('keydown', onKeyDown);
      container.removeEventListener('scroll', scheduleRender);
      if (typeof globalThis.removeEventListener === 'function') {
        globalThis.removeEventListener('resize', onResize);
      }
      if (container._vtree === ctrl) delete container._vtree;
      container.replaceChildren();
    },
  };
  container._vtree = ctrl;
  return ctrl;
}
