// Virtual-scrolling tree view tests (web/static/tree_view.mjs): verifies
// fixed-row windowing for 10,000+ file manifests, expand/collapse/click
// interactions, untrusted text escaping, and strict CSP compliance (no
// setAttribute('style', ...)).
import test from 'node:test';
import assert from 'node:assert/strict';

import * as dc from '../static/dc115.mjs';
import { mountVirtualTree } from '../static/tree_view.mjs';

class MiniElement {
  constructor(tag) {
    this.tagName = tag.toUpperCase();
    this.children = [];
    this.parentElement = null;
    this.className = '';
    this.textContent = '';
    this.title = '';
    this.attrs = {};
    this.style = {};
    this.listeners = {};
    this.scrollTop = 0;
    this.clientHeight = 360;
    this.classList = {
      add: (cls) => {
        const parts = new Set(this.className.split(/\s+/).filter(Boolean));
        parts.add(cls);
        this.className = [...parts].join(' ');
      },
    };
  }

  append(...nodes) {
    for (const n of nodes) {
      n.parentElement = this;
      this.children.push(n);
    }
  }

  replaceChildren(...nodes) {
    for (const c of this.children) c.parentElement = null;
    this.children = [];
    this.append(...nodes);
  }

  setAttribute(k, v) {
    if (k === 'style') throw new Error('CSP violation: setAttribute("style", ...) is forbidden');
    this.attrs[k] = String(v);
  }

  getAttribute(k) {
    return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null;
  }

  addEventListener(type, fn) {
    (this.listeners[type] = this.listeners[type] || []).push(fn);
  }

  removeEventListener(type, fn) {
    const arr = this.listeners[type];
    if (!arr) return;
    this.listeners[type] = arr.filter((f) => f !== fn);
  }

  dispatch(type, extra = {}) {
    const ev = { type, target: this, ...extra };
    for (const fn of [...(this.listeners[type] || [])]) fn(ev);
  }
}

function withFakeDom(fn) {
  const prevDoc = globalThis.document;
  globalThis.document = { createElement: (tag) => new MiniElement(tag) };
  try {
    return fn();
  } finally {
    if (prevDoc === undefined) delete globalThis.document;
    else globalThis.document = prevDoc;
  }
}

test('mountVirtualTree caps mounted DOM rows for 10,000 files and supports scroll / expand / collapse / click', () => {
  withFakeDom(() => {
    const items = [];
    const evil = '<img src=x onerror=alert(1)>.mkv';
    items.push({ id: '1', path: `D00/${evil}`, size: 123, sha1: 'a'.repeat(40), preid: '' });
    for (let i = 2; i <= 10000; i++) {
      const dir = `D${String(i % 20).padStart(2, '0')}`;
      items.push({ id: String(i), path: `${dir}/sub/file_${i}.mkv`, size: 1000, sha1: 'b'.repeat(40), preid: '' });
    }
    const manifest = { v: 1, title: 'big', created_at: 1, items, empty_dirs: ['EmptyOnly'] };
    const root = dc.buildTree(manifest);
    const container = new MiniElement('ul');

    const ctrl = mountVirtualTree(container, root, false);
    // Only depth-0 dirs are open initially (20 dirs + 20 sub dirs + 1 evil file + 1 empty dir = 42 visible rows).
    assert.equal(ctrl.visibleCount(), 42);
    assert.ok(ctrl.mountedCount() > 0 && ctrl.mountedCount() <= 42);

    // Verify untrusted filename is placed strictly via textContent (D00/sub is collapsed so D00/evil is at row 2).
    const spacer = container.children[0];
    const rowsEl = spacer.children[0];
    const evilRow = rowsEl.children.find((li) => li.children.some((c) => c.textContent === evil));
    assert.ok(evilRow, 'expected untrusted filename in initial slice');

    // Expand all: 10,000 files + 20 top dirs + 20 sub dirs + 1 empty dir = 10,041 visible rows,
    // yet mounted DOM rows stay bounded by viewport + overscan (<< 100).
    ctrl.expandAll();
    assert.equal(ctrl.visibleCount(), 10041);
    assert.ok(ctrl.mountedCount() > 0 && ctrl.mountedCount() < 80, `mounted=${ctrl.mountedCount()}`);

    // Scroll to row 5000: mounted count stays bounded and transform shifts down.
    container.scrollTop = 5000 * 30;
    container.dispatch('scroll');
    assert.ok(ctrl.mountedCount() > 0 && ctrl.mountedCount() < 80);
    assert.match(rowsEl.style.transform, /^translateY\(\d+px\)$/);
    assert.notEqual(rowsEl.style.transform, 'translateY(0px)');

    // Collapse all: only 21 top-level entries remain (20 dirs + 1 empty dir) and scrollTop clamps to 0.
    ctrl.collapseAll();
    assert.equal(ctrl.visibleCount(), 21);
    assert.equal(container.scrollTop, 0);

    // Click first directory row to expand it via delegated listener.
    const firstDir = rowsEl.children[0];
    assert.equal(firstDir.getAttribute('aria-expanded'), 'false');
    assert.equal(firstDir.getAttribute('tabindex'), '0');
    rowsEl.dispatch('click', { target: firstDir });
    assert.ok(ctrl.visibleCount() > 21);

    // P2-2: Keyboard Enter and Space toggle directory row and call preventDefault.
    let prevented = 0;
    rowsEl.dispatch('keydown', { target: rowsEl.children[0], key: 'Enter', preventDefault: () => { prevented++; } });
    assert.equal(ctrl.visibleCount(), 21);
    assert.equal(prevented, 1);
    rowsEl.dispatch('keydown', { target: rowsEl.children[0], key: ' ', preventDefault: () => { prevented++; } });
    assert.ok(ctrl.visibleCount() > 21);
    assert.equal(prevented, 2);

    ctrl.destroy();
    assert.equal(container.children.length, 0);
    assert.equal(container._vtree, undefined);
  });
});
