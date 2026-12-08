'use strict';
// 极简 DOM（只覆盖 src/ui.js 用到的 API），用于在 Node 里跑界面流程。不解析 HTML。

class TextNode {
  constructor(text) {
    this.nodeType = 3;
    this.data = String(text);
    this.parent = null;
  }

  get textContent() {
    return this.data;
  }
}

class Element {
  constructor(tag) {
    this.nodeType = 1;
    this.tagName = tag.toUpperCase();
    this.children = [];
    this.parent = null;
    this.attrs = {};
    this.listeners = {};
    this.className = '';
    this.style = { cssText: '' };
    this.hidden = false;
    this.value = '';
    this.checked = false;
    this.indeterminate = false;
    this.disabled = false;
    this.scrollTop = 0;
  }

  _adopt(nodes) {
    return nodes.map((n) => {
      const node = typeof n === 'string' ? new TextNode(n) : n;
      if (node.parent) node.parent.children = node.parent.children.filter((c) => c !== node);
      node.parent = this;
      return node;
    });
  }

  append(...nodes) {
    this.children.push(...this._adopt(nodes));
  }

  prepend(...nodes) {
    this.children.unshift(...this._adopt(nodes));
  }

  replaceChildren(...nodes) {
    for (const c of this.children) c.parent = null;
    this.children = [];
    this.append(...nodes);
  }

  get textContent() {
    return this.children.map((c) => c.textContent).join('');
  }

  set textContent(text) {
    this.replaceChildren(String(text));
  }

  setAttribute(k, v) {
    this.attrs[k] = String(v);
    if (k === 'style') this.style.cssText = String(v);
  }

  getAttribute(k) {
    return this.attrs[k] ?? null;
  }

  addEventListener(type, fn) {
    (this.listeners[type] = this.listeners[type] || []).push(fn);
  }

  dispatch(type, extra = {}) {
    const ev = { type, target: this, ...extra };
    for (const fn of this.listeners[type] || []) fn(ev);
  }

  click() {
    if (!this.disabled) this.dispatch('click');
  }

  focus() {}

  attachShadow() {
    this.shadow = new Element('#shadow-root');
    this.shadow.parent = this;
    return this.shadow;
  }
}

function createDocument() {
  const body = new Element('body');
  return {
    body,
    documentElement: body,
    createElement: (tag) => new Element(tag),
  };
}

/** 深度优先遍历（含 shadow root）。 */
function* walk(node) {
  yield node;
  if (node.shadow) yield* walk(node.shadow);
  for (const c of node.children || []) yield* walk(c);
}

function findAll(root, pred) {
  return [...walk(root)].filter((n) => n.nodeType === 1 && pred(n));
}

function button(root, label) {
  const hit = findAll(root, (n) => n.tagName === 'BUTTON' && n.textContent === label);
  if (!hit.length) throw new Error(`button not found: ${label}`);
  return hit[0];
}

module.exports = { createDocument, findAll, button, walk, Element };
