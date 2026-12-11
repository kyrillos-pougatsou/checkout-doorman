import { readFileSync } from 'node:fs';
import vm from 'node:vm';

/**
 * A deliberately small DOM for running the console script outside a browser.
 *
 * It implements only what `packages/console/public/app.js` uses to build its
 * screens, and it makes the dangerous paths observable: every write to an
 * HTML-parsing sink is counted and rejected, so a test can assert that the
 * script reached its output through `createElement` and text nodes alone.
 * It is not a browser: nothing is laid out and no markup is ever parsed.
 */

export interface RenderedElement {
  tag: string;
  attributes: Record<string, string>;
}

export interface RenderedRoute {
  /** Concatenated text nodes and form values of the document body. */
  text: string;
  elements: RenderedElement[];
  /** `console.error` output and uncaught exceptions of the script. */
  errors: string[];
  /** Writes to innerHTML, outerHTML, insertAdjacentHTML or document.write. */
  htmlSinkWrites: number;
  /** Properties the script (or a payload) added to `window`. */
  globals: Record<string, unknown>;
}

export interface FakeFetchResponse {
  status: number;
  body: unknown;
}

type Listener = (event: Record<string, unknown>) => unknown;

class FakeNode {
  parentNode: FakeElement | null = null;

  remove(): void {
    const parent = this.parentNode;
    if (parent === null) return;
    const at = parent.childNodes.indexOf(this);
    if (at !== -1) parent.childNodes.splice(at, 1);
    this.parentNode = null;
  }
}

class FakeText extends FakeNode {
  data: string;

  constructor(data: string) {
    super();
    this.data = data;
  }
}

class FakeElement extends FakeNode {
  readonly tagName: string;
  readonly childNodes: FakeNode[] = [];
  readonly attributes = new Map<string, string>();
  readonly listeners = new Map<string, Listener[]>();
  readonly style: Record<string, string> = {};
  readonly dataset: Record<string, string> = {};
  value = '';
  checked = false;
  disabled = false;
  selected = false;
  private readonly counter: { htmlSinkWrites: number };

  constructor(tagName: string, counter: { htmlSinkWrites: number }) {
    super();
    this.tagName = tagName.toLowerCase();
    this.counter = counter;
  }

  get classList(): { add(...names: string[]): void; remove(...names: string[]): void; toggle(name: string, force?: boolean): void; contains(name: string): boolean } {
    const read = (): string[] => (this.attributes.get('class') ?? '').split(/\s+/).filter(Boolean);
    const write = (names: string[]): void => void this.attributes.set('class', names.join(' '));
    return {
      add: (...names) => write([...new Set([...read(), ...names])]),
      remove: (...names) => write(read().filter((name) => !names.includes(name))),
      toggle: (name, force) => {
        const has = read().includes(name);
        const want = force ?? !has;
        write(want ? [...new Set([...read(), name])] : read().filter((entry) => entry !== name));
      },
      contains: (name) => read().includes(name),
    };
  }

  setAttribute(name: string, value: unknown): void {
    this.attributes.set(String(name).toLowerCase(), String(value));
  }

  getAttribute(name: string): string | null {
    return this.attributes.get(String(name).toLowerCase()) ?? null;
  }

  hasAttribute(name: string): boolean {
    return this.attributes.has(String(name).toLowerCase());
  }

  removeAttribute(name: string): void {
    this.attributes.delete(String(name).toLowerCase());
  }

  addEventListener(type: string, listener: Listener): void {
    const list = this.listeners.get(type) ?? [];
    list.push(listener);
    this.listeners.set(type, list);
  }

  removeEventListener(type: string, listener: Listener): void {
    this.listeners.set(type, (this.listeners.get(type) ?? []).filter((entry) => entry !== listener));
  }

  private adopt(child: unknown): FakeNode[] {
    if (child instanceof FakeElement && child.tagName === '#fragment') {
      const moved = [...child.childNodes];
      child.childNodes.length = 0;
      return moved;
    }
    if (child instanceof FakeNode) {
      child.remove();
      return [child];
    }
    // The DOM turns strings passed to append() into text nodes, never markup.
    return [new FakeText(String(child))];
  }

  append(...children: unknown[]): void {
    for (const child of children) {
      for (const node of this.adopt(child)) {
        node.parentNode = this;
        this.childNodes.push(node);
      }
    }
  }

  appendChild<T>(child: T): T {
    this.append(child);
    return child;
  }

  prepend(...children: unknown[]): void {
    const existing = this.childNodes.splice(0, this.childNodes.length);
    this.append(...children);
    for (const node of existing) this.childNodes.push(node);
  }

  replaceChildren(...children: unknown[]): void {
    for (const node of this.childNodes) node.parentNode = null;
    this.childNodes.length = 0;
    this.append(...children);
  }

  get firstChild(): FakeNode | null {
    return this.childNodes[0] ?? null;
  }

  get children(): FakeElement[] {
    return this.childNodes.filter((node): node is FakeElement => node instanceof FakeElement);
  }

  get textContent(): string {
    return this.childNodes
      .map((node) => (node instanceof FakeText ? node.data : node instanceof FakeElement ? node.textContent : ''))
      .join('');
  }

  set textContent(value: unknown) {
    this.replaceChildren();
    if (value !== null && value !== undefined && String(value) !== '') this.append(new FakeText(String(value)));
  }

  private refuseHtml(sink: string): never {
    this.counter.htmlSinkWrites += 1;
    throw new Error(`${sink} is not available: build nodes with createElement and text nodes`);
  }

  get innerHTML(): string {
    return this.refuseHtml('innerHTML');
  }

  set innerHTML(_value: unknown) {
    this.refuseHtml('innerHTML');
  }

  get outerHTML(): string {
    return this.refuseHtml('outerHTML');
  }

  set outerHTML(_value: unknown) {
    this.refuseHtml('outerHTML');
  }

  insertAdjacentHTML(): void {
    this.refuseHtml('insertAdjacentHTML');
  }

  focus(): void {}
  blur(): void {}
  select(): void {}
  scrollIntoView(): void {}

  click(): void {
    for (const listener of this.listeners.get('click') ?? []) listener({ type: 'click', target: this, preventDefault() {}, stopPropagation() {} });
  }
}

function walk(root: FakeElement, visit: (node: FakeNode) => void): void {
  for (const node of root.childNodes) {
    visit(node);
    if (node instanceof FakeElement) walk(node, visit);
  }
}

/**
 * Loads the console script with `location.hash = route`, answers its API
 * calls through `fetchApi`, waits until it has gone quiet and returns what
 * it built.
 */
export async function renderConsoleRoute(
  appJsPath: string,
  route: string,
  fetchApi: (url: string, init: { method?: string; body?: string }) => Promise<FakeFetchResponse>,
): Promise<RenderedRoute> {
  const counter = { htmlSinkWrites: 0 };
  const errors: string[] = [];
  let pending = 0;

  const body = new FakeElement('body', counter);
  const appRoot = new FakeElement('div', counter);
  appRoot.setAttribute('id', 'app');
  body.append(appRoot);
  const windowListeners = new Map<string, Listener[]>();

  const document = {
    body,
    documentElement: new FakeElement('html', counter),
    title: '',
    createElement: (tag: string) => new FakeElement(tag, counter),
    createTextNode: (data: unknown) => new FakeText(String(data)),
    createDocumentFragment: () => new FakeElement('#fragment', counter),
    getElementById: (id: string): FakeElement | null => {
      let found: FakeElement | null = null;
      walk(body, (node) => {
        if (found === null && node instanceof FakeElement && node.getAttribute('id') === id) found = node;
      });
      return found;
    },
    addEventListener: () => undefined,
    write: () => {
      counter.htmlSinkWrites += 1;
      throw new Error('document.write is not available');
    },
  };

  const location = { hash: route, pathname: '/console', origin: 'https://app.checkoutdoorman.com', search: '' };
  const fetchStub = async (url: string, init: { method?: string; body?: string } = {}) => {
    pending += 1;
    try {
      const response = await fetchApi(String(url), init);
      return {
        ok: response.status >= 200 && response.status < 300,
        status: response.status,
        headers: { get: () => 'application/json' },
        json: async () => response.body,
        text: async () => JSON.stringify(response.body),
      };
    } finally {
      pending -= 1;
    }
  };

  const windowObject: Record<string, unknown> = {
    document,
    location,
    fetch: fetchStub,
    console: {
      log: () => undefined,
      info: () => undefined,
      warn: () => undefined,
      error: (...args: unknown[]) => errors.push(args.map((arg) => (arg instanceof Error ? (arg.stack ?? arg.message) : String(arg))).join(' ')),
    },
    setTimeout: (fn: () => void, ms?: number) => setTimeout(fn, Math.min(ms ?? 0, 20)),
    clearTimeout,
    addEventListener: (type: string, listener: Listener) => {
      const list = windowListeners.get(type) ?? [];
      list.push(listener);
      windowListeners.set(type, list);
    },
    removeEventListener: () => undefined,
    confirm: () => false,
    prompt: () => null,
    open: () => null,
    navigator: { clipboard: { writeText: async () => undefined } },
    history: { replaceState: () => undefined },
    encodeURIComponent,
    decodeURIComponent,
    URLSearchParams,
    JSON,
    Intl,
    Date,
    Math,
    Number,
    String,
    Array,
    Object,
    Promise,
    Error,
    Set,
    Map,
  };
  windowObject.window = windowObject;
  windowObject.globalThis = windowObject;
  windowObject.self = windowObject;
  const baseline = new Set(Object.keys(windowObject));

  const context = vm.createContext(windowObject);
  try {
    new vm.Script(readFileSync(appJsPath, 'utf8'), { filename: 'app.js' }).runInContext(context, { timeout: 5_000 });
  } catch (err) {
    errors.push(err instanceof Error ? (err.stack ?? err.message) : String(err));
  }

  // Quiet = no request in flight across several consecutive turns of the event loop.
  const deadline = Date.now() + 10_000;
  for (let quiet = 0; quiet < 5 && Date.now() < deadline; ) {
    await new Promise((resolve) => setTimeout(resolve, 10));
    quiet = pending === 0 ? quiet + 1 : 0;
  }

  const elements: RenderedElement[] = [];
  const text: string[] = [];
  walk(body, (node) => {
    if (node instanceof FakeText) {
      text.push(node.data);
    } else if (node instanceof FakeElement) {
      elements.push({ tag: node.tagName, attributes: Object.fromEntries(node.attributes) });
      if (node.value !== '') text.push(node.value);
    }
  });
  const globals: Record<string, unknown> = {};
  for (const key of Object.keys(windowObject)) {
    if (!baseline.has(key)) globals[key] = windowObject[key];
  }
  return { text: text.join('\n'), elements, errors, htmlSinkWrites: counter.htmlSinkWrites, globals };
}
