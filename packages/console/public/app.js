/*
 * Checkout Doorman operator console.
 *
 * One classic script, no build step, no dependencies. Every screen is built
 * with createElement and text nodes through h(): strings that come from the
 * API — account ids, user agents, reason texts, anything a visitor or an
 * attacker can choose — are only ever placed in text nodes or form values,
 * never parsed as markup. Links are built from fixed "#/..." fragments.
 */
(() => {
  'use strict';

  const API = '/api/console';
  const root = document.getElementById('app');
  const state = { operator: null, sites: [], siteId: null, renderToken: 0 };

  const ACTIONS = [
    'signup', 'login', 'sensitive_action', 'sms_otp_send', 'paywall_meter', 'pricing_tier_check', 'session_heartbeat',
    'trial_claim', 'credit_grant', 'promo_apply', 'bonus_claim', 'card_save', 'atu_enable', 'checkout', 'atu_charge',
    'refund_request',
  ];
  const FILTERS = [
    ['all', 'All'],
    ['poisoned', 'Poisoned'],
    ['preemptive_refunds', 'Preemptive refunds'],
    ['quarantined_hubs', 'Quarantined hubs'],
    ['verified_whales', 'Verified whales'],
  ];
  const NAV = [
    ['investigate', 'Investigate'],
    ['refunds', 'Refund queue'],
    ['rules', 'Rules & simulator'],
    ['sites', 'Sites & keys'],
    ['outbox', 'Outbox'],
  ];
  const ATTRIBUTES = new Set([
    'class', 'id', 'title', 'type', 'name', 'placeholder', 'for', 'role', 'colspan', 'rows', 'min', 'max', 'step',
    'autocomplete', 'required', 'readonly', 'spellcheck', 'tabindex', 'scope', 'maxlength', 'inputmode',
  ]);

  // ---------------------------------------------------------------------------
  // DOM
  // ---------------------------------------------------------------------------

  /**
   * h('td', { class: 'num' }, value): the only way this file creates elements.
   * Children that are not nodes become text nodes. Attribute names come from a
   * fixed list; `href` accepts in-app fragments only; listeners go under `on`.
   */
  function h(tag, attrs, ...children) {
    const el = document.createElement(tag);
    for (const [name, value] of Object.entries(attrs || {})) {
      if (value === null || value === undefined || value === false) continue;
      if (name === 'on') {
        for (const [type, listener] of Object.entries(value)) el.addEventListener(type, listener);
      } else if (name === 'href') {
        if (typeof value !== 'string' || !value.startsWith('#/')) throw new Error('only in-app links are allowed');
        el.setAttribute('href', value);
      } else if (name === 'value') {
        el.value = String(value);
      } else if (name === 'checked' || name === 'disabled' || name === 'selected') {
        el[name] = value === true;
      } else if (ATTRIBUTES.has(name) || name.startsWith('aria-') || name.startsWith('data-')) {
        el.setAttribute(name, value === true ? '' : String(value));
      } else {
        throw new Error('attribute not allowed: ' + name);
      }
    }
    add(el, children);
    return el;
  }

  function add(el, children) {
    for (const child of children) {
      if (child === null || child === undefined || child === false) continue;
      if (Array.isArray(child)) add(el, child);
      else if (typeof child === 'object' && typeof child.append === 'function') el.append(child);
      else el.append(document.createTextNode(String(child)));
    }
  }

  const badge = (text, tone) => h('span', { class: 'badge badge-' + (tone || 'muted') }, text);
  const mono = (text) => h('code', { class: 'mono' }, text);
  const muted = (text) => h('span', { class: 'muted' }, text);

  function button(label, onClick, options) {
    const opts = options || {};
    return h('button', { type: 'button', class: 'btn' + (opts.tone ? ' btn-' + opts.tone : ''), title: opts.title, disabled: opts.disabled === true, on: { click: onClick } }, label);
  }

  function table(headers, rows, emptyText) {
    if (rows.length === 0) return h('p', { class: 'empty' }, emptyText || 'Nothing here.');
    return h('div', { class: 'table-wrap' },
      h('table', null,
        h('thead', null, h('tr', null, headers.map((header) => h('th', { scope: 'col' }, header)))),
        h('tbody', null, rows.map((cells) => h('tr', null, cells.map((cell) => h('td', null, cell)))))));
  }

  function section(title, ...children) {
    return h('section', { class: 'card' }, h('h2', null, title), children);
  }

  function pairs(entries) {
    return h('dl', { class: 'pairs' }, entries.filter((entry) => entry[1] !== null && entry[1] !== undefined && entry[1] !== '').map(([label, value]) => [h('dt', null, label), h('dd', null, value)]));
  }

  function toast(text, tone) {
    let region = document.getElementById('toasts');
    if (!region) {
      region = h('div', { id: 'toasts', role: 'status', 'aria-live': 'polite' });
      document.body.append(region);
    }
    const item = h('div', { class: 'toast toast-' + (tone || 'ok') }, text);
    region.append(item);
    setTimeout(() => item.remove(), 6000);
  }

  // ---------------------------------------------------------------------------
  // Formatting
  // ---------------------------------------------------------------------------

  function time(iso) {
    if (!iso) return '—';
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) return String(iso);
    return date.toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
  }

  function money(cents, currency) {
    if (cents === null || cents === undefined) return '—';
    return (Number(cents) / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 }) + ' ' + (currency || 'USD');
  }

  const count = (value) => Number(value || 0).toLocaleString('en-US');
  const percent = (share) => (Math.round(Number(share || 0) * 1000) / 10) + '%';

  function verdictTone(verdict) {
    if (verdict === 'ALLOW') return 'ok';
    if (verdict === 'BLOCK' || verdict === 'NON_CARD_RAIL_ONLY' || verdict === 'HOLD_MANUAL_REVIEW') return 'bad';
    return 'warn';
  }

  function entityBadges(entity) {
    return [
      entity.poisoned && badge('poisoned', 'bad'),
      (entity.auto_top_up_frozen || entity.saved_cards_frozen) && badge('cards frozen', 'bad'),
      entity.manual_vip && badge('manual VIP', 'ok'),
      entity.verified_good && !entity.manual_vip && badge('verified good', 'ok'),
      entity.quarantine_hub && badge('hub: transit cut', 'warn'),
      entity.staff_allowlisted && badge('staff allowlisted', 'info'),
      entity.collision_tier === 'TIER_HIGH_COLLISION' && badge('high-collision device', 'muted'),
    ];
  }

  // ---------------------------------------------------------------------------
  // API
  // ---------------------------------------------------------------------------

  class ApiError extends Error {
    constructor(status, code, message) {
      super(message || 'request failed');
      this.status = status;
      this.code = code || 'error';
    }
  }

  async function api(method, path, body) {
    const init = { method, credentials: 'same-origin', headers: { accept: 'application/json' } };
    if (method !== 'GET') {
      // Required by the server on every state-changing request.
      init.headers['x-doorman-csrf'] = '1';
      init.headers['content-type'] = 'application/json';
      init.body = JSON.stringify(body || {});
    }
    const response = await fetch(API + path, init);
    let data = null;
    try {
      data = await response.json();
    } catch (err) {
      data = null;
    }
    if (!response.ok) {
      const error = (data && data.error) || {};
      if (response.status === 401 && path !== '/auth/login') {
        state.operator = null;
        renderLogin();
      }
      throw new ApiError(response.status, error.code, error.message);
    }
    return data;
  }

  /** Runs an operator action; reports the outcome and re-renders the screen. */
  async function act(label, run) {
    try {
      const result = await run();
      toast(label + ': done');
      route();
      return result;
    } catch (err) {
      if (!(err instanceof ApiError)) console.error(err);
      toast(label + ' failed: ' + err.message, 'bad');
      return null;
    }
  }

  const query = (params) => new URLSearchParams(params).toString();

  // ---------------------------------------------------------------------------
  // Routing
  // ---------------------------------------------------------------------------

  function parseRoute() {
    const raw = String(location.hash || '').replace(/^#\/?/, '');
    const at = raw.indexOf('?');
    const parts = (at === -1 ? raw : raw.slice(0, at)).split('/').filter(Boolean);
    return { name: parts[0] || 'investigate', arg: parts[1] ? decodeURIComponent(parts[1]) : null, params: new URLSearchParams(at === -1 ? '' : raw.slice(at + 1)) };
  }

  function link(name, params) {
    const merged = Object.assign({ site: state.siteId }, params || {});
    for (const key of Object.keys(merged)) if (merged[key] === null || merged[key] === undefined || merged[key] === '') delete merged[key];
    return '#/' + name + '?' + query(merged);
  }

  function go(name, params) {
    const target = link(name, params);
    if (location.hash === target) route();
    else location.hash = target;
  }

  const SCREENS = { investigate: screenInvestigate, entity: screenEntity, refunds: screenRefunds, rules: screenRules, sites: screenSites, outbox: screenOutbox };

  async function route() {
    if (!state.operator) return;
    const current = parseRoute();
    const wanted = current.params.get('site');
    if (wanted && state.sites.some((site) => site.id === wanted)) state.siteId = wanted;
    if (!state.siteId && state.sites.length > 0) state.siteId = state.sites[0].id;
    const token = ++state.renderToken;
    const main = h('main', { class: 'main' }, h('p', { class: 'boot' }, 'Loading…'));
    root.replaceChildren(shell(current.name), main);
    const screen = SCREENS[current.name] || screenInvestigate;
    if (!state.siteId && current.name !== 'sites') {
      main.replaceChildren(h('p', { class: 'empty' }, 'This workspace has no site yet. Create one under Sites & keys.'));
      return;
    }
    try {
      const content = await screen(current);
      if (token === state.renderToken) main.replaceChildren(content);
    } catch (err) {
      if (token !== state.renderToken || !state.operator) return;
      if (!(err instanceof ApiError)) console.error(err);
      main.replaceChildren(h('p', { class: 'notice notice-bad' }, 'Could not load this screen: ' + err.message));
    }
  }

  function shell(active) {
    const siteSelect = h('select', { class: 'site-select', 'aria-label': 'Site', on: { change: (event) => go(parseRoute().name === 'entity' ? 'investigate' : parseRoute().name, { site: event.target.value }) } },
      state.sites.map((site) => h('option', { value: site.id }, site.name + ' — ' + site.domain)));
    siteSelect.value = state.siteId || '';
    const site = state.sites.find((entry) => entry.id === state.siteId);
    return h('header', { class: 'topbar' },
      h('div', { class: 'brand' }, 'Checkout Doorman', muted(' console')),
      h('nav', { class: 'nav', 'aria-label': 'Sections' }, NAV.map(([name, label]) => h('a', { href: link(name), class: name === active || (name === 'investigate' && active === 'entity') ? 'active' : null }, label))),
      h('div', { class: 'topbar-right' },
        state.sites.length > 0 && siteSelect,
        site && badge(site.default_mode, site.default_mode === 'enforce' ? 'ok' : 'info'),
        h('span', { class: 'who', title: state.operator.workspace.name }, state.operator.email, ' · ', state.operator.role),
        button('Sign out', async () => {
          await api('POST', '/auth/logout').catch(() => null);
          state.operator = null;
          renderLogin();
        }, { tone: 'ghost' })));
  }

  // ---------------------------------------------------------------------------
  // Sign-in
  // ---------------------------------------------------------------------------

  function renderLogin(message) {
    state.renderToken += 1;
    const email = h('input', { type: 'email', name: 'email', id: 'login-email', autocomplete: 'username', required: true, placeholder: 'you@company.example' });
    const password = h('input', { type: 'password', name: 'password', id: 'login-password', autocomplete: 'current-password', required: true });
    const status = h('p', { class: 'notice notice-bad', role: 'alert' }, message || '');
    if (!message) status.classList.add('hidden');
    const submit = h('button', { type: 'submit', class: 'btn btn-primary' }, 'Sign in');
    const form = h('form', { class: 'login card', on: { submit: async (event) => {
      event.preventDefault();
      submit.disabled = true;
      try {
        const result = await api('POST', '/auth/login', { email: email.value, password: password.value });
        state.operator = result.operator;
        await loadSites();
        route();
      } catch (err) {
        status.textContent = err.status === 429 ? 'Too many failed attempts. Wait a few minutes and try again.' : err.message;
        status.classList.remove('hidden');
        submit.disabled = false;
      }
    } } },
      h('h1', null, 'Checkout Doorman'),
      h('p', { class: 'muted' }, 'Operator console'),
      h('label', { for: 'login-email' }, 'E-mail'), email,
      h('label', { for: 'login-password' }, 'Password'), password,
      status, submit);
    root.replaceChildren(h('div', { class: 'login-wrap' }, form));
  }

  async function loadSites() {
    state.sites = (await api('GET', '/sites')).sites;
    if (!state.sites.some((site) => site.id === state.siteId)) state.siteId = state.sites.length > 0 ? state.sites[0].id : null;
  }

  // ---------------------------------------------------------------------------
  // Investigate
  // ---------------------------------------------------------------------------

  function entityLink(entity) {
    return h('a', { href: link('entity/' + encodeURIComponent(entity.entity_id)), class: 'entity-link' }, h('span', { class: 'etype' }, entity.entity_type), ' ', mono(entity.entity_key));
  }

  function openEvidence(paymentId) {
    window.open(API + '/ce3-export?' + query({ site_id: state.siteId, payment_id: paymentId, format: 'html' }), '_blank', 'noopener');
  }

  function resultRow(row) {
    if (row.kind === 'decision') {
      return [badge('decision', 'info'), [mono(row.decision_id), ' ', row.action, ' · ', row.account_id || 'no account'],
        [badge(row.computed_verdict, verdictTone(row.computed_verdict)), row.enforced ? null : muted(' returned ' + row.returned_verdict + (row.is_shadow ? ' (shadow)' : row.is_holdout ? ' (holdout)' : ''))],
        row.matched_on, time(row.created_at)];
    }
    if (row.kind === 'payment') {
      return [badge('payment', 'info'), [mono(row.external_payment_id), ' ', money(row.amount_cents, row.currency), ' · ', row.account_id],
        [badge(row.status, row.status === 'succeeded' ? 'ok' : 'warn'), ' ', button('CE 3.0 report', () => openEvidence(row.external_payment_id), { tone: 'ghost' })],
        row.matched_on, time(row.at)];
    }
    if (row.kind === 'refund_candidate') {
      return [badge('refund', 'warn'), [mono(row.external_payment_id), ' ', money(row.amount_cents), ' · ', row.entity_id ? h('a', { href: link('entity/' + encodeURIComponent(row.entity_id)) }, row.account_id) : row.account_id],
        badge(row.recommendation === 'AUTO_PREEMPTIVE_REFUND' ? 'auto refund' : 'review', 'warn'), h('a', { href: link('refunds') }, 'open queue'), time(row.created_at)];
    }
    const extra = [];
    if (row.seen_ips) extra.push(muted(' seen from ' + row.seen_ips.join(', ') + (row.exact_ip ? ' (exact)' : '')));
    if (row.poison_records) extra.push(muted(' ' + row.poison_records + ' poison record(s), ' + row.poison_strength));
    if (row.live_links !== undefined) extra.push(muted(' ' + row.live_links + ' live links'));
    if (row.clean_ltv_cents) extra.push(muted(' clean LTV ' + money(row.clean_ltv_cents)));
    return [badge(row.entity_type, 'muted'), [entityLink(row), extra], entityBadges(row), row.matched_on.replace(/_/g, ' '), time(row.last_seen_at)];
  }

  async function screenInvestigate(current) {
    const q = current.params.get('q') || '';
    const filter = current.params.get('filter') || 'all';
    const [found, summary] = await Promise.all([
      api('GET', '/search?' + query({ site_id: state.siteId, q, filter })),
      api('GET', '/sites/' + state.siteId + '/summary').catch(() => null),
    ]);
    const input = h('input', { type: 'search', name: 'q', class: 'omnibox', value: q, autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Search',
      placeholder: 'Account id, cookie id, e-mail, device fingerprint, IP or /24, AS number, decision id, payment id' });
    const form = h('form', { class: 'search', role: 'search', on: { submit: (event) => { event.preventDefault(); go('investigate', { q: input.value.trim(), filter }); } } },
      input, h('button', { type: 'submit', class: 'btn btn-primary' }, 'Search'));
    const tabs = h('div', { class: 'tabs', role: 'tablist' }, FILTERS.map(([value, label]) => h('a', { href: link('investigate', { q, filter: value }), class: value === filter ? 'active' : null, role: 'tab' }, label)));
    const tiles = summary && h('div', { class: 'tiles' },
      tile('Poisoned entities', count(summary.poisoned_entities), link('investigate', { filter: 'poisoned' })),
      tile('Open refund candidates', count(summary.open_refund_candidates) + ' · ' + money(summary.open_refund_cents), link('refunds')),
      tile('Quarantined hubs', count(summary.quarantined_hubs), link('investigate', { filter: 'quarantined_hubs' })),
      tile('Decisions, 24 h', count(summary.decisions_24h.reduce((sum, row) => sum + row.count, 0)), link('rules')),
      tile('Failed webhooks, 7 d', count(summary.failed_webhooks_7d), link('outbox', { status: 'failed_permanent' })));
    return h('div', null, tiles, form, tabs,
      section(q ? 'Results for “' + q + '”' : filter === 'all' ? 'Recently active accounts' : 'Matching entities',
        table(['Kind', 'Match', 'State', 'Matched on', 'Last seen'], found.results.map(resultRow), q ? 'Nothing matches this query in the selected view.' : 'Nothing to show yet.'),
        muted(found.results.length + ' result(s) in ' + found.took_ms + ' ms')));
  }

  function tile(label, value, href) {
    return h('a', { class: 'tile', href }, h('span', { class: 'tile-value' }, value), h('span', { class: 'tile-label' }, label));
  }

  // ---------------------------------------------------------------------------
  // Entity neighbourhood
  // ---------------------------------------------------------------------------

  function askReason(question) {
    const reason = window.prompt(question + '\nThe reason is stored with the change and sent to your webhook.');
    return reason && reason.trim() ? reason.trim() : null;
  }

  async function screenEntity(current) {
    const view = await api('GET', '/entities/' + encodeURIComponent(current.arg || '0') + '/neighborhood?' + query({ site_id: state.siteId }));
    const entity = view.entity;
    const byId = new Map(view.nodes.map((node) => [node.entity_id, node]));
    const nameOf = (id) => {
      const node = byId.get(id);
      return node ? entityLink(node) : mono('#' + id);
    };
    const isAccount = entity.entity_type === 'account';
    const isHub = ['cookie', 'fp_stable_hw', 'ip_subnet'].includes(entity.entity_type);

    const actions = h('div', { class: 'actions' },
      isAccount && button(entity.manual_vip ? 'Verified whale' : 'Verify whale', () => {
        if (window.confirm('Mark ' + entity.entity_key + ' as a manually verified customer? It will never be frozen automatically.')) {
          act('Verify whale', () => api('POST', '/actions/verify-whale', { site_id: state.siteId, account_id: entity.entity_key }));
        }
      }, { tone: 'primary', disabled: entity.manual_vip }),
      button('Un-poison', () => {
        const reason = askReason('Lift the poison on this ' + entity.entity_type + '?');
        if (reason) act('Un-poison', () => api('POST', '/actions/unpoison', { site_id: state.siteId, entity_id: entity.entity_id, reason }));
      }, { disabled: !entity.poisoned && !entity.saved_cards_frozen && !entity.auto_top_up_frozen, title: 'Lifts active poison records and unfreezes cards once no hard poison is left in the ring' }),
      isHub && button('Allowlist staff hub · 30 days', () => {
        if (window.confirm('Treat this device as a verified support desk for 30 days? Accounts it opens stay unlinked from each other.')) {
          act('Allowlist staff hub', () => api('POST', '/actions/allowlist-staff-hub', { site_id: state.siteId, entity_id: entity.entity_id, ttl_days: 30 }));
        }
      }, { title: 'Removes friction on the desk itself; the transit cut stays on' }));

    const links = view.links.slice().sort((a, b) => (a.revoked_at ? 1 : 0) - (b.revoked_at ? 1 : 0) || a.hop - b.hop);
    return h('div', null,
      h('p', { class: 'crumbs' }, h('a', { href: link('investigate') }, 'Investigate'), ' / ', entity.entity_type),
      h('div', { class: 'card entity-head' },
        h('h1', null, h('span', { class: 'etype' }, entity.entity_type), ' ', mono(entity.entity_key)),
        h('p', null, entityBadges(entity)),
        pairs([
          ['First seen', time(entity.first_seen_at)],
          ['Last seen', time(entity.last_seen_at)],
          ['Verified good', entity.verified_good ? entity.verified_good_reason + ' since ' + time(entity.verified_good_at) : null],
          ['Clean lifetime value', entity.clean_ltv_cents ? money(entity.clean_ltv_cents) : null],
          ['Quarantine', entity.quarantine_hub ? entity.quarantine_reason + ' since ' + time(entity.quarantined_at) : null],
          ['Staff allowlist', entity.staff_allowlisted ? 'until ' + time(entity.staff_allowlisted_until) + ' by ' + entity.staff_allowlisted_by : null],
          ['Metadata', Object.keys(entity.metadata || {}).length > 0 ? mono(JSON.stringify(entity.metadata)) : null],
        ]),
        actions),

      section('Neighbourhood (' + view.nodes.length + (view.nodes_truncated ? '+' : '') + ' entities within two hops)',
        table(['Hops', 'Path', 'Entity', 'State', 'Last seen'], view.nodes.filter((node) => node.entity_id !== entity.entity_id).map((node) => [
          node.reachable ? String(node.min_hops) : '—',
          node.reachable ? [badge(node.path_strength, node.path_strength === 'hard' ? 'bad' : 'warn'), ' ', muted(node.via_link_types.join(' → '))] : badge('un-merged', 'muted'),
          entityLink(node), entityBadges(node), time(node.last_seen_at),
        ]), 'This entity is linked to nothing.')),

      section('Graph edges',
        view.revoked_link_history === 'unavailable' && h('p', { class: 'notice' }, 'The history of un-merged edges could not be loaded in time; live edges are complete.'),
        table(['Hop', 'Edge', 'Between', 'Binding', 'Corroborated by', 'Seen', 'State', ''], links.map((edge) => [
          String(edge.hop),
          [badge(edge.link_class, edge.link_class === 'hard' ? 'bad' : 'warn'), ' ', edge.link_type, muted(' · ' + edge.confidence)],
          [nameOf(edge.entity_a_id), h('br'), nameOf(edge.entity_b_id)],
          badge(edge.binding_source.replace('_', ' '), edge.binding_source === 'server_signed' ? 'ok' : 'warn'),
          edge.corroborated_by || '—',
          [edge.obs_count + '×, last ' + time(edge.last_seen_at)],
          edge.revoked_at ? [badge('revoked', 'muted'), ' ', muted(time(edge.revoked_at) + ' by ' + edge.revoked_by + ': '), edge.revoked_reason] : badge('live', 'ok'),
          edge.revoked_at ? null : button('Un-merge', () => {
            const reason = askReason('Un-merge this ' + edge.link_type + ' edge?');
            if (reason) act('Un-merge', () => api('POST', '/actions/unmerge-link', { site_id: state.siteId, link_id: edge.link_id, reason }));
          }),
        ]), 'No edges.')),

      section('Active poison',
        table(['Entity', 'Strength', 'Reason', 'Source payment', 'Since'], view.poison_records.map((record) => [
          nameOf(record.entity_id), badge(record.anchor_strength, record.anchor_strength === 'hard' ? 'bad' : 'warn'),
          [record.reason_category, record.psp_reason_code ? muted(' · ' + record.psp_reason_code) : null], record.source_payment_id ? mono(record.source_payment_id) : '—', time(record.created_at),
        ]), 'No active poison in this neighbourhood.')),

      section('Recent decisions',
        table(['When', 'Action', 'Account', 'Computed', 'Returned', 'Signals', 'Expected vs received'], view.decisions.map((decision) => [
          time(decision.created_at), [decision.action, decision.amount_cents ? muted(' ' + money(decision.amount_cents, decision.currency)) : null], decision.account_id || '—',
          badge(decision.computed_verdict, verdictTone(decision.computed_verdict)),
          [badge(decision.returned_verdict, verdictTone(decision.returned_verdict)), decision.is_shadow ? muted(' shadow') : decision.is_holdout ? muted(' holdout') : null],
          [decision.signal_families.map((family) => badge(family, family === 'POISON' ? 'bad' : 'muted')), h('div', { class: 'reasons' }, decision.reason_codes.join(', '))],
          decision.expected_vs_received.length === 0 ? '—' : h('ul', { class: 'diagnostics' }, decision.expected_vs_received.map((probe) =>
            h('li', { class: probe.severity === 'suspicious' ? 'suspicious' : null }, h('strong', null, probe.probe), ': expected ', mono(probe.expected), ', received ', mono(probe.received)))),
        ]), 'No decisions recorded for these accounts.')),

      section('Payment attempts',
        table(['When', 'Payment', 'Account', 'Amount', 'Status', 'Card', '3-D Secure', 'IP', ''], view.payment_attempts.map((payment) => [
          time(payment.created_at), mono(payment.external_payment_id || '—'), payment.account_id, money(payment.amount_cents, payment.currency),
          [badge(payment.status, payment.status === 'succeeded' ? 'ok' : payment.status === 'pending' ? 'info' : 'bad'), payment.decline_code ? muted(' ' + payment.decline_code) : null],
          [payment.card_brand || payment.rail, payment.card_last4 ? ' ••' + payment.card_last4 : null, payment.card_country ? muted(' ' + payment.card_country) : null],
          payment.three_ds_status, payment.client_ip || '—',
          payment.external_payment_id && payment.status !== 'failed' ? button('CE 3.0 report', () => openEvidence(payment.external_payment_id), { tone: 'ghost' }) : null,
        ]), 'No payment attempts for these accounts.')),

      section('Browser sessions',
        table(['Opened', 'Account', 'User agent', 'Device', 'Network', 'Telemetry'], view.browser_sessions.map((session) => [
          time(session.page_opened_at), session.bound_account_id || '—', h('span', { class: 'ua' }, session.user_agent || '—'),
          [session.ua_os || '—', session.gpu_renderer ? muted(' · ' + session.gpu_renderer) : null, session.privacy_browser_family !== 'standard' ? badge(session.privacy_browser_family, 'info') : null],
          [session.client_ip, muted(' ' + (session.ip_country || '') + (session.ip_asn ? ' AS' + session.ip_asn : ''))],
          [session.completeness, session.challenge_passed === false ? badge('render challenge failed', 'bad') : null],
        ]), 'No browser sessions on the cookies of this neighbourhood.')));
  }

  // ---------------------------------------------------------------------------
  // Refund queue
  // ---------------------------------------------------------------------------

  async function screenRefunds(current) {
    const status = current.params.get('status') || 'open';
    const data = await api('GET', '/preemptive-refunds?' + query({ site_id: state.siteId, status }));
    const resolve = (candidate, resolution) => {
      const question = resolution === 'executed'
        ? 'Confirm that ' + money(candidate.amount_cents) + ' was refunded at the payment provider. The payment is then marked refunded in the evidence ledger.'
        : 'Dismiss this recommendation and keep the payment?';
      if (window.confirm(question)) act(resolution === 'executed' ? 'Mark refunded' : 'Dismiss', () => api('POST', '/preemptive-refunds/' + candidate.id + '/resolve', { resolution }));
    };
    return h('div', null,
      h('div', { class: 'tabs' }, ['open', 'executed', 'dismissed', 'all'].map((value) => h('a', { href: link('refunds', { status: value }), class: value === status ? 'active' : null }, value))),
      section('Preemptive refunds' + (status === 'open' ? ' · ' + money(data.open_amount_cents) + ' open' : ''),
        h('p', { class: 'muted' }, 'Undisputed payments of accounts in a confirmed fraud ring. Refunding is recommended when it costs less than the expected dispute.'),
        table(['Created', 'Payment', 'Account', 'Amount', 'Refund cost', 'Expected loss if kept', 'Evidence', 'Recommendation', ''], data.candidates.map((candidate) => [
          time(candidate.created_at), mono(candidate.external_payment_id),
          candidate.entity_id ? h('a', { href: link('entity/' + encodeURIComponent(candidate.entity_id)) }, candidate.account_id) : candidate.account_id,
          money(candidate.amount_cents), money(candidate.refund_cost_cents),
          [money(candidate.keep_expected_loss_cents), muted(' at ' + percent(candidate.p_dispute) + ' dispute risk')],
          [badge(candidate.link_strength + ' link', candidate.link_strength === 'hard' ? 'bad' : 'warn'), candidate.cardholder_mismatch ? badge('foreign cardholder', 'bad') : null],
          badge(candidate.recommendation === 'AUTO_PREEMPTIVE_REFUND' ? 'refund automatically' : 'review', candidate.recommendation === 'AUTO_PREEMPTIVE_REFUND' ? 'bad' : 'warn'),
          candidate.status === 'open'
            ? [button('Refunded', () => resolve(candidate, 'executed'), { tone: 'primary' }), ' ', button('Dismiss', () => resolve(candidate, 'dismissed'))]
            : [badge(candidate.status, 'muted'), muted(' ' + time(candidate.resolved_at))],
        ]), 'No ' + (status === 'all' ? '' : status + ' ') + 'refund candidates.')));
  }

  // ---------------------------------------------------------------------------
  // Rules and simulator
  // ---------------------------------------------------------------------------

  async function screenRules() {
    await loadSites();
    const site = state.sites.find((entry) => entry.id === state.siteId);
    const rules = site.rules;
    const canEdit = state.operator.role === 'owner' || state.operator.role === 'admin';
    const select = (value, options) => {
      const el = h('select', { disabled: !canEdit }, options.map(([optionValue, label]) => h('option', { value: optionValue }, label)));
      el.value = value;
      return el;
    };
    const number = (value, attrs) => h('input', Object.assign({ type: 'number', value: value === null || value === undefined ? '' : String(value), disabled: !canEdit, inputmode: 'decimal' }, attrs));

    const defaultMode = select(rules.default_mode, [['shadow', 'Shadow: compute and log, always return ALLOW'], ['enforce', 'Enforce: return the computed verdict']]);
    const holdout = number(Math.round(rules.holdout_pct * 100), { min: '0', max: '50', step: '1', 'aria-label': 'Default holdout percent' });
    const perAction = {};
    const rows = ACTIONS.map((action) => {
      const rule = rules.actions[action];
      const mode = select(rule.mode_overridden ? rule.mode : '', [['', 'Site default (' + rules.default_mode + ')'], ['shadow', 'Shadow'], ['enforce', 'Enforce']]);
      // Empty means "use the default above"; a number is an override for this action.
      const share = rule.holdout_allowed
        ? number(rule.holdout_overridden ? Math.round(rule.holdout_pct * 100) : null, { min: '0', max: '50', step: '1', placeholder: 'default', 'aria-label': action + ' holdout percent' })
        : null;
      perAction[action] = { mode, share };
      return [mono(action), mode, share ? [share, muted(' %')] : muted('always enforced, no holdout'), badge(rule.mode, rule.mode === 'enforce' ? 'ok' : 'info')];
    });
    const disputeFee = number(site.dispute_fee_cents, { min: '0', step: '1' });
    const ratioPenalty = number(site.ratio_penalty_cents, { min: '0', step: '1' });
    const autoRefundMax = number(site.auto_refund_max_cents, { min: '0', step: '1' });
    const webhookUrl = h('input', { type: 'url', value: site.webhook_url || '', placeholder: 'https://billing.your-site.example/doorman-webhook', disabled: !canEdit, autocomplete: 'off' });
    const rotateSecret = h('input', { type: 'checkbox', id: 'rotate-secret', disabled: !canEdit });
    const cname = h('input', { type: 'text', value: site.custom_cname_domain || '', placeholder: 'id.your-site.example', disabled: !canEdit, autocomplete: 'off', spellcheck: 'false' });

    const share = (input) => Math.max(0, Math.min(50, Number(input.value || 0))) / 100;
    const candidate = () => {
      const actions = {};
      for (const action of ACTIONS) {
        const control = perAction[action];
        const entry = { mode: control.mode.value === '' ? null : control.mode.value };
        if (control.share) entry.holdout_pct = control.share.value === '' ? null : share(control.share);
        actions[action] = entry;
      }
      return { default_mode: defaultMode.value, holdout_pct: share(holdout), actions };
    };

    const result = h('div', { class: 'sim-result', 'aria-live': 'polite' });
    const simulate = async (days) => {
      result.replaceChildren(h('p', { class: 'boot' }, 'Replaying ' + days + ' days…'));
      try {
        result.replaceChildren(simulationView(await api('POST', '/simulate', { site_id: state.siteId, window_days: days, candidate_rules: candidate() })));
      } catch (err) {
        result.replaceChildren(h('p', { class: 'notice notice-bad' }, 'Simulation failed: ' + err.message));
      }
    };
    const save = async () => {
      const body = Object.assign(candidate(), {
        dispute_fee_cents: Number(disputeFee.value || 0),
        ratio_penalty_cents: Number(ratioPenalty.value || 0),
        auto_refund_max_cents: Number(autoRefundMax.value || 0),
        webhook_url: webhookUrl.value.trim() || null,
        custom_cname_domain: cname.value.trim() || null,
      });
      if (rotateSecret.checked) body.rotate_webhook_secret = true;
      if (!window.confirm('Save these rules for ' + site.name + '? Enforced actions take effect immediately.')) return;
      try {
        const saved = await api('PATCH', '/sites/' + state.siteId + '/rules', body);
        if (saved.webhook_secret) window.prompt('New webhook signing secret. It is shown once; copy it now:', saved.webhook_secret);
        toast('Rules saved');
        route();
      } catch (err) {
        toast('Saving failed: ' + err.message, 'bad');
      }
    };

    return h('div', null,
      !canEdit && h('p', { class: 'notice' }, 'Your role can run simulations but not change rules.'),
      section('Enforcement',
        h('div', { class: 'form-grid' },
          h('label', null, 'Default mode', defaultMode),
          h('label', null, 'Default holdout on incentive rules, %', holdout),
          h('label', null, 'Holdout on poison, %', h('input', { type: 'number', value: '0', disabled: true, title: 'A confirmed fraud ring is always enforced' }))),
        table(['Action', 'Mode', 'Holdout', 'Effective'], rows)),
      section('Shadow retro-simulator',
        h('p', { class: 'muted' }, 'Replays recorded decisions against the rules above without saving them. Up to 50 000 of the most recent events are evaluated within 2.5 seconds.'),
        h('div', { class: 'actions' }, [7, 30, 60].map((days) => button('Simulate ' + days + ' days', () => simulate(days), { tone: days === 30 ? 'primary' : null }))),
        result),
      section('Preemptive refund model',
        h('div', { class: 'form-grid' },
          h('label', null, 'Dispute fee, cents', disputeFee),
          h('label', null, 'Dispute-ratio penalty, cents', ratioPenalty),
          h('label', null, 'Largest automatic refund, cents', autoRefundMax))),
      section('Delivery and collector',
        h('div', { class: 'form-grid' },
          h('label', null, 'Webhook URL', webhookUrl),
          h('label', { class: 'check' }, rotateSecret, ' Generate a new webhook signing secret' + (site.webhook_secret_set ? ' (replaces the current one)' : '')),
          h('label', null, 'Custom collector domain (CNAME)', cname))),
      canEdit && h('div', { class: 'actions sticky' }, button('Save rules', save, { tone: 'primary' })));
  }

  function simulationView(sim) {
    const verdicts = [...new Set([...Object.keys(sim.verdicts.current), ...Object.keys(sim.verdicts.simulated)])].sort((a, b) => (a === 'ALLOW' ? -1 : b === 'ALLOW' ? 1 : a.localeCompare(b)));
    const delta = (now, next) => {
      const diff = (next || 0) - (now || 0);
      return diff === 0 ? muted('±0') : h('span', { class: diff > 0 ? 'up' : 'down' }, (diff > 0 ? '+' : '−') + count(Math.abs(diff)));
    };
    const whales = sim.verified_good_accounts_affected;
    const shifts = Object.entries(sim.volume_shift_by_currency);
    return h('div', null,
      h('div', { class: 'tiles' },
        tileStatic('Events evaluated', count(sim.total_events) + (sim.sample.truncated ? ' (newest, capped)' : '')),
        tileStatic('Decisions that change', count(sim.changed_decisions) + ' of ' + count(sim.sample.decisions)),
        tileStatic('Accounts newly restricted', count(sim.accounts_newly_restricted)),
        tileStatic('Verified-good accounts affected', count(whales), whales > 0 ? 'bad' : 'ok'),
        tileStatic('Computed in', sim.took_ms + ' ms')),
      whales > 0 && h('p', { class: 'notice notice-bad' }, 'These rules would add friction for established customers: ', sim.verified_good_accounts_sample.join(', '), '. Keep the affected action in shadow or verify the accounts first.'),
      sim.sample.truncated && h('p', { class: 'notice' }, 'The window holds more than ' + count(sim.sample.row_limit) + ' events; the newest ones (back to ' + String(sim.sample.oldest_event_at).slice(0, 16) + ') were evaluated.'),
      h('h3', null, 'Verdicts returned to your backend'),
      table(['Verdict', 'Today', 'With these rules', 'Change'], verdicts.map((verdict) => [badge(verdict, verdictTone(verdict)), count(sim.verdicts.current[verdict]), count(sim.verdicts.simulated[verdict]), delta(sim.verdicts.current[verdict], sim.verdicts.simulated[verdict])])),
      h('h3', null, 'Checkout volume that would move'),
      table(['Currency', 'Evaluated', 'To 3-D Secure', 'To non-card rails', 'Blocked or held', 'Released'], shifts.map(([currency, shift]) => [currency, money(shift.evaluated_cents, currency), money(shift.to_3ds_cents, currency), money(shift.to_non_card_cents, currency), money(shift.blocked_cents, currency), money(shift.released_cents, currency)]), 'No payment decisions with an amount in this window.'),
      h('h3', null, 'By action'),
      table(['Action', 'Decisions', 'Mode', 'Holdout', 'Changed', 'Returned today', 'Returned with these rules', 'Signals seen'], sim.by_action.map((row) => {
        const signals = sim.signals_by_action[row.action];
        const spread = (counts) => Object.entries(counts).sort((a, b) => b[1] - a[1]).map(([verdict, n]) => [badge(verdict + ' ' + count(n), verdictTone(verdict)), ' ']);
        return [mono(row.action), count(row.decisions),
          row.current_mode === row.simulated_mode ? row.current_mode : [row.current_mode, ' → ', h('strong', null, row.simulated_mode)],
          row.current_holdout_pct === row.simulated_holdout_pct ? percent(row.current_holdout_pct) : [percent(row.current_holdout_pct), ' → ', h('strong', null, percent(row.simulated_holdout_pct))],
          count(row.changed), spread(row.current), spread(row.simulated),
          signals ? muted('ENV ' + count(signals.env) + ' · ID ' + count(signals.id) + ' · PAY ' + count(signals.pay) + ' · GRAPH ' + count(signals.graph) + ' · BEHAVIOR ' + count(signals.behavior)) : '—'];
      }), 'No decisions recorded in this window.'));
  }

  function tileStatic(label, value, tone) {
    return h('div', { class: 'tile' + (tone ? ' tile-' + tone : '') }, h('span', { class: 'tile-value' }, value), h('span', { class: 'tile-label' }, label));
  }

  // ---------------------------------------------------------------------------
  // Sites, keys, onboarding, live verifier
  // ---------------------------------------------------------------------------

  function secretBox(label, secret) {
    return h('div', { class: 'secret' }, h('strong', null, label), ' ', mono(secret), ' ',
      button('Copy', () => navigator.clipboard.writeText(secret).then(() => toast('Copied')), { tone: 'ghost' }),
      h('p', { class: 'muted' }, 'Shown once. Store it in your secret manager now.'));
  }

  async function screenSites() {
    await loadSites();
    const canEdit = state.operator.role === 'owner' || state.operator.role === 'admin';
    const reveal = h('div', { 'aria-live': 'polite' });
    const name = h('input', { type: 'text', placeholder: 'Shop', required: true, maxlength: '120' });
    const domain = h('input', { type: 'text', placeholder: 'shop.example', required: true, spellcheck: 'false' });
    const create = h('form', { class: 'inline-form', on: { submit: async (event) => {
      event.preventDefault();
      try {
        const created = await api('POST', '/sites', { name: name.value, domain: domain.value });
        await loadSites();
        state.siteId = created.site.id;
        toast('Site created');
        await route();
        const slot = document.getElementById('site-secret');
        if (slot) slot.replaceChildren(secretBox('Proxy signing secret for ' + created.site.domain, created.worker_signing_secret));
      } catch (err) {
        toast('Could not create the site: ' + err.message, 'bad');
      }
    } } }, name, domain, h('button', { type: 'submit', class: 'btn btn-primary' }, 'Add site'));

    const parts = [
      section('Sites',
        table(['Site', 'Domain', 'Public site key', 'Mode', 'Collector', 'Active keys', 'Webhook'], state.sites.map((site) => [
          h('a', { href: link('sites', { site: site.id }) }, site.name), site.domain, mono(site.public_site_key), badge(site.default_mode, site.default_mode === 'enforce' ? 'ok' : 'info'),
          site.custom_cname_domain ? 'CNAME ' + site.custom_cname_domain : 'first-party proxy', String(site.active_keys), site.webhook_url ? badge('configured', 'ok') : badge('pull only', 'muted'),
        ]), 'No sites yet.'),
        canEdit && create, h('div', { id: 'site-secret' })),
    ];
    if (!state.siteId) return h('div', null, parts);

    const [keys, onboarding] = await Promise.all([api('GET', '/sites/' + state.siteId + '/keys'), api('GET', '/sites/' + state.siteId + '/onboarding')]);
    const keyName = h('input', { type: 'text', placeholder: 'Key name, e.g. billing backend', required: true, maxlength: '120' });
    const keyKind = h('select', null, h('option', { value: 'server' }, 'Server key (dm_sk_live_…)'), h('option', { value: 'mcp' }, 'Read-only MCP key (dm_sk_mcp_…)'));
    const createKey = h('form', { class: 'inline-form', on: { submit: async (event) => {
      event.preventDefault();
      try {
        const created = await api('POST', '/sites/' + state.siteId + '/keys', { name: keyName.value, kind: keyKind.value });
        toast('Key created');
        await route();
        const slot = document.getElementById('key-secret');
        if (slot) slot.replaceChildren(secretBox(created.key.name, created.secret));
      } catch (err) {
        toast('Could not create the key: ' + err.message, 'bad');
      }
    } } }, keyName, keyKind, h('button', { type: 'submit', class: 'btn btn-primary' }, 'Create key'));
    parts.push(section('API keys',
      table(['Name', 'Prefix', 'Kind', 'Scopes', 'Created', 'Last used', ''], keys.keys.map((key) => [
        key.name, h('span', { class: 'nowrap' }, mono(key.key_prefix + '…')), badge(key.kind === 'mcp' ? 'MCP read-only' : 'server', key.kind === 'mcp' ? 'info' : 'ok'), muted(key.scopes.join(', ')), time(key.created_at), time(key.last_used_at),
        key.revoked_at ? [badge('revoked', 'muted'), muted(' ' + time(key.revoked_at))] : canEdit ? button('Revoke', () => {
          if (window.confirm('Revoke “' + key.name + '”? Requests signed with it fail immediately.')) act('Revoke key', () => api('DELETE', '/sites/' + state.siteId + '/keys/' + key.id));
        }) : null,
      ]), 'No keys yet.'),
      canEdit && createKey, h('div', { id: 'key-secret' }), reveal));

    // -- onboarding ---------------------------------------------------------------
    const code = h('pre', { class: 'code' }, h('code', null, ''));
    const hint = h('p', { class: 'muted' }, '');
    const filename = h('span', { class: 'filename' }, '');
    let shown = null;
    const tabs = h('div', { class: 'tabs' });
    const show = (snippet) => {
      shown = snippet;
      code.firstChild.textContent = snippet.code;
      hint.textContent = snippet.secret_hint;
      filename.textContent = snippet.filename;
      tabs.replaceChildren(...onboarding.snippets.map((entry) => h('button', { type: 'button', class: 'tab' + (entry.id === snippet.id ? ' active' : ''), on: { click: () => show(entry) } }, entry.title)));
    };
    show(onboarding.snippets[0]);
    parts.push(section('Integration snippets',
      h('p', { class: 'muted' }, '1. Add the script tag. 2. Route /_dm/* on your own origin through one of the proxies. 3. Call the decision API from your backend.'),
      tabs, h('div', { class: 'code-head' }, filename, button('Copy', () => navigator.clipboard.writeText(shown.code).then(() => toast('Copied')), { tone: 'ghost' })), code, hint,
      onboarding.cname && h('p', { class: 'notice' }, 'DNS record for the custom collector domain: ', mono(onboarding.cname.dns_record)),
      onboarding.secrets_visible
        ? h('details', null, h('summary', null, 'Proxy signing secret'), pairs([['Signing secret', mono(onboarding.worker_signing_secret || 'not set')], ['Static proxy token (Nginx, Caddy)', mono(onboarding.proxy_token || 'not set')]]))
        : h('p', { class: 'muted' }, 'The signing secret and the Nginx configuration are visible to admins only.')));

    // -- live verifier ----------------------------------------------------------------
    const report = h('div', { 'aria-live': 'polite' });
    const verify = async () => {
      report.replaceChildren(h('p', { class: 'boot' }, 'Checking live traffic…'));
      try {
        const live = await api('POST', '/sites/' + state.siteId + '/verify-live');
        const health = live.telemetry_health;
        report.replaceChildren(
          h('p', { class: 'notice ' + (live.ok ? 'notice-ok' : 'notice-bad') }, live.ok ? 'The integration is live and healthy.' : 'The integration needs attention.'),
          h('ul', { class: 'checks' }, live.checks.map((check) => h('li', { class: 'check-' + check.status }, badge(check.status, check.status === 'pass' ? 'ok' : check.status === 'fail' ? 'bad' : check.status === 'warn' ? 'warn' : 'muted'), ' ', h('strong', null, check.code), h('br'), check.detail))),
          pairs([
            ['Sessions, 24 h', count(health.sessions) + ' (' + count(health.sessions_last_15m) + ' in the last 15 minutes)'],
            ['Complete telemetry', count(health.complete) + ', downgraded ' + count(health.partial_downgrade) + ', boot only ' + count(health.boot_only)],
            ['Render challenge', count(health.challenge_passed) + ' passed, ' + count(health.challenge_failed) + ' failed'],
            ['Distinct visitor addresses', count(health.distinct_ips)],
            ['Collector host', health.collector_host],
            ['Last session', time(health.last_session_at)],
            ['Decisions, 24 h', count(live.decisions_24h)],
            ['Last key use', time(live.last_key_use_at)],
          ]));
      } catch (err) {
        report.replaceChildren(h('p', { class: 'notice notice-bad' }, 'Verification failed: ' + err.message));
      }
    };
    parts.push(section('Live verifier', h('p', { class: 'muted' }, 'Checks the collector route, cookie, visitor addresses, proxy signature, server API and webhook from real traffic of the last 24 hours.'), button('Verify the integration now', verify, { tone: 'primary' }), report));
    return h('div', null, parts);
  }

  // ---------------------------------------------------------------------------
  // Outbox
  // ---------------------------------------------------------------------------

  async function screenOutbox(current) {
    const status = current.params.get('status') || 'all';
    const before = current.params.get('before') || '';
    const data = await api('GET', '/sites/' + state.siteId + '/outbox?' + query(Object.assign({ status, limit: '50' }, before ? { before_cursor: before } : {})));
    const canEdit = state.operator.role === 'owner' || state.operator.role === 'admin';
    const tone = { delivered: 'ok', pending: 'info', failed_permanent: 'bad', skipped_no_url: 'muted' };
    return h('div', null,
      h('div', { class: 'tabs' }, ['all', 'pending', 'delivered', 'failed_permanent', 'skipped_no_url'].map((value) => h('a', { href: link('outbox', { status: value }), class: value === status ? 'active' : null }, value.replace(/_/g, ' ')))),
      section('Outbox events',
        h('p', { class: 'muted' }, 'Every command to your billing system, in cursor order. Events are pushed to the webhook and stay readable through GET /v1/events.'),
        table(['Cursor', 'Created', 'Event', 'Delivery', 'Payload', ''], data.events.map((event) => [
          String(event.cursor), time(event.created_at), mono(event.type),
          [badge(event.webhook_status.replace(/_/g, ' '), tone[event.webhook_status]), event.attempts > 0 ? muted(' ' + event.attempts + ' attempt(s)') : null, event.last_error ? h('div', { class: 'reasons' }, event.last_error) : null],
          h('details', null, h('summary', null, 'show'), h('pre', { class: 'code' }, JSON.stringify(event.payload, null, 2))),
          canEdit && event.webhook_status === 'failed_permanent' ? button('Retry', () => act('Retry delivery', () => api('POST', '/sites/' + state.siteId + '/outbox/' + event.cursor + '/retry'))) : null,
        ]), 'No events.'),
        data.next_before_cursor && h('a', { href: link('outbox', { status, before: String(data.next_before_cursor) }), class: 'btn' }, 'Older events')));
  }

  // ---------------------------------------------------------------------------
  // Boot
  // ---------------------------------------------------------------------------

  window.addEventListener('hashchange', () => { route(); });

  (async () => {
    try {
      state.operator = (await api('GET', '/auth/me')).operator;
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) return;
      renderLogin(err instanceof ApiError ? null : 'The console could not reach the server.');
      return;
    }
    try {
      await loadSites();
      await route();
    } catch (err) {
      if (!(err instanceof ApiError)) console.error(err);
    }
  })();
})();
