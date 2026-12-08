// Drives __ab/action.js in a tiny DOM stub (no browser, no dependencies):
//   node action-check.js <challenge.json> worker|fallback      (env AB_STUB_ATTRS / AB_STUB_FORMS: JSON, optional)
// Prints JSON describing what the script did, so PHP can feed the produced token+counter to PowAction::verify().
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const solver = require(path.join(__dirname, '..', '..', '__ab', 'solver.js'));

const challenge = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const mode = process.argv[3] || 'worker';
const attrs = process.env.AB_STUB_ATTRS ? JSON.parse(process.env.AB_STUB_ATTRS) : { 'data-base': '/__ab' };   // attributes of the <script> tag
const formsCfg = process.env.AB_STUB_FORMS ? JSON.parse(process.env.AB_STUB_FORMS) : null;                        // window.PowActionForms (forms without data-* attributes)

class El {
  constructor(tag) { this.tag = tag; this.attrs = {}; this.value = ''; this.textContent = ''; this.children = []; }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null; }
  removeAttribute(k) { delete this.attrs[k]; }
}

const status = new El('span');
const form = new El('form');
if (!formsCfg) {
  form.attrs['data-pow-action'] = 'login';
  form.attrs['data-pow-account'] = 'username';
}
form.elements = {
  username: { name: 'username', value: 'Alice' },
  password: { name: 'password', value: 'secret' },
  pow_token: { name: 'pow_token', value: '' },
  pow_counter: { name: 'pow_counter', value: '' },
};
form.querySelector = () => status;
form.querySelectorAll = () => [];
form.appendChild = (el) => { if (el.name) form.elements[el.name] = el; return el; };
const handlers = {};
form.addEventListener = (ev, fn) => { handlers[ev] = fn; };
let submits = 0, lastSubmitter = 'unset';
form.requestSubmit = (s) => { submits++; lastSubmitter = s === undefined ? 'undefined' : s; };
form.submit = () => { submits++; };

let fetched = null;
const window = {};
const head = { appendChild: (el) => { setTimeout(() => { window.PowSolver = solver; el.onload && el.onload(); }, 0); } };
const document = {
  currentScript: { getAttribute: (k) => (Object.prototype.hasOwnProperty.call(attrs, k) ? attrs[k] : null) },
  readyState: 'complete',
  querySelectorAll: (sel) => {
    if (sel === 'form[data-pow-action]') return form.getAttribute('data-pow-action') !== null ? [form] : [];
    if (formsCfg && sel === formsCfg[0].selector) return [form];
    return [];
  },
  createElement: (t) => new El(t),
  head,
  addEventListener: () => {},
};
let workerUsed = 0;
const workerUrls = [];
class FakeWorker {
  constructor(url) {
    if (mode === 'fallback') throw new Error('Workers unavailable');
    this.url = url; workerUsed++; workerUrls.push(url);
  }
  postMessage(msg) {
    setTimeout(() => {
      try {
        const c = solver.solve(msg.token, msg.bits);
        this.onmessage({ data: { type: 'progress', counter: 1 } });
        this.onmessage({ data: { type: 'done', counter: c } });
      } catch (e) { this.onmessage({ data: { type: 'error', message: String(e.message) } }); }
    }, 0);
  }
  terminate() {}
}
if (formsCfg) window.PowActionForms = formsCfg;
const sandbox = {
  document, window, URLSearchParams, setTimeout, console,
  Worker: FakeWorker,
  fetch: (url, opts) => { fetched = { url, method: opts.method, body: String(opts.body), credentials: opts.credentials }; return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(challenge) }); },
};
vm.runInNewContext(fs.readFileSync(path.join(__dirname, '..', '..', '__ab', 'action.js'), 'utf8'), sandbox);

let prevented = false;
handlers.submit({ preventDefault: () => { prevented = true; }, submitter: { name: 'wp-submit' } });
const t0 = Date.now();
(function wait() {
  if (submits > 0 || Date.now() - t0 > 30000) {
    let prevented2 = null;
    if (submits > 0) {                                           // the browser fires "submit" again for requestSubmit(): must pass through
      prevented2 = false;
      handlers.submit({ preventDefault: () => { prevented2 = true; } });
    }
    console.log(JSON.stringify({
      prevented, prevented2, submits, lastSubmitter, workerUsed, workerUrls,
      token: form.elements.pow_token.value, counter: form.elements.pow_counter.value,
      action: form.elements.pow_action ? form.elements.pow_action.value : null,
      formAttrs: form.attrs,
      fetched, status: status.textContent,
    }));
    return;
  }
  setTimeout(wait, 20);
})();
