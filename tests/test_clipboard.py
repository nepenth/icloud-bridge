"""Tests for Wayland/X11 clipboard reliability and content.js autofill scoping/dismissal."""

from __future__ import annotations

import hashlib
import pathlib
import shutil
import subprocess
import unittest
from unittest import mock

from icp import clipboard


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


class ClipboardTests(unittest.TestCase):
    def test_sensitive_wl_copy_uses_text_plain_detached_and_never_paste_once(self):
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append((list(cmd), kwargs))
            return subprocess.CompletedProcess(cmd, 0)

        with mock.patch.object(clipboard, "find_clipboard_binary", side_effect=lambda n: f"/usr/bin/{n}"), \
             mock.patch.object(clipboard.subprocess, "run", side_effect=fake_run), \
             mock.patch.object(clipboard, "_schedule_clipboard_clear") as sched:
            ok = clipboard.copy_to_clipboard("654321", sensitive=True, delay=30)

        self.assertTrue(ok)
        self.assertEqual(len(calls), 1)
        cmd, kwargs = calls[0]
        self.assertEqual(cmd, ["/usr/bin/wl-copy", "--sensitive", "--type", "text/plain"])
        self.assertNotIn("--paste-once", cmd)
        self.assertTrue(kwargs.get("start_new_session"))
        self.assertEqual(kwargs.get("input"), b"654321")
        sched.assert_called_once_with(
            ["/usr/bin/wl-copy", "--clear"],
            ["/usr/bin/wl-paste", "--no-newline"],
            hashlib.sha256(b"654321").hexdigest(),
            delay=30,
        )

    def test_nonsensitive_wl_copy_detached_without_clear_timer(self):
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append((list(cmd), kwargs))
            return subprocess.CompletedProcess(cmd, 0)

        with mock.patch.object(clipboard, "find_clipboard_binary", side_effect=lambda n: f"/usr/bin/{n}"), \
             mock.patch.object(clipboard.subprocess, "run", side_effect=fake_run), \
             mock.patch.object(clipboard, "_schedule_clipboard_clear") as sched:
            ok = clipboard.copy_to_clipboard("alice@example.com", sensitive=False)

        self.assertTrue(ok)
        self.assertEqual(len(calls), 1)
        cmd, kwargs = calls[0]
        self.assertEqual(cmd, ["/usr/bin/wl-copy", "--type", "text/plain"])
        self.assertTrue(kwargs.get("start_new_session"))
        sched.assert_not_called()

    def test_falls_back_through_wl_copy_variants_and_xclip_detached(self):
        tried = []

        def fake_run(cmd, **kwargs):
            tried.append((list(cmd), kwargs.get("start_new_session")))
            if cmd[0].endswith("wl-copy"):
                raise subprocess.CalledProcessError(1, cmd)
            return subprocess.CompletedProcess(cmd, 0)

        with mock.patch.object(clipboard, "find_clipboard_binary", side_effect=lambda n: f"/usr/bin/{n}"), \
             mock.patch.object(clipboard.subprocess, "run", side_effect=fake_run), \
             mock.patch.object(clipboard, "_schedule_clipboard_clear") as sched:
            ok = clipboard.copy_to_clipboard("s3cret", sensitive=True, delay=15)

        self.assertTrue(ok)
        self.assertEqual(tried[-1][0], ["/usr/bin/xclip", "-selection", "clipboard"])
        self.assertTrue(all(detached is True for _, detached in tried))
        self.assertTrue(all("--paste-once" not in cmd for cmd, _ in tried))
        sched.assert_called_once()


class ContentScriptAutofillBehaviorTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "node is required for content.js behavioral tests")
    def test_field_scoping_and_dismissal_in_content_js(self):
        content_js = REPO_ROOT / "extension" / "content.js"
        harness = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const src = fs.readFileSync(process.argv[1], "utf8");

function makeHarness({ hostname = "example.com", pathname = "/", forms = [], looseInputs = [] }) {
  const docListeners = {};
  const winListeners = {};
  let activeEl = null;

  class FakeNode {
    constructor(tag = "DIV") {
      this.tagName = tag.toUpperCase();
      this.children = [];
      this.parentNode = null;
      this.attrs = {};
      this.listeners = {};
      this.style = { cssText: "" };
      this.className = "";
      this.textContent = "";
      this.isConnected = true;
      this.shadowRoot = null;
      this._closedShadow = null;
    }
    setAttribute(k, v) { this.attrs[k.toLowerCase()] = String(v); }
    getAttribute(k) { return this.attrs[k.toLowerCase()] ?? null; }
    appendChild(child) {
      child.parentNode = this;
      child.isConnected = true;
      this.children.push(child);
      return child;
    }
    append(...nodes) { for (const n of nodes) this.appendChild(n); }
    remove() {
      this.isConnected = false;
      if (this.parentNode) {
        this.parentNode.children = this.parentNode.children.filter((c) => c !== this);
        this.parentNode = null;
      }
    }
    attachShadow({ mode }) {
      const sr = new FakeNode("#shadow");
      if (mode === "open") this.shadowRoot = sr;
      else this._closedShadow = sr;
      return sr;
    }
    addEventListener(type, fn) {
      (this.listeners[type] ||= []).push(fn);
    }
    dispatchEvent(evt) {
      evt.target = evt.target || this;
      for (const fn of (this.listeners[evt.type] || [])) fn(evt);
    }
    getBoundingClientRect() { return { top: 40, bottom: 70, left: 20, right: 260, width: 240, height: 30 }; }
    checkVisibility() { return !this.hidden; }
    getRootNode() { return document; }
    scrollIntoView() {}
    matchesSelector(sel) {
      const parts = sel.split(",").map((s) => s.trim()).filter(Boolean);
      return parts.some((p) => {
        if (p === "*") return true;
        if (p === 'button[type="submit"]') return this.tagName === "BUTTON" && (this.type || "submit") === "submit";
        if (p === 'input[type="submit"]') return this.tagName === "INPUT" && this.type === "submit";
        if (p === 'button:not([type])') return this.tagName === "BUTTON" && !this.type;
        if (p.startsWith("input")) {
          if (this.tagName !== "INPUT") return false;
          const tm = p.match(/\[type="([^"]+)"\]/);
          if (tm) return (this.type || "text") === tm[1];
          if (p.includes(":not([type])")) return !this.hasExplicitType;
          const ml = p.match(/\[maxlength="(\d+)"\]/);
          if (ml) return this.maxLength === Number(ml[1]);
          return true;
        }
        return false;
      });
    }
    querySelectorAll(sel) {
      const out = [];
      const walk = (node) => {
        for (const c of node.children) {
          if (c.matchesSelector(sel)) out.push(c);
          walk(c);
        }
      };
      walk(this);
      return out;
    }
    querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  }

  class FakeInput extends FakeNode {
    constructor(opts = {}) {
      super("INPUT");
      this.hasExplicitType = opts.type !== undefined;
      this.type = opts.type || "text";
      this.name = opts.name || "";
      this.id = opts.id || "";
      this.autocomplete = opts.autocomplete || "";
      this.placeholder = opts.placeholder || "";
      this.value = opts.value || "";
      this.maxLength = opts.maxLength ?? -1;
      this.inputMode = opts.inputMode || "";
      this.pattern = opts.pattern || "";
      this.disabled = Boolean(opts.disabled);
      this.readOnly = Boolean(opts.readOnly);
      this.hidden = Boolean(opts.hidden);
      this.className = opts.className || "";
      this.form = null;
      if (opts.role) this.setAttribute("role", opts.role);
      if (opts.ariaLabel) this.setAttribute("aria-label", opts.ariaLabel);
    }
    compareDocumentPosition(other) {
      const order = document.querySelectorAll("*");
      const a = order.indexOf(this);
      const b = order.indexOf(other);
      return b < a ? 2 : 4;
    }
  }

  class FakeForm extends FakeNode {
    constructor(opts = {}) {
      super("FORM");
      this.id = opts.id || "";
      this.name = opts.name || "";
      if (opts.action) this.setAttribute("action", opts.action);
    }
    addInput(opts) {
      const inp = new FakeInput(opts);
      inp.form = this;
      this.appendChild(inp);
      return inp;
    }
    addButton(text, type = "submit") {
      const btn = new FakeNode("BUTTON");
      btn.type = type;
      btn.textContent = text;
      this.appendChild(btn);
      return btn;
    }
  }

  const body = new FakeNode("BODY");
  const docEl = new FakeNode("HTML");
  docEl.appendChild(body);

  const builtForms = forms.map((fDef) => {
    const f = new FakeForm(fDef);
    f._inputs = (fDef.inputs || []).map((i) => f.addInput(i));
    (fDef.buttons || []).forEach((b) => f.addButton(b.text, b.type));
    body.appendChild(f);
    return f;
  });
  const builtLoose = looseInputs.map((i) => {
    const inp = new FakeInput(i);
    body.appendChild(inp);
    return inp;
  });

  const document = {
    documentElement: docEl,
    body,
    get activeElement() { return activeEl; },
    createElement: (tag) => {
      const n = new FakeNode(tag);
      n.classList = { toggle() {} };
      return n;
    },
    querySelectorAll: (sel) => docEl.querySelectorAll(sel),
    querySelector: (sel) => docEl.querySelector(sel),
    addEventListener: (type, fn) => (docListeners[type] ||= []).push(fn),
  };

  const sandbox = {
    window: null,
    document,
    location: { protocol: "https:", hostname, pathname, origin: `https://${hostname}` },
    navigator: { userActivation: { isActive: true } },
    Node: { DOCUMENT_POSITION_PRECEDING: 2 },
    Event: class Event { constructor(t) { this.type = t; } },
    HTMLInputElement: { prototype: Object.defineProperty({}, "value", { set(v) { this._v = v; }, get() { return this._v; } }) },
    HTMLTextAreaElement: { prototype: Object.defineProperty({}, "value", { set(v) { this._v = v; }, get() { return this._v; } }) },
    MutationObserver: class { observe() {} disconnect() {} },
    requestAnimationFrame: (fn) => fn(),
    setTimeout,
    clearTimeout,
    chrome: {
      runtime: {
        id: "test-ext",
        lastError: null,
        onMessage: { addListener() {} },
        sendMessage: (msg, cb) => {
          if (msg.cmd === "match") {
            cb({ ok: true, credentials: [{ id: "c1", username: "alice@example.com", domain: hostname, has_totp: true }], aliases: [] });
          } else {
            cb({ ok: true });
          }
        },
      },
    },
  };
  sandbox.window = sandbox;
  sandbox.window.isSecureContext = true;
  sandbox.window.top = sandbox.window;
  sandbox.window.innerHeight = 900;
  sandbox.window.innerWidth = 1280;
  sandbox.window.addEventListener = (type, fn) => (winListeners[type] ||= []).push(fn);
  sandbox.window.getComputedStyle = () => ({
    opacity: "1", transform: "none", filter: "none", visibility: "visible",
    display: "block", pointerEvents: "auto", clipPath: "none",
  });

  vm.runInNewContext(src, sandbox);

  function findMenuHost() {
    return body.children.find((c) => c._closedShadow);
  }
  function findShadowButtons(host) {
    const out = [];
    const walk = (n) => {
      if (n.tagName === "BUTTON") out.push(n);
      for (const c of n.children) walk(c);
    };
    if (host && host._closedShadow) walk(host._closedShadow);
    return out;
  }

  return {
    builtForms,
    builtLoose,
    focus(el) {
      activeEl = el;
      el.dispatchEvent({ type: "focus", isTrusted: true, relatedTarget: {} });
    },
    click(el) {
      activeEl = el;
      el.dispatchEvent({ type: "click", isTrusted: true });
    },
    type(el, val) {
      el.value = val;
      el.dispatchEvent({ type: "input", isTrusted: true });
    },
    pressKey(key, target) {
      for (const fn of (docListeners.keydown || [])) {
        fn({ key, isTrusted: true, target, composedPath: () => [target], preventDefault() {}, stopPropagation() {} });
      }
    },
    findMenuHost,
    findShadowButtons,
  };
}

(async () => {
  // 1. Page with a login modal/form AND a separate 3-field settings/search form:
  // ONLY login username + password attach; unrelated inputs NEVER attach!
  const h1 = makeHarness({
    hostname: "app.example.com",
    pathname: "/settings",
    forms: [
      {
        id: "login-form",
        inputs: [
          { type: "text", name: "username", placeholder: "Email or phone" },
          { type: "password", name: "password" },
        ],
      },
      {
        id: "profile-form",
        inputs: [
          { type: "text", name: "search_users", placeholder: "Search users" },
          { type: "email", name: "billing_email", placeholder: "Billing email" },
          { type: "text", name: "account_number", placeholder: "Account number" },
          { type: "tel", name: "phone", placeholder: "Phone number" },
          { type: "text", name: "zip_code", inputMode: "numeric", maxLength: 5 },
        ],
      },
    ],
  });
  const [loginUser, loginPw] = h1.builtForms[0]._inputs;
  const [searchUsers, billingEmail, acctNum, phone, zip] = h1.builtForms[1]._inputs;
  assert.strictEqual(Boolean(loginUser.__applepw), true, "login username should attach");
  assert.strictEqual(Boolean(loginPw.__applepw), true, "login password should attach");
  assert.strictEqual(Boolean(searchUsers.__applepw), false, "search box must not attach");
  assert.strictEqual(Boolean(billingEmail.__applepw), false, "billing email must not attach");
  assert.strictEqual(Boolean(acctNum.__applepw), false, "account number must not attach");
  assert.strictEqual(Boolean(phone.__applepw), false, "phone number must not attach");
  assert.strictEqual(Boolean(zip.__applepw), false, "zip code must not attach");

  // 2. Newsletter / contact form without login context must NOT attach
  const h2 = makeHarness({
    hostname: "shop.example.com",
    pathname: "/products",
    forms: [
      {
        id: "newsletter",
        inputs: [{ type: "email", name: "email", placeholder: "Enter your email" }],
        buttons: [{ text: "Subscribe" }],
      },
      {
        id: "checkout",
        inputs: [
          { type: "email", name: "email", placeholder: "Email" },
          { type: "text", name: "first_name" },
          { type: "text", name: "street_address" },
        ],
        buttons: [{ text: "Continue" }],
      },
    ],
  });
  assert.strictEqual(Boolean(h2.builtForms[0]._inputs[0].__applepw), false, "newsletter must not attach");
  assert.strictEqual(Boolean(h2.builtForms[1]._inputs[0].__applepw), false, "checkout email must not attach");

  // 3. 2-step login page (/signin with single email field), "Email address" label, combobox username,
  // Next button 2-step, phone-only login, and checkout "Security code" rejection
  const h3 = makeHarness({
    hostname: "accounts.example.com",
    pathname: "/signin",
    forms: [
      {
        id: "step1",
        inputs: [{ type: "email", name: "email_address", placeholder: "Email address" }],
        buttons: [{ text: "Next" }],
      },
      {
        id: "phone-login",
        inputs: [{ type: "tel", name: "phone", placeholder: "Phone number" }],
        buttons: [{ text: "Sign in" }],
      },
    ],
  });
  assert.strictEqual(Boolean(h3.builtForms[0]._inputs[0].__applepw), true, "Email address 2-step login should attach");
  assert.strictEqual(Boolean(h3.builtForms[1]._inputs[0].__applepw), true, "Explicit phone-only login should attach");

  // 3b. Login form with "Email address" + password + ARIA combobox username, vs payment form "Security code"
  const h4 = makeHarness({
    hostname: "pay.example.com",
    pathname: "/checkout",
    forms: [
      {
        id: "card-form",
        inputs: [
          { type: "text", name: "cardNumber", autocomplete: "cc-number" },
          { type: "text", name: "securityCode", ariaLabel: "Security code", inputMode: "numeric", maxLength: 4 },
        ],
        buttons: [{ text: "Pay now" }],
      },
      {
        id: "combo-login",
        inputs: [
          { type: "text", name: "email_address", placeholder: "Username or email address", role: "combobox" },
          { type: "password", name: "password" },
        ],
        buttons: [{ text: "Sign in" }],
      },
      {
        id: "next-step",
        inputs: [{ type: "email", name: "email", placeholder: "Work email" }],
        buttons: [{ text: "Continue" }],
      },
    ],
  });
  assert.strictEqual(Boolean(h4.builtForms[0]._inputs[1].__applepw), false, "checkout Security code must NOT attach as OTP");
  assert.strictEqual(Boolean(h4.builtForms[1]._inputs[0].__applepw), true, "combobox Email address login must attach");
  assert.strictEqual(Boolean(h4.builtForms[1]._inputs[1].__applepw), true, "login password must attach");
  assert.strictEqual(Boolean(h4.builtForms[2]._inputs[0].__applepw), true, "single-field Continue email step should attach");

  // 4. Dismissal UX: Escape dismisses field and typing/clicking does NOT re-open it; Hide disables page
  h1.focus(loginUser);
  await new Promise((r) => setImmediate(r));
  let host = h1.findMenuHost();
  assert.ok(host, "menu should open on trusted focus");

  h1.pressKey("Escape", loginUser);
  assert.strictEqual(h1.findMenuHost(), undefined, "Escape must close menu");

  h1.type(loginUser, "a");
  await new Promise((r) => setImmediate(r));
  assert.strictEqual(h1.findMenuHost(), undefined, "typing after Escape must NOT reopen menu");

  h1.click(loginUser);
  await new Promise((r) => setImmediate(r));
  assert.strictEqual(h1.findMenuHost(), undefined, "clicking dismissed field must NOT reopen menu");

  // Focusing the OTHER field (password) still opens, then clicking Hide suppresses the whole page
  h1.focus(loginPw);
  await new Promise((r) => setImmediate(r));
  host = h1.findMenuHost();
  assert.ok(host, "non-dismissed password field should still open");
  const btns = h1.findShadowButtons(host);
  const hideBtn = btns.find((b) => b.textContent === "Hide");
  const closeBtn = btns.find((b) => b.textContent === "×");
  assert.ok(hideBtn && closeBtn, "header must provide Hide and × buttons");

  hideBtn.dispatchEvent({ type: "pointerdown", isTrusted: true, preventDefault() {}, stopPropagation() {} });
  assert.strictEqual(h1.findMenuHost(), undefined, "Hide must close menu immediately");

  h1.focus(loginPw);
  await new Promise((r) => setImmediate(r));
  assert.strictEqual(h1.findMenuHost(), undefined, "Hide must suppress future popups on this page");

  console.log("CONTENT_JS_TESTS_OK");
})().catch((e) => { console.error(e); process.exit(1); });
"""
        proc = subprocess.run(
            ["node", "-e", harness, str(content_js)],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
        self.assertIn("CONTENT_JS_TESTS_OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
