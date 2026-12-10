(function () {
  "use strict";

  // Refuse non-HTTPS pages and subframes to prevent HTTP MITM and hidden-iframe harvesting.
  if (!window.isSecureContext || location.protocol !== "https:" || window !== window.top) {
    return;
  }

  const PASSWORD_SEL = 'input[type="password"]';
  const USERNAME_SEL =
    'input[type="text"], input[type="email"], input[type="tel"], input[type="username"], input:not([type])';
  const OTP_SEL = 'input[type="text"], input[type="tel"], input[type="number"], input:not([type])';
  const SEGMENT_SEL = 'input[maxlength="1"]';
  const FIELD_SEL = `${PASSWORD_SEL}, ${USERNAME_SEL}, input[type="number"]`;
  const MAX_SHADOW_ROOTS = 64;
  const CACHE_TTL_MS = 60_000;

  function visible(el) {
    if (!el || el.disabled || el.readOnly) return false;
    if (el.checkVisibility && !el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) {
      return false;
    }
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  }

  function hasTrustedGesture(event) {
    if (!event || !event.isTrusted) return false;
    if (navigator.userActivation && !navigator.userActivation.isActive) return false;
    return true;
  }

  function hasTrustedFocusOrGesture(event) {
    if (!event || !event.isTrusted) return false;
    if (navigator.userActivation && navigator.userActivation.isActive) return true;
    // Allow trusted keyboard Tab focus (which sets relatedTarget) while still blocking
    // page-load autofocus and programmatic input.focus() (relatedTarget === null).
    return event.type === "focus" && event.relatedTarget !== null;
  }

  const observedRoots = new WeakSet();
  function observeRoot(root) {
    if (observedRoots.has(root)) return;
    observedRoots.add(root);
    observer.observe(root, { childList: true, subtree: true });
  }

  function deepQueryAll(selector, root) {
    root = root || document;
    const out = [];
    let shadowCount = 0;
    const walk = (node) => {
      node.querySelectorAll(selector).forEach((el) => out.push(el));
      if (shadowCount >= MAX_SHADOW_ROOTS) return;
      const all = node.querySelectorAll("*");
      for (const el of all) {
        if (el.shadowRoot && el !== menuHost) {
          if (++shadowCount > MAX_SHADOW_ROOTS) return;
          observeRoot(el.shadowRoot);
          walk(el.shadowRoot);
        }
      }
    };
    walk(root);
    return out;
  }

  function deepQuery(selector) {
    return deepQueryAll(selector)[0] || null;
  }

  const AUTH_AUTOCOMPLETE_TOKENS = new Set([
    "username", "current-password", "new-password", "one-time-code", "webauthn",
  ]);
  const NON_AUTH_AUTOCOMPLETE_TOKENS = new Set([
    "name", "given-name", "additional-name", "family-name", "honorific-prefix",
    "honorific-suffix", "nickname", "organization", "organization-title",
    "street-address", "address-line1", "address-line2", "address-line3",
    "address-level1", "address-level2", "address-level3", "address-level4",
    "country", "country-name", "postal-code",
    "cc-name", "cc-given-name", "cc-additional-name", "cc-family-name",
    "cc-number", "cc-exp", "cc-exp-month", "cc-exp-year", "cc-csc", "cc-type",
    "transaction-currency", "transaction-amount", "language",
    "bday", "bday-day", "bday-month", "bday-year", "sex", "url", "photo",
    "tel", "tel-country-code", "tel-national", "tel-area-code", "tel-local",
    "tel-extension", "impp", "shipping", "billing",
  ]);
  const NON_AUTH_ROLES = new Set(["searchbox", "combobox", "spinbutton"]);
  const NON_AUTH_FIELD_RE = new RegExp(
    "(?:^|[\\s_.-])(" +
      "search|query|filter|find|lookup|subject|title|comment|message|body|note|notes|" +
      "description|reply|street[_-]?address|mailing[_-]?address|shipping[_-]?address|" +
      "billing[_-]?address|home[_-]?address|address[_-]?line\\d*|street|city|state|province|" +
      "zip|postal|postcode|country|organization|org|first[_-]?name|last[_-]?name|" +
      "full[_-]?name|display[_-]?name|nick[_-]?name|recipient|invite|coupon|promo|voucher|" +
      "discount|gift|referral|card|ccnum|cvv|cvc|iban|routing|amount|price|quantity|qty|" +
      "tag|tags|label|slug|url|website|hostname|port|path|repo|branch|commit|issue|ticket|" +
      "order|invoice|tracking|captcha|dob|birth|ssn|tax|fax|" +
      "subscribe|newsletter|contact|feedback|support|billing|shipping" +
      ")(?:$|[\\s_.-])",
    "i"
  );
  const PAYMENT_FIELD_RE =
    /(?:^|[\s_.-])(card(?:number|num|holder)?|ccnum|cvv|cvc|expir(?:y|ation)|iban|routing|billing|shipping)(?:$|[\s_.-])/i;
  const PAYMENT_AC_RE = /^cc-|^(?:billing|shipping|postal-code|street-address|address-line)/;
  const PHONE_ONLY_RE = /(?:^|[\s_.-])(phone|mobile|telephone|cell)(?:$|[\s_.-])/i;
  const AUTH_URL_RE =
    /(?:^|[\/._-])(login|log-in|signin|sign-in|auth|oauth|sso|session|okta|cognito|authorize|authenticate|verify|challenge|identifier)(?:[\/._-]|$)/i;
  const AUTH_FORM_RE =
    /\b(sign[\s_-]*in|log[\s_-]*in|login|signin|authenticate|sso|oauth|auth)\b/i;
  const WEAK_STEP_BTN_RE = /^\s*(next|continue)\s*$/i;
  const USERNAME_ATTR_RE =
    /(?:^|[\s_.-])(user(?:name|_?id)?|login(?:_?id)?|sign[._-]?in|log[._-]?in|e-?mail(?:[_-]?address)?|apple[._-]?id|account[._-]?id|identifier)(?:$|[\s_.-])/i;

  function autocompleteTokens(el) {
    return (el.autocomplete || "").toLowerCase().trim().split(/\s+/).filter(Boolean);
  }

  function fieldMeta(el) {
    return `${el.name || ""} ${el.id || ""} ${el.autocomplete || ""} ${el.placeholder || ""} ${
      el.getAttribute("aria-label") || ""
    }`;
  }

  function fieldWords(el) {
    return fieldMeta(el).toLowerCase().replace(/[\s_-]/g, "");
  }

  function isPaymentForm(el) {
    const scope = el && el.form ? el.form : null;
    if (!scope) return false;
    const inputs = deepQueryAll("input", scope);
    for (const inp of inputs) {
      if (inp === el) continue;
      if (autocompleteTokens(inp).some((t) => PAYMENT_AC_RE.test(t))) return true;
      if (PAYMENT_FIELD_RE.test(fieldMeta(inp))) return true;
    }
    return false;
  }

  function isExcludedNonAuthField(el, { allowPhone = false } = {}) {
    if (!el) return true;
    const type = (el.type || "text").toLowerCase();
    if (type === "search") return true;
    const role = (el.getAttribute("role") || "").toLowerCase();
    if (role === "searchbox") return true;
    if ((el.inputMode || "").toLowerCase() === "search") return true;

    const ac = autocompleteTokens(el);
    if (ac.some((t) => AUTH_AUTOCOMPLETE_TOKENS.has(t))) return false;
    if (ac.some((t) => NON_AUTH_AUTOCOMPLETE_TOKENS.has(t))) {
      // Allow autocomplete="tel" only when explicitly inside a verified phone-login context.
      if (!(allowPhone && ac.every((t) => t === "tel" || t === "tel-national"))) return true;
    }

    const meta = fieldMeta(el);
    if (NON_AUTH_FIELD_RE.test(meta)) return true;

    // Exclude combobox/spinbutton widgets unless they explicitly look like username/email or OTP.
    if (NON_AUTH_ROLES.has(role)) {
      const looksAuthRole =
        type === "email" || type === "username" || ac.includes("email") ||
        USERNAME_ATTR_RE.test(meta);
      if (!looksAuthRole) return true;
    }

    // Reject standalone phone fields (e.g., shipping/contact phone), while still allowing
    // combined login inputs ("Email or phone") or explicit phone-only login flows.
    if (!allowPhone && PHONE_ONLY_RE.test(meta) && !USERNAME_ATTR_RE.test(meta)) return true;
    return false;
  }

  function looksLikeUsername(el, opts) {
    if (!el || looksLikePassword(el) || isExcludedNonAuthField(el, opts)) return false;
    const ac = autocompleteTokens(el);
    if (ac.includes("username") || ac.includes("webauthn") || ac.includes("email")) return true;
    const type = (el.type || "text").toLowerCase();
    if (type === "email" || type === "username") return true;
    if (opts && opts.allowPhone && (type === "tel" || PHONE_ONLY_RE.test(fieldMeta(el)))) return true;
    return USERNAME_ATTR_RE.test(fieldMeta(el));
  }

  function hasExplicitAuthSignal(el) {
    const ac = autocompleteTokens(el);
    if (ac.includes("username") || ac.includes("webauthn")) return true;

    const form = el.form;
    if (form) {
      if (form.querySelector(PASSWORD_SEL)) return true;
      const formMeta = `${form.getAttribute("action") || ""} ${form.id || ""} ${form.name || ""}`;
      if (AUTH_FORM_RE.test(formMeta)) return true;
      const buttons = form.querySelectorAll('button[type="submit"], input[type="submit"], button:not([type])');
      for (const btn of buttons) {
        const txt = (btn.tagName === "INPUT" ? btn.value : btn.textContent) || "";
        if (AUTH_FORM_RE.test(txt)) return true;
      }
    }
    return AUTH_URL_RE.test(`${location.hostname}${location.pathname}`);
  }

  function hasLoginContext(el) {
    if (isPaymentForm(el)) return false;
    const ac = autocompleteTokens(el);
    if (ac.includes("username") || ac.includes("webauthn")) return true;

    const form = el.form;
    const visibleInputs = deepQueryAll(FIELD_SEL, form || el.getRootNode()).filter(visible);
    if (hasExplicitAuthSignal(el)) {
      // Allow up to 4 inputs when explicit auth signals (hidden password, Sign in button,
      // or auth route) are present (e.g., org + email + username SSO step 1).
      return visibleInputs.length <= 4;
    }

    // Weak 2-step signal: a single-field form whose submit button says "Next" / "Continue".
    if (form && visibleInputs.length === 1) {
      const buttons = form.querySelectorAll('button[type="submit"], input[type="submit"], button:not([type])');
      for (const btn of buttons) {
        const txt = (btn.tagName === "INPUT" ? btn.value : btn.textContent) || "";
        if (WEAK_STEP_BTN_RE.test(txt)) return true;
      }
    }
    return false;
  }

  const OTP_KEYWORDS = [
    "2facode", "approvalscode", "authcode", "authenticationcode", "mfacode", "onetimecode",
    "onetimepassword", "otccode", "otcconfirmation", "otpcode", "secondfactor",
    "smscode", "totp", "totpcode", "twofa", "twofactor", "twofactorcode", "verificationcode",
    "verifycode",
  ];
  const OTP_NEVER = ["recovery", "backup"];
  const OTP_AMBIGUOUS = ["code", "otc", "otp", "2fa", "mfa", "pin", "token", "challenge", "securitycode"];
  const OTP_EXCLUDE = [
    "zip", "postal", "postcode", "coupon", "promo", "discount", "referral",
    "invite", "area", "country", "currency", "barcode", "encode", "decode", "search", "captcha",
    "user", "email", "phone", "address", "cvv", "cvc", "card",
  ];
  const OTP_TYPES = new Set(["text", "tel", "number"]);

  function namedLikeOtp(el) {
    const words = fieldWords(el);
    if (OTP_NEVER.some((w) => words.includes(w))) return false;
    if (autocompleteTokens(el).includes("one-time-code")) return true;
    if (!OTP_TYPES.has(el.type)) return false;
    if (isPaymentForm(el)) return false;
    const role = (el.getAttribute("role") || "").toLowerCase();
    if (role === "searchbox" || (el.inputMode || "").toLowerCase() === "search") return false;
    if (NON_AUTH_FIELD_RE.test(fieldMeta(el))) return false;
    if (OTP_EXCLUDE.some((w) => words.includes(w))) return false;
    if (OTP_KEYWORDS.some((w) => words.includes(w))) return true;
    if (!OTP_AMBIGUOUS.some((w) => words.includes(w))) return false;
    // Ambiguous terms (including checkout "Security code") require both numeric/length bounds
    // AND login/auth context (or a sibling password field) so payment CVV fields never trigger.
    const looksNumericCode = (el.maxLength >= 4 && el.maxLength <= 10) || el.inputMode === "numeric"
      || /0-9|\d/.test(el.pattern || "");
    if (!looksNumericCode) return false;
    return hasExplicitAuthSignal(el) || Boolean(passwordField(el));
  }

  function segmentGroup(el) {
    if (el.maxLength !== 1 || isExcludedNonAuthField(el)) return null;
    const scope = el.form || el.getRootNode();
    const group = deepQueryAll(SEGMENT_SEL, scope)
      .filter((f) => visible(f) && f.maxLength === 1 && OTP_TYPES.has(f.type) && !isExcludedNonAuthField(f));
    return group.length >= 4 && group.length <= 8 && group.includes(el) ? group : null;
  }

  function isOtpField(el) {
    return namedLikeOtp(el) || !!segmentGroup(el);
  }

  function looksLikePassword(el) {
    if (!el) return false;
    if (el.type === "password") return true;
    if (!OTP_TYPES.has(el.type) || isExcludedNonAuthField(el)) return false;
    const ac = autocompleteTokens(el);
    if (ac.includes("current-password") || ac.includes("new-password")) return true;
    const idName = `${el.name || ""} ${el.id || ""}`.toLowerCase().replace(/[\s_-]/g, "");
    return idName.includes("password")
      && !/passwordless|passwordhint|forgotpassword|resetpassword/.test(idName);
  }

  function within(el, selector) {
    const scoped = el && el.form ? deepQueryAll(selector, el.form).filter(visible) : [];
    return scoped.length ? scoped : deepQueryAll(selector).filter(visible);
  }

  function passwordField(anchor) {
    return within(anchor, FIELD_SEL).find(looksLikePassword) || deepQuery(PASSWORD_SEL);
  }

  function findUsernameField(pwField) {
    if (!pwField) return null;
    // Scope strictly to pwField.form when present so a password field never claims inputs
    // belonging to unrelated forms elsewhere on the page.
    const scope = pwField.form || pwField.getRootNode();
    const opts = { allowPhone: Boolean(pwField.form) };
    const all = deepQueryAll(USERNAME_SEL, scope)
      .filter((el) => visible(el) && !looksLikePassword(el) && !isExcludedNonAuthField(el, opts));
    const before = all
      .filter((inp) => pwField.compareDocumentPosition(inp) & Node.DOCUMENT_POSITION_PRECEDING)
      .reverse();
    if (pwField.form) {
      return before.find((el) => looksLikeUsername(el, opts))
        || before[0]
        || all.find((el) => looksLikeUsername(el, opts))
        || null;
    }
    return before.find((el) => looksLikeUsername(el, opts)) || null;
  }

  function setValue(el, value) {
    if (!el) return;
    const proto = el.tagName === "TEXTAREA"
      ? window.HTMLTextAreaElement.prototype : window.HTMLInputElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(proto, "value").set;
    setter.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function applySecret(secretCred, anchor) {
    if (!secretCred) return;
    const pw = passwordField(anchor);
    let userField = null;
    if (anchor && !looksLikePassword(anchor)) userField = anchor;
    else if (pw) userField = findUsernameField(pw);

    if (userField && secretCred.username) {
      userField.__applepwFilled = true;
      setValue(userField, secretCred.username);
    }
    if (pw && secretCred.password) {
      pw.__applepwFilled = true;
      setValue(pw, secretCred.password);
    }
    if (secretCred.has_totp && secretCred.id) {
      const otp = within(anchor || pw, OTP_SEL).find(isOtpField);
      if (otp) fillCode(secretCred.id, otp);
    }
  }

  function fillOnDemand(metaCred, anchor) {
    if (!metaCred || !metaCred.id) return;
    send({ cmd: "get_credential", id: metaCred.id }).then((resp) => {
      if (resp && resp.ok && resp.credential) {
        applySecret(resp.credential, anchor);
      }
    });
  }

  function fillCode(credId, anchor) {
    if (!credId) return Promise.resolve();
    return send({ cmd: "totp", id: credId }).then((resp) => {
      const code = resp && resp.ok && resp.totp ? resp.totp.code : "";
      if (!code) return;
      const group = segmentGroup(anchor);
      if (group && code.length >= group.length) {
        group.forEach((el, i) => {
          el.__applepwFilled = true;
          setValue(el, code[i]);
        });
        group[group.length - 1].focus();
        return;
      }
      anchor.__applepwFilled = true;
      setValue(anchor, code);
    });
  }

  function fillAlias(alias, anchor) {
    const pw = passwordField(anchor);
    const userField = anchor && !looksLikePassword(anchor)
      ? anchor : (pw ? findUsernameField(pw) : null);
    if (userField) {
      userField.__applepwFilled = true;
      setValue(userField, alias.address);
    }
  }

  function relTime(when) {
    if (!when) return "";
    const days = Math.floor(Date.now() / 1000 / 86400 - when / 86400);
    if (days < 0) return "";
    if (days < 1) return "today";
    if (days < 30) return `${days} day${days === 1 ? "" : "s"} ago`;
    const months = Math.floor(days / 30);
    if (months < 12) return `${months} month${months === 1 ? "" : "s"} ago`;
    const years = Math.floor(days / 365);
    return `${years} year${years === 1 ? "" : "s"} ago`;
  }

  // Closed Shadow DOM host: completely opaque to page scripts, CSS, and synthetic DOM events.
  let menuHost = null;
  let menuAnchor = null;
  let menuHostObserver = null;
  let menuExpectedPos = null;
  let menuTampered = false;
  let menuRows = [];
  let menuKeySelectedIdx = -1;

  // Per-field and per-page dismissal state so dismissed menus stay dismissed while typing/editing.
  const dismissedFields = new WeakSet();
  let pageDismissed = false;

  function setMenuKeySelection(idx) {
    if (!menuRows.length) return;
    menuKeySelectedIdx = ((idx % menuRows.length) + menuRows.length) % menuRows.length;
    for (let i = 0; i < menuRows.length; i++) {
      menuRows[i].el.classList.toggle("selected", i === menuKeySelectedIdx);
    }
    menuRows[menuKeySelectedIdx].el.scrollIntoView({ block: "nearest" });
  }

  function removeMenu() {
    if (menuHostObserver) {
      menuHostObserver.disconnect();
      menuHostObserver = null;
    }
    if (menuHost) {
      menuHost.remove();
      menuHost = null;
    }
    menuAnchor = null;
    menuExpectedPos = null;
    menuTampered = false;
    menuRows = [];
    menuKeySelectedIdx = -1;
  }

  function dismissField(field) {
    if (field) dismissedFields.add(field);
    removeMenu();
  }

  function dismissPage() {
    pageDismissed = true;
    removeMenu();
  }

  function isMenuHostUntampered(host) {
    if (!host || !host.isConnected || menuTampered || !menuExpectedPos) return false;
    const cs = window.getComputedStyle(host);
    if (cs.opacity !== "1" || cs.transform !== "none" || cs.filter !== "none"
        || cs.visibility !== "visible" || cs.display === "none"
        || cs.pointerEvents === "none" || cs.clipPath !== "none") {
      return false;
    }
    const r = host.getBoundingClientRect();
    if (Math.abs(r.top - menuExpectedPos.top) > 4 || Math.abs(r.left - menuExpectedPos.left) > 4) {
      return false;
    }
    return true;
  }

  function showMenu(anchor, creds, aliases, codes) {
    removeMenu();
    aliases = aliases || [];
    if (pageDismissed || !creds.length && !aliases.length) return;

    const rect = anchor.getBoundingClientRect();
    const minW = Math.min(Math.max(Math.round(rect.width), 268), 380);
    const spaceBelow = Math.round(window.innerHeight - rect.bottom - 14);
    const expectedTop = Math.max(4, Math.round(rect.bottom + 2));
    const expectedLeft = Math.max(4, Math.min(Math.round(rect.left), Math.max(4, window.innerWidth - minW - 8)));
    menuExpectedPos = { top: expectedTop, left: expectedLeft };
    menuTampered = false;

    const host = document.createElement("div");
    const pinnedCss =
      `all: initial !important; position: fixed !important; z-index: 2147483647 !important; ` +
      `opacity: 1 !important; transform: none !important; filter: none !important; ` +
      `visibility: visible !important; pointer-events: auto !important; clip-path: none !important; ` +
      `top: ${expectedTop}px !important; left: ${expectedLeft}px !important;`;
    host.style.cssText = pinnedCss;

    const shadow = host.attachShadow({ mode: "closed" });

    const style = document.createElement("style");
    style.textContent = `
      :host {
        color-scheme: light dark;
      }
      .menu {
        min-width: ${minW}px;
        max-width: 380px;
        max-height: ${Math.max(180, spaceBelow)}px;
        overflow-y: auto;
        background: #ffffff;
        color: #1d1d1f;
        text-align: left;
        border: 1px solid #d5d7dc;
        border-radius: 10px;
        box-shadow: 0 10px 30px rgba(0, 0, 0, 0.20);
        font: 13px -apple-system, BlinkMacSystemFont, system-ui, "Segoe UI", sans-serif;
        padding: 4px;
      }
      .hdr {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 8px;
        padding: 5px 6px 5px 8px;
        color: #6e6e73;
        font-size: 11px;
        font-weight: 500;
        user-select: none;
      }
      .hdr-title {
        min-width: 0;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
      .hdr.sep {
        margin-top: 4px;
        padding-top: 8px;
        border-top: 1px solid #e5e5ea;
      }
      .hdr-actions {
        display: inline-flex;
        align-items: center;
        gap: 4px;
        flex: none;
      }
      .hint {
        font-size: 10px;
        opacity: 0.72;
        margin-right: 2px;
      }
      .hdr-btn {
        border: 1px solid transparent;
        border-radius: 5px;
        background: transparent;
        color: inherit;
        font: 10px -apple-system, BlinkMacSystemFont, system-ui, "Segoe UI", sans-serif;
        padding: 2px 5px;
        cursor: pointer;
        line-height: 1.2;
      }
      .hdr-btn:hover {
        background: rgba(128, 128, 128, 0.16);
        color: #1d1d1f;
      }
      .close-btn {
        font-size: 14px;
        font-weight: 600;
        padding: 0 5px;
        line-height: 1.1;
      }
      .row {
        display: flex;
        align-items: center;
        gap: 9px;
        width: 100%;
        box-sizing: border-box;
        border: 0;
        border-radius: 7px;
        background: transparent;
        color: inherit;
        padding: 7px 8px;
        cursor: pointer;
        text-align: left;
        font: inherit;
      }
      .row:hover, .row:focus, .row.selected {
        background: rgba(0, 113, 227, 0.11);
        outline: none;
      }
      .av {
        width: 26px;
        height: 26px;
        flex: none;
        border-radius: 6px;
        display: grid;
        place-items: center;
        font-size: 12px;
        font-weight: 600;
        text-transform: uppercase;
        color: #0071e3;
        background: rgba(0, 113, 227, 0.12);
        border: 1px solid rgba(0, 113, 227, 0.26);
      }
      .body {
        min-width: 0;
        flex: 1;
      }
      .line {
        display: flex;
        align-items: center;
        gap: 6px;
        min-width: 0;
      }
      .user {
        font-weight: 500;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
      }
      .pill {
        flex: none;
        font-size: 10px;
        font-weight: 600;
        color: #0071e3;
        background: rgba(0, 113, 227, 0.12);
        border: 1px solid rgba(0, 113, 227, 0.28);
        border-radius: 4px;
        padding: 1px 5px;
      }
      .sub {
        font-size: 11px;
        color: #6e6e73;
        margin-top: 2px;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
      }
      .badge {
        font-size: 11px;
        color: #0071e3;
        margin-top: 2px;
      }
      @media (prefers-color-scheme: dark) {
        .menu {
          background: #181b21;
          color: #f5f5f7;
          border-color: #2f3542;
          box-shadow: 0 12px 34px rgba(0, 0, 0, 0.55);
        }
        .hdr, .sub {
          color: #9aa0aa;
        }
        .hdr.sep {
          border-top-color: #2c313c;
        }
        .hdr-btn:hover {
          background: rgba(255, 255, 255, 0.12);
          color: #f5f5f7;
        }
        .row:hover, .row:focus, .row.selected {
          background: rgba(56, 189, 248, 0.15);
        }
        .av, .pill {
          color: #38bdf8;
          background: rgba(56, 189, 248, 0.14);
          border-color: rgba(56, 189, 248, 0.34);
        }
        .badge {
          color: #38bdf8;
        }
      }
    `;
    shadow.appendChild(style);

    const menu = document.createElement("div");
    menu.className = "menu";

    function addHeader(text, sep, showControls) {
      const el = document.createElement("div");
      el.className = sep ? "hdr sep" : "hdr";
      const lbl = document.createElement("span");
      lbl.className = "hdr-title";
      lbl.textContent = text;
      el.appendChild(lbl);
      if (showControls) {
        const actions = document.createElement("span");
        actions.className = "hdr-actions";

        const hint = document.createElement("span");
        hint.className = "hint";
        hint.textContent = "↑↓ · Esc";
        actions.appendChild(hint);

        const hideBtn = document.createElement("button");
        hideBtn.type = "button";
        hideBtn.className = "hdr-btn";
        hideBtn.textContent = "Hide";
        hideBtn.title = "Hide autofill popup on this page";
        hideBtn.addEventListener("pointerdown", (e) => {
          e.preventDefault();
          e.stopPropagation();
          dismissPage();
        });
        actions.appendChild(hideBtn);

        const closeBtn = document.createElement("button");
        closeBtn.type = "button";
        closeBtn.className = "hdr-btn close-btn";
        closeBtn.textContent = "×";
        closeBtn.title = "Dismiss for this field (Esc)";
        closeBtn.setAttribute("aria-label", "Dismiss");
        closeBtn.addEventListener("pointerdown", (e) => {
          e.preventDefault();
          e.stopPropagation();
          dismissField(anchor);
        });
        actions.appendChild(closeBtn);

        el.appendChild(actions);
      }
      menu.appendChild(el);
    }

    function addRow(avatarChar, onPick) {
      const row = document.createElement("button");
      row.type = "button";
      row.className = "row";
      const av = document.createElement("div");
      av.className = "av";
      av.textContent = avatarChar;
      const body = document.createElement("div");
      body.className = "body";
      row.append(av, body);

      const entry = { el: row, pick: onPick };
      menuRows.push(entry);

      row.addEventListener("pointerdown", (e) => {
        if (!hasTrustedGesture(e) || !isMenuHostUntampered(host)) {
          removeMenu();
          return;
        }
        e.preventDefault();
        removeMenu();
        onPick();
      });
      row.addEventListener("keydown", (e) => {
        if ((e.key === "Enter" || e.key === " ") && hasTrustedGesture(e)
            && isMenuHostUntampered(host)) {
          e.preventDefault();
          removeMenu();
          onPick();
        }
      });
      return { row, body };
    }

    if (creds.length) {
      addHeader(
        codes
          ? `Verification code · ${location.hostname}`
          : `iCloud Passwords · ${location.hostname}`,
        false,
        true
      );
    }

    for (const cred of creds) {
      const ch = ((cred.title || cred.domain || cred.username || "?").trim()).charAt(0) || "?";
      const { row, body } = addRow(ch, () => (codes ? fillCode(cred.id, anchor) : fillOnDemand(cred, anchor)));
      const website = cred.domain || cred.title || "";
      const line = document.createElement("div");
      line.className = "line";
      const user = document.createElement("span");
      user.className = "user";
      user.textContent = cred.username || website || "(no title)";
      line.appendChild(user);
      if (cred.has_totp) {
        const pill = document.createElement("span");
        pill.className = "pill";
        pill.textContent = "2FA";
        line.appendChild(pill);
      }
      body.appendChild(line);

      if (codes) {
        const hint = document.createElement("div");
        hint.className = "badge";
        hint.textContent = "Click or press Enter to fill fresh 2FA code";
        body.appendChild(hint);
        menu.appendChild(row);
        continue;
      }

      const rel = relTime(cred.last_used || cred.mdat);
      const subParts = [];
      if (cred.username && website) subParts.push(website);
      if (rel) subParts.push(`used ${rel}`);
      if (subParts.length) {
        const sub = document.createElement("div");
        sub.className = "sub";
        sub.textContent = subParts.join(" · ");
        body.appendChild(sub);
      }
      menu.appendChild(row);
    }

    if (aliases.length) {
      addHeader("Hide My Email", creds.length > 0, creds.length === 0);
      for (const alias of aliases) {
        const { row, body } = addRow("@", () => fillAlias(alias, anchor));
        const name = document.createElement("div");
        name.className = "user";
        name.textContent = alias.address;
        body.appendChild(name);
        if (alias.label) {
          const sub = document.createElement("div");
          sub.className = "sub";
          sub.textContent = alias.label;
          body.appendChild(sub);
        }
        menu.appendChild(row);
      }
    }

    shadow.appendChild(menu);
    (document.body || document.documentElement).appendChild(host);
    menuHost = host;
    menuAnchor = anchor;
    // Detect page-script attempts to restyle or reposition the host element (clickjacking).
    menuHostObserver = new MutationObserver(() => {
      menuTampered = true;
      removeMenu();
    });
    menuHostObserver.observe(host, { attributes: true });
  }

  function fieldQuery(field) {
    if (!field || field.type === "password") return "";
    return (field.value || "").trim().toLowerCase();
  }

  function filterCreds(creds, field) {
    const q = fieldQuery(field);
    if (!q) return creds;
    return creds.filter(
      (c) =>
        (c.username || "").toLowerCase().includes(q) ||
        (c.title || c.domain || "").toLowerCase().includes(q)
    );
  }

  function filterAliases(aliases, field) {
    const q = fieldQuery(field);
    if (!q) return aliases;
    return aliases.filter(
      (a) =>
        (a.address || "").toLowerCase().includes(q) ||
        (a.label || "").toLowerCase().includes(q)
    );
  }

  const EMPTY_MATCHES = { credentials: [], aliases: [] };

  function send(msg) {
    return new Promise((resolve) => {
      if (!chrome.runtime || !chrome.runtime.id) return resolve(null);
      chrome.runtime.sendMessage(msg, (resp) => resolve(chrome.runtime.lastError ? null : resp));
    });
  }

  // Metadata-only cache (never holds passwords or TOTP codes), bounded by TTL.
  let cache = null;
  let cacheAt = 0;

  function getMatches() {
    if (cache && Date.now() - cacheAt < CACHE_TTL_MS) return Promise.resolve(cache);
    return send({ cmd: "match" }).then((resp) => {
      cache = resp && resp.ok
        ? { credentials: resp.credentials || [], aliases: resp.aliases || [] }
        : EMPTY_MATCHES;
      cacheAt = Date.now();
      return cache;
    });
  }

  function isFieldActive(field) {
    if (!field) return false;
    const root = field.getRootNode ? field.getRootNode() : document;
    return Boolean(root && root.activeElement === field);
  }

  function renderMenuForField(field) {
    if (pageDismissed || dismissedFields.has(field) || !visible(field)) return;
    getMatches().then(({ credentials, aliases }) => {
      if (pageDismissed || dismissedFields.has(field) || !isFieldActive(field)) return;
      if (isOtpField(field)) {
        showMenu(field, credentials.filter((c) => c.has_totp), [], true);
        return;
      }
      showMenu(field, filterCreds(credentials, field), filterAliases(aliases, field), false);
    });
  }

  function attach(field) {
    if (field.__applepw) return;
    field.__applepw = true;
    const open = (e) => {
      if (pageDismissed || dismissedFields.has(field)) return;
      if (!hasTrustedFocusOrGesture(e)) return;
      if (e.type === "click" && menuHost && menuAnchor === field) return;
      renderMenuForField(field);
    };
    field.addEventListener("focus", open);
    field.addEventListener("click", open);
    field.addEventListener("blur", (e) => {
      if (menuAnchor === field && e.relatedTarget !== menuHost) {
        removeMenu();
      }
    });
    field.addEventListener("input", (e) => {
      if (field.__applepwFilled) {
        field.__applepwFilled = false;
        return;
      }
      // Only live-filter an ALREADY OPEN menu; never resurrect a closed or dismissed menu on typing.
      if (!menuHost || menuAnchor !== field) return;
      if (!hasTrustedFocusOrGesture(e)) return;
      renderMenuForField(field);
    });
  }

  function scan() {
    if (pageDismissed) return;
    const fields = deepQueryAll(FIELD_SEL).filter(visible);
    const passwords = fields.filter(looksLikePassword);
    const targets = new Set();

    for (const pw of passwords) {
      targets.add(pw);
      const user = findUsernameField(pw);
      if (user) targets.add(user);
    }

    for (const el of fields) {
      if (targets.has(el)) continue;
      if (isOtpField(el)) {
        targets.add(el);
        continue;
      }
      const allowPhone = hasExplicitAuthSignal(el);
      if (looksLikeUsername(el, { allowPhone }) && hasLoginContext(el)) {
        targets.add(el);
      }
    }

    targets.forEach(attach);
  }

  let scanTimer = null;
  function scheduleScan() {
    if (scanTimer !== null || pageDismissed) return;
    scanTimer = setTimeout(() => {
      scanTimer = null;
      requestAnimationFrame(scan);
    }, 100);
  }

  const observer = new MutationObserver(scheduleScan);

  document.addEventListener("pointerdown", (e) => {
    const path = e.composedPath ? e.composedPath() : [e.target];
    for (const t of path) {
      if (t && t === menuHost) return;
      if (t && t.__applepw) return;
    }
    removeMenu();
  });

  window.addEventListener("resize", () => {
    if (menuHost) removeMenu();
  });

  window.addEventListener("scroll", (e) => {
    if (!menuHost) return;
    const path = e.composedPath ? e.composedPath() : [e.target];
    if (path.includes(menuHost)) return;
    removeMenu();
  }, { capture: true, passive: true });

  document.addEventListener("keydown", (e) => {
    if (!menuHost) return;
    if (e.key === "Escape") {
      e.stopPropagation();
      dismissField(menuAnchor);
      return;
    }
    if (!menuRows.length) return;
    if (!e.isTrusted || e.repeat || e.ctrlKey || e.altKey || e.metaKey || e.shiftKey) return;
    const path = e.composedPath ? e.composedPath() : [e.target];
    const inAnchorOrMenu = e.target === menuAnchor || path.includes(menuHost);
    if (!inAnchorOrMenu) return;

    if (e.key === "ArrowDown") {
      e.preventDefault();
      e.stopPropagation();
      setMenuKeySelection(menuKeySelectedIdx < 0 ? 0 : menuKeySelectedIdx + 1);
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      e.stopPropagation();
      setMenuKeySelection(menuKeySelectedIdx <= 0 ? menuRows.length - 1 : menuKeySelectedIdx - 1);
    } else if (e.key === "Enter" && menuKeySelectedIdx >= 0) {
      if (!hasTrustedGesture(e) || !isMenuHostUntampered(menuHost)) {
        removeMenu();
        return;
      }
      e.preventDefault();
      e.stopPropagation();
      const picked = menuRows[menuKeySelectedIdx];
      removeMenu();
      picked.pick();
    }
  });

  function resetPageDismissal() {
    if (!pageDismissed) return;
    pageDismissed = false;
    scheduleScan();
  }

  window.addEventListener("popstate", resetPageDismissal);
  window.addEventListener("hashchange", resetPageDismissal);

  window.addEventListener("pagehide", () => {
    removeMenu();
    observer.disconnect();
    cache = null;
    cacheAt = 0;
  });

  chrome.runtime.onMessage.addListener((msg, _sender, respond) => {
    if (msg && msg.cmd === "fill" && msg.credential) {
      if (location.protocol !== "https:" || window !== window.top) {
        respond({ ok: false, error: "insecure context" });
        return false;
      }
      if (msg.origin !== location.origin) {
        respond({ ok: false, error: "origin mismatch" });
        return false;
      }
      removeMenu();
      applySecret(msg.credential, null);
      respond({ ok: true });
    }
    return false;
  });

  observer.observe(document.documentElement, { childList: true, subtree: true });
  scan();
})();
