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

  function looksLikeUsername(el) {
    const hay = `${el.name} ${el.id} ${el.autocomplete} ${el.placeholder || ""} ${
      el.getAttribute("aria-label") || ""
    }`.toLowerCase();
    return /user|email|e-mail|login|account|identif|phone|tel\b/.test(hay)
      || el.type === "email" || el.type === "username";
  }

  const OTP_KEYWORDS = [
    "2facode", "approvalscode", "authcode", "authentication", "mfacode", "onetimecode",
    "onetimepassword", "otccode", "otcconfirmation", "otpcode", "secondfactor", "securitycode",
    "smscode", "totp", "totpcode", "twofa", "twofactor", "twofactorcode", "verificationcode",
    "verifycode",
  ];
  const OTP_NEVER = ["recovery", "backup"];
  const OTP_AMBIGUOUS = ["code", "otc", "otp", "2fa", "mfa", "pin", "token", "challenge"];
  const OTP_EXCLUDE = [
    "zip", "postal", "postcode", "coupon", "promo", "discount", "referral",
    "invite", "area", "country", "currency", "barcode", "encode", "decode", "search", "captcha",
    "user", "email", "phone", "address",
  ];
  const OTP_TYPES = new Set(["text", "tel", "number"]);

  function fieldWords(el) {
    return `${el.name} ${el.id} ${el.autocomplete} ${el.placeholder || ""} ${
      el.getAttribute("aria-label") || ""} ${el.className}`.toLowerCase().replace(/[\s_-]/g, "");
  }

  function namedLikeOtp(el) {
    const words = fieldWords(el);
    if (OTP_NEVER.some((w) => words.includes(w))) return false;
    if ((el.autocomplete || "").toLowerCase().includes("one-time-code")) return true;
    if (!OTP_TYPES.has(el.type)) return false;
    if (OTP_EXCLUDE.some((w) => words.includes(w))) return false;
    if (OTP_KEYWORDS.some((w) => words.includes(w))) return true;
    if (!OTP_AMBIGUOUS.some((w) => words.includes(w))) return false;
    return (el.maxLength >= 4 && el.maxLength <= 10) || el.inputMode === "numeric"
      || /0-9|\d/.test(el.pattern || "");
  }

  function segmentGroup(el) {
    if (el.maxLength !== 1) return null;
    const group = deepQueryAll(SEGMENT_SEL, el.form || el.getRootNode())
      .filter((f) => visible(f) && f.maxLength === 1 && OTP_TYPES.has(f.type));
    return group.length >= 4 && group.length <= 10 && group.includes(el) ? group : null;
  }

  function isOtpField(el) {
    return namedLikeOtp(el) || !!segmentGroup(el);
  }

  function looksLikePassword(el) {
    if (el.type === "password") return true;
    if (!OTP_TYPES.has(el.type)) return false;
    const words = fieldWords(el);
    return words.includes("password")
      && !/passwordless|passwordhint|forgotpassword|resetpassword/.test(words);
  }

  function within(el, selector) {
    const scoped = el && el.form ? deepQueryAll(selector, el.form).filter(visible) : [];
    return scoped.length ? scoped : deepQueryAll(selector).filter(visible);
  }

  function passwordField(anchor) {
    return within(anchor, FIELD_SEL).find(looksLikePassword) || deepQuery(PASSWORD_SEL);
  }

  function findUsernameField(pwField) {
    const all = within(pwField, USERNAME_SEL).filter((el) => !looksLikePassword(el));
    const before = all
      .filter((inp) => pwField.compareDocumentPosition(inp) & Node.DOCUMENT_POSITION_PRECEDING)
      .reverse();
    return before.find(looksLikeUsername) || before[0]
      || all.find(looksLikeUsername) || all[0] || null;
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
  let menuHostObserver = null;
  let menuExpectedPos = null;
  let menuTampered = false;

  function removeMenu() {
    if (menuHostObserver) {
      menuHostObserver.disconnect();
      menuHostObserver = null;
    }
    if (menuHost) {
      menuHost.remove();
      menuHost = null;
    }
    menuExpectedPos = null;
    menuTampered = false;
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
    if (!creds.length && !aliases.length) return;

    const rect = anchor.getBoundingClientRect();
    const expectedTop = Math.max(0, Math.round(rect.bottom + 2));
    const expectedLeft = Math.max(0, Math.round(rect.left));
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
      .menu {
        min-width: ${Math.max(Math.round(rect.width), 240)}px;
        max-width: 360px;
        max-height: ${Math.max(160, Math.round(window.innerHeight - rect.bottom - 12))}px;
        overflow-y: auto;
        background: #fff;
        color: #111;
        text-align: left;
        border: 1px solid #c7c7c7;
        border-radius: 8px;
        box-shadow: 0 6px 24px rgba(0, 0, 0, 0.22);
        font: 13px -apple-system, system-ui, sans-serif;
      }
      .hdr {
        padding: 6px 10px;
        color: #555;
        font-size: 11px;
        border-bottom: 1px solid #eee;
        user-select: none;
      }
      .hdr.sep {
        border-top: 1px solid #eee;
      }
      .row {
        display: block;
        width: 100%;
        box-sizing: border-box;
        border: 0;
        background: #fff;
        color: #111;
        padding: 8px 10px;
        cursor: pointer;
        text-align: left;
        font: inherit;
      }
      .row:hover, .row:focus {
        background: #f1f5ff;
        outline: none;
      }
      .site {
        font-size: 11px;
        color: #777;
      }
      .sub {
        font-size: 11px;
        color: #777;
        margin-top: 2px;
      }
      .badge {
        font-size: 11px;
        color: #0071e3;
        margin-top: 2px;
      }
    `;
    shadow.appendChild(style);

    const menu = document.createElement("div");
    menu.className = "menu";

    function addHeader(text, sep) {
      const el = document.createElement("div");
      el.className = sep ? "hdr sep" : "hdr";
      el.textContent = text;
      menu.appendChild(el);
    }

    function addRow(onPick) {
      const row = document.createElement("button");
      row.type = "button";
      row.className = "row";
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
      return row;
    }

    if (creds.length) {
      addHeader(
        codes
          ? `Verification code · ${location.hostname}`
          : `iCloud Passwords · ${location.hostname}`,
        false
      );
    }

    for (const cred of creds) {
      const row = addRow(() => (codes ? fillCode(cred.id, anchor) : fillOnDemand(cred, anchor)));
      const website = cred.domain || cred.title || "";
      const name = document.createElement("div");
      if (cred.username && website) {
        const user = document.createElement("span");
        user.textContent = cred.username;
        const site = document.createElement("span");
        site.className = "site";
        site.textContent = ` (${website})`;
        name.appendChild(user);
        name.appendChild(site);
      } else {
        name.textContent = cred.username || website || "(no title)";
      }
      row.appendChild(name);

      if (codes) {
        const hint = document.createElement("div");
        hint.className = "badge";
        hint.textContent = "Click to fill fresh 2FA code";
        row.appendChild(hint);
        menu.appendChild(row);
        continue;
      }

      if (cred.has_totp) {
        const badge = document.createElement("div");
        badge.className = "badge";
        badge.textContent = "Includes verification code";
        row.appendChild(badge);
      }
      const rel = relTime(cred.last_used || cred.mdat);
      if (rel) {
        const sub = document.createElement("div");
        sub.className = "sub";
        sub.textContent = `Last used ${rel}`;
        row.appendChild(sub);
      }
      menu.appendChild(row);
    }

    if (aliases.length) {
      addHeader("Hide My Email", creds.length > 0);
      for (const alias of aliases) {
        const row = addRow(() => fillAlias(alias, anchor));
        const name = document.createElement("div");
        name.textContent = alias.address;
        row.appendChild(name);
        if (alias.label) {
          const sub = document.createElement("div");
          sub.className = "sub";
          sub.textContent = alias.label;
          row.appendChild(sub);
        }
        menu.appendChild(row);
      }
    }

    shadow.appendChild(menu);
    (document.body || document.documentElement).appendChild(host);
    menuHost = host;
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

  function attach(field) {
    if (field.__applepw) return;
    field.__applepw = true;
    const open = (e) => {
      if (!hasTrustedFocusOrGesture(e)) return;
      getMatches().then(({ credentials, aliases }) => {
        if (isOtpField(field)) {
          return showMenu(field, credentials.filter((c) => c.has_totp), [], true);
        }
        showMenu(field, filterCreds(credentials, field), filterAliases(aliases, field), false);
      });
    };
    field.addEventListener("focus", open);
    field.addEventListener("click", open);
    field.addEventListener("input", (e) => {
      if (field.__applepwFilled) {
        field.__applepwFilled = false;
        return;
      }
      open(e);
    });
  }

  function scan() {
    const fields = deepQueryAll(FIELD_SEL).filter(visible);
    const passwords = fields.filter(looksLikePassword);
    passwords.forEach(attach);
    fields.forEach((el) => {
      if (looksLikePassword(el)) return;
      if (isOtpField(el) || passwords.length || looksLikeUsername(el)) attach(el);
    });
  }

  let scanTimer = null;
  function scheduleScan() {
    if (scanTimer !== null) return;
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

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") removeMenu();
  });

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
