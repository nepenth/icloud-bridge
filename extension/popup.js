const statusTextEl = document.getElementById("status-text");
const toastEl = document.getElementById("toast");
const listEl = document.getElementById("list");
const subEl = document.getElementById("subcount");
const searchEl = document.getElementById("search");
const clearSearchEl = document.getElementById("clear-search");
const tabSiteEl = document.getElementById("tab-site");
const tabAllEl = document.getElementById("tab-all");
const tabHmeEl = document.getElementById("tab-hme");

let activeTab = null;
let siteCreds = [];
let siteAliases = [];
let currentView = "site"; // "site" | "all" | "hme"
let searchTimer = null;
let toastTimer = null;
let activeTotpTimers = [];
let renderSeq = 0;

function clearTotpTimers() {
  for (const t of activeTotpTimers) clearInterval(t);
  activeTotpTimers = [];
}

function showToast(msg) {
  toastEl.textContent = msg;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    toastEl.textContent = "";
  }, 2200);
}

function setStatus(message, isError) {
  statusTextEl.textContent = message;
  statusTextEl.className = isError ? "err" : "";
}

function queryActiveTab() {
  return new Promise((resolve) => {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      const tab = tabs && tabs[0];
      if (!tab || typeof tab.id !== "number") return resolve(null);
      try {
        const u = new URL(tab.url || "");
        if (u.protocol !== "https:" || !u.hostname) {
          return resolve({ id: tab.id, origin: null, host: "" });
        }
        resolve({ id: tab.id, origin: u.origin, host: u.hostname });
      } catch (_) {
        resolve({ id: tab.id, origin: null, host: "" });
      }
    });
  });
}

function send(msg) {
  return new Promise((resolve) =>
    chrome.runtime.sendMessage(msg, (r) => resolve(r || { ok: false, error: "no response" }))
  );
}

async function fillPinnedTab(tabId, expectedOrigin, credId) {
  const resp = await send({
    cmd: "get_credential",
    tabId,
    expectedOrigin,
    id: credId,
  });
  if (!resp || !resp.ok || !resp.credential) return false;
  chrome.tabs.sendMessage(
    tabId,
    { cmd: "fill", origin: expectedOrigin, credential: resp.credential },
    { frameId: 0 }
  );
  return true;
}

function avatarText(c) {
  const s = (c.title || c.domain || c.username || "?").trim();
  return s.charAt(0) || "?";
}

function formatCode(code) {
  return code.length === 6 ? `${code.slice(0, 3)} ${code.slice(3)}` : code;
}

function flashButton(btn, label, ok) {
  const orig = btn.dataset.origLabel || btn.textContent;
  btn.dataset.origLabel = orig;
  btn.textContent = label;
  btn.classList.toggle("copied", Boolean(ok));
  setTimeout(() => {
    btn.textContent = orig;
    btn.classList.remove("copied");
  }, 1500);
}

function makeActionButton(label, title, className, onClick) {
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = className ? `btn ${className}` : "btn";
  btn.textContent = label;
  btn.title = title;
  btn.addEventListener("click", (e) => {
    e.stopPropagation();
    onClick(btn);
  });
  return btn;
}

function renderEmpty(text) {
  clearTotpTimers();
  const div = document.createElement("div");
  div.className = "empty";
  div.textContent = text;
  listEl.replaceChildren(div);
}

function attachTotpBanner(card, totp) {
  const existing = card.querySelector(".totp-banner");
  if (existing) existing.remove();
  const banner = document.createElement("div");
  banner.className = "totp-banner";
  const codeEl = document.createElement("span");
  codeEl.className = "totp-code";
  codeEl.textContent = formatCode(totp.code);
  const remEl = document.createElement("span");
  remEl.className = "totp-rem";

  const computeRemaining = () => {
    if (typeof totp.expires === "number" && Number.isFinite(totp.expires)) {
      return Math.max(0, Math.ceil(totp.expires - Date.now() / 1000));
    }
    return Math.max(1, Number(totp.period) || 30);
  };
  let remaining = computeRemaining();
  if (remaining <= 0) return;
  remEl.textContent = `${remaining}s left`;
  banner.append(codeEl, remEl);
  card.appendChild(banner);

  const timer = setInterval(() => {
    remaining = typeof totp.expires === "number" && Number.isFinite(totp.expires)
      ? Math.max(0, Math.ceil(totp.expires - Date.now() / 1000))
      : remaining - 1;
    if (remaining <= 0) {
      clearInterval(timer);
      banner.remove();
      return;
    }
    remEl.textContent = `${remaining}s left`;
  }, 1000);
  activeTotpTimers.push(timer);
}

function renderCredentials(creds, { allowFill }) {
  clearTotpTimers();
  if (!creds.length) {
    renderEmpty(
      allowFill
        ? "No saved logins for this site. Use Search or All Logins to find any password."
        : "No matching logins found."
    );
    return;
  }

  listEl.replaceChildren();
  for (const c of creds) {
    const card = document.createElement("div");
    card.className = "cred";

    const mainRow = document.createElement("div");
    mainRow.className = "cred-main";

    const avatar = document.createElement("div");
    avatar.className = "avatar";
    avatar.textContent = avatarText(c);

    const meta = document.createElement("div");
    meta.className = "meta";
    const u = document.createElement("div");
    u.className = "u";
    u.textContent = c.username || "(no username)";
    const d = document.createElement("div");
    d.className = "d";
    const siteLabel = c.title && c.domain && c.title !== c.domain
      ? `${c.title} · ${c.domain}`
      : (c.domain || c.title || "");
    d.textContent = c.group ? `${siteLabel} · ${c.group}` : siteLabel;
    meta.append(u, d);
    mainRow.append(avatar, meta);

    const actions = document.createElement("div");
    actions.className = "actions";

    if (allowFill && activeTab && activeTab.origin) {
      actions.append(
        makeActionButton("Fill", "Autofill into current tab", "primary", async () => {
          const ok = await fillPinnedTab(activeTab.id, activeTab.origin, c.id);
          if (ok) window.close();
          else showToast("Fill failed");
        })
      );
      card.addEventListener("click", async () => {
        const ok = await fillPinnedTab(activeTab.id, activeTab.origin, c.id);
        if (ok) window.close();
      });
    }

    if (c.username) {
      actions.append(
        makeActionButton("User", "Copy username", "", async (btn) => {
          try {
            await navigator.clipboard.writeText(c.username);
            flashButton(btn, "Copied", true);
            showToast("Username copied");
          } catch (_) {
            flashButton(btn, "Failed", false);
          }
        })
      );
    }

    actions.append(
      makeActionButton("Password", "Copy password securely via native host (paste-once / clears in 30s)", "", async (btn) => {
        const resp = await send({ cmd: "copy_password", id: c.id });
        if (resp && resp.ok && resp.copied) {
          flashButton(btn, "Copied", true);
          showToast(`Copied (${resp.clear_seconds || 30}s / paste-once)`);
          return;
        }
        flashButton(btn, "Failed", false);
        if (resp && resp.error) showToast(resp.error);
      })
    );

    if (c.has_totp) {
      actions.append(
        makeActionButton("2FA", "Copy & show fresh verification code (paste-once / clears in 30s)", "", async (btn) => {
          const resp = await send({ cmd: "copy_totp", id: c.id });
          if (resp && resp.ok && resp.totp && resp.totp.code) {
            attachTotpBanner(card, resp.totp);
            if (resp.copied) {
              flashButton(btn, "Copied", true);
              showToast(`2FA copied (${resp.clear_seconds || 30}s)`);
            } else {
              flashButton(btn, "Shown", true);
              showToast("2FA shown (no wl-copy/xclip)");
            }
            return;
          }
          flashButton(btn, "Failed", false);
        })
      );
    }

    card.append(mainRow, actions);
    listEl.appendChild(card);
  }
}

function renderAliases(aliases) {
  clearTotpTimers();
  if (!aliases.length) {
    renderEmpty("No Hide My Email aliases found.");
    return;
  }
  listEl.replaceChildren();
  for (const a of aliases) {
    const card = document.createElement("div");
    card.className = "cred";

    const mainRow = document.createElement("div");
    mainRow.className = "cred-main";

    const avatar = document.createElement("div");
    avatar.className = "avatar";
    avatar.textContent = "@";

    const meta = document.createElement("div");
    meta.className = "meta";
    const u = document.createElement("div");
    u.className = "u";
    u.textContent = a.address;
    const d = document.createElement("div");
    d.className = "d";
    d.textContent = [a.label, a.domain].filter(Boolean).join(" · ") || "Hide My Email";
    meta.append(u, d);
    mainRow.append(avatar, meta);

    const actions = document.createElement("div");
    actions.className = "actions";
    actions.append(
      makeActionButton("Copy Email", "Copy Hide My Email address", "primary", async (btn) => {
        try {
          await navigator.clipboard.writeText(a.address);
          flashButton(btn, "Copied", true);
          showToast("Alias copied");
        } catch (_) {
          flashButton(btn, "Failed", false);
        }
      })
    );

    card.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(a.address);
        showToast("Alias copied");
      } catch (_) {
        // ignore
      }
    });

    card.append(mainRow, actions);
    listEl.appendChild(card);
  }
}

function updateTabButtons() {
  for (const [el, name] of [[tabSiteEl, "site"], [tabAllEl, "all"], [tabHmeEl, "hme"]]) {
    const active = currentView === name;
    el.classList.toggle("active", active);
    el.setAttribute("aria-selected", active ? "true" : "false");
  }
}

async function refreshView() {
  const seq = ++renderSeq;
  updateTabButtons();
  const query = searchEl.value.trim();
  clearSearchEl.classList.toggle("visible", query.length > 0);

  if (currentView === "hme") {
    const resp = await send({ cmd: "hme_list", query, limit: 60 });
    if (seq !== renderSeq) return;
    if (!resp.ok) {
      setStatus(resp.error || "Unable to load Hide My Email aliases.", true);
      renderEmpty("Could not load Hide My Email aliases.");
      return;
    }
    const aliases = resp.aliases || [];
    setStatus(
      query
        ? `${aliases.length} matching ${aliases.length === 1 ? "alias" : "aliases"}`
        : `${aliases.length} active Hide My Email ${aliases.length === 1 ? "alias" : "aliases"}`,
      false
    );
    renderAliases(aliases);
    return;
  }

  // Typing in search while on "This Site" seamlessly searches across all logins.
  if (currentView === "all" || query.length > 0) {
    const resp = await send({ cmd: "search", query, limit: 60 });
    if (seq !== renderSeq) return;
    if (!resp.ok) {
      setStatus(resp.error || "Search failed.", true);
      renderEmpty("Unable to search vault.");
      return;
    }
    const creds = resp.credentials || [];
    setStatus(
      query
        ? `${creds.length} matching ${creds.length === 1 ? "login" : "logins"}`
        : `Showing ${creds.length} recent ${creds.length === 1 ? "login" : "logins"}`,
      false
    );
    renderCredentials(creds, { allowFill: false });
    return;
  }

  // "This Site" view with empty search query.
  if (!activeTab || !activeTab.origin) {
    setStatus("Autofill is only available on HTTPS pages.", false);
    renderEmpty("Open an HTTPS site to autofill, or use Search / All Logins above.");
    return;
  }
  const n = siteCreds.length;
  setStatus(`${n} ${n === 1 ? "login" : "logins"} for ${activeTab.host}`, false);
  renderCredentials(siteCreds, { allowFill: true });
}

tabSiteEl.addEventListener("click", () => {
  currentView = "site";
  searchEl.value = "";
  refreshView();
});
tabAllEl.addEventListener("click", () => {
  currentView = "all";
  refreshView();
  searchEl.focus();
});
tabHmeEl.addEventListener("click", () => {
  currentView = "hme";
  refreshView();
  searchEl.focus();
});

searchEl.addEventListener("input", () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(refreshView, 120);
});
clearSearchEl.addEventListener("click", () => {
  searchEl.value = "";
  refreshView();
  searchEl.focus();
});

async function main() {
  const ping = await send({ cmd: "ping" });
  if (!ping.ok) {
    subEl.textContent = "Not connected";
    setStatus(ping.error || "Unable to contact the host.", true);
    renderEmpty("Run `icp login` and ensure your keyring is unlocked.");
    return;
  }

  const aliasCount = typeof ping.alias_count === "number" ? ping.alias_count : 0;
  subEl.textContent = aliasCount > 0
    ? `${ping.count.toLocaleString()} logins · ${aliasCount} aliases`
    : `${ping.count.toLocaleString()} saved logins`;

  activeTab = await queryActiveTab();
  if (activeTab && activeTab.origin) {
    const resp = await send({ cmd: "match", tabId: activeTab.id, expectedOrigin: activeTab.origin });
    if (resp.ok) {
      siteCreds = resp.credentials || [];
      siteAliases = resp.aliases || [];
    } else {
      setStatus(resp.error || "Unable to query credentials.", true);
    }
  } else {
    // On chrome:// or non-HTTPS tabs, default directly to All Logins so the popup is immediately useful.
    currentView = "all";
  }

  await refreshView();
  searchEl.focus();
}

main();
