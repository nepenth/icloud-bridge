const statusTextEl = document.getElementById("status-text");
const toastEl = document.getElementById("toast");
const listEl = document.getElementById("list");
const subEl = document.getElementById("subcount");
const searchEl = document.getElementById("search");
const clearSearchEl = document.getElementById("clear-search");
const tabSiteEl = document.getElementById("tab-site");
const tabAllEl = document.getElementById("tab-all");
const tabHmeEl = document.getElementById("tab-hme");
const tabBmEl = document.getElementById("tab-bm");

const MANAGED_BOOKMARK_FOLDER = "iCloud Bookmarks";
const MANAGED_BOOKMARK_STORAGE_KEY = "icpManagedBookmarkFolderId";
const RESERVED_ROOT_IDS = new Set(["0", "1", "2", "3"]);
const RESERVED_ROOT_TYPES = new Set(["bookmarks-bar", "other", "mobile", "managed"]);
const MAX_BOOKMARK_DEPTH = 32;

let activeTab = null;
let siteCreds = [];
let siteAliases = [];
let currentView = "site"; // "site" | "all" | "hme" | "bm"
let mirrorInFlight = false;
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

async function copyPlainText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch (_) {
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand("copy");
      ta.remove();
      return Boolean(ok);
    } catch (_) {
      return false;
    }
  }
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
          if (await copyPlainText(c.username)) {
            flashButton(btn, "Copied", true);
            showToast("Username copied");
          } else {
            flashButton(btn, "Failed", false);
          }
        })
      );
    }

    actions.append(
      makeActionButton("Password", "Copy password securely via native host (clears in 30s)", "", async (btn) => {
        const resp = await send({ cmd: "copy_password", id: c.id });
        if (resp && resp.ok && resp.copied) {
          flashButton(btn, "Copied", true);
          showToast(`Copied (${resp.clear_seconds || 30}s)`);
          return;
        }
        flashButton(btn, "Failed", false);
        if (resp && resp.error) showToast(resp.error);
      })
    );

    if (c.has_totp) {
      actions.append(
        makeActionButton("2FA", "Copy & show fresh verification code (clears in 30s)", "", async (btn) => {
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
        if (await copyPlainText(a.address)) {
          flashButton(btn, "Copied", true);
          showToast("Alias copied");
        } else {
          flashButton(btn, "Failed", false);
        }
      })
    );

    card.addEventListener("click", async () => {
      if (await copyPlainText(a.address)) {
        showToast("Alias copied");
      }
    });

    card.append(mainRow, actions);
    listEl.appendChild(card);
  }
}

function isSafeHttpUrl(urlStr) {
  if (typeof urlStr !== "string" || !urlStr) return false;
  try {
    const u = new URL(urlStr);
    return (u.protocol === "https:" || u.protocol === "http:") && Boolean(u.hostname);
  } catch (_) {
    return false;
  }
}

function requestBookmarksPermission() {
  return new Promise((resolve) => {
    if (!chrome.permissions || !chrome.permissions.request) {
      return resolve(Boolean(chrome.bookmarks));
    }
    chrome.permissions.request({ permissions: ["bookmarks"] }, (granted) => {
      resolve(Boolean(granted) && !chrome.runtime.lastError);
    });
  });
}

function bmCall(fn, ...args) {
  return new Promise((resolve, reject) => {
    fn(...args, (res) => {
      if (chrome.runtime.lastError) reject(new Error(chrome.runtime.lastError.message));
      else resolve(res);
    });
  });
}

function storageGet(key) {
  return new Promise((resolve) => {
    if (!chrome.storage || !chrome.storage.local) return resolve(null);
    chrome.storage.local.get([key], (res) => {
      if (chrome.runtime.lastError || !res) return resolve(null);
      resolve(res[key] ?? null);
    });
  });
}

function storageSet(obj) {
  return new Promise((resolve, reject) => {
    if (!chrome.storage || !chrome.storage.local) return reject(new Error("storage unavailable"));
    chrome.storage.local.set(obj, () => {
      if (chrome.runtime.lastError) reject(new Error(chrome.runtime.lastError.message));
      else resolve();
    });
  });
}

async function resolveVerifiedManagedFolder(allowedParentIds) {
  const storedId = await storageGet(MANAGED_BOOKMARK_STORAGE_KEY);
  if (typeof storedId !== "string" || !storedId || RESERVED_ROOT_IDS.has(storedId)) {
    return null;
  }
  try {
    const found = await bmCall(chrome.bookmarks.get, storedId);
    const node = found && found[0];
    if (
      !node ||
      node.url ||
      RESERVED_ROOT_IDS.has(node.id) ||
      (node.folderType && RESERVED_ROOT_TYPES.has(node.folderType)) ||
      node.title !== MANAGED_BOOKMARK_FOLDER ||
      !allowedParentIds.has(node.parentId)
    ) {
      return null;
    }
    return node;
  } catch (_) {
    return null;
  }
}

async function mirrorBookmarksToChrome(btn) {
  if (mirrorInFlight) return;
  mirrorInFlight = true;
  const orig = btn.textContent;
  btn.disabled = true;
  btn.textContent = "Mirroring...";
  try {
    const granted = await requestBookmarksPermission();
    if (!granted || !chrome.bookmarks) {
      showToast("Bookmark permission denied");
      return;
    }
    const resp = await send({ cmd: "bookmarks_tree" });
    if (!resp.ok || !Array.isArray(resp.tree)) {
      showToast(resp.error || "Unable to load iCloud bookmarks");
      return;
    }
    const roots = await bmCall(chrome.bookmarks.getTree);
    const rootChildren = (roots && roots[0] && roots[0].children) || [];
    const bar = rootChildren.find((n) => n.folderType === "bookmarks-bar" || n.id === "1") || rootChildren[0];
    const other = rootChildren.find((n) => n.folderType === "other" || n.id === "2");
    if (!bar) {
      showToast("Chrome Bookmarks Bar unavailable");
      return;
    }
    const allowedParentIds = new Set([bar.id, other && other.id].filter(Boolean));

    // Only ever reuse a folder ID previously created and persisted by this extension;
    // never adopt a pre-existing user folder that merely shares the title.
    let target = await resolveVerifiedManagedFolder(allowedParentIds);
    const isEmptySnapshot = !resp.bookmark_count;
    if (!target) {
      if (isEmptySnapshot) {
        showToast("No iCloud bookmarks to mirror");
        return;
      }
      target = await bmCall(chrome.bookmarks.create, { parentId: bar.id, title: MANAGED_BOOKMARK_FOLDER });
      await storageSet({ [MANAGED_BOOKMARK_STORAGE_KEY]: target.id });
    }

    // Re-verify the managed folder immediately before clearing its children, and verify each
    // child's current parentId right before deletion so a moved item is never removed.
    const verifiedTarget = await resolveVerifiedManagedFolder(allowedParentIds);
    if (!verifiedTarget || verifiedTarget.id !== target.id) {
      showToast("Managed folder changed during mirror; aborted");
      return;
    }
    const existingChildren = await bmCall(chrome.bookmarks.getChildren, verifiedTarget.id);
    for (const ch of existingChildren) {
      let fresh = null;
      try {
        const res = await bmCall(chrome.bookmarks.get, ch.id);
        fresh = res && res[0];
      } catch (_) {
        continue;
      }
      if (!fresh || fresh.parentId !== verifiedTarget.id) continue;
      if (fresh.url) await bmCall(chrome.bookmarks.remove, fresh.id);
      else await bmCall(chrome.bookmarks.removeTree, fresh.id);
    }

    let created = 0;
    async function populate(parentId, nodes, depth) {
      if (depth > MAX_BOOKMARK_DEPTH) return;
      for (const node of nodes) {
        if (!node || typeof node !== "object") continue;
        if (node.kind === "folder") {
          const kids = Array.isArray(node.children) ? node.children : [];
          if (!kids.length) continue;
          const folder = await bmCall(chrome.bookmarks.create, {
            parentId,
            title: String(node.title || "Folder").slice(0, 256),
          });
          await populate(folder.id, kids, depth + 1);
        } else if (node.kind === "bookmark" && isSafeHttpUrl(node.url)) {
          await bmCall(chrome.bookmarks.create, {
            parentId,
            title: String(node.title || node.url).slice(0, 512),
            url: node.url,
          });
          created += 1;
        }
      }
    }

    if (!isEmptySnapshot) {
      await populate(verifiedTarget.id, resp.tree, 0);
    }
    flashButton(btn, created ? `Mirrored (${created})` : "Cleared", true);
    showToast(
      created
        ? `Mirrored ${created} bookmarks into "${MANAGED_BOOKMARK_FOLDER}"`
        : `Cleared "${MANAGED_BOOKMARK_FOLDER}" (0 iCloud bookmarks)`
    );
  } catch (e) {
    showToast(`Mirror failed: ${e.message || e}`);
  } finally {
    mirrorInFlight = false;
    btn.disabled = false;
    if (btn.textContent === "Mirroring...") btn.textContent = orig;
  }
}

function makeBookmarkCard(b) {
  const card = document.createElement("div");
  card.className = "cred";

  const mainRow = document.createElement("div");
  mainRow.className = "cred-main";

  const avatar = document.createElement("div");
  avatar.className = "avatar";
  avatar.textContent = (b.title || b.url || "*").trim().charAt(0) || "*";

  const meta = document.createElement("div");
  meta.className = "meta";
  const u = document.createElement("div");
  u.className = "u";
  u.textContent = b.title || b.url;
  const d = document.createElement("div");
  d.className = "d";
  let host = b.url || "";
  try { host = new URL(b.url).hostname; } catch (_) {}
  d.textContent = b.folder ? `${host} · ${b.folder}` : host;
  meta.append(u, d);
  mainRow.append(avatar, meta);

  card.addEventListener("click", () => {
    if (isSafeHttpUrl(b.url)) {
      chrome.tabs.create({ url: b.url });
      window.close();
    }
  });

  card.append(mainRow);
  return card;
}

function renderBookmarks(bookmarks, { hasAny }) {
  clearTotpTimers();
  listEl.replaceChildren();

  const bar = document.createElement("div");
  bar.className = "bm-bar";
  const wizardBtn = makeActionButton(
    "Sync Wizard...",
    "Open the full-tab Safari <-> Chrome Bookmark Sync & Reconciliation Wizard",
    "primary",
    () => {
      chrome.tabs.create({ url: chrome.runtime.getURL("wizard.html") });
      window.close();
    }
  );
  const mirrorBtn = makeActionButton(
    "Mirror Folder",
    `Copy iCloud Safari bookmarks into a dedicated "${MANAGED_BOOKMARK_FOLDER}" folder in Chrome (read-only)`,
    "",
    (btn) => mirrorBookmarksToChrome(btn)
  );
  if (!hasAny) {
    mirrorBtn.disabled = true;
    storageGet(MANAGED_BOOKMARK_STORAGE_KEY).then((id) => {
      if (typeof id === "string" && id) mirrorBtn.disabled = false;
    });
  }
  bar.append(wizardBtn, mirrorBtn);
  listEl.appendChild(bar);

  if (!bookmarks.length) {
    const div = document.createElement("div");
    div.className = "empty";
    div.textContent = hasAny
      ? "No matching bookmarks found."
      : "No cached Safari bookmarks yet. Run `icp bookmarks --sync` (or `icp sync`).";
    listEl.appendChild(div);
    return;
  }

  let lastFolder = null;
  for (const b of bookmarks) {
    if (b.folder && b.folder !== lastFolder) {
      const hdr = document.createElement("div");
      hdr.className = "bm-folder-hdr";
      hdr.textContent = b.folder;
      listEl.appendChild(hdr);
      lastFolder = b.folder;
    }
    listEl.appendChild(makeBookmarkCard(b));
  }
}

function updateTabButtons() {
  for (const [el, name] of [
    [tabSiteEl, "site"],
    [tabAllEl, "all"],
    [tabHmeEl, "hme"],
    [tabBmEl, "bm"],
  ]) {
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

  if (currentView === "bm") {
    const resp = await send({ cmd: "bookmarks_search", query, limit: 200 });
    if (seq !== renderSeq) return;
    if (!resp.ok) {
      setStatus(resp.error || "Unable to load Safari bookmarks.", true);
      renderEmpty("Could not load Safari bookmarks.");
      return;
    }
    const bms = resp.bookmarks || [];
    setStatus(
      query
        ? `${bms.length} matching ${bms.length === 1 ? "bookmark" : "bookmarks"}`
        : `${bms.length} Safari ${bms.length === 1 ? "bookmark" : "bookmarks"}`,
      false
    );
    renderBookmarks(bms, { hasAny: bms.length > 0 || query.length > 0 });
    return;
  }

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
tabBmEl.addEventListener("click", () => {
  currentView = "bm";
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
  const bmCount = typeof ping.bookmark_count === "number" ? ping.bookmark_count : 0;
  const parts = [`${ping.count.toLocaleString()} logins`];
  if (aliasCount > 0) parts.push(`${aliasCount} aliases`);
  if (bmCount > 0) parts.push(`${bmCount} bookmarks`);
  subEl.textContent = parts.join(" · ");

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
