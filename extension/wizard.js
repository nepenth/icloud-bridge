const statePillEl = document.getElementById("state-pill");
const syncDirectionEl = document.getElementById("sync-direction");
const readingListModeEl = document.getElementById("reading-list-mode");
const conflictPolicyEl = document.getElementById("conflict-policy");
const refreshSafariEl = document.getElementById("refresh-safari");
const analyzeBtn = document.getElementById("analyze-btn");
const bannerEl = document.getElementById("banner");
const statsEl = document.getElementById("stats");
const sectionsEl = document.getElementById("sections");
const footerEl = document.getElementById("footer");
const footerSummaryEl = document.getElementById("footer-summary");
const bulkDeleteWrapEl = document.getElementById("bulk-delete-wrap");
const confirmBulkDeleteEl = document.getElementById("confirm-bulk-delete");
const bulkDeleteLabelEl = document.getElementById("bulk-delete-label");
const applyBtn = document.getElementById("apply-btn");

const RESERVED_ROOT_IDS = new Set(["0", "1", "2", "3"]);
const SAFARI_ROOT_FOR_KEY = {
  bar: "Favorites Bar",
  other: "Bookmarks Menu",
  reading_list: "Reading List",
};

let currentPlan = null;
let currentCompactChromeTree = null;
let selections = {
  soft: new Map(),           // id -> "prefer_safari" | "prefer_chrome" | "keep_as_is" | "skip"
  conflicts: new Map(),      // link_id -> "prefer_safari" | "prefer_chrome" | "skip"
  safariOnly: new Set(),     // safari_id
  chromeOnly: new Set(),     // chrome_id
  s2cUpdates: new Set(),     // link_id
  c2sUpdates: new Set(),     // link_id
  readingList: new Set(),    // safari_id
};
let busy = false;

function send(msg) {
  return new Promise((resolve) =>
    chrome.runtime.sendMessage(msg, (r) => resolve(r || { ok: false, error: "no response" }))
  );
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

function requestPermissions(perms) {
  return new Promise((resolve) => {
    if (!chrome.permissions || !chrome.permissions.request) {
      return resolve(true);
    }
    chrome.permissions.request({ permissions: perms }, (granted) => {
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

function compactChromeNode(node, depth = 0) {
  if (!node || typeof node !== "object" || depth > 32) return null;
  const out = {
    id: String(node.id || ""),
    title: String(node.title || ""),
  };
  if (typeof node.folderType === "string" && node.folderType) {
    out.folderType = node.folderType;
  }
  if (typeof node.url === "string" && node.url) {
    out.url = node.url;
  } else if (Array.isArray(node.children)) {
    out.children = node.children.map((c) => compactChromeNode(c, depth + 1)).filter(Boolean);
  }
  return out;
}

function showBanner(text, kind) {
  bannerEl.textContent = text;
  bannerEl.className = kind ? `banner ${kind}` : "banner";
  bannerEl.classList.remove("hidden");
}

function hideBanner() {
  bannerEl.classList.add("hidden");
}

function formatHost(url) {
  try {
    return new URL(url).hostname;
  } catch (_) {
    return url || "";
  }
}

function computeActionSummary() {
  if (!currentPlan) return null;
  const twoWay = syncDirectionEl.value === "two_way";
  const rlMode = readingListModeEl.value;

  let exactLinks = currentPlan.exact_matches.length;
  let chromeAdds = 0;
  let chromeEdits = 0;
  let chromeDeletes = 0;
  let safariAdds = 0;
  let safariEdits = 0;
  let safariDeletes = 0;
  let rlCount = 0;

  for (const item of currentPlan.soft_matches) {
    const act = selections.soft.get(item.id) || "skip";
    if (act === "prefer_safari") chromeEdits += 1;
    else if (act === "prefer_chrome" && twoWay) safariEdits += 1;
  }
  for (const c of currentPlan.conflicts) {
    const act = selections.conflicts.get(c.link_id) || "skip";
    if (act === "prefer_safari") {
      if (c.safari_change === "deleted") chromeDeletes += 1;
      else chromeEdits += 1;
    } else if (act === "prefer_chrome" && twoWay) {
      if (c.chrome_change === "deleted") safariDeletes += 1;
      else safariEdits += 1;
    }
  }
  for (const s of currentPlan.safari_only) {
    if (selections.safariOnly.has(s.id)) chromeAdds += 1;
  }
  if (twoWay) {
    for (const c of currentPlan.chrome_only) {
      if (selections.chromeOnly.has(c.id)) safariAdds += 1;
    }
  }
  for (const u of currentPlan.safari_to_chrome_updates) {
    if (selections.s2cUpdates.has(u.link_id)) {
      if (u.change === "deleted") chromeDeletes += 1;
      else chromeEdits += 1;
    }
  }
  if (twoWay) {
    for (const u of currentPlan.chrome_to_safari_updates) {
      if (selections.c2sUpdates.has(u.link_id)) {
        if (u.change === "deleted") safariDeletes += 1;
        else safariEdits += 1;
      }
    }
  }
  if (rlMode !== "exclude") {
    for (const r of currentPlan.reading_list) {
      if (selections.readingList.has(r.id)) rlCount += 1;
    }
  }

  return {
    exactLinks,
    chromeAdds,
    chromeEdits,
    chromeDeletes,
    safariAdds,
    safariEdits,
    safariDeletes,
    rlCount,
    rlMode,
    twoWay,
  };
}

function updateFooter() {
  const s = computeActionSummary();
  if (!s) {
    footerEl.classList.add("hidden");
    return;
  }
  footerEl.classList.remove("hidden");
  const parts = [];
  if (s.exactLinks) parts.push(`link ${s.exactLinks} identical`);
  if (s.chromeAdds) parts.push(`+${s.chromeAdds} to Chrome`);
  if (s.chromeEdits) parts.push(`~${s.chromeEdits} Chrome updates`);
  if (s.chromeDeletes) parts.push(`-${s.chromeDeletes} Chrome deletes`);
  if (s.safariAdds) parts.push(`+${s.safariAdds} to Safari`);
  if (s.safariEdits) parts.push(`~${s.safariEdits} Safari updates`);
  if (s.safariDeletes) parts.push(`-${s.safariDeletes} Safari deletes`);
  if (s.rlCount) {
    parts.push(
      s.rlMode === "chrome_reading_list"
        ? `+${s.rlCount} to Chrome Reading List`
        : `+${s.rlCount} to Reading List folder`
    );
  }
  footerSummaryEl.textContent = parts.length
    ? `Plan: ${parts.join(" · ")} (Chrome backup saved first)`
    : "No changes selected — clicking Apply will only save the current sync baseline.";

  const needsBulkConfirm = s.safariDeletes > 10;
  bulkDeleteWrapEl.classList.toggle("hidden", !needsBulkConfirm);
  if (needsBulkConfirm) {
    bulkDeleteLabelEl.textContent = `Confirm deleting ${s.safariDeletes} bookmarks from iCloud Safari`;
    applyBtn.disabled = busy || !confirmBulkDeleteEl.checked;
  } else {
    confirmBulkDeleteEl.checked = false;
    applyBtn.disabled = busy;
  }
}

function makeStatCard(num, label) {
  const div = document.createElement("div");
  div.className = "stat";
  const n = document.createElement("div");
  n.className = "num";
  n.textContent = String(num);
  const l = document.createElement("div");
  l.className = "lbl";
  l.textContent = label;
  div.append(n, l);
  return div;
}

function makeDiffBox(sideLabel, item, emptyText) {
  const box = document.createElement("div");
  box.className = "diff-box";
  const side = document.createElement("div");
  side.className = "side";
  side.textContent = sideLabel;
  box.appendChild(side);
  if (!item) {
    const t = document.createElement("div");
    t.textContent = emptyText;
    box.appendChild(t);
    return box;
  }
  const title = document.createElement("div");
  title.className = "item-title";
  title.textContent = item.title || item.url;
  const sub = document.createElement("div");
  sub.className = "item-sub";
  sub.textContent = item.folder_label || "";
  box.append(title, sub);
  return box;
}

function renderPlan() {
  if (!currentPlan) return;
  const c = currentPlan.counts;
  const twoWay = syncDirectionEl.value === "two_way";
  const rlMode = readingListModeEl.value;

  statsEl.replaceChildren(
    makeStatCard(c.exact_matches, "Exact matches (auto-link)"),
    makeStatCard(c.soft_matches + c.conflicts, "Differences / Conflicts"),
    makeStatCard(c.safari_only + c.safari_to_chrome_updates, "Safari → Chrome"),
    makeStatCard(c.chrome_only + c.chrome_to_safari_updates, "Chrome → Safari"),
    makeStatCard(c.reading_list, rlMode === "exclude" ? "Reading List (excluded)" : "Reading List (selected)")
  );
  statsEl.classList.remove("hidden");

  sectionsEl.replaceChildren();

  // 1. Exact matches summary card
  if (currentPlan.exact_matches.length > 0) {
    const card = document.createElement("div");
    card.className = "card";
    const hdr = document.createElement("div");
    hdr.className = "sec-hdr";
    const h2 = document.createElement("h2");
    h2.textContent = `Exact Matches (${currentPlan.exact_matches.length})`;
    const p = document.createElement("span");
    p.className = "pill ok";
    p.textContent = "Auto-linked · 0 edits needed";
    hdr.append(h2, p);
    const note = document.createElement("div");
    note.className = "item-sub";
    note.textContent =
      "These bookmarks already have the same normalized URL, title, and canonical folder on both Safari and Chrome. They will be linked in your 3-way baseline without modifying either browser.";
    card.append(hdr, note);
    sectionsEl.appendChild(card);
  }

  // 2. Soft matches & two-way conflicts
  if (currentPlan.soft_matches.length > 0 || currentPlan.conflicts.length > 0) {
    const card = document.createElement("div");
    card.className = "card";
    const hdr = document.createElement("div");
    hdr.className = "sec-hdr";
    const h2 = document.createElement("h2");
    h2.textContent = `Differences & Conflicts (${currentPlan.soft_matches.length + currentPlan.conflicts.length})`;
    hdr.appendChild(h2);
    const list = document.createElement("div");
    list.className = "item-list";

    for (const item of currentPlan.soft_matches) {
      const row = document.createElement("div");
      row.className = "item";
      const meta = document.createElement("div");
      meta.className = "item-meta";
      const urlLine = document.createElement("div");
      urlLine.className = "item-sub";
      const reasons = [];
      if (item.diff_title) reasons.push("different title");
      if (item.diff_folder) reasons.push("different folder");
      urlLine.textContent = `${formatHost(item.safari.url)} · ${reasons.join(" & ")}`;
      const grid = document.createElement("div");
      grid.className = "diff-grid";
      grid.append(
        makeDiffBox("Safari (iCloud)", item.safari, ""),
        makeDiffBox("Chrome (Local)", item.chrome, "")
      );
      meta.append(urlLine, grid);

      const sel = document.createElement("select");
      const opts = [
        ["prefer_safari", "Use Safari (update Chrome)"],
        ...(twoWay ? [["prefer_chrome", "Use Chrome (update Safari)"]] : []),
        ["keep_as_is", "Link as-is (no edits)"],
        ["skip", "Skip"],
      ];
      for (const [val, label] of opts) {
        const o = document.createElement("option");
        o.value = val;
        o.textContent = label;
        sel.appendChild(o);
      }
      const cur = selections.soft.get(item.id) || "skip";
      sel.value = opts.some(([v]) => v === cur) ? cur : "skip";
      selections.soft.set(item.id, sel.value);
      sel.addEventListener("change", () => {
        selections.soft.set(item.id, sel.value);
        updateFooter();
      });

      row.append(meta, sel);
      list.appendChild(row);
    }

    for (const cItem of currentPlan.conflicts) {
      const row = document.createElement("div");
      row.className = "item";
      const meta = document.createElement("div");
      meta.className = "item-meta";
      const urlLine = document.createElement("div");
      urlLine.className = "item-sub";
      urlLine.textContent = `Conflict: Safari ${cItem.safari_change} vs Chrome ${cItem.chrome_change}`;
      const grid = document.createElement("div");
      grid.className = "diff-grid";
      grid.append(
        makeDiffBox("Safari (iCloud)", cItem.safari, "(Deleted in Safari)"),
        makeDiffBox("Chrome (Local)", cItem.chrome, "(Deleted in Chrome)")
      );
      meta.append(urlLine, grid);

      const sel = document.createElement("select");
      const opts = [
        ["prefer_safari", cItem.safari_change === "deleted" ? "Delete in Chrome" : "Use Safari"],
        ...(twoWay ? [["prefer_chrome", cItem.chrome_change === "deleted" ? "Delete in Safari" : "Use Chrome"]] : []),
        ["skip", "Skip for now"],
      ];
      for (const [val, label] of opts) {
        const o = document.createElement("option");
        o.value = val;
        o.textContent = label;
        sel.appendChild(o);
      }
      const cur = selections.conflicts.get(cItem.link_id) || "skip";
      sel.value = opts.some(([v]) => v === cur) ? cur : "skip";
      selections.conflicts.set(cItem.link_id, sel.value);
      sel.addEventListener("change", () => {
        selections.conflicts.set(cItem.link_id, sel.value);
        updateFooter();
      });

      row.append(meta, sel);
      list.appendChild(row);
    }

    card.append(hdr, list);
    sectionsEl.appendChild(card);
  }

  // 3. Safari -> Chrome additions & incremental updates
  const s2cCount = currentPlan.safari_only.length + currentPlan.safari_to_chrome_updates.length;
  if (s2cCount > 0) {
    const card = document.createElement("div");
    card.className = "card";
    const hdr = document.createElement("div");
    hdr.className = "sec-hdr";
    const h2 = document.createElement("h2");
    h2.textContent = `Safari → Chrome (${s2cCount})`;
    const acts = document.createElement("div");
    acts.className = "sec-actions";
    const allBtn = document.createElement("button");
    allBtn.className = "btn";
    allBtn.type = "button";
    allBtn.textContent = "Select All";
    allBtn.addEventListener("click", () => {
      for (const s of currentPlan.safari_only) selections.safariOnly.add(s.id);
      for (const u of currentPlan.safari_to_chrome_updates) selections.s2cUpdates.add(u.link_id);
      renderPlan();
    });
    const noneBtn = document.createElement("button");
    noneBtn.className = "btn";
    noneBtn.type = "button";
    noneBtn.textContent = "Select None";
    noneBtn.addEventListener("click", () => {
      selections.safariOnly.clear();
      selections.s2cUpdates.clear();
      renderPlan();
    });
    acts.append(allBtn, noneBtn);
    hdr.append(h2, acts);

    const list = document.createElement("div");
    list.className = "item-list";
    for (const s of currentPlan.safari_only) {
      list.appendChild(makeCheckItem(
        selections.safariOnly.has(s.id),
        s.title,
        `Add to Chrome · ${s.folder_label} · ${formatHost(s.url)}`,
        (checked) => {
          if (checked) selections.safariOnly.add(s.id);
          else selections.safariOnly.delete(s.id);
          updateFooter();
        }
      ));
    }
    for (const u of currentPlan.safari_to_chrome_updates) {
      const label = u.change === "deleted"
        ? `Delete from Chrome (deleted in Safari) · ${u.baseline.title}`
        : `Update in Chrome · ${u.safari.folder_label} · ${formatHost(u.safari.url)}`;
      list.appendChild(makeCheckItem(
        selections.s2cUpdates.has(u.link_id),
        u.safari ? u.safari.title : u.baseline.title,
        label,
        (checked) => {
          if (checked) selections.s2cUpdates.add(u.link_id);
          else selections.s2cUpdates.delete(u.link_id);
          updateFooter();
        }
      ));
    }
    card.append(hdr, list);
    sectionsEl.appendChild(card);
  }

  // 4. Chrome -> Safari uploads & incremental updates
  const c2sCount = currentPlan.chrome_only.length + currentPlan.chrome_to_safari_updates.length;
  if (c2sCount > 0) {
    const card = document.createElement("div");
    card.className = "card";
    const hdr = document.createElement("div");
    hdr.className = "sec-hdr";
    const h2 = document.createElement("h2");
    h2.textContent = twoWay
      ? `Chrome → Safari (${c2sCount})`
      : `Chrome-Only (${c2sCount} — skipped in One-Way Pull mode)`;
    hdr.appendChild(h2);

    if (twoWay) {
      const acts = document.createElement("div");
      acts.className = "sec-actions";
      const allBtn = document.createElement("button");
      allBtn.className = "btn";
      allBtn.type = "button";
      allBtn.textContent = "Select All";
      allBtn.addEventListener("click", () => {
        for (const ch of currentPlan.chrome_only) selections.chromeOnly.add(ch.id);
        for (const u of currentPlan.chrome_to_safari_updates) selections.c2sUpdates.add(u.link_id);
        renderPlan();
      });
      const noneBtn = document.createElement("button");
      noneBtn.className = "btn";
      noneBtn.type = "button";
      noneBtn.textContent = "Select None";
      noneBtn.addEventListener("click", () => {
        selections.chromeOnly.clear();
        selections.c2sUpdates.clear();
        renderPlan();
      });
      acts.append(allBtn, noneBtn);
      hdr.appendChild(acts);

      const list = document.createElement("div");
      list.className = "item-list";
      for (const ch of currentPlan.chrome_only) {
        list.appendChild(makeCheckItem(
          selections.chromeOnly.has(ch.id),
          ch.title,
          `Upload to iCloud Safari · ${ch.folder_label} · ${formatHost(ch.url)}`,
          (checked) => {
            if (checked) selections.chromeOnly.add(ch.id);
            else selections.chromeOnly.delete(ch.id);
            updateFooter();
          }
        ));
      }
      for (const u of currentPlan.chrome_to_safari_updates) {
        const label = u.change === "deleted"
          ? `Delete from iCloud Safari (deleted in Chrome) · ${u.baseline.title}`
          : `Update in iCloud Safari · ${u.chrome.folder_label} · ${formatHost(u.chrome.url)}`;
        list.appendChild(makeCheckItem(
          selections.c2sUpdates.has(u.link_id),
          u.chrome ? u.chrome.title : u.baseline.title,
          label,
          (checked) => {
            if (checked) selections.c2sUpdates.add(u.link_id);
            else selections.c2sUpdates.delete(u.link_id);
            updateFooter();
          }
        ));
      }
      card.append(hdr, list);
    } else {
      const note = document.createElement("div");
      note.className = "item-sub";
      note.textContent = "Switch Sync Direction to Two-Way above to push your Chrome-only bookmarks to iCloud Safari.";
      card.append(hdr, note);
    }
    sectionsEl.appendChild(card);
  }

  // 5. Reading List (excluded by default)
  if (currentPlan.reading_list.length > 0) {
    const card = document.createElement("div");
    card.className = "card";
    const hdr = document.createElement("div");
    hdr.className = "sec-hdr";
    const h2 = document.createElement("h2");
    h2.textContent = `Safari Reading List (${currentPlan.reading_list.length})`;
    const pill = document.createElement("span");
    pill.className = rlMode === "exclude" ? "pill" : "pill ok";
    pill.textContent =
      rlMode === "exclude"
        ? "Excluded (default)"
        : rlMode === "chrome_reading_list"
          ? "Target: Chrome Native Reading List"
          : 'Target: Other Bookmarks / Reading List';
    hdr.append(h2, pill);
    card.appendChild(hdr);

    if (rlMode === "exclude") {
      const note = document.createElement("div");
      note.className = "item-sub";
      note.textContent =
        "Excluded by default. Change the Safari Reading List selector above to sync these into Chrome's built-in Reading List or a bookmark subfolder.";
      card.appendChild(note);
    } else {
      const list = document.createElement("div");
      list.className = "item-list";
      for (const r of currentPlan.reading_list) {
        list.appendChild(makeCheckItem(
          selections.readingList.has(r.id),
          r.title,
          `${formatHost(r.url)}`,
          (checked) => {
            if (checked) selections.readingList.add(r.id);
            else selections.readingList.delete(r.id);
            updateFooter();
          }
        ));
      }
      card.appendChild(list);
    }
    sectionsEl.appendChild(card);
  }

  updateFooter();
}

function makeCheckItem(checked, title, sub, onToggle) {
  const row = document.createElement("label");
  row.className = "item";
  row.style.cursor = "pointer";
  const left = document.createElement("div");
  left.className = "item-left";
  const cb = document.createElement("input");
  cb.type = "checkbox";
  cb.checked = checked;
  cb.addEventListener("change", () => onToggle(cb.checked));
  const meta = document.createElement("div");
  meta.className = "item-meta";
  const t = document.createElement("div");
  t.className = "item-title";
  t.textContent = title;
  const s = document.createElement("div");
  s.className = "item-sub";
  s.textContent = sub;
  meta.append(t, s);
  left.append(cb, meta);
  row.appendChild(left);
  return row;
}

function initSelectionsFromPlan(plan) {
  const policy = conflictPolicyEl.value;
  selections = {
    soft: new Map(),
    conflicts: new Map(),
    safariOnly: new Set(plan.safari_only.map((s) => s.id)),
    chromeOnly: new Set(plan.chrome_only.map((c) => c.id)),
    s2cUpdates: new Set(plan.safari_to_chrome_updates.map((u) => u.link_id)),
    c2sUpdates: new Set(plan.chrome_to_safari_updates.map((u) => u.link_id)),
    readingList: new Set(plan.reading_list.map((r) => r.id)),
  };
  for (const item of plan.soft_matches) {
    selections.soft.set(item.id, policy);
  }
  for (const c of plan.conflicts) {
    selections.conflicts.set(c.link_id, policy);
  }
}

async function analyzeDryRun() {
  if (busy) return;
  busy = true;
  analyzeBtn.disabled = true;
  applyBtn.disabled = true;
  showBanner("Requesting Chrome bookmark access and analyzing Safari vs. Chrome (read-only)...", "");
  try {
    const granted = await requestPermissions(["bookmarks"]);
    if (!granted || !chrome.bookmarks) {
      showBanner("Chrome bookmarks permission is required to analyze and align your bookmarks.", "err");
      return;
    }
    const rawTree = await bmCall(chrome.bookmarks.getTree);
    currentCompactChromeTree = rawTree.map((n) => compactChromeNode(n)).filter(Boolean);
    if (JSON.stringify(currentCompactChromeTree).length > 900 * 1024) {
      showBanner("Chrome bookmark tree exceeds 900 KiB native messaging limit.", "err");
      return;
    }

    const resp = await send({
      cmd: "bookmarks_plan",
      chrome_tree: currentCompactChromeTree,
      mode: "auto",
      reading_list_mode: readingListModeEl.value,
      conflict_policy: conflictPolicyEl.value,
      refresh_safari: refreshSafariEl.checked,
    });
    if (!resp.ok || !resp.plan) {
      showBanner(resp.error || "Failed to build sync plan.", "err");
      return;
    }
    currentPlan = resp.plan;
    initSelectionsFromPlan(currentPlan);
    hideBanner();
    statePillEl.textContent = resp.state_initialized
      ? "3-Way Incremental Sync"
      : "First-Time Alignment";
    statePillEl.className = resp.state_initialized ? "pill ok" : "pill warn";
    renderPlan();
  } catch (e) {
    showBanner(`Analysis failed: ${e.message || e}`, "err");
  } finally {
    busy = false;
    analyzeBtn.disabled = false;
    updateFooter();
  }
}

async function ensureChromeFolderPath(rootKey, folderPath, rootIds, folderCache) {
  let parentId = rootIds[rootKey] || rootIds.other || "2";
  const prefix = [rootKey];
  for (const seg of folderPath) {
    const cleanSeg = String(seg || "Folder").trim().slice(0, 256) || "Folder";
    prefix.push(cleanSeg.toLowerCase());
    const cacheKey = prefix.join("\0");
    if (folderCache.has(cacheKey)) {
      parentId = folderCache.get(cacheKey);
      continue;
    }
    const kids = await bmCall(chrome.bookmarks.getChildren, parentId);
    const existing = kids.find((k) => !k.url && (k.title || "").trim().toLowerCase() === cleanSeg.toLowerCase());
    if (existing) {
      parentId = existing.id;
    } else {
      const created = await bmCall(chrome.bookmarks.create, { parentId, title: cleanSeg });
      parentId = created.id;
    }
    folderCache.set(cacheKey, parentId);
  }
  return parentId;
}

function ensureSafariFolderOps(rootKey, folderPath, existingSafariFolderMap, pendingFolderMap, safariOps) {
  let parentId = SAFARI_ROOT_FOR_KEY[rootKey] || "Bookmarks Menu";
  const prefix = [rootKey];
  for (const seg of folderPath) {
    const cleanSeg = String(seg || "Folder").trim().slice(0, 256) || "Folder";
    prefix.push(cleanSeg.toLowerCase());
    const key = prefix.join("\0");
    if (existingSafariFolderMap.has(key)) {
      parentId = existingSafariFolderMap.get(key);
    } else if (pendingFolderMap.has(key)) {
      parentId = pendingFolderMap.get(key);
    } else {
      const tempId = `tmp-folder-${safariOps.length}-${Date.now()}`;
      safariOps.push({ op: "create_folder", temp_id: tempId, parent_id: parentId, title: cleanSeg });
      pendingFolderMap.set(key, tempId);
      parentId = tempId;
    }
  }
  return parentId;
}

async function applySyncPlan() {
  if (busy || !currentPlan) return;
  const summary = computeActionSummary();
  if (!summary) return;
  if (summary.safariDeletes > 10 && !confirmBulkDeleteEl.checked) {
    showBanner("Please confirm the bulk Safari deletion checkbox before applying.", "warn");
    return;
  }

  busy = true;
  analyzeBtn.disabled = true;
  applyBtn.disabled = true;

  try {
    // 1. Optional Reading List permission if syncing to Chrome Native Reading List
    if (summary.rlMode === "chrome_reading_list" && summary.rlCount > 0) {
      const rlOk = await requestPermissions(["readingList"]);
      if (!rlOk || !chrome.readingList) {
        showBanner("Chrome Reading List permission was denied; aborting before any writes.", "err");
        return;
      }
    }

    // 2. Always back up Chrome's live bookmark tree locally BEFORE touching anything!
    showBanner("Saving timestamped Chrome bookmarks backup...", "");
    const freshTree = await bmCall(chrome.bookmarks.getTree);
    const compactFresh = freshTree.map((n) => compactChromeNode(n)).filter(Boolean);
    const backupResp = await send({ cmd: "bookmarks_backup_chrome", chrome_tree: compactFresh });
    if (!backupResp.ok) {
      showBanner(`Backup failed (${backupResp.error}); aborted with zero changes.`, "err");
      return;
    }

    const rootIds = currentPlan.chrome_root_ids || { bar: "1", other: "2" };
    const chromeFolderCache = new Map();

    // Index existing Safari folders by canonical (root, lower_path)
    const existingSafariFolderMap = new Map();
    for (const f of currentPlan.safari_folders || []) {
      const key = [f.root, ...(f.folder_path || []).map((p) => p.trim().toLowerCase())].join("\0");
      if (!existingSafariFolderMap.has(key)) existingSafariFolderMap.set(key, f.id);
    }
    const pendingSafariFolderMap = new Map();

    // Start next 3-way baseline with all unchanged links
    const nextLinks = {};
    for (const ul of currentPlan.unchanged_links || []) {
      const lid = ul.link_id || `${ul.safari_id}:${ul.chrome_id}`;
      nextLinks[lid] = {
        kind: "bookmark",
        safari_id: ul.safari_id,
        chrome_id: ul.chrome_id,
        title: ul.title,
        url: ul.url,
        norm_url: ul.norm_url,
        root: ul.root,
        folder_path: ul.folder_path || [],
      };
    }

    // Link exact matches immediately (0 writes)
    for (const ex of currentPlan.exact_matches) {
      const lid = `${ex.safari.id}:${ex.chrome.id}`;
      nextLinks[lid] = {
        kind: "bookmark",
        safari_id: ex.safari.id,
        chrome_id: ex.chrome.id,
        title: ex.safari.title,
        url: ex.safari.url,
        norm_url: ex.safari.norm_url,
        root: ex.safari.root,
        folder_path: ex.safari.folder_path || [],
      };
    }

    // 3. Build ALL Safari CloudKit write ops FIRST and execute them in safe chunks (<= 200 ops)
    //    BEFORE mutating Chrome, passing plan-time expected_etag for optimistic concurrency locking.
    //    If any Safari op fails, Chrome remains 100% untouched!
    const safariOps = [];
    const pendingSafariLinks = []; // {op_index, type, lid, temp_id, link_template}

    if (summary.twoWay) {
      // Soft matches where user chose Prefer Chrome (update Safari)
      for (const item of currentPlan.soft_matches) {
        const act = selections.soft.get(item.id) || "skip";
        if (act !== "prefer_chrome") continue;
        const op = {
          op: "update_bookmark",
          id: item.safari.id,
          expected_etag: item.safari.etag || "",
          title: item.chrome.title,
          url: item.chrome.url,
        };
        if (item.diff_folder) {
          op.parent_id = ensureSafariFolderOps(
            item.chrome.root, item.chrome.folder_path, existingSafariFolderMap, pendingSafariFolderMap, safariOps
          );
        }
        const opIdx = safariOps.length;
        safariOps.push(op);
        pendingSafariLinks.push({
          op_index: opIdx,
          lid: `${item.safari.id}:${item.chrome.id}`,
          link: {
            kind: "bookmark",
            safari_id: item.safari.id,
            chrome_id: item.chrome.id,
            title: item.chrome.title,
            url: item.chrome.url,
            norm_url: item.chrome.norm_url,
            root: item.chrome.root,
            folder_path: item.chrome.folder_path || [],
          },
        });
      }

      // Conflicts where user chose Prefer Chrome
      for (const cItem of currentPlan.conflicts) {
        const act = selections.conflicts.get(cItem.link_id) || "skip";
        if (act !== "prefer_chrome") continue;
        if (cItem.chrome_change === "deleted") {
          if (cItem.safari) {
            safariOps.push({
              op: "delete",
              id: cItem.safari.id,
              expected_etag: cItem.safari.etag || "",
            });
          }
        } else if (cItem.chrome && cItem.safari) {
          const parentId = ensureSafariFolderOps(
            cItem.chrome.root, cItem.chrome.folder_path, existingSafariFolderMap, pendingSafariFolderMap, safariOps
          );
          const opIdx = safariOps.length;
          safariOps.push({
            op: "update_bookmark",
            id: cItem.safari.id,
            expected_etag: cItem.safari.etag || "",
            title: cItem.chrome.title,
            url: cItem.chrome.url,
            parent_id: parentId,
          });
          pendingSafariLinks.push({
            op_index: opIdx,
            lid: cItem.link_id,
            link: {
              kind: "bookmark",
              safari_id: cItem.safari.id,
              chrome_id: cItem.chrome.id,
              title: cItem.chrome.title,
              url: cItem.chrome.url,
              norm_url: cItem.chrome.norm_url,
              root: cItem.chrome.root,
              folder_path: cItem.chrome.folder_path || [],
            },
          });
        }
      }

      // Incremental Chrome -> Safari updates & deletes
      for (const u of currentPlan.chrome_to_safari_updates) {
        if (!selections.c2sUpdates.has(u.link_id)) {
          nextLinks[u.link_id] = u.baseline;
          continue;
        }
        if (u.change === "deleted") {
          if (u.safari) {
            safariOps.push({
              op: "delete",
              id: u.safari.id,
              expected_etag: u.safari.etag || "",
            });
          }
        } else if (u.chrome && u.safari && isSafeHttpUrl(u.chrome.url)) {
          const parentId = ensureSafariFolderOps(
            u.chrome.root, u.chrome.folder_path, existingSafariFolderMap, pendingSafariFolderMap, safariOps
          );
          const opIdx = safariOps.length;
          safariOps.push({
            op: "update_bookmark",
            id: u.safari.id,
            expected_etag: u.safari.etag || "",
            title: u.chrome.title,
            url: u.chrome.url,
            parent_id: parentId,
          });
          pendingSafariLinks.push({
            op_index: opIdx,
            lid: u.link_id,
            link: {
              kind: "bookmark",
              safari_id: u.safari.id,
              chrome_id: u.chrome.id,
              title: u.chrome.title,
              url: u.chrome.url,
              norm_url: u.chrome.norm_url,
              root: u.chrome.root,
              folder_path: u.chrome.folder_path || [],
            },
          });
        }
      }

      // Chrome-only additions -> Safari
      for (const ch of currentPlan.chrome_only) {
        if (!selections.chromeOnly.has(ch.id) || !isSafeHttpUrl(ch.url)) continue;
        const parentId = ensureSafariFolderOps(
          ch.root, ch.folder_path, existingSafariFolderMap, pendingSafariFolderMap, safariOps
        );
        const tempId = `tmp-bm-${safariOps.length}-${Date.now()}`;
        const opIdx = safariOps.length;
        safariOps.push({
          op: "create_bookmark",
          temp_id: tempId,
          parent_id: parentId,
          title: ch.title,
          url: ch.url,
        });
        pendingSafariLinks.push({ op_index: opIdx, temp_id: tempId, chrome: ch });
      }
    }

    // Execute Safari CloudKit writes in <= 200-op chunks BEFORE mutating Chrome!
    let safariApplied = 0;
    const allCreatedIds = {};
    if (safariOps.length > 0) {
      const CHUNK = 200;
      for (let start = 0; start < safariOps.length; start += CHUNK) {
        const chunkOps = safariOps.slice(start, start + CHUNK).map((op) => {
          if (op.parent_id && allCreatedIds[op.parent_id]) {
            return { ...op, parent_id: allCreatedIds[op.parent_id] };
          }
          return op;
        });
        showBanner(
          `Applying Safari CloudKit operations ${start + 1}–${start + chunkOps.length} of ${safariOps.length}...`,
          ""
        );
        const sfResp = await send({
          cmd: "bookmarks_apply_safari",
          ops: chunkOps,
          allow_bulk_delete: Boolean(confirmBulkDeleteEl.checked),
        });
        if (!sfResp.ok) {
          showBanner(
            `Safari CloudKit sync aborted before modifying Chrome: ${sfResp.error || "write error"}. Please click Analyze (Dry Run) to refresh and retry. Backup: ${backupResp.backup_path}`,
            "err"
          );
          return;
        }
        safariApplied += (sfResp.results || []).length;
        Object.assign(allCreatedIds, sfResp.created_ids || {});
      }

      // All Safari ops succeeded — record ONLY acknowledged Safari links into nextLinks.
      for (const p of pendingSafariLinks) {
        if (p.temp_id) {
          const sid = allCreatedIds[p.temp_id];
          if (!sid) continue;
          const lid = `${sid}:${p.chrome.id}`;
          nextLinks[lid] = {
            kind: "bookmark",
            safari_id: sid,
            chrome_id: p.chrome.id,
            title: p.chrome.title,
            url: p.chrome.url,
            norm_url: p.chrome.norm_url,
            root: p.chrome.root,
            folder_path: p.chrome.folder_path || [],
          };
        } else if (p.lid && p.link) {
          nextLinks[p.lid] = p.link;
        }
      }
    }

    // 4. Now apply approved Chrome bookmark changes (Safari writes have already succeeded!).
    let chromeApplied = 0;
    showBanner("Applying selected Chrome bookmark changes...", "");

    // Soft matches (Chrome-side or link-as-is)
    for (const item of currentPlan.soft_matches) {
      const act = selections.soft.get(item.id) || "skip";
      if (act === "skip" || act === "prefer_chrome") continue;
      const lid = `${item.safari.id}:${item.chrome.id}`;
      if (act === "keep_as_is") {
        nextLinks[lid] = {
          kind: "bookmark",
          safari_id: item.safari.id,
          chrome_id: item.chrome.id,
          title: item.safari.title,
          url: item.safari.url,
          norm_url: item.safari.norm_url,
          root: item.safari.root,
          folder_path: item.safari.folder_path || [],
        };
      } else if (act === "prefer_safari") {
        if (!RESERVED_ROOT_IDS.has(item.chrome.id) && isSafeHttpUrl(item.safari.url)) {
          await bmCall(chrome.bookmarks.update, item.chrome.id, {
            title: item.safari.title,
            url: item.safari.url,
          });
          if (item.diff_folder) {
            const targetParent = await ensureChromeFolderPath(
              item.safari.root, item.safari.folder_path, rootIds, chromeFolderCache
            );
            await bmCall(chrome.bookmarks.move, item.chrome.id, { parentId: targetParent });
          }
          chromeApplied += 1;
          nextLinks[lid] = {
            kind: "bookmark",
            safari_id: item.safari.id,
            chrome_id: item.chrome.id,
            title: item.safari.title,
            url: item.safari.url,
            norm_url: item.safari.norm_url,
            root: item.safari.root,
            folder_path: item.safari.folder_path || [],
          };
        }
      }
    }

    // Conflicts (Chrome-side or skip)
    for (const cItem of currentPlan.conflicts) {
      const act = selections.conflicts.get(cItem.link_id) || "skip";
      if (act === "skip") {
        nextLinks[cItem.link_id] = cItem.baseline;
        continue;
      }
      if (act === "prefer_safari") {
        if (cItem.safari_change === "deleted") {
          if (cItem.chrome && !RESERVED_ROOT_IDS.has(cItem.chrome.id)) {
            await bmCall(chrome.bookmarks.remove, cItem.chrome.id);
            chromeApplied += 1;
          }
        } else if (cItem.safari && cItem.chrome && !RESERVED_ROOT_IDS.has(cItem.chrome.id) && isSafeHttpUrl(cItem.safari.url)) {
          await bmCall(chrome.bookmarks.update, cItem.chrome.id, {
            title: cItem.safari.title,
            url: cItem.safari.url,
          });
          const targetParent = await ensureChromeFolderPath(
            cItem.safari.root, cItem.safari.folder_path, rootIds, chromeFolderCache
          );
          await bmCall(chrome.bookmarks.move, cItem.chrome.id, { parentId: targetParent });
          chromeApplied += 1;
          nextLinks[cItem.link_id] = {
            kind: "bookmark",
            safari_id: cItem.safari.id,
            chrome_id: cItem.chrome.id,
            title: cItem.safari.title,
            url: cItem.safari.url,
            norm_url: cItem.safari.norm_url,
            root: cItem.safari.root,
            folder_path: cItem.safari.folder_path || [],
          };
        }
      }
    }

    // Incremental Safari -> Chrome updates
    for (const u of currentPlan.safari_to_chrome_updates) {
      if (!selections.s2cUpdates.has(u.link_id)) {
        nextLinks[u.link_id] = u.baseline;
        continue;
      }
      if (u.change === "deleted") {
        if (u.chrome && !RESERVED_ROOT_IDS.has(u.chrome.id)) {
          await bmCall(chrome.bookmarks.remove, u.chrome.id);
          chromeApplied += 1;
        }
      } else if (u.safari && u.chrome && !RESERVED_ROOT_IDS.has(u.chrome.id) && isSafeHttpUrl(u.safari.url)) {
        await bmCall(chrome.bookmarks.update, u.chrome.id, { title: u.safari.title, url: u.safari.url });
        const targetParent = await ensureChromeFolderPath(
          u.safari.root, u.safari.folder_path, rootIds, chromeFolderCache
        );
        await bmCall(chrome.bookmarks.move, u.chrome.id, { parentId: targetParent });
        chromeApplied += 1;
        nextLinks[u.link_id] = {
          kind: "bookmark",
          safari_id: u.safari.id,
          chrome_id: u.chrome.id,
          title: u.safari.title,
          url: u.safari.url,
          norm_url: u.safari.norm_url,
          root: u.safari.root,
          folder_path: u.safari.folder_path || [],
        };
      }
    }

    // Safari-only additions -> Chrome
    for (const s of currentPlan.safari_only) {
      if (!selections.safariOnly.has(s.id) || !isSafeHttpUrl(s.url)) continue;
      const targetParent = await ensureChromeFolderPath(s.root, s.folder_path, rootIds, chromeFolderCache);
      const created = await bmCall(chrome.bookmarks.create, {
        parentId: targetParent,
        title: s.title,
        url: s.url,
      });
      chromeApplied += 1;
      const lid = `${s.id}:${created.id}`;
      nextLinks[lid] = {
        kind: "bookmark",
        safari_id: s.id,
        chrome_id: created.id,
        title: s.title,
        url: s.url,
        norm_url: s.norm_url,
        root: s.root,
        folder_path: s.folder_path || [],
      };
    }

    // Reading List (only when explicitly enabled by the user)
    let rlApplied = 0;
    if (summary.rlMode === "chrome_reading_list" && chrome.readingList) {
      const existingRl = await bmCall(chrome.readingList.query, {});
      const existingUrls = new Set((existingRl || []).map((e) => e.url));
      for (const r of currentPlan.reading_list) {
        if (!selections.readingList.has(r.id) || !isSafeHttpUrl(r.url)) continue;
        if (existingUrls.has(r.url)) continue;
        await bmCall(chrome.readingList.addEntry, {
          title: r.title,
          url: r.url,
          hasBeenRead: false,
        });
        existingUrls.add(r.url);
        rlApplied += 1;
      }
    } else if (summary.rlMode === "subfolder") {
      const rlParent = await ensureChromeFolderPath("other", ["Reading List"], rootIds, chromeFolderCache);
      const existingKids = await bmCall(chrome.bookmarks.getChildren, rlParent);
      const existingUrls = new Set((existingKids || []).filter((k) => k.url).map((k) => k.url));
      for (const r of currentPlan.reading_list) {
        if (!selections.readingList.has(r.id) || !isSafeHttpUrl(r.url)) continue;
        if (existingUrls.has(r.url)) continue;
        await bmCall(chrome.bookmarks.create, { parentId: rlParent, title: r.title, url: r.url });
        existingUrls.add(r.url);
        rlApplied += 1;
      }
    }

    // 5. Commit 3-way sync baseline atomically
    const commitResp = await send({
      cmd: "bookmarks_commit_state",
      state: {
        initialized: true,
        last_sync_at: Date.now() / 1000,
        reading_list_mode: summary.rlMode,
        links: nextLinks,
      },
    });
    if (!commitResp.ok) {
      showBanner(`Sync applied, but failed to save 3-way baseline: ${commitResp.error}`, "warn");
      return;
    }

    showBanner(
      `Sync complete! Linked ${commitResp.link_count} bookmarks · Chrome changes: ${chromeApplied} · Safari changes: ${safariApplied}${rlApplied ? ` · Reading List: +${rlApplied}` : ""}. Backup: ${backupResp.backup_path}`,
      "ok"
    );
    statePillEl.textContent = `3-Way Linked (${commitResp.link_count})`;
    statePillEl.className = "pill ok";
    currentPlan = null;
    sectionsEl.replaceChildren();
    footerEl.classList.add("hidden");
  } catch (e) {
    showBanner(`Sync apply failed: ${e.message || e}`, "err");
  } finally {
    busy = false;
    analyzeBtn.disabled = false;
    updateFooter();
  }
}

syncDirectionEl.addEventListener("change", () => renderPlan());
readingListModeEl.addEventListener("change", () => renderPlan());
conflictPolicyEl.addEventListener("change", () => {
  if (!currentPlan) return;
  const p = conflictPolicyEl.value;
  for (const item of currentPlan.soft_matches) selections.soft.set(item.id, p);
  for (const c of currentPlan.conflicts) selections.conflicts.set(c.link_id, p);
  renderPlan();
});
confirmBulkDeleteEl.addEventListener("change", () => updateFooter());
analyzeBtn.addEventListener("click", () => analyzeDryRun());
applyBtn.addEventListener("click", () => applySyncPlan());

async function init() {
  const st = await send({ cmd: "bookmarks_sync_status" });
  if (!st.ok) {
    statePillEl.textContent = "Host unavailable";
    showBanner(st.error || "Unable to contact icloud-bridge native host.", "err");
    return;
  }
  if (st.reading_list_mode && ["exclude", "chrome_reading_list", "subfolder"].includes(st.reading_list_mode)) {
    readingListModeEl.value = st.reading_list_mode;
  }
  if (st.initialized) {
    statePillEl.textContent = `3-Way Linked (${st.link_count})`;
    statePillEl.className = "pill ok";
  } else {
    statePillEl.textContent = `First-Time Setup · ${st.safari_count} Safari bookmarks`;
    statePillEl.className = "pill warn";
  }
}

init();
