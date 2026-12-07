const statusEl = document.getElementById("status");
const listEl = document.getElementById("list");
const subEl = document.getElementById("subcount");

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

async function copyFreshCode(tabId, expectedOrigin, credId) {
  const fresh = await send({ cmd: "totp", tabId, expectedOrigin, id: credId });
  if (!fresh || !fresh.ok || !fresh.totp || !fresh.totp.code) {
    return false;
  }
  const code = fresh.totp.code;
  await navigator.clipboard.writeText(code);
  // Best-effort clear while popup remains open.
  setTimeout(async () => {
    try {
      const cur = await navigator.clipboard.readText();
      if (cur === code) await navigator.clipboard.writeText("");
    } catch (_) {
      // Clipboard read may be unavailable after popup loses focus.
    }
  }, 30_000);
  return true;
}

function codeButton(tabId, expectedOrigin, cred) {
  const el = document.createElement("button");
  el.type = "button";
  el.className = "code";
  el.title = "Copy fresh verification code";
  el.textContent = "Copy 2FA";
  el.addEventListener("click", (e) => {
    e.stopPropagation();
    copyFreshCode(tabId, expectedOrigin, cred.id).then((ok) => {
      el.textContent = ok ? "Copied" : "Failed";
      setTimeout(() => { el.textContent = "Copy 2FA"; }, 1500);
    });
  });
  return el;
}

function avatarText(c) {
  const s = (c.username || c.title || c.domain || "?").trim();
  return s.charAt(0) || "?";
}

function setError(message) {
  const error = document.createElement("span");
  error.className = "err";
  error.textContent = message;
  statusEl.replaceChildren(error);
}

async function main() {
  const ping = await send({ cmd: "ping" });
  if (!ping.ok) {
    subEl.textContent = "Not connected";
    setError(ping.error || "Unable to contact the host.");
    return;
  }

  subEl.textContent = `${ping.count.toLocaleString()} saved logins`;
  const tab = await queryActiveTab();
  if (!tab || !tab.origin) {
    statusEl.textContent = "Autofill is only available on HTTPS pages.";
    listEl.replaceChildren();
    return;
  }

  const resp = await send({ cmd: "match", tabId: tab.id, expectedOrigin: tab.origin });
  if (!resp.ok) {
    setError(resp.error || "Unable to query credentials.");
    return;
  }
  const creds = resp.credentials || [];
  const n = creds.length;
  statusEl.textContent = `${n} ${n === 1 ? "login" : "logins"} for ${tab.host}`;

  listEl.replaceChildren();
  for (const c of creds) {
    const div = document.createElement("div");
    div.className = "cred";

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
    d.textContent = c.title || c.domain;
    meta.append(u, d);

    const fill = document.createElement("div");
    fill.className = "fill";
    fill.textContent = "Fill ->";

    div.append(avatar, meta);
    if (c.has_totp) div.append(codeButton(tab.id, tab.origin, c));
    div.append(fill);

    div.addEventListener("click", async () => {
      await fillPinnedTab(tab.id, tab.origin, c.id);
      window.close();
    });
    listEl.appendChild(div);
  }
}

main();
