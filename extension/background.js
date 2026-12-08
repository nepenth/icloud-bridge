const HOST = "org.icp.native";

function nativeRequest(payload) {
  return new Promise((resolve) => {
    try {
      chrome.runtime.sendNativeMessage(HOST, payload, (response) => {
        if (chrome.runtime.lastError) {
          resolve({ ok: false, error: chrome.runtime.lastError.message });
        } else {
          resolve(response || { ok: false, error: "no response" });
        }
      });
    } catch (e) {
      resolve({ ok: false, error: String(e) });
    }
  });
}

function parseHttpsOrigin(urlStr) {
  if (typeof urlStr !== "string" || !urlStr) return null;
  try {
    const u = new URL(urlStr);
    if (u.protocol !== "https:" || !u.hostname) return null;
    return u.origin;
  } catch (_) {
    return null;
  }
}

function isPopupPage(sender) {
  if (!sender || sender.id !== chrome.runtime.id || sender.tab) return false;
  const popupUrl = chrome.runtime.getURL("popup.html");
  return typeof sender.url === "string" && (
    sender.url === popupUrl || sender.url.startsWith(`${popupUrl}?`) || sender.url.startsWith(`${popupUrl}#`)
  );
}

function isTopLevelContentScript(sender) {
  return Boolean(
    sender &&
    sender.id === chrome.runtime.id &&
    sender.tab &&
    sender.frameId === 0 &&
    parseHttpsOrigin(sender.url)
  );
}

function getTabHttpsOrigin(tabId) {
  return new Promise((resolve) => {
    if (!Number.isInteger(tabId) || tabId < 0) return resolve(null);
    chrome.tabs.get(tabId, (tab) => {
      if (chrome.runtime.lastError || !tab) return resolve(null);
      resolve(parseHttpsOrigin(tab.url));
    });
  });
}

async function handleMessage(message, sender) {
  if (!message || typeof message !== "object" || typeof message.cmd !== "string") {
    return { ok: false, error: "invalid message" };
  }

  // Extension popup (browser chrome only): never reachable from web pages or content scripts.
  if (isPopupPage(sender)) {
    if (message.cmd === "ping" || message.cmd === "bookmarks_tree") {
      return nativeRequest({ cmd: message.cmd });
    }
    if (message.cmd === "search" || message.cmd === "hme_list" || message.cmd === "bookmarks_search") {
      const query = typeof message.query === "string" ? message.query.slice(0, 128) : "";
      const maxLim = message.cmd === "bookmarks_search" ? 200 : 100;
      const limit = Number.isInteger(message.limit) ? Math.max(1, Math.min(message.limit, maxLim)) : 50;
      return nativeRequest({ cmd: message.cmd, query, limit });
    }
    if (message.cmd === "copy_password" || message.cmd === "copy_totp") {
      if (typeof message.id !== "string" || !message.id) {
        return { ok: false, error: "missing credential id" };
      }
      return nativeRequest({ cmd: message.cmd, id: message.id });
    }
    if (message.cmd === "match" || message.cmd === "get_credential" || message.cmd === "totp") {
      const origin = await getTabHttpsOrigin(message.tabId);
      if (!origin) {
        return { ok: false, error: "HTTPS tab required" };
      }
      if (message.expectedOrigin && message.expectedOrigin !== origin) {
        return { ok: false, error: "tab origin changed" };
      }
      if (message.cmd === "match") {
        return nativeRequest({ cmd: "match", domain: origin });
      }
      if (typeof message.id !== "string" || !message.id) {
        return { ok: false, error: "missing credential id" };
      }
      return nativeRequest({ cmd: message.cmd, domain: origin, id: message.id });
    }
    return { ok: false, error: "unknown command" };
  }

  // Top-level HTTPS content script: domain is ALWAYS derived from sender.url, never message.
  if (isTopLevelContentScript(sender)) {
    const origin = parseHttpsOrigin(sender.url);
    if (!origin) {
      return { ok: false, error: "HTTPS origin required" };
    }
    if (message.cmd === "match") {
      return nativeRequest({ cmd: "match", domain: origin });
    }
    if (message.cmd === "get_credential" || message.cmd === "totp") {
      if (typeof message.id !== "string" || !message.id) {
        return { ok: false, error: "missing credential id" };
      }
      return nativeRequest({ cmd: message.cmd, domain: origin, id: message.id });
    }
    return { ok: false, error: "command not allowed" };
  }

  return { ok: false, error: "unauthorized sender" };
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  handleMessage(message, sender).then(sendResponse);
  return true;
});
