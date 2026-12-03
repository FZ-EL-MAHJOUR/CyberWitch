// CyberWitch browser extension — service worker.
// Every top-level navigation is sent to the CyberWitch desktop application
// (Python engine listening on 127.0.0.1 only). Dangerous sites are replaced
// by a warning page before the user continues.

const API = "http://127.0.0.1:47474";
const CACHE_MS = 10 * 60 * 1000;
const TIMEOUT_MS = 8000;
const cache = new Map(); // url -> { at, result }

async function callApi(path, body) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(API + path, {
      method: body ? "POST" : "GET",
      headers: { "Content-Type": "application/json", "X-CyberWitch-Client": "extension" },
      body: body ? JSON.stringify(body) : undefined,
      signal: controller.signal,
    });
    if (!res.ok) throw new Error("HTTP " + res.status);
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

async function setOnline(online) {
  await chrome.storage.session.set({ online });
  const { status } = await chrome.storage.session.get("status");
  const fr = status && status.lang === "fr";
  await chrome.action.setBadgeBackgroundColor({ color: online ? "#7c3aed" : "#6b5a85" });
  await chrome.action.setBadgeText({ text: online ? "" : "OFF" });
  await chrome.action.setTitle({
    title: online
      ? "CyberWitch — protection active"
      : (fr ? "CyberWitch — application non démarrée" : "CyberWitch — app not running"),
  });
}

async function heartbeat() {
  try {
    const status = await callApi("/api/status");
    await chrome.storage.session.set({ status });
    await setOnline(true);
  } catch (e) {
    await setOnline(false);
  }
}

async function isAllowed(host) {
  const { allow = [] } = await chrome.storage.session.get("allow");
  return allow.includes(host);
}

async function rememberTab(tabId, data) {
  const { tabs = {} } = await chrome.storage.session.get("tabs");
  tabs[tabId] = data;
  await chrome.storage.session.set({ tabs });
}

function isCheckable(url) {
  try {
    const u = new URL(url);
    if (u.protocol !== "http:" && u.protocol !== "https:") return false;
    return !["127.0.0.1", "localhost", "[::1]"].includes(u.hostname);
  } catch (e) {
    return false;
  }
}

async function checkUrl(url) {
  const hit = cache.get(url);
  if (hit && Date.now() - hit.at < CACHE_MS) return hit.result;
  const result = await callApi("/api/check-url", { url });
  if (result.verdict !== "paused") cache.set(url, { at: Date.now(), result });
  if (cache.size > 500) cache.clear();
  return result;
}

chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0 || !isCheckable(details.url)) return;
  const host = new URL(details.url).hostname;
  if (await isAllowed(host)) return;
  let result;
  try {
    result = await checkUrl(details.url);
    await setOnline(true);
  } catch (e) {
    await setOnline(false);
    return; // desktop app not running: never block browsing
  }
  await rememberTab(details.tabId, { url: details.url, host, ...result, at: Date.now() });

  const block = result.verdict === "dangerous" ||
    (result.verdict === "suspicious" && result.warn_suspicious);
  if (block) {
    const payload = encodeURIComponent(JSON.stringify({
      url: details.url, host, verdict: result.verdict, score: result.score,
      reasons: result.reasons || [], lang: result.lang || "en",
    }));
    await chrome.tabs.update(details.tabId, {
      url: chrome.runtime.getURL("warning.html") + "#" + payload,
    });
  } else if (result.verdict === "suspicious") {
    await chrome.action.setBadgeBackgroundColor({ tabId: details.tabId, color: "#f59e0b" });
    await chrome.action.setBadgeText({ tabId: details.tabId, text: "!" });
  } else {
    await chrome.action.setBadgeText({ tabId: details.tabId, text: "" });
  }
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    if (msg.type === "proceed" && msg.url && isCheckable(msg.url)) {
      const host = new URL(msg.url).hostname;
      const { allow = [] } = await chrome.storage.session.get("allow");
      if (!allow.includes(host)) allow.push(host);
      await chrome.storage.session.set({ allow });
      try { await callApi("/api/proceed", { url: msg.url }); } catch (e) { /* offline */ }
      await chrome.tabs.update(sender.tab.id, { url: msg.url });
      sendResponse({ ok: true });
    } else if (msg.type === "back") {
      try {
        await chrome.tabs.goBack(sender.tab.id);
      } catch (e) {
        await chrome.tabs.update(sender.tab.id, { url: "chrome://newtab/" });
      }
      sendResponse({ ok: true });
    } else if (msg.type === "check-active") {
      try {
        const result = await checkUrl(msg.url);
        await setOnline(true);
        sendResponse({ ok: true, result });
      } catch (e) {
        await setOnline(false);
        sendResponse({ ok: false });
      }
    } else if (msg.type === "heartbeat") {
      await heartbeat();
      sendResponse({ ok: true });
    }
  })();
  return true; // async response
});

chrome.tabs.onRemoved.addListener(async (tabId) => {
  const { tabs = {} } = await chrome.storage.session.get("tabs");
  delete tabs[tabId];
  await chrome.storage.session.set({ tabs });
});

chrome.alarms.create("cw-heartbeat", { periodInMinutes: 5 });
chrome.alarms.onAlarm.addListener((a) => { if (a.name === "cw-heartbeat") heartbeat(); });
chrome.runtime.onStartup.addListener(heartbeat);
chrome.runtime.onInstalled.addListener(heartbeat);
