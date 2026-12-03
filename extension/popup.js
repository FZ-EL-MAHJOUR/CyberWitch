// Toolbar popup: connection status and verdict for the current tab.
// Language follows the CyberWitch desktop app (English by default).
const STRINGS = {
  en: {
    dangerous: "Dangerous", suspicious: "Suspicious", clean: "No threat detected",
    unknown: "Cannot be checked", paused: "Protection paused",
    active: "Protection active", offline: "App not running",
    connected: "Connected to CyberWitch", startApp: "Start CyberWitch to check websites.",
    page: "Current page", internal: "Internal browser page",
    check: "Check this page", checking: "Checking…",
    footer: "Addresses are analysed by the CyberWitch app on your computer.",
    credit: "Made by Fatima Zahra",
  },
  fr: {
    dangerous: "Dangereux", suspicious: "Suspect", clean: "Aucune menace détectée",
    unknown: "Non vérifiable", paused: "Protection en pause",
    active: "Protection active", offline: "Application non démarrée",
    connected: "Connectée à CyberWitch", startApp: "Lancez CyberWitch pour vérifier les sites.",
    page: "Page actuelle", internal: "Page interne du navigateur",
    check: "Vérifier cette page", checking: "Vérification…",
    footer: "Les adresses sont analysées par l'application CyberWitch sur votre ordinateur.",
    credit: "Créé par Fatima Zahra",
  },
};
let t = STRINGS.en;

function showVerdict(result) {
  const el = document.getElementById("verdict");
  el.className = "verdict " + (result ? result.verdict : "");
  el.textContent = result ? `${t[result.verdict] || result.verdict} · ${result.score ?? 0}/100` : "";
}

async function init() {
  await chrome.runtime.sendMessage({ type: "heartbeat" });
  const { online, status } = await chrome.storage.session.get(["online", "status"]);
  t = STRINGS[status && status.lang === "fr" ? "fr" : "en"];
  document.documentElement.lang = status && status.lang === "fr" ? "fr" : "en";
  const box = document.getElementById("status");
  box.className = "status " + (online ? "on" : "off");
  document.getElementById("status-title").textContent = online
    ? (status && status.paused ? t.paused : t.active)
    : t.offline;
  document.getElementById("status-text").textContent = online
    ? `${t.connected} ${status ? status.version : ""}`
    : t.startApp;
  document.getElementById("page-label").textContent = t.page;
  document.getElementById("footer").textContent = t.footer;
  document.getElementById("credit").textContent = t.credit;

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const btn = document.getElementById("check");
  btn.textContent = t.check;
  let url = tab && tab.url;
  try {
    const u = new URL(url);
    if (!["http:", "https:"].includes(u.protocol)) url = null;
    document.getElementById("page-host").textContent = url ? u.hostname : t.internal;
  } catch (e) {
    url = null;
  }
  const { tabs = {} } = await chrome.storage.session.get("tabs");
  if (tab && tabs[tab.id] && tabs[tab.id].url === tab.url) showVerdict(tabs[tab.id]);
  btn.disabled = !online || !url;
  btn.addEventListener("click", async () => {
    btn.disabled = true;
    btn.textContent = t.checking;
    const res = await chrome.runtime.sendMessage({ type: "check-active", url });
    btn.textContent = t.check;
    btn.disabled = false;
    if (res && res.ok) showVerdict(res.result);
  });
}

init();
