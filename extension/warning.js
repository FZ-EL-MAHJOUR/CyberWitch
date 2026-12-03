// Warning page shown instead of a dangerous / suspicious site.
// Language follows the CyberWitch desktop app (English by default).
(function () {
  const STRINGS = {
    en: {
      dangerTitle: "A haunted website detected!",
      dangerLead: "This site shows signs of phishing. Do not share your personal information.",
      suspTitle: "A suspicious path in the woods!",
      suspLead: "This site shows suspicious signs. Check the address carefully before entering any information.",
      docDanger: "CyberWitch — Dangerous site",
      docSusp: "CyberWitch — Suspicious site",
      blocked: "Blocked address",
      back: "Back to safety",
      proceed: "Continue anyway (not recommended)",
      confirm: "The witch strongly advises against this site.\n\nNever enter a password or bank details. Continue anyway?",
      foot: "Checked by the CyberWitch app on your computer · You browse. We protect. · Made by Fatima Zahra",
    },
    fr: {
      dangerTitle: "A haunted website detected!",
      dangerLead: "Ce site présente des signes de phishing. Évite de communiquer tes informations personnelles.",
      suspTitle: "A suspicious path in the woods!",
      suspLead: "Ce site présente des signes suspects. Vérifie soigneusement l'adresse avant de saisir la moindre information.",
      docDanger: "CyberWitch — Site dangereux",
      docSusp: "CyberWitch — Site suspect",
      blocked: "Adresse bloquée",
      back: "Retour à la sécurité",
      proceed: "Continuer quand même (déconseillé)",
      confirm: "La sorcière te déconseille fortement ce site.\n\nNe saisis jamais de mot de passe ni de coordonnées bancaires. Continuer quand même ?",
      foot: "Vérifié par l'application CyberWitch sur votre ordinateur · You browse. We protect. · Créé par Fatima Zahra",
    },
  };

  let data = {};
  try {
    data = JSON.parse(decodeURIComponent(location.hash.slice(1)));
  } catch (e) {
    data = {};
  }
  const lang = data.lang === "fr" ? "fr" : "en";
  const t = STRINGS[lang];
  document.documentElement.lang = lang;
  const suspicious = data.verdict === "suspicious";
  if (suspicious) document.body.classList.add("suspicious");
  document.title = suspicious ? t.docSusp : t.docDanger;
  document.getElementById("badge").textContent = suspicious ? "Warning" : "Danger";
  document.getElementById("title").textContent = suspicious ? t.suspTitle : t.dangerTitle;
  document.getElementById("lead").textContent = suspicious ? t.suspLead : t.dangerLead;
  document.getElementById("host-label").textContent = t.blocked;
  document.getElementById("host").textContent = data.url || "";
  document.getElementById("back").textContent = t.back;
  document.getElementById("proceed").textContent = t.proceed;
  document.getElementById("foot").textContent = t.foot;

  const list = document.getElementById("reasons");
  (data.reasons || []).slice(0, 5).forEach((r) => {
    const li = document.createElement("li");
    const strong = document.createElement("strong");
    strong.textContent = r.title || "";
    const small = document.createElement("small");
    small.textContent = r.detail || "";
    li.append(strong, small);
    list.appendChild(li);
  });

  document.getElementById("back").addEventListener("click", () => {
    chrome.runtime.sendMessage({ type: "back" });
  });
  document.getElementById("proceed").addEventListener("click", () => {
    if (confirm(t.confirm) && data.url) chrome.runtime.sendMessage({ type: "proceed", url: data.url });
  });
})();
