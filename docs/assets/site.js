// CyberWitch landing page — made by Fatima Zahra
(function () {
  "use strict";

  const ZIP_NAME = "CyberWitch-1.0.0-Windows.zip";

  const FR = {
    skip: "Aller au contenu",
    nav_features: "Fonctionnalités",
    nav_demo: "Démo en direct",
    nav_screens: "Captures",
    nav_install: "Installation",
    nav_privacy: "Confidentialité",
    nav_download: "Télécharger",
    hero_kicker: "Projet de hackathon · Windows 10 & 11",
    hero_title: "Votre sorcière gardienne contre les menaces invisibles du web.",
    hero_lead: "CyberWitch détecte les sites de phishing, les fichiers piégés, les messages frauduleux et les fuites de données — vous avertit avec des alertes d'Halloween — et vous explique comment vous protéger.",
    cta_download: "Télécharger pour Windows",
    cta_github: "Voir le code",
    cta_note: "Gratuit · v1.0.0 · 60 Mo · sans installation, sans Python",
    stat_protections: "protections dans une seule application",
    stat_languages: "langues : anglais et français",
    stat_tests: "tests automatisés",
    stat_privacy: "fichier envoyé en ligne sans votre accord",
    feat_kicker: "Ce que la sorcière surveille",
    feat_title: "Sept protections, une gardienne",
    f1_t: "Tableau de bord",
    f1_d: "L'état de la protection en un coup d'œil : menaces détectées, fichiers analysés, sites suspects et dernières alertes.",
    f2_t: "Protection des sites web",
    f2_d: "L'extension vérifie chaque site avant que vous ne poursuiviez : usurpation de marque, domaines sosies, listes de phishing actives.",
    f3_t: "Protection des PDF et fichiers",
    f3_d: "Repère les vrais indicateurs de menace : JavaScript caché, actions de lancement, macros Office, programmes déguisés, plus une analyse Microsoft Defender.",
    f4_t: "Détecteur de phishing",
    f4_d: "Collez un e-mail ou un SMS : liens suspects, faux expéditeurs, demandes de mot de passe ou de carte bancaire, techniques de manipulation.",
    f5_t: "Gardien des téléchargements",
    f5_d: "Surveille votre dossier Téléchargements en temps réel, même fenêtre fermée, et met les fichiers dangereux en quarantaine.",
    f6_t: "Alertes de fuites de données",
    f6_d: "Vérifie si votre e-mail ou les services que vous utilisez apparaissent dans des fuites connues — sans jamais demander de mot de passe.",
    f7_t: "Alertes de sécurité Halloween",
    f7_d: "Chaque détection déclenche une alerte adaptée à sa gravité — Danger, Warning ou Protected — avec la marche à suivre.",
    alert_kicker: "Alertes en temps réel",
    alert_title: "« A cursed document has been detected! »",
    alert_lead: "CyberWitch vit près de l'horloge sous forme de citrouille. Quand une menace apparaît, une alerte animée s'affiche — même fenêtre fermée — avec des boutons pour mettre le fichier en quarantaine ou voir les détails.",
    lvl_danger: "Un site hanté ou un fichier maudit",
    lvl_warning: "Quelque chose de suspect à vérifier",
    lvl_protected: "La menace a été vaincue",
    shots_kicker: "En action",
    shots_title: "Captures d'écran",
    shots_lead: "Changez la langue de la page (EN / FR) pour voir l'application en anglais ou en français.",
    tab_dashboard: "Tableau de bord",
    tab_website: "Vérification d'un site",
    tab_phishing: "Phishing",
    tab_files: "Analyse de fichier",
    tab_alerts: "Alertes",
    tab_welcome: "Accueil",
    install_kicker: "Prêt en 2 minutes",
    install_title: "Installer CyberWitch",
    s1_t: "Télécharger et extraire",
    s1_d: "Téléchargez le ZIP, puis clic droit → « Extraire tout ». Ne lancez pas l'application depuis l'intérieur du ZIP.",
    s1_btn: "Télécharger CyberWitch (60 Mo)",
    repo_missing: "Lien de téléchargement bientôt disponible sur GitHub Releases.",
    s2_t: "Lancer CyberWitch.exe",
    s2_d: "Double-cliquez sur CyberWitch.exe et choisissez votre langue. Si Windows affiche « Windows a protégé votre ordinateur », cliquez sur « Informations complémentaires » puis « Exécuter quand même » — l'application est gratuite et n'est pas signée avec un certificat payant.",
    s3_t: "Ajouter l'extension navigateur",
    s3_d: "Dans Chrome ou Edge, ouvrez chrome://extensions, activez le « Mode développeur », cliquez sur « Charger l'extension non empaquetée » et choisissez le dossier « extension » à côté de CyberWitch.exe.",
    requirements: "Configuration : Windows 10 ou 11 (64 bits). Fonctionne hors ligne ; la liste de phishing et les vérifications de fuites utilisent Internet quand il est disponible.",
    priv_kicker: "Honnête par conception",
    priv_title: "Vos données restent chez vous",
    p1: "Les fichiers sont analysés sur votre ordinateur. Rien n'est envoyé en ligne sauf si vous cliquez sur « Envoyer à VirusTotal » et confirmez.",
    p2: "Seuls les dossiers que vous autorisez sont surveillés.",
    p3: "L'extension ne communique qu'avec l'application sur votre propre ordinateur (127.0.0.1). Les sites sans danger ne sont même pas enregistrés.",
    p4: "CyberWitch ne demande jamais vos mots de passe — pas même pour vérifier les fuites de données.",
    p5: "Aucune promesse de « 100 % sûr » : chaque verdict liste les vérifications réellement effectuées.",
    priv_link: "Lire la politique de confidentialité →",
    tech_title: "Construit avec",
    tech_python: "— PySide6 (Qt), watchdog, SQLite (≈ 95 % du code)",
    tech_js: "— extension Chrome / Edge (Manifest V3)",
    tech_defender: "— moteur antivirus local",
    tech_feeds: "— liste en direct des sites de phishing actifs",
    tech_breach: "— sources de fuites de données",
    final_title: "Prêt à laisser la sorcière veiller sur vous ?",
    made_by: "Créé par Fatima Zahra",
    footer_privacy: "Politique de confidentialité",
  };

  // --------------------------------------------------------------- language
  const nodes = Array.from(document.querySelectorAll("[data-i18n]"));
  const english = new Map(nodes.map((n) => [n, n.textContent]));
  let lang = "en";

  function setLang(code) {
    lang = code === "fr" ? "fr" : "en";
    document.documentElement.lang = lang;
    nodes.forEach((n) => {
      const key = n.dataset.i18n;
      n.textContent = lang === "fr" && FR[key] ? FR[key] : english.get(n);
    });
    document.querySelectorAll(".lang button").forEach((b) =>
      b.setAttribute("aria-pressed", String(b.dataset.lang === lang)));
    document.querySelectorAll(".js-shot").forEach((img) => {
      img.src = `assets/img/shot_${lang}_${img.dataset.shot}.webp`;
    });
    showTab(currentTab);
    try { localStorage.setItem("cw-lang", lang); } catch (e) { /* private mode */ }
  }

  document.querySelectorAll(".lang button").forEach((b) =>
    b.addEventListener("click", () => setLang(b.dataset.lang)));

  // ------------------------------------------------------------ screenshots
  let currentTab = "00_dashboard";
  const tabs = Array.from(document.querySelectorAll("[data-tab]"));

  function showTab(name) {
    currentTab = name;
    const src = `assets/img/shot_${lang}_${name}.webp`;
    document.getElementById("screen-img").src = src;
    document.getElementById("screen-link").href = src;
    tabs.forEach((t) => t.setAttribute("aria-selected", String(t.dataset.tab === name)));
  }

  tabs.forEach((t, i) => {
    t.addEventListener("click", () => showTab(t.dataset.tab));
    t.addEventListener("keydown", (e) => {  // arrow keys move between tabs
      if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
      const next = tabs[(i + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length];
      next.focus();
      showTab(next.dataset.tab);
    });
  });

  // ---------------------------------------------------------- download links
  function repository() {
    const configured = document.querySelector('meta[name="cyberwitch-repo"]').content.trim();
    if (configured) return configured;
    const host = location.hostname;
    if (host.endsWith(".github.io")) {  // https://<owner>.github.io/<repo>/
      const owner = host.split(".")[0];
      const first = location.pathname.split("/").filter(Boolean)[0];
      return `${owner}/${first && !first.endsWith(".html") ? first : `${owner}.github.io`}`;
    }
    return null;
  }

  const repo = repository();
  if (repo) {
    const base = `https://github.com/${repo}`;
    document.querySelectorAll(".js-download").forEach((a) => {
      a.href = `${base}/releases/latest/download/${ZIP_NAME}`;
    });
    document.querySelectorAll(".js-github").forEach((a) => { a.href = base; });
  } else {
    // local preview / unknown host: buttons lead to the install steps
    document.querySelectorAll(".js-repo-missing").forEach((p) => { p.hidden = false; });
  }

  // ----------------------------------------------------------------- start
  let saved = null;
  try { saved = localStorage.getItem("cw-lang"); } catch (e) { /* private mode */ }
  setLang(saved || "en");
})();
