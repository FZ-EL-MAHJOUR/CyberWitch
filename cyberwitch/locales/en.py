"""English catalogue: French source string -> English translation.

Generated with the help of tools/i18n_extract.py; every key must match a _() / N_()
call in the code (checked by tests/test_i18n.py)."""

MESSAGES: dict[str, str] = {
    # --- cyberwitch/core.py
    'Tu as choisi de continuer vers {url}. Reste très prudent.':
        'You chose to continue to {url}. Be very careful.',
    '« {name} » a été placé en quarantaine. Il ne peut plus nuire.':
        '“{name}” has been quarantined. It can no longer cause harm.',
    '« {name} » a été supprimé.':
        '“{name}” has been deleted.',
    'Analyse de « {folder} » terminée : {total} fichier(s), {dangerous} dangereux, {suspicious} suspect(s).':
        'Scan of “{folder}” finished: {total} file(s), {dangerous} dangerous, {suspicious} suspicious.',
    'Protection en pause':
        'Protection paused',
    'La surveillance reprendra automatiquement.':
        'Monitoring will resume automatically.',
    '« {name} » : Do not open it before verification. ({reasons})':
        '“{name}”: Do not open it before verification. ({reasons})',
    '« {name} » contient un code malveillant. ({reasons})':
        '“{name}” contains malicious code. ({reasons})',
    "« {name} » a disparu juste après son téléchargement : il a probablement été bloqué par l'antivirus de Windows.":
        '“{name}” disappeared right after downloading: it was probably blocked by Windows antivirus.',
    'Analyse introuvable.':
        'Scan not found.',
    'Clé VirusTotal non configurée.':
        'VirusTotal key not configured.',
    'Lien suspect détecté dans ce message. Ne communique aucune information.':
        'Suspicious link detected in this message. Do not share any information.',
    'Votre adresse e-mail apparaît dans {n} fuite(s) de données connue(s). Consultez les recommandations.':
        'Your e-mail address appears in {n} known data breach(es). See the recommendations.',
    'Menaces à traiter':
        'Threats to handle',
    '{n} fichier(s) dangereux en attente de décision.':
        '{n} dangerous file(s) awaiting your decision.',
    'Ce site présente des signes de phishing. Évite de communiquer tes informations personnelles. ({host})':
        'This site shows signs of phishing. Do not share your personal information. ({host})',
    '« {name} » présente des caractéristiques suspectes. Une vérification supplémentaire est nécessaire. ({reasons})':
        '“{name}” has suspicious characteristics. Further verification is required. ({reasons})',
    'Suppression impossible : {error}':
        'Unable to delete: {error}',
    'Nouvelle fuite détectée pour {target} : {names}. Change le mot de passe concerné.':
        'New data breach detected for {target}: {names}. Change the affected password.',
    '{n} sites de phishing actifs chargés':
        '{n} active phishing sites loaded',
    'Protection partielle':
        'Partial protection',
    'Certains modules de protection sont désactivés.':
        'Some protection modules are disabled.',
    'Protection active':
        'Protection active',
    'Tout est en sécurité !':
        'Everything is safe!',
    'Le site {host} présente des signes suspects. Reste prudent.':
        'The site {host} shows suspicious signs. Stay careful.',
    '« {name} » était dangereux et a été placé en quarantaine automatiquement. ({reasons})':
        '“{name}” was dangerous and has been quarantined automatically. ({reasons})',
    'Échec de mise à jour : {error}':
        'Update failed: {error}',
    # --- cyberwitch/engines/breach.py
    'Activez la double authentification (2FA) sur vos comptes importants : messagerie, banque, réseaux sociaux.':
        'Enable two-factor authentication (2FA) on your important accounts: e-mail, bank, social networks.',
    'Utilisez un gestionnaire de mots de passe pour avoir un mot de passe unique et robuste par site.':
        'Use a password manager to have a unique, strong password for every site.',
    "Méfiez-vous des e-mails qui mentionnent ces fuites : les escrocs s'en servent pour paraître crédibles.":
        'Beware of e-mails mentioning these breaches: scammers use them to look credible.',
    'Adresse e-mail invalide.':
        'Invalid e-mail address.',
    'Continuez à utiliser des mots de passe uniques et la double authentification.':
        'Keep using unique passwords and two-factor authentication.',
    'Changez dès maintenant le mot de passe des comptes concernés ({names}) et de tout compte où vous réutilisiez ce mot de passe.':
        'Change the password of the affected accounts now ({names}) and of any account where you reused that password.',
    'Méfiez-vous des SMS et appels inattendus : votre numéro a pu être exposé (risque de smishing).':
        'Beware of unexpected texts and calls: your number may have been exposed (smishing risk).',
    'Surveillez vos relevés bancaires et faites opposition au moindre prélèvement inconnu.':
        'Watch your bank statements and dispute any unknown charge.',
    'Soyez vigilant face aux messages très personnalisés : vos informations personnelles peuvent être utilisées pour vous tromper.':
        'Be wary of highly personalised messages: your personal information can be used to deceive you.',
    'Trop de vérifications rapprochées : réessayez dans une minute.':
        'Too many checks in a short time: try again in a minute.',
    '{service} a répondu HTTP {code}.':
        '{service} answered HTTP {code}.',
    'Service injoignable : {error}':
        'Service unreachable: {error}',
    'Réponse invalide du service.':
        'Invalid response from the service.',
    'Nom de domaine invalide (exemple : linkedin.com).':
        'Invalid domain name (example: linkedin.com).',
    'Catalogue des fuites indisponible : {error}':
        'Breach catalogue unavailable: {error}',
    # --- cyberwitch/engines/common.py
    'Dangereux':
        'Dangerous',
    'Suspect':
        'Suspicious',
    'Aucune menace détectée':
        'No threat detected',
    'Indéterminé':
        'Undetermined',
    # --- cyberwitch/engines/file_scanner.py
    'PowerShell avec commande encodée':
        'PowerShell with encoded command',
    'exécution dynamique de code (IEX)':
        'dynamic code execution (IEX)',
    "téléchargement d'un programme":
        'program download',
    'décodage de charge cachée':
        'decoding of a hidden payload',
    'contrôle du système via WScript/ActiveX':
        'system control through WScript/ActiveX',
    'outil système détourné (LOLBin)':
        'misused system tool (LOLBin)',
    "tentative de désactiver l'antivirus":
        'attempt to disable the antivirus',
    'installation au démarrage':
        'installation at startup',
    'suppression des sauvegardes (rançongiciel)':
        'deletion of backups (ransomware)',
    'VirusTotal (empreinte)':
        'VirusTotal (hash)',
    'Signatures locales':
        'Local signatures',
    "Analyse d'archive":
        'Archive analysis',
    '{n} élément(s)':
        '{n} item(s)',
    'Analyse Office':
        'Office analysis',
    'document OLE':
        'OLE document',
    'Programme Windows (exécutable)':
        'Windows program (executable)',
    "Un programme peut modifier votre ordinateur : ne l'ouvrez que s'il provient d'un éditeur de confiance.":
        'A program can change your computer: only open it if it comes from a trusted publisher.',
    "Analyse d'exécutable":
        'Executable analysis',
    'Une page enregistrée qui demande un mot de passe est typique des pièces jointes de phishing.':
        'A saved page asking for a password is typical of phishing attachments.',
    'Commandes dangereuses dans le script':
        'Dangerous commands in the script',
    'Comportements : {list}.':
        'Behaviours: {list}.',
    'téléchargé depuis Internet':
        'downloaded from the Internet',
    'Fichier introuvable':
        'File not found',
    "Le fichier a été supprimé ou déplacé avant l'analyse (il a peut-être été bloqué par l'antivirus du système).":
        'The file was deleted or moved before the scan (it may have been blocked by the system antivirus).',
    'Signature malveillante connue : {name}':
        'Known malicious signature: {name}',
    "L'empreinte SHA-256 du fichier correspond à une menace répertoriée.":
        'The SHA-256 hash of the file matches a known threat.',
    'Analyse PDF':
        'PDF analysis',
    'mots-clés, JavaScript, actions, liens':
        'keywords, JavaScript, actions, links',
    'Analyse partielle':
        'Partial analysis',
    'Seuls les {n} premiers Mo ont été analysés en profondeur.':
        'Only the first {n} MB were analysed in depth.',
    "Nom de fichier truqué (caractère d'inversion)":
        'Spoofed file name (right-to-left override)',
    "Le nom contient un caractère invisible qui inverse l'affichage de l'extension pour faire passer un programme pour un document.":
        'The name contains an invisible character that reverses how the extension is displayed, to make a program look like a document.',
    'Double extension trompeuse':
        'Misleading double extension',
    "« {name} » se fait passer pour un fichier .{fake} mais c'est en réalité un fichier .{ext} exécutable.":
        '“{name}” pretends to be a .{fake} file but is actually an executable .{ext} file.',
    'Extension cachée par des espaces':
        'Extension hidden by spaces',
    'De nombreux espaces repoussent la vraie extension hors de la vue.':
        'Many spaces push the real extension out of view.',
    'Programme déguisé':
        'Disguised program',
    'Ce fichier .{ext} est en réalité un programme Windows (exécutable).':
        'This .{ext} file is actually a Windows program (executable).',
    'macros, modèles distants, DDE':
        'macros, remote templates, DDE',
    'Programme Java (JAR)':
        'Java program (JAR)',
    "L'archive contient du code Java exécutable.":
        'The archive contains executable Java code.',
    'Archive protégée par mot de passe':
        'Password-protected archive',
    'Le contenu chiffré ne peut pas être analysé : technique fréquente pour échapper aux antivirus.':
        'Encrypted content cannot be scanned: a common technique to evade antivirus software.',
    'Bombe de décompression possible':
        'Possible decompression bomb',
    "Le contenu décompressé est démesuré par rapport à la taille de l'archive.":
        'The decompressed content is disproportionate to the size of the archive.',
    'Archive contenant des fichiers exécutables':
        'Archive containing executable files',
    'Éléments à risque : {list}.':
        'Risky items: {list}.',
    'Macros Excel 4.0 (XLM)':
        'Excel 4.0 macros (XLM)',
    'Feuilles de macros anciennes, très utilisées par les logiciels malveillants.':
        'Legacy macro sheets, widely used by malware.',
    'Objet Équation (CVE-2017-11882)':
        'Equation object (CVE-2017-11882)',
    'Objet utilisé par une faille très exploitée de Microsoft Office.':
        'Object used by a heavily exploited Microsoft Office vulnerability.',
    'Macro malveillante probable':
        'Probable malicious macro',
    'Une macro se lance automatiquement ({auto}) et utilise des fonctions dangereuses ({funcs}).':
        'A macro runs automatically ({auto}) and uses dangerous functions ({funcs}).',
    'Programme compressé ou chiffré':
        'Packed or encrypted program',
    'Entropie élevée ({value}/8) : le code est peut-être compacté pour masquer son contenu.':
        'High entropy ({value}/8): the code may be packed to hide its content.',
    'Comportements suspects dans le programme':
        'Suspicious behaviour in the program',
    'Chaînes trouvées : {list}.':
        'Strings found: {list}.',
    'Raccourci lançant une commande cachée':
        'Shortcut launching a hidden command',
    'Ce raccourci exécute un interpréteur de commandes : technique classique de logiciel malveillant.':
        'This shortcut runs a command interpreter: a classic malware technique.',
    'Raccourci Windows téléchargé':
        'Downloaded Windows shortcut',
    "Un fichier .lnk reçu d'Internet est inhabituel.":
        'A .lnk file received from the Internet is unusual.',
    'Formulaire de mot de passe dans un fichier local':
        'Password form in a local file',
    'Contrebande HTML (HTML smuggling)':
        'HTML smuggling',
    'La page reconstruit et télécharge un fichier caché dans son code.':
        'The page rebuilds and downloads a file hidden in its code.',
    'Redirection automatique':
        'Automatic redirection',
    'La page renvoie immédiatement vers un site externe.':
        'The page immediately redirects to an external site.',
    'Image SVG contenant du script':
        'SVG image containing script',
    'Une image ne devrait pas exécuter de code.':
        'An image should not run code.',
    'Objet intégré à exécution automatique (RTF)':
        'Embedded object with automatic execution (RTF)',
    'Le document contient un objet OLE mis à jour automatiquement.':
        'The document contains an automatically updated OLE object.',
    'Origine du fichier':
        'File origin',
    'Le fichier provient de {url} : {reasons}.':
        'The file comes from {url}: {reasons}.',
    'non disponible sur ce système':
        'not available on this system',
    'menace':
        'threat',
    'Microsoft Defender : {name}':
        'Microsoft Defender: {name}',
    'Le moteur antivirus de Windows a identifié ce fichier comme malveillant.':
        'The Windows antivirus engine identified this file as malicious.',
    'clé API non configurée':
        'API key not configured',
    'Accès refusé au fichier':
        'Access to the file denied',
    "Le fichier est verrouillé (il est peut-être bloqué par l'antivirus).":
        'The file is locked (it may be blocked by the antivirus).',
    'Lecture impossible':
        'Unable to read',
    'Fichier de test antivirus EICAR':
        'EICAR antivirus test file',
    'Ce fichier contient la signature de test EICAR, détectée par tous les antivirus.':
        'This file contains the EICAR test signature, detected by every antivirus.',
    'Type de fichier incohérent':
        'Inconsistent file type',
    'Le fichier .{ext} est en réalité une archive.':
        'The .{ext} file is actually an archive.',
    'Archive endommagée':
        'Damaged archive',
    "L'archive ne peut pas être lue correctement (structure invalide).":
        'The archive cannot be read correctly (invalid structure).',
    'Macro exécutée automatiquement':
        'Macro executed automatically',
    "Le document lance une macro à l'ouverture ({auto}).":
        'The document runs a macro when opened ({auto}).',
    'Les données sont envoyées vers {url}.':
        'The data is sent to {url}.',
    'Source du téléchargement dangereuse':
        'Dangerous download source',
    'Source du téléchargement suspecte':
        'Suspicious download source',
    "Page d'origine dangereuse":
        'Dangerous origin page',
    "Page d'origine suspecte":
        'Suspicious origin page',
    'aucune menace trouvée':
        'no threat found',
    'Page web déguisée en document':
        'Web page disguised as a document',
    'Le fichier .{ext} est en réalité une page HTML.':
        'The .{ext} file is actually an HTML page.',
    "Programme déguisé dans l'archive":
        'Disguised program in the archive',
    '« {name} » utilise une double extension trompeuse.':
        '“{name}” uses a misleading double extension.',
    "Chargement d'un modèle ou objet distant":
        'Loading of a remote template or object',
    "À l'ouverture, le document télécharge du contenu depuis « {target} » (technique d'injection de modèle).":
        'When opened, the document downloads content from “{target}” (template injection technique).',
    'Champ DDE (exécution de commande)':
        'DDE field (command execution)',
    'Le document contient un champ DDE qui peut lancer une commande.':
        'The document contains a DDE field that can run a command.',
    'Macro utilisant des fonctions sensibles':
        'Macro using sensitive functions',
    'Fonctions : {list}.':
        'Functions: {list}.',
    'Le document contient des macros':
        'The document contains macros',
    "N'activez pas les macros si vous n'attendiez pas ce document.":
        'Do not enable macros if you were not expecting this document.',
    "Fichier supprimé par l'antivirus":
        'File removed by the antivirus',
    "Le fichier a disparu pendant l'analyse : il a probablement été mis en quarantaine par Windows.":
        'The file disappeared during the scan: it was probably quarantined by Windows.',
    'fichier retiré':
        'file removed',
    'fichier inconnu de VirusTotal':
        'file unknown to VirusTotal',
    'Logiciel malveillant répertorié (MalwareBazaar)':
        'Known malware (MalwareBazaar)',
    'Famille : {name}.':
        'Family: {name}.',
    'empreinte inconnue':
        'unknown hash',
    'Type de fichier à haut risque (.{ext})':
        'High-risk file type (.{ext})',
    "Ce type de fichier exécute du code dès qu'on l'ouvre et est rarement échangé légitimement.":
        'This type of file runs code as soon as it is opened and is rarely exchanged legitimately.',
    '{title} (dans {name})':
        '{title} (in {name})',
    '{n} antivirus détectent ce fichier (VirusTotal)':
        '{n} antivirus engines detect this file (VirusTotal)',
    '{n} détections':
        '{n} detections',
    'Détection multi-moteurs.':
        'Multi-engine detection.',
    'Détection isolée sur VirusTotal':
        'Isolated detection on VirusTotal',
    '{mal} moteur(s) malveillant, {sus} suspect(s).':
        '{mal} malicious engine(s), {sus} suspicious.',
    'aucune détection':
        'no detection',
    'inconnue':
        'unknown',
    'Image disque (ISO)':
        'Disk image (ISO)',
    'Les fichiers ISO servent souvent à contourner les protections de Windows pour livrer un programme malveillant.':
        'ISO files are often used to bypass Windows protections and deliver malware.',
    'Archive compressée':
        'Compressed archive',
    "Ce format d'archive n'est pas décompressé par CyberWitch ; l'analyse antivirus du système reste active.":
        'This archive format is not unpacked by CyberWitch; the system antivirus scan remains active.',
    # --- cyberwitch/engines/pdf_analyzer.py
    "JavaScript exécuté automatiquement à l'ouverture":
        'JavaScript executed automatically when opened',
    'Le document lance du code dès son ouverture (/OpenAction ou /AA + /JavaScript), un mécanisme typique des PDF piégés.':
        'The document runs code as soon as it is opened (/OpenAction or /AA + /JavaScript), a typical mechanism of booby-trapped PDFs.',
    'Action « Launch » : peut lancer un programme':
        '“Launch” action: can start a program',
    "Le PDF contient une action capable d'exécuter une commande ou un fichier sur l'ordinateur.":
        'The PDF contains an action able to run a command or a file on the computer.',
    "Technique d'exploitation connue détectée":
        'Known exploitation technique detected',
    'Code JavaScript correspondant à des failles connues des lecteurs PDF : {list}.':
        'JavaScript code matching known PDF reader vulnerabilities: {list}.',
    'Mots-clés PDF dissimulés':
        'Hidden PDF keywords',
    'Des commandes sensibles sont encodées pour échapper aux antivirus : {list}.':
        'Sensitive commands are encoded to evade antivirus software: {list}.',
    'Contenu multimédia actif (RichMedia/Flash)':
        'Active multimedia content (RichMedia/Flash)',
    'Ce type de contenu a été la source de nombreuses failles.':
        'This type of content has been the source of many vulnerabilities.',
    "Ouverture d'un document externe":
        'Opening of an external document',
    "Le PDF peut ouvrir ou importer d'autres fichiers.":
        'The PDF can open or import other files.',
    'Envoi automatique de formulaire':
        'Automatic form submission',
    'Le document peut transmettre les données saisies à un serveur.':
        'The document can send the entered data to a server.',
    'Éléments courants':
        'Common elements',
    'Formulaires et liens sont fréquents dans les PDF légitimes et ne sont pas considérés comme dangereux en eux-mêmes.':
        'Forms and links are common in legitimate PDFs and are not considered dangerous by themselves.',
    'Le document contient du JavaScript':
        'The document contains JavaScript',
    "Du code JavaScript est présent. C'est rare dans un document ordinaire.":
        'JavaScript code is present. This is rare in an ordinary document.',
    'JavaScript obfusqué':
        'Obfuscated JavaScript',
    "Le code est volontairement rendu illisible (eval, fromCharCode, unescape...), une technique d'évasion courante.":
        'The code is deliberately made unreadable (eval, fromCharCode, unescape...), a common evasion technique.',
    "Programme caché à l'intérieur du PDF":
        'Program hidden inside the PDF',
    'Fichier(s) exécutable(s) intégré(s) : {list}.':
        'Embedded executable file(s): {list}.',
    'nom inconnu':
        'unknown name',
    "Fichier joint à l'intérieur du PDF":
        'File attached inside the PDF',
    'Pièce(s) jointe(s) intégrée(s) : {list}.':
        'Embedded attachment(s): {list}.',
    'Lien vers un site dangereux':
        'Link to a dangerous site',
    'Lien vers un site suspect':
        'Link to a suspicious site',
    # --- cyberwitch/engines/phishing.py
    'Liens suspects':
        'Suspicious links',
    'Expéditeur potentiellement usurpé':
        'Potentially spoofed sender',
    'Demandes de données sensibles':
        'Requests for sensitive data',
    'Tentatives de manipulation':
        'Manipulation attempts',
    'Pièces jointes':
        'Attachments',
    'Demande de mot de passe':
        'Password request',
    'Demande de code de sécurité':
        'Security code request',
    'Demande de données bancaires':
        'Banking data request',
    "Demande de pièce d'identité ou de données personnelles":
        'Request for ID document or personal data',
    'Demande de connexion / vérification de compte':
        'Login / account verification request',
    'Urgence artificielle':
        'Artificial urgency',
    'Menace ou peur':
        'Threat or fear',
    'Promesse de gain ou de cadeau':
        'Promise of a gain or a gift',
    "Usurpation d'autorité":
        'Impersonation of an authority',
    'Demande de discrétion':
        'Request for secrecy',
    'Formule de politesse générique':
        'Generic greeting',
    'Demande de paiement inhabituelle':
        'Unusual payment request',
    'Règles anti-phishing':
        'Anti-phishing rules',
    'liens, expéditeur, données sensibles, manipulation':
        'links, sender, sensitive data, manipulation',
    "Adresse d'expéditeur maquillée":
        'Disguised sender address',
    "Le nom affiché « {name} » contient une autre adresse que l'adresse réelle <{addr}>.":
        'The displayed name “{name}” contains a different address than the real one <{addr}>.',
    'Organisation utilisant une messagerie gratuite':
        'Organisation using a free webmail',
    '« {name} » écrit depuis une adresse {domain} : une entreprise utilise son propre domaine.':
        '“{name}” writes from a {domain} address: a company uses its own domain.',
    "Domaine d'expéditeur imitant « {official} »":
        'Sender domain imitating “{official}”',
    '« {domain} » ressemble au domaine officiel de {brand}.':
        '“{domain}” looks like the official domain of {brand}.',
    'Adresse de retour différente':
        'Different return address',
    "Le serveur d'envoi ({server}) ne correspond pas au domaine affiché.":
        'The sending server ({server}) does not match the displayed domain.',
    "Échec de l'authentification DMARC":
        'DMARC authentication failed',
    "Le serveur de réception indique que ce message n'a pas été envoyé par le domaine qu'il prétend représenter.":
        'The receiving server reports that this message was not sent by the domain it claims to represent.',
    'Échec SPF':
        'SPF failed',
    "Le serveur expéditeur n'est pas autorisé par le domaine affiché.":
        'The sending server is not authorised by the displayed domain.',
    'Signature DKIM invalide':
        'Invalid DKIM signature',
    'Le message a pu être modifié ou falsifié.':
        'The message may have been altered or forged.',
    "Authentification de l'expéditeur réussie":
        'Sender authentication passed',
    'SPF/DKIM/DMARC valides (cela ne garantit pas que le contenu soit honnête).':
        'Valid SPF/DKIM/DMARC (this does not guarantee that the content is honest).',
    'Plusieurs leviers psychologiques combinés':
        'Several psychological levers combined',
    'Le message cumule urgence, menace ou promesse : signature classique du phishing.':
        'The message combines urgency, threats or promises: a classic phishing signature.',
    'Les réponses partent vers une autre adresse':
        'Replies go to a different address',
    "Répondre enverra votre message à « {reply} » et non à l'expéditeur affiché ({addr}).":
        'Replying will send your message to “{reply}” and not to the displayed sender ({addr}).',
    'Phrase relevée : « {quote} »':
        'Phrase found: “{quote}”',
    'Lien dangereux':
        'Dangerous link',
    'Pièce jointe HTML':
        'HTML attachment',
    '« {name} » : les pages web en pièce jointe servent souvent de faux formulaires de connexion.':
        '“{name}”: web pages sent as attachments are often fake login forms.',
    'Expéditeur se faisant passer pour « {brand} »':
        'Sender impersonating “{brand}”',
    "Le message affiche « {name} » mais a été envoyé depuis « {domain} », qui n'appartient pas à {brand}.":
        'The message displays “{name}” but was sent from “{domain}”, which does not belong to {brand}.',
    'Lien suspect':
        'Suspicious link',
    'Lien trompeur':
        'Misleading link',
    'Le texte affiche « {shown} » mais le lien mène vers « {real} ».':
        'The text shows “{shown}” but the link leads to “{real}”.',
    '{title} (pièce jointe {name})':
        '{title} (attachment {name})',
    # --- cyberwitch/engines/threat_intel.py
    'mise à jour impossible : {error}':
        'update failed: {error}',
    "fichier trop volumineux pour l'envoi direct (max 32 Mo)":
        'file too large for direct upload (max 32 MB)',
    'flux vide ou invalide ({url})':
        'empty or invalid feed ({url})',
    # --- cyberwitch/engines/url_scanner.py
    'Analyse heuristique':
        'Heuristic analysis',
    'Flux OpenPhish':
        'OpenPhish feed',
    '{n} URL connues':
        '{n} known URLs',
    'règles locales CyberWitch':
        'CyberWitch local rules',
    'Lien contenant du code':
        'Link containing code',
    "Un lien « javascript: » exécute du code au lieu d'ouvrir une page.":
        'A “javascript:” link runs code instead of opening a page.',
    'Page cachée dans le lien (data:)':
        'Page hidden in the link (data:)',
    'Les liens « data: » embarquent une page entière, technique utilisée pour contourner les filtres anti-phishing.':
        '“data:” links embed a whole page, a technique used to bypass anti-phishing filters.',
    'Adresse non vérifiable':
        'Address cannot be checked',
    'Seules les adresses web (http/https) avec un nom de domaine sont analysées.':
        'Only web addresses (http/https) with a domain name are analysed.',
    'schéma non web':
        'not a web scheme',
    'Domaine réputé':
        'Reputable domain',
    '{domain} est un domaine connu.':
        '{domain} is a well-known domain.',
    "Identifiants cachés dans l'adresse":
        'Credentials hidden in the address',
    'Le symbole « @ » masque la vraie destination : le navigateur ira sur « {host} » et non sur le texte placé avant.':
        'The “@” symbol hides the real destination: the browser will go to “{host}” and not to the text placed before it.',
    "Adresse IP au lieu d'un nom de domaine":
        'IP address instead of a domain name',
    'Les sites légitimes utilisent un nom de domaine ; une adresse IP brute sert souvent à héberger des pages piégées.':
        'Legitimate sites use a domain name; a raw IP address is often used to host booby-trapped pages.',
    'Domaine internationalisé (punycode)':
        'Internationalised domain (punycode)',
    'Usurpation possible de la marque « {brand} »':
        'Possible impersonation of the “{brand}” brand',
    "Le nom « {brand} » apparaît dans « {host} », mais ce n'est pas un domaine officiel de {brand}. Le vrai propriétaire du site est « {reg} ».":
        'The name “{brand}” appears in “{host}”, but it is not an official {brand} domain. The real owner of the site is “{reg}”.',
    'Domaine imitant « {official} »':
        'Domain imitating “{official}”',
    '« {reg} » ressemble fortement au domaine officiel de {brand} (typosquatting).':
        '“{reg}” closely resembles the official domain of {brand} (typosquatting).',
    'Hébergement gratuit souvent détourné':
        'Free hosting often abused',
    'Le site est hébergé sur « {platform} », un service gratuit fréquemment utilisé pour des pages de phishing éphémères.':
        'The site is hosted on “{platform}”, a free service frequently used for short-lived phishing pages.',
    'Lien raccourci':
        'Shortened link',
    "La destination réelle est cachée derrière un raccourcisseur d'URL.":
        'The real destination is hidden behind a URL shortener.',
    'Extension de domaine à risque (.{tld})':
        'Risky domain extension (.{tld})',
    'Les domaines en .{tld} sont très souvent utilisés dans des campagnes malveillantes.':
        '.{tld} domains are very often used in malicious campaigns.',
    'Nombre inhabituel de sous-domaines':
        'Unusual number of subdomains',
    'Un nom de domaine très long et imbriqué peut cacher le vrai propriétaire.':
        'A very long, nested domain name can hide the real owner.',
    'Nom de domaine inhabituellement long ou découpé':
        'Unusually long or fragmented domain name',
    'Les domaines générés automatiquement sont typiques des sites piégés.':
        'Automatically generated domains are typical of booby-trapped sites.',
    'Port réseau inhabituel ({port})':
        'Unusual network port ({port})',
    "Les sites grand public n'utilisent pas ce port.":
        'Mainstream websites do not use this port.',
    'Page de connexion ou de paiement suspecte':
        'Suspicious login or payment page',
    "L'adresse contient des mots comme « {word} » sur un domaine non officiel.":
        'The address contains words such as “{word}” on a non-official domain.',
    "Téléchargement direct d'un fichier .{ext}":
        'Direct download of a .{ext} file',
    "Ce lien télécharge un programme ou script qui peut s'exécuter sur votre ordinateur.":
        'This link downloads a program or script that can run on your computer.',
    "Chemin d'adresse obfusqué":
        'Obfuscated address path',
    'La présence de « // » dans le chemin est utilisée pour tromper la lecture.':
        'The presence of “//” in the path is used to mislead the reader.',
    'Adresse fortement encodée':
        'Heavily encoded address',
    "Beaucoup de caractères encodés rendent l'adresse illisible.":
        'Many encoded characters make the address unreadable.',
    'flux non encore téléchargé':
        'feed not downloaded yet',
    'Site de phishing signalé (OpenPhish)':
        'Reported phishing site (OpenPhish)',
    'Cette adresse figure dans la liste des sites de phishing actifs.':
        'This address is on the list of active phishing sites.',
    'Adresse mal formée':
        'Malformed address',
    "L'adresse ne respecte pas le format d'une URL valide.":
        'The address does not follow the format of a valid URL.',
    "Le domaine s'affiche « {decoded} ».":
        'The domain is displayed as “{decoded}”.',
    "Il mélange des alphabets différents : technique d'usurpation visuelle.":
        'It mixes different alphabets: a visual spoofing technique.',
    "Vérifiez qu'il ne s'agit pas d'une imitation visuelle.":
        'Make sure it is not a visual imitation.',
    'Page sensible sans chiffrement':
        'Sensitive page without encryption',
    "La page semble demander des informations mais n'utilise pas HTTPS : les données circulent en clair.":
        'The page seems to request information but does not use HTTPS: the data travels in clear text.',
    'Connexion non chiffrée (HTTP)':
        'Unencrypted connection (HTTP)',
    'Les échanges avec ce site ne sont pas protégés par HTTPS.':
        'Exchanges with this site are not protected by HTTPS.',
    'Domaine signalé pour phishing (OpenPhish)':
        'Domain reported for phishing (OpenPhish)',
    "D'autres pages de ce domaine sont répertoriées comme phishing actif.":
        'Other pages of this domain are listed as active phishing.',
    'Redirection vers un autre site':
        'Redirect to another site',
    'Le lien renvoie automatiquement vers « {host} ».':
        'The link automatically redirects to “{host}”.',
    'Signalé par Google Safe Browsing':
        'Reported by Google Safe Browsing',
    'Menaces : {list}':
        'Threats: {list}',
    'aucune correspondance':
        'no match',
    'URL jamais analysée':
        'URL never analysed',
    'Site de distribution de malware (URLhaus)':
        'Malware distribution site (URLhaus)',
    'Menace : {threat}.':
        'Threat: {threat}.',
    '{n} moteurs VirusTotal signalent ce site':
        '{n} VirusTotal engines flag this site',
    'Plusieurs éditeurs de sécurité classent ce site comme malveillant.':
        'Several security vendors classify this site as malicious.',
    'Signalement isolé sur VirusTotal':
        'Isolated report on VirusTotal',
    '{n} signalements':
        '{n} reports',
    # --- cyberwitch/services/quarantine.py
    "Le fichier n'existe plus (déjà supprimé ou déplacé).":
        'The file no longer exists (already deleted or moved).',
    'Élément introuvable dans la quarantaine.':
        'Item not found in quarantine.',
    '{stem} (restauré){suffix}':
        '{stem} (restored){suffix}',
    'Le fichier mis en quarantaine est introuvable.':
        'The quarantined file cannot be found.',
    'Le fichier est utilisé par un autre programme. Fermez-le puis réessayez.':
        'The file is used by another program. Close it and try again.',
    "Impossible d'isoler le fichier : {error}":
        'Unable to isolate the file: {error}',
    # --- cyberwitch/ui/main_window.py
    'Dashboard':
        'Dashboard',
    'Website Protection':
        'Website Protection',
    'File Protection':
        'File Protection',
    'Phishing Detector':
        'Phishing Detector',
    'Anti-Malware':
        'Anti-Malware',
    'Fuites de données':
        'Data Leaks',
    'Notifications':
        'Notifications',
    'Paramètres':
        'Settings',
    'PROTECTION':
        'PROTECTION',
    'Mettre en quarantaine':
        'Quarantine',
    'Voir les détails':
        'View details',
    'The witch keeps watching!':
        'The witch keeps watching!',
    "CyberWitch continue de vous protéger en arrière-plan. Cliquez sur la citrouille près de l'horloge pour la rouvrir.":
        'CyberWitch keeps protecting you in the background. Click the pumpkin near the clock to reopen it.',
    'The spell failed…':
        'The spell failed…',
    'Quarantaine impossible : {error}':
        'Unable to quarantine: {error}',
    'Voir les recommandations':
        'View recommendations',
    # --- cyberwitch/ui/onboarding.py
    'Bienvenue dans CyberWitch':
        'Welcome to CyberWitch',
    'Bienvenue, voyageur du web':
        'Welcome, web traveller',
    'Votre prénom':
        'Your first name',
    'Autoriser la surveillance de mon dossier Téléchargements\n({folder})':
        'Allow monitoring of my Downloads folder\n({folder})',
    'Lancer CyberWitch avec Windows (protection en arrière-plan)':
        'Start CyberWitch with Windows (background protection)',
    'Activer la protection':
        'Activate protection',
    'YOU BROWSE. WE PROTECT.':
        'YOU BROWSE. WE PROTECT.',
    'CyberWitch est votre sorcière gardienne : elle détecte les menaces invisibles du monde numérique, vous avertit et vous explique comment vous protéger.':
        'CyberWitch is your guardian witch: she detects the invisible threats of the digital world, warns you and explains how to protect yourself.',
    'Comment vous appeler ?':
        'What should we call you?',
    'Vous pourrez modifier ces choix à tout moment dans les Paramètres. CyberWitch ne surveille aucun autre dossier et ne vous demandera jamais de mot de passe.':
        'You can change these choices at any time in Settings. CyberWitch does not monitor any other folder and will never ask for your password.',
    # --- cyberwitch/ui/pages/common.py
    'Manuel':
        'Manual',
    'Navigateur':
        'Browser',
    'Gardien':
        'Guardian',
    'Analyse dossier':
        'Folder scan',
    'Message':
        'Message',
    'En quarantaine':
        'Quarantined',
    'Supprimé':
        'Deleted',
    'Restauré':
        'Restored',
    'Ignoré':
        'Ignored',
    'Confirmer':
        'Confirm',
    'Annuler':
        'Cancel',
    # --- cyberwitch/ui/pages/dashboard.py
    'Menaces détectées':
        'Threats detected',
    'Fichiers analysés':
        'Files scanned',
    'Sites suspects':
        'Suspicious sites',
    'Voir tout  →':
        'See all  →',
    'Gardien des téléchargements':
        'Downloads guardian',
    'Extension navigateur':
        'Browser extension',
    'Base de sites de phishing':
        'Phishing site database',
    'Moteur antivirus Microsoft Defender':
        'Microsoft Defender antivirus engine',
    'Bonsoir':
        'Good evening',
    'Bonjour':
        'Hello',
    '{n} pages vérifiées':
        '{n} pages checked',
    'Votre sécurité est notre priorité.':
        'Your security is our priority.',
    'Vérifier un site':
        'Check a website',
    'Analyser un fichier':
        'Scan a file',
    'Analyser un message':
        'Analyse a message',
    'Dernières notifications':
        'Latest notifications',
    'Alertes récentes de la sorcière gardienne':
        'Recent alerts from the guardian witch',
    'Analyses':
        'Scans',
    'Menaces':
        'Threats',
    'Activité de protection':
        'Protection activity',
    '7 derniers jours':
        'Last 7 days',
    'Modules de protection':
        'Protection modules',
    'Ce qui veille sur vous en ce moment':
        'What is watching over you right now',
    '{hello}, {name} — Bienvenue sur CyberWitch !':
        '{hello}, {name} — Welcome to CyberWitch!',
    '{hello} — Bienvenue sur CyberWitch !':
        '{hello} — Welcome to CyberWitch!',
    '{n} à traiter':
        '{n} to handle',
    '{total} analyse(s) enregistrée(s) cette semaine, dont {threats} menace(s).':
        '{total} scan(s) recorded this week, including {threats} threat(s).',
    'Aucune analyse cette semaine : lancez une vérification pour commencer.':
        'No scans this week: run a check to get started.',
    'Pause':
        'Paused',
    'Aucun dossier autorisé':
        'No authorised folder',
    'Erreur':
        'Error',
    'Service local indisponible : {error}':
        'Local service unavailable: {error}',
    'À jour':
        'Up to date',
    'Vide':
        'Empty',
    '{n} URL actives · mise à jour {when}':
        '{n} active URLs · updated {when}',
    'Téléchargement au prochain accès Internet':
        'Download at next Internet access',
    'Disponible':
        'Available',
    'Désactivé':
        'Disabled',
    'Analyse locale de chaque fichier, sans envoi en ligne':
        'Local scan of every file, nothing sent online',
    'Activez-le dans les paramètres si disponible':
        'Enable it in the settings if available',
    "Aucune alerte pour l'instant":
        'No alerts yet',
    'Les détections des modules de protection apparaîtront ici.':
        'Detections from the protection modules will appear here.',
    'Actif':
        'Active',
    'Inactif':
        'Inactive',
    'Connectée':
        'Connected',
    'En attente':
        'Waiting',
    'Dernier contact : {when}':
        'Last contact: {when}',
    "Installez l'extension (page Website Protection)":
        'Install the extension (Website Protection page)',
    # --- cyberwitch/ui/pages/files.py
    'Document PDF':
        'PDF document',
    'Archive ZIP / document Office':
        'ZIP archive / Office document',
    'Document Office (ancien)':
        'Office document (legacy)',
    'Programme Windows':
        'Windows program',
    'Raccourci Windows':
        'Windows shortcut',
    'Page web':
        'Web page',
    'Image SVG':
        'SVG image',
    'Texte / script':
        'Text / script',
    'Document RTF':
        'RTF document',
    'Image disque':
        'Disk image',
    'Archive RAR':
        'RAR archive',
    'Archive 7-Zip':
        '7-Zip archive',
    'Archive GZIP':
        'GZIP archive',
    'Image / média':
        'Image / media',
    'Fichier binaire':
        'Binary file',
    'Programme Linux':
        'Linux program',
    "Ne l'ouvrez pas. Ce fichier contient de véritables indicateurs de menace : placez-le en quarantaine ou supprimez-le.":
        'Do not open it. This file contains real threat indicators: quarantine or delete it.',
    "Ce fichier présente des caractéristiques suspectes. Une vérification supplémentaire est nécessaire avant de l'ouvrir.":
        'This file has suspicious characteristics. Further verification is required before opening it.',
    "Le fichier n'a pas pu être analysé.":
        'The file could not be analysed.',
    'Déposez un fichier ici':
        'Drop a file here',
    'ou cliquez pour parcourir — PDF, Word, Excel, ZIP, EXE, scripts…':
        'or click to browse — PDF, Word, Excel, ZIP, EXE, scripts…',
    'Analyse de « {name} » en cours… (Microsoft Defender peut prendre quelques secondes)':
        'Scanning “{name}”… (Microsoft Defender may take a few seconds)',
    'A cursed document has been detected!':
        'A cursed document has been detected!',
    'Fichier placé en quarantaine. Retrouvez-le dans Protection Anti-Malware.':
        'File quarantined. You can find it in Anti-Malware Protection.',
    'Fichier supprimé.':
        'File deleted.',
    "Envoi à VirusTotal et analyse par ~70 antivirus (jusqu'à 90 s)…":
        'Uploading to VirusTotal and scanning with ~70 antivirus engines (up to 90 s)…',
    "VirusTotal : {mal} antivirus détectent une menace, {clean} n'ont rien trouvé.":
        'VirusTotal: {mal} antivirus engines detect a threat, {clean} found nothing.',
    'Analyse sécurisée de vos fichiers : PDF, documents Office, archives, scripts et programmes.':
        'Secure analysis of your files: PDFs, Office documents, archives, scripts and programs.',
    'Fonctionnalité 3':
        'Feature 3',
    "Le fichier est analysé sur votre ordinateur : rien n'est envoyé en ligne sans votre accord.":
        'The file is analysed on your computer: nothing is sent online without your consent.',
    'Ce que la sorcière vérifie':
        'What the witch checks',
    'Identité':
        'Identity',
    'Empreinte SHA-256, vrai type du fichier, double extension':
        'SHA-256 hash, real file type, double extension',
    'PDF':
        'PDF',
    'JavaScript automatique, actions Launch, fichiers cachés, exploits connus, liens piégés':
        'Automatic JavaScript, Launch actions, hidden files, known exploits, booby-trapped links',
    'Office':
        'Office',
    'Macros auto-exécutables, modèles distants, champs DDE':
        'Auto-executing macros, remote templates, DDE fields',
    'Archives & scripts':
        'Archives & scripts',
    'Programmes cachés, commandes PowerShell dangereuses':
        'Hidden programs, dangerous PowerShell commands',
    'Origine':
        'Origin',
    "Site d'où le fichier a été téléchargé":
        'Site the file was downloaded from',
    'Antivirus':
        'Antivirus',
    'Microsoft Defender en local ; VirusTotal si configuré':
        'Microsoft Defender locally; VirusTotal if configured',
    "Résultat de l'analyse":
        'Scan result',
    'Nom':
        'Name',
    'Taille':
        'Size',
    'Type':
        'Type',
    'Provenance':
        'Source',
    'Analyses manuelles et détections automatiques.':
        'Manual scans and automatic detections.',
    'Date':
        'Date',
    'Fichier':
        'File',
    'Résultat':
        'Result',
    'Score':
        'Score',
    'Action':
        'Action',
    'Sélectionnez un fichier (pas un dossier).':
        'Select a file (not a folder).',
    "Erreur pendant l'analyse : {error}":
        'Error during the analysis: {error}',
    'Inconnue (pas de marque Internet)':
        'Unknown (no Internet mark)',
    'Supprimer le fichier':
        'Delete the file',
    'Supprimer définitivement « {name} » ? Il ne passera pas par la corbeille et ne pourra pas être récupéré.':
        'Permanently delete “{name}”? It will not go to the Recycle Bin and cannot be recovered.',
    'Supprimer':
        'Delete',
    'Envoyer à VirusTotal':
        'Send to VirusTotal',
    "Le fichier « {name} » va être envoyé à VirusTotal (Google). Les fichiers envoyés peuvent être consultés par des chercheurs en sécurité.\n\nN'envoyez jamais de document personnel ou confidentiel. Continuer ?":
        'The file “{name}” will be sent to VirusTotal (Google). Uploaded files can be viewed by security researchers.\n\nNever send a personal or confidential document. Continue?',
    'Envoyer':
        'Send',
    'VirusTotal : {error}':
        'VirusTotal: {error}',
    "VirusTotal : analyse toujours en cours, relancez l'analyse du fichier dans quelques minutes.":
        'VirusTotal: analysis still in progress, scan the file again in a few minutes.',
    'VirusTotal : {n} moteur(s) signalent « {name} ».':
        'VirusTotal: {n} engine(s) flag “{name}”.',
    'Ne pas ouvrir · supprimer':
        'Do not open · delete',
    'Copier SHA-256':
        'Copy SHA-256',
    'Envoyer à VirusTotal…':
        'Send to VirusTotal…',
    'Quarantaine impossible':
        'Unable to quarantine',
    'Suppression impossible':
        'Unable to delete',
    'A cursed file has been detected!':
        'A cursed file has been detected!',
    'A monster is hiding!':
        'A monster is hiding!',
    # --- cyberwitch/ui/pages/leaks.py
    'Vérifier':
        'Check',
    'Surveiller cette adresse':
        'Monitor this address',
    'linkedin.com, adobe.com, canva.com…':
        'linkedin.com, adobe.com, canva.com…',
    'Surveiller ce service':
        'Monitor this service',
    'Vérifier maintenant':
        'Check now',
    "Recherche de l'adresse dans les fuites connues…":
        'Searching for the address in known breaches…',
    'Source : {source}.':
        'Source: {source}.',
    'Consultation du catalogue des fuites…':
        'Searching the breach catalogue…',
    'Source : catalogue public Have I Been Pwned.':
        'Source: public Have I Been Pwned catalogue.',
    'Recommandations':
        'Recommendations',
    '« {value} » est maintenant surveillé (vérification quotidienne).':
        '“{value}” is now monitored (daily check).',
    'Arrêter la surveillance':
        'Stop monitoring',
    'Ne plus surveiller « {value} » ?':
        'Stop monitoring “{value}”?',
    'Arrêter':
        'Stop',
    'Protection contre les fuites de données':
        'Data Leak Protection',
    'Surveillance de vos informations personnelles dans les fuites de données connues. Aucun mot de passe ne vous sera jamais demandé.':
        'Monitoring of your personal information in known data breaches. You will never be asked for a password.',
    'Fonctionnalité 6':
        'Feature 6',
    'Mon adresse e-mail a-t-elle fuité ?':
        'Has my e-mail address leaked?',
    "Seule l'adresse est envoyée à une source reconnue (XposedOrNot, ou Have I Been Pwned si configuré).":
        'Only the address is sent to a recognised source (XposedOrNot, or Have I Been Pwned if configured).',
    "Un service que j'utilise a-t-il été piraté ?":
        'Has a service I use been hacked?',
    'Comparaison avec le catalogue public des fuites vérifiées (Have I Been Pwned).':
        'Comparison with the public catalogue of verified breaches (Have I Been Pwned).',
    'Surveillance continue':
        'Continuous monitoring',
    "Vérification automatique une fois par jour : vous êtes averti dès qu'une nouvelle fuite vous concerne.":
        'Automatic check once a day: you are warned as soon as a new breach concerns you.',
    'Vérification impossible : {error}':
        'Unable to check: {error}',
    'Fuite de données détectée !':
        'Data breach detected!',
    'Votre adresse {addr} apparaît dans {n} base(s) compromise(s).':
        'Your address {addr} appears in {n} compromised database(s).',
    'Aucune fuite connue':
        'No known breach',
    "{addr} n'apparaît dans aucune fuite répertoriée par {source}.":
        '{addr} does not appear in any breach listed by {source}.',
    'Saisissez un nom de domaine, par exemple linkedin.com.':
        'Enter a domain name, for example linkedin.com.',
    'Ce service a subi une fuite de données !':
        'This service suffered a data breach!',
    '{domain} figure dans {n} fuite(s) vérifiée(s). Si vous aviez un compte à cette date, vos données ont pu être exposées.':
        '{domain} appears in {n} verified breach(es). If you had an account at that time, your data may have been exposed.',
    'Aucune fuite répertoriée pour {domain}.':
        'No breach listed for {domain}.',
    'Ne plus surveiller':
        'Stop monitoring',
    'Surveillance':
        'Monitoring',
    'Mots de passe exposés':
        'Passwords exposed',
    'Mots de passe':
        'Passwords',
    'Cartes bancaires':
        'Credit cards',
    'Numéros de compte bancaire':
        'Bank account numbers',
    "Pièces d'identité":
        'Government issued IDs',
    'Questions de sécurité':
        'Security questions and answers',
    'Rien à signaler':
        'Nothing to report',
    'Continuez à utiliser des mots de passe uniques.':
        'Keep using unique passwords.',
    'Nom de domaine invalide.':
        'Invalid domain name.',
    "Aucune adresse ni service surveillé pour l'instant. Utilisez « Surveiller » ci-dessus.":
        'No address or service monitored yet. Use “Monitor” above.',
    'vérifié {when}':
        'checked {when}',
    '{n} fuite(s)':
        '{n} breach(es)',
    'Aucune fuite':
        'No breach',
    # --- cyberwitch/ui/pages/malware.py
    'Terminé : {total} fichier(s) — {dangerous} dangereux, {suspicious} suspect(s), {clean} sans menace détectée.':
        'Done: {total} file(s) — {dangerous} dangerous, {suspicious} suspicious, {clean} with no threat detected.',
    'Scanner mes Téléchargements':
        'Scan my Downloads',
    'Autre dossier…':
        'Other folder…',
    'Astuce : cochez « Mise en quarantaine automatique » dans les paramètres pour isoler sans attendre les fichiers jugés dangereux.':
        'Tip: tick “Automatic quarantine” in the settings to isolate files judged dangerous without waiting.',
    'Dossier à surveiller':
        'Folder to monitor',
    'Dossier à analyser':
        'Folder to scan',
    'Analyse de {path}…':
        'Scanning {path}…',
    '{done} / {total} fichier(s) analysé(s)…':
        '{done} / {total} file(s) scanned…',
    'Protection Anti-Malware':
        'Anti-Malware Protection',
    'Détection des fichiers malveillants : le gardien surveille vos téléchargements en temps réel, même fenêtre fermée.':
        'Detection of malicious files: the guardian watches your downloads in real time, even with the window closed.',
    'Fonctionnalités 5 & 7':
        'Features 5 & 7',
    'Chaque nouveau fichier est analysé dès la fin de son téléchargement.':
        'Every new file is scanned as soon as its download is complete.',
    'Dossiers autorisés (seuls ces dossiers sont surveillés) :':
        'Authorised folders (only these folders are monitored):',
    'Ajouter un dossier':
        'Add a folder',
    'Retirer':
        'Remove',
    'Analyse complète':
        'Full scan',
    "Analysez tout le contenu d'un dossier (analyse locale, sans envoi en ligne).":
        'Scan the entire content of a folder (local scan, nothing sent online).',
    'Quarantaine':
        'Quarantine',
    "Fichiers neutralisés : ils ne peuvent ni s'exécuter ni être ouverts.":
        'Neutralised files: they can neither run nor be opened.',
    'Raison':
        'Reason',
    "Emplacement d'origine":
        'Original location',
    'Restaurer':
        'Restore',
    'Supprimer définitivement':
        'Delete permanently',
    'Détections du gardien':
        'Guardian detections',
    'Fichiers analysés automatiquement.':
        'Automatically scanned files.',
    'Ignorer (je fais confiance)':
        'Ignore (I trust it)',
    'En pause':
        'Paused',
    'Dossier introuvable':
        'Folder not found',
    "{path} n'existe pas.":
        '{path} does not exist.',
    'Erreur : {error}':
        'Error: {error}',
    'Analyse interrompue. ':
        'Scan interrupted. ',
    "Sélectionnez d'abord un fichier dans la liste.":
        'First select a file in the list.',
    'Restaurer le fichier':
        'Restore the file',
    "Restaurer ce fichier à son emplacement d'origine ? Ne le faites que si vous êtes certain qu'il est sans danger.":
        'Restore this file to its original location? Only do so if you are certain it is safe.',
    'Fichier restauré':
        'File restored',
    'Le fichier a été restauré :\n{path}':
        'The file has been restored:\n{path}',
    'Suppression définitive':
        'Permanent deletion',
    'Supprimer définitivement ce fichier ? Il ne pourra pas être récupéré.':
        'Permanently delete this file? It cannot be recovered.',
    'Détections':
        'Detections',
    'Actif — {n} dossier(s) sous surveillance':
        'Active — {n} folder(s) monitored',
    'Restauration impossible':
        'Unable to restore',
    'Aucun dossier valide à surveiller':
        'No valid folder to monitor',
    # --- cyberwitch/ui/pages/notifications.py
    'A haunted website detected!':
        'A haunted website detected!',
    'Ce site présente des signes de phishing. Évite de communiquer tes informations personnelles.':
        'This site shows signs of phishing. Do not share your personal information.',
    'Un fichier présente des caractéristiques suspectes. Une vérification supplémentaire est nécessaire.':
        'A file has suspicious characteristics. Further verification is required.',
    'The threat has been defeated!':
        'The threat has been defeated!',
    'Une menace a été identifiée et les recommandations de protection ont été affichées.':
        'A threat was identified and protection recommendations were displayed.',
    'Toutes':
        'All',
    '{n} alerte(s) · {unread} non lue(s)':
        '{n} alert(s) · {unread} unread',
    'Effacer les alertes':
        'Clear alerts',
    "Effacer tout l'historique des alertes ?":
        'Clear the whole alert history?',
    'Effacer':
        'Clear',
    'Aperçu':
        'Preview',
    'Security Notifications':
        'Security Notifications',
    'Alertes et recommandations en temps réel, même quand la fenêtre de CyberWitch est fermée.':
        'Real-time alerts and recommendations, even when the CyberWitch window is closed.',
    'Fonctionnalité 7':
        'Feature 7',
    "Les trois niveaux d'alerte":
        'The three alert levels',
    "Chaque détection déclenche une alerte d'Halloween adaptée à sa gravité.":
        'Each detection triggers a Halloween alert matching its severity.',
    'Tout marquer comme lu':
        'Mark all as read',
    'Historique des alertes':
        'Alert history',
    ' (aperçu)':
        ' (preview)',
    'Aucune alerte':
        'No alerts',
    'La sorcière veille : rien à signaler pour ce filtre.':
        'The witch is watching: nothing to report for this filter.',
    # --- cyberwitch/ui/pages/phishing.py
    "Ce message présente plusieurs signes d'hameçonnage. Ne cliquez sur aucun lien, n'ouvrez pas les pièces jointes et ne répondez pas.":
        'This message shows several signs of phishing. Do not click any link, do not open attachments and do not reply.',
    "Ce message contient des éléments suspects. Contactez l'organisme concerné par un moyen officiel (site tapé à la main, numéro habituel) pour vérifier.":
        'This message contains suspicious elements. Contact the organisation concerned through an official channel (website typed by hand, usual phone number) to check.',
    'Aucun indicateur de phishing détecté par les règles de CyberWitch. Restez vigilant si le message vous demande une action inhabituelle.':
        "No phishing indicator detected by CyberWitch's rules. Stay alert if the message asks you to do something unusual.",
    "Le message n'a pas pu être analysé.":
        'The message could not be analysed.',
    'Collez ici le message suspect…\n\nCyberWitch ne vous demandera jamais votre mot de passe : ne le collez pas.':
        'Paste the suspicious message here…\n\nCyberWitch will never ask for your password: do not paste it.',
    'Analyser le message':
        'Analyse the message',
    'Importer un e-mail':
        'Import an e-mail',
    'Analyse du message…':
        'Analysing the message…',
    'The witch is trying to steal your identity!':
        'The witch is trying to steal your identity!',
    'RAS':
        'OK',
    'Détection des messages frauduleux : liens piégés, faux expéditeurs, demandes de données et manipulation.':
        'Detection of fraudulent messages: booby-trapped links, fake senders, data requests and manipulation.',
    'Fonctionnalité 4':
        'Feature 4',
    'Analyser un e-mail, un SMS ou un message':
        'Analyse an e-mail, a text message or a chat message',
    'Importer un .eml':
        'Import an .eml file',
    'Exemple de phishing':
        'Phishing example',
    'Diagnostic':
        'Diagnosis',
    'Messages analysés':
        'Analysed messages',
    "Seuls l'objet et l'expéditeur sont conservés, jamais le contenu.":
        'Only the subject and sender are kept, never the content.',
    'Fichier trop volumineux (15 Mo maximum).':
        'File too large (15 MB maximum).',
    "Collez d'abord un message à analyser.":
        'First paste a message to analyse.',
    'De : {sender}':
        'From: {sender}',
    'Objet : {subject}':
        'Subject: {subject}',
    '{n} lien(s) trouvé(s)':
        '{n} link(s) found',
    'Message texte':
        'Text message',
    'Aucun signe relevé.':
        'No sign found.',
    'Lecture impossible : {error}':
        'Unable to read: {error}',
    # --- cyberwitch/ui/pages/settings.py
    'Gratuit · console.cloud.google.com → API « Safe Browsing »':
        'Free · console.cloud.google.com → “Safe Browsing” API',
    'Gratuit (4 requêtes/min) · virustotal.com → profil → API key':
        'Free (4 requests/min) · virustotal.com → profile → API key',
    'Gratuit · auth.abuse.ch (URLhaus + MalwareBazaar)':
        'Free · auth.abuse.ch (URLhaus + MalwareBazaar)',
    'Payant · haveibeenpwned.com/API/Key (sinon XposedOrNot, gratuit)':
        'Paid · haveibeenpwned.com/API/Key (otherwise XposedOrNot, free)',
    'Moteur Microsoft Defender':
        'Microsoft Defender engine',
    'Mettre à jour':
        'Update',
    "Les analyses de fichiers sont faites sur votre ordinateur. Un fichier n'est envoyé à VirusTotal que si vous cliquez sur « Envoyer » et confirmez.":
        'File scans are performed on your computer. A file is only sent to VirusTotal if you click “Send” and confirm.',
    'Seuls les dossiers que vous autorisez sont surveillés, sans sous-dossiers.':
        'Only the folders you authorise are monitored, without subfolders.',
    "L'extension ne transmet les adresses visitées qu'à CyberWitch, sur cet ordinateur (127.0.0.1). Les sites sans menace ne sont pas enregistrés dans l'historique.":
        'The extension only sends visited addresses to CyberWitch, on this computer (127.0.0.1). Sites without threats are not recorded in the history.',
    "Pour les fuites de données, seule l'adresse e-mail est envoyée. CyberWitch ne demande jamais de mot de passe.":
        'For data leaks, only the e-mail address is sent. CyberWitch never asks for a password.',
    "Des messages analysés, seuls l'objet et l'expéditeur sont conservés.":
        'For analysed messages, only the subject and sender are kept.',
    '{n} sites de phishing actifs en base · mise à jour {when}':
        '{n} active phishing sites in the database · updated {when}',
    'Clé enregistrée — saisir pour remplacer':
        'Key saved — type to replace',
    'Supprimer la clé':
        'Delete the key',
    'Supprimer la clé {name} ?':
        'Delete the {name} key?',
    "Effacer l'historique":
        'Clear history',
    'Effacer toutes les analyses, alertes et vérifications de fuites ? La quarantaine et les réglages sont conservés. Action définitive.':
        'Clear all scans, alerts and breach checks? Quarantine and settings are kept. This cannot be undone.',
    'Réglez la protection, les alertes et les services de vérification.':
        'Configure protection, alerts and verification services.',
    'Configuration':
        'Configuration',
    'Profil & langue':
        'Profile & language',
    'Enregistrer':
        'Save',
    'Prénom affiché dans le message de bienvenue':
        'First name shown in the welcome message',
    "Langue de l'interface":
        'Interface language',
    'English ou Français. Les nouvelles analyses et alertes utiliseront cette langue.':
        'English or Français. New scans and alerts will use this language.',
    'Arrière-plan & démarrage':
        'Background & startup',
    'Lancer avec Windows':
        'Start with Windows',
    "CyberWitch démarre discrètement dans la zone de notification et vous protège dès l'ouverture de session.":
        'CyberWitch starts quietly in the notification area and protects you as soon as you log in.',
    'Fermer la fenêtre ne coupe pas la protection : utilisez « Quitter » dans le menu de la citrouille pour arrêter CyberWitch.':
        'Closing the window does not stop protection: use “Quit” in the pumpkin menu to stop CyberWitch.',
    'Protection':
        'Protection',
    'Analyse automatiquement chaque nouveau fichier des dossiers autorisés.':
        'Automatically scans every new file in the authorised folders.',
    'Mise en quarantaine automatique':
        'Automatic quarantine',
    'Isole immédiatement les fichiers jugés dangereux par le gardien.':
        'Immediately isolates files judged dangerous by the guardian.',
    "Analyse locale par l'antivirus de Windows (aucun envoi en ligne).":
        'Local scan by the Windows antivirus (nothing sent online).',
    'Avertir aussi pour les sites suspects':
        'Also warn about suspicious sites',
    "L'extension bloque toujours les sites dangereux ; ceci ajoute un avertissement pour les sites seulement suspects.":
        'The extension always blocks dangerous sites; this adds a warning for sites that are only suspicious.',
    'Mise à jour de la base de phishing':
        'Phishing database update',
    'Télécharge la liste OpenPhish des sites de phishing actifs toutes les 6 heures.':
        'Downloads the OpenPhish list of active phishing sites every 6 hours.',
    'Alertes':
        'Alerts',
    "Alertes Halloween à l'écran":
        'On-screen Halloween alerts',
    "Affiche une alerte animée en bas de l'écran pour chaque menace.":
        'Shows an animated alert at the bottom of the screen for every threat.',
    'Alerter aussi pour les avertissements':
        'Also alert for warnings',
    "Sinon, seuls les dangers déclenchent une alerte à l'écran.":
        'Otherwise, only dangers trigger an on-screen alert.',
    "Son d'alerte":
        'Alert sound',
    "Joue un carillon inquiétant avec l'alerte.":
        'Plays an eerie chime with the alert.',
    "Durée d'affichage":
        'Display duration',
    "Le temps reste figé tant que la souris survole l'alerte.":
        'The timer pauses while the mouse hovers over the alert.',
    'Services de vérification en ligne (optionnels)':
        'Online verification services (optional)',
    'CyberWitch fonctionne sans clé. Ajoutez une clé pour interroger des services supplémentaires. Les clés sont chiffrées avec votre session Windows (DPAPI).':
        'CyberWitch works without any key. Add a key to query additional services. Keys are encrypted with your Windows session (DPAPI).',
    'Confidentialité & permissions':
        'Privacy & permissions',
    'Ouvrir le dossier des données':
        'Open the data folder',
    'Données locales : {path}':
        'Local data: {path}',
    'Coller la clé API':
        'Paste the API key',
    ' Non disponible sur ce système.':
        ' Not available on this system.',
    'Configurée':
        'Configured',
    'Non configurée':
        'Not configured',
    'Démarrage automatique':
        'Automatic startup',
    'Impossible de modifier le démarrage : {error}':
        'Unable to change startup: {error}',
    # --- cyberwitch/ui/pages/website.py
    'Ce site présente des signes de phishing ou de logiciel malveillant. Évitez de le visiter et ne saisissez aucune information.':
        'This site shows signs of phishing or malware. Avoid visiting it and do not enter any information.',
    "Ce site présente des signes suspects. Vérifiez soigneusement l'adresse avant de saisir la moindre information.":
        'This site shows suspicious signs. Check the address carefully before entering any information.',
    "Aucun indicateur de menace n'a été trouvé par les vérifications ci-dessous. Restez attentif : aucune analyse n'est infaillible.":
        'No threat indicator was found by the checks below. Stay alert: no analysis is infallible.',
    "Cette adresse n'a pas pu être analysée.":
        'This address could not be analysed.',
    'Ouvrez chrome://extensions (ou edge://extensions).':
        'Open chrome://extensions (or edge://extensions).',
    'Activez le « Mode développeur ».':
        'Turn on “Developer mode”.',
    "Cliquez sur « Charger l'extension non empaquetée ».":
        'Click “Load unpacked”.',
    'Sélectionnez le dossier « extension » de CyberWitch.':
        'Select the CyberWitch “extension” folder.',
    'La sorcière consulte ses grimoires… (heuristiques, flux de menaces, services en ligne configurés)':
        'The witch is consulting her grimoires… (heuristics, threat feeds, configured online services)',
    'Rapport CyberWitch — {target}':
        'CyberWitch report — {target}',
    'Verdict : {label} ({score}/100)':
        'Verdict: {label} ({score}/100)',
    "Supprimer l'historique des sites vérifiés ? Cette action est définitive.":
        'Delete the history of checked sites? This cannot be undone.',
    'Analyse automatique des sites web : CyberWitch vérifie chaque adresse avant que vous ne poursuiviez.':
        'Automatic website analysis: CyberWitch checks every address before you continue.',
    'Fonctionnalité 2':
        'Feature 2',
    'Vérifier une adresse':
        'Check an address',
    'Collez un lien reçu par message, e-mail ou trouvé sur un réseau social.':
        'Paste a link received by message, e-mail or found on a social network.',
    'Historique des sites vérifiés':
        'History of checked sites',
    'Vos vérifications manuelles et les sites suspects interceptés dans le navigateur.':
        'Your manual checks and the suspicious sites intercepted in the browser.',
    'Adresse':
        'Address',
    'Vérifie automatiquement chaque site que vous ouvrez.':
        'Automatically checks every site you open.',
    'Ouvrir le dossier':
        'Open the folder',
    "Copier l'adresse":
        'Copy the address',
    'Saisissez une adresse à vérifier.':
        'Enter an address to check.',
    'Service local indisponible':
        'Local service unavailable',
    "Le port {port} est occupé ({error}). Fermez l'autre programme puis redémarrez CyberWitch.":
        'Port {port} is in use ({error}). Close the other program and restart CyberWitch.',
    'Extension connectée':
        'Extension connected',
    'Extension non détectée':
        'Extension not detected',
    'Service local actif sur 127.0.0.1:{port} (accessible uniquement depuis cet ordinateur).':
        'Local service running on 127.0.0.1:{port} (only reachable from this computer).',
    'Copier le rapport':
        'Copy the report',
    'Dernier contact {when}.':
        'Last contact {when}.',
    # --- cyberwitch/ui/tray.py
    'Ouvrir CyberWitch':
        'Open CyberWitch',
    'Vérifier un site…':
        'Check a website…',
    'Quitter CyberWitch':
        'Quit CyberWitch',
    'Reprendre la protection':
        'Resume protection',
    'Mettre en pause 1 heure':
        'Pause for 1 hour',
    # --- cyberwitch/ui/widgets.py
    'Critique':
        'Critical',
    'Élevé':
        'High',
    'Moyen':
        'Medium',
    'Faible':
        'Low',
    "à l'instant":
        'just now',
    'il y a {n} min':
        '{n} min ago',
    'il y a {n} h':
        '{n} h ago',
    'o':
        'B',
    'Ko':
        'KB',
    'Mo':
        'MB',
    'Go':
        'GB',
    'Danger !':
        'Danger!',
    'Avertissement !':
        'Warning!',
    'Analyse impossible':
        'Analysis failed',
    'Tous les fichiers (*)':
        'All files (*)',
    'il y a {n} jours':
        '{n} days ago',
    'il y a 1 jour':
        '1 day ago',
    'Vérifications effectuées':
        'Checks performed',
    'Niveau de risque':
        'Risk level',
    'Choisir un fichier':
        'Choose a file',
    'Indicateurs relevés ({n})':
        'Indicators found ({n})',
    # --- added by hand
    'fichier':
        'file',
    "Aucune menace détectée par les analyses listées ci-dessous. Un fichier n'est jamais garanti sain à 100 % : ouvrez-le seulement si vous l'attendiez.":
        'No threat detected by the checks listed below. A file is never guaranteed 100% safe: only open it if you were expecting it.',
    'E-mails (*.eml *.txt);;Tous les fichiers (*)':
        'E-mails (*.eml *.txt);;All files (*)',
    "Collez le texte du message ou importez un e-mail enregistré (.eml). Pour un e-mail complet avec en-têtes : « Afficher l'original » dans Gmail / Outlook.":
        'Paste the message text or import a saved e-mail (.eml). For a complete e-mail with headers: “Show original” in Gmail / Outlook.',
    'Objet / expéditeur':
        'Subject / sender',
    'jamais':
        'never',
    'lun':
        'Mon',
    'mar':
        'Tue',
    'mer':
        'Wed',
    'jeu':
        'Thu',
    'ven':
        'Fri',
    'sam':
        'Sat',
    'dim':
        'Sun',
    'auj.':
        'today',
    'Créé par {author}':
        'Made by {author}',
    'CyberWitch {version} — Créé par {author} · {tagline}':
        'CyberWitch {version} — Made by {author} · {tagline}',
}
