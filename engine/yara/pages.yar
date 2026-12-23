// SPDX-FileCopyrightText: 2026 GuatX
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Ce qu'une page hameçon contient et qu'une page ordinaire ne contient pas. Une règle
// « malicious » exige plusieurs indices réunis dans le MÊME contenu : la documentation, les
// bibliothèques et les sites d'administration portent chacun de ces indices isolément.

private rule Page { condition: content == "document" or content == "script" }

private rule Champ_mot_de_passe
{
    strings:
        $a = /type\s{0,3}=\s{0,3}\\?["']?password/ nocase
        $b = /(getElementById|querySelector)\(["'][^"']{0,20}(passw|pwd)/ nocase
    condition: any of them
}

private rule Commande_a_coller
{
    strings:
        $presse_papiers1 = "clipboard.writeText" nocase
        $presse_papiers2 = /execCommand\(\s{0,3}["']copy/ nocase
        $presse_papiers3 = "clipboardData.setData" nocase
        $commande1 = /powershell(\.exe)?["']?\s[^\r\n]{0,100}(-w(indowstyle)?\s{1,3}(h|1)|-e(nc|c|ncodedcommand)?\s|iex|iwr|irm|invoke-|downloadstring|frombase64)/ nocase
        $commande2 = /mshta(\.exe)?\s{1,3}["']?(https?:|\\\\|vbscript|javascript)/ nocase
        $commande3 = /cmd(\.exe)?\s{1,3}\/[ck]\s[^\r\n]{0,100}(curl|powershell|mshta|certutil|msiexec|start\s)/ nocase
        $commande4 = /msiexec(\.exe)?\s[^\r\n]{0,60}https?:/ nocase
        $commande5 = /(curl|wget)\s[^\r\n|]{0,120}\|\s{0,3}(sudo\s)?(ba|z)?sh\b/ nocase
        $commande6 = /(rundll32|regsvr32)(\.exe)?\s[^\r\n]{0,60}(\\\\|https?:)/ nocase
        $geste1 = /(win(dows)?|⊞)(\s(key|logo key|button))?(<[^>]{0,60}>|\s|&nbsp;){0,4}\+(<[^>]{0,60}>|\s|&nbsp;){0,4}[rx]\b/ nocase
        $geste2 = /touche(s)?\swindows/ nocase
        $geste3 = /(open|ouvr\w{1,3})\s(the\s|le\s|un\s)?terminal/ nocase
    condition:
        any of ($presse_papiers*) and any of ($commande*) and any of ($geste*)
}

rule Commande_a_coller_faux_controle
{
    meta:
        verdict = "malicious"
        description = "Faux contrôle « êtes-vous humain » qui fait coller une commande dans Windows ou un terminal (ClickFix)"
    strings:
        $humain1 = /(not|pas)\s(a|un)\srobot/ nocase
        $humain2 = /verif\w{1,8}\s(that\s)?you('re|\sare)\s(a\s)?human/ nocase
        $humain3 = /human\sverif|vérifi\w{1,8}[^<]{0,30}humain/ nocase
        $humain4 = "captcha" nocase
        $humain5 = "cloudflare" nocase
    condition: Page and Commande_a_coller and any of them
}

rule Commande_a_coller_depuis_la_page
{
    meta:
        verdict = "suspicious"
        description = "La page copie une commande dans le presse-papiers et explique où la coller"
    condition: Page and Commande_a_coller and not Commande_a_coller_faux_controle
}

rule Executable_cache_dans_la_page
{
    meta:
        verdict = "malicious"
        description = "Programme Windows encodé dans la page et remis comme un fichier (HTML smuggling)"
    strings:
        $pe = /TV(qQAAMAAAA|pQAAIAAAA|oAAAAAAAA|pBUlWJ5U|roAAAADh)[A-Za-z0-9+\/]{200}/
        $fichier1 = "createObjectURL" nocase
        $fichier2 = "msSaveOrOpenBlob" nocase
        $fichier3 = /new\s{1,3}(Blob|File)\s{0,3}\(/
        $fichier4 = /\bdownload\s{0,3}=/ nocase
    condition: Page and $pe and any of ($fichier*)
}

rule Archive_cachee_dans_la_page
{
    meta:
        verdict = "suspicious"
        description = "Archive ou image disque encodée dans la page et remise sans clic"
    strings:
        $archive = /["'`](UEsDB[AB]|UmFyIRoH|N3q8ryc)[A-Za-z0-9+\/]{200}/
        $fichier1 = "createObjectURL" nocase
        $fichier2 = /new\s{1,3}(Blob|File)\s{0,3}\(/
        $seul1 = /\.click\(\s{0,3}\)/
        $seul2 = "dispatchEvent"
        $ancien = "msSaveOrOpenBlob" nocase
    condition: content == "document" and $archive and ($ancien or (any of ($fichier*) and any of ($seul*)))
}

rule Vol_identifiants_vers_messagerie
{
    meta:
        verdict = "malicious"
        description = "Mot de passe demandé dans une page qui envoie ses données à un robot Telegram ou un salon Discord"
    strings:
        $telegram1 = /["'`]https?:\/\/api\.telegram\.org\/bot[0-9]{6,12}:[A-Za-z0-9_-]{30,40}/
        $telegram2 = "api.telegram.org/bot"
        $jeton = /["'`][0-9]{8,12}:AA[A-Za-z0-9_-]{32,34}["'`]/
        $discord = /["'`]https?:\/\/(\w{2,8}\.)?discord(app)?\.com\/api\/webhooks\/[0-9]{17,20}\/[A-Za-z0-9_-]{50,80}/
    condition: Page and Champ_mot_de_passe and ($telegram1 or $discord or ($telegram2 and $jeton))
}

rule Envoi_vers_messagerie
{
    meta:
        verdict = "suspicious"
        description = "La page porte le jeton d'un robot Telegram ou d'un salon Discord et peut lui envoyer ce qu'on y saisit"
    strings:
        $telegram1 = /["'`]https?:\/\/api\.telegram\.org\/bot[0-9]{6,12}:[A-Za-z0-9_-]{30,40}/
        $telegram2 = "api.telegram.org/bot"
        $jeton = /["'`][0-9]{8,12}:AA[A-Za-z0-9_-]{32,34}["'`]/
        $discord = /["'`]https?:\/\/(\w{2,8}\.)?discord(app)?\.com\/api\/webhooks\/[0-9]{17,20}\/[A-Za-z0-9_-]{50,80}/
    condition:
        Page and ($telegram1 or $discord or ($telegram2 and $jeton)) and not Vol_identifiants_vers_messagerie
}

rule Victime_reconnue_par_l_adresse
{
    meta:
        verdict = "suspicious"
        description = "Mot de passe demandé dans une page qui décode l'adresse de sa victime depuis le lien"
    strings:
        $a = /atob\(\s{0,3}(decodeURIComponent\(\s{0,3})?(window\.|document\.|self\.|top\.)?location\.(hash|search|href)/
    condition: Page and Champ_mot_de_passe and $a
}

rule Page_qui_empeche_son_examen
{
    meta:
        verdict = "suspicious"
        description = "Mot de passe demandé dans une page qui bloque le clic droit, F12 et le débogueur"
    strings:
        $menu1 = /oncontextmenu\s{0,3}=\s{0,3}["']?\s{0,3}return\sfalse/ nocase
        $menu2 = /addEventListener\(\s{0,3}["']contextmenu["'][^;]{0,120}preventDefault/
        $touche1 = /(keyCode|which)\s{0,3}={2,3}\s{0,3}123\b/
        $touche2 = /["']F12["']/
        $pause = /(setInterval|setTimeout)\([^;]{0,120}debugger/
    condition: content == "document" and Champ_mot_de_passe and any of ($menu*) and any of ($touche*) and $pause
}
