// SPDX-FileCopyrightText: 2026 GuatX
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Fichiers remis par une page. L'extension est choisie par la page : elle ne sert jamais à
// innocenter, seule la structure du fichier dit ce qu'il est.

private rule Fichier { condition: content == "download" }

private rule Programme { condition: uint16(0) == 0x5a4d or uint32be(0) == 0x7f454c46 }

private rule Lance_un_programme
{
    strings:
        $a = "WScript.Shell" ascii wide nocase
        $b = "Shell.Application" ascii wide nocase
        $c = "ShellExecute" ascii wide nocase
        $d = "powershell" ascii wide nocase
        $e = "mshta" ascii wide nocase
        $f = "Win32_Process" ascii wide nocase
    condition: any of them
}

private rule Va_chercher_la_suite
{
    strings:
        $a = "XMLHTTP" ascii wide nocase
        $b = "WinHttpRequest" ascii wide nocase
        $c = "URLDownloadToFile" ascii wide nocase
        $d = "DownloadString" ascii wide nocase
        $e = "DownloadFile" ascii wide nocase
        $f = "Invoke-WebRequest" ascii wide nocase
        $g = "Net.WebClient" ascii wide nocase
        $h = "ADODB.Stream" ascii wide nocase
        $i = /\b(iwr|irm|curl|bitsadmin|certutil)(\.exe)?\s[^\r\n]{0,200}https?:/ ascii wide nocase
    condition: any of them
}

rule Raccourci_lance_un_interpreteur
{
    meta:
        verdict = "malicious"
        description = "Raccourci Windows (.lnk) qui lance un interpréteur de commandes"
    strings:
        $a = /powershell|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|cmd(\.exe)?\s{0,3}\/[ck]/ ascii wide nocase
        $b = "cmd.exe" ascii wide nocase
    condition: Fichier and uint32(0) == 0x4c and uint32(4) == 0x00021401 and any of them
}

rule Script_qui_telecharge_et_execute
{
    meta:
        verdict = "malicious"
        description = "Script Windows qui télécharge un contenu et lance un programme"
    strings:
        $hote1 = "WScript." ascii wide nocase
        $hote2 = "ActiveXObject" ascii wide nocase
        $hote3 = "CreateObject" ascii wide nocase
        $hote4 = "<hta:application" ascii wide nocase
    condition:
        Fichier and not Programme and filesize < 5MB and any of them and Lance_un_programme and Va_chercher_la_suite
}

rule PowerShell_dissimule
{
    meta:
        verdict = "malicious"
        description = "PowerShell lancé sans fenêtre ou en commande encodée, qui télécharge ou décode la suite"
    strings:
        $lance = "powershell" ascii wide nocase
        $cache = /-w(in|indowstyle)?\s{1,3}(h(idden)?|1)\b/ ascii wide nocase
        $encode = /-e(c|nc|ncodedcommand)?\s{1,3}["']?[A-Za-z0-9+\/]{60}/ ascii wide nocase
        $decode = "FromBase64String" ascii wide nocase
    condition:
        Fichier and not Programme and filesize < 5MB and $lance
        and ($encode or ($cache and ($decode or Va_chercher_la_suite)))
}

rule Macro_qui_demarre_seule
{
    meta:
        verdict = "malicious"
        description = "Document Office dont la macro démarre à l'ouverture et lance un programme"
    strings:
        $vba = "_VBA_PROJECT" ascii wide
        $auto = /Auto_?Open|AutoExec|Document_Open|Workbook_Open/ ascii wide nocase
        $shell = /\bShell\b/ ascii
    condition:
        Fichier and uint32be(0) == 0xd0cf11e0 and $vba and $auto and ($shell or Lance_un_programme or Va_chercher_la_suite)
}

rule Document_avec_macro
{
    meta:
        verdict = "suspicious"
        description = "Document Office qui contient une macro"
    strings:
        $ooxml = "vbaProject.bin"
        $vba = "_VBA_PROJECT" ascii wide
    condition:
        Fichier and not Macro_qui_demarre_seule
        and ((uint32be(0) == 0x504b0304 and $ooxml) or (uint32be(0) == 0xd0cf11e0 and $vba))
}

rule RTF_editeur_d_equations
{
    meta:
        verdict = "malicious"
        description = "Document RTF qui charge seul un objet de l'éditeur d'équations, faille connue d'Office"
    strings:
        $objet = "\\objdata" nocase
        $seul = "\\objupdate" nocase
        $nom1 = "4571756174696f6e2e33" nocase
        $nom2 = "Equation.3" nocase
        $classe = "02ce020000000000c000000000000046" nocase
    condition: Fichier and uint32be(0) == 0x7b5c7274 and $objet and $seul and any of ($nom*, $classe)
}

rule RTF_avec_objet
{
    meta:
        verdict = "suspicious"
        description = "Document RTF qui contient un objet incorporé"
    strings:
        $objet = "\\objdata" nocase
    condition: Fichier and uint32be(0) == 0x7b5c7274 and $objet and not RTF_editeur_d_equations
}

rule PDF_lance_un_programme
{
    meta:
        verdict = "malicious"
        description = "PDF qui lance un programme ou ouvre un fichier qu'il contient"
    strings:
        $entete = "%PDF-"
        $lance = /\/Launch\b/
        $quoi = /cmd|powershell|mshta|\.exe|\.js\b|\.vbs/ nocase
        $joint = /exportDataObject\s{0,3}\([^)]{0,200}nLaunch\s{0,3}:\s{0,3}[12]/
    condition: Fichier and $entete in (0..1024) and ($joint or ($lance and $quoi))
}

rule PDF_avec_script_au_demarrage
{
    meta:
        verdict = "info"
        description = "PDF qui exécute du JavaScript à l'ouverture (fréquent dans les formulaires)"
    strings:
        $entete = "%PDF-"
        $script = /\/(JavaScript|JS)\b/
        $debut = /\/(OpenAction|AA)\b/
    condition: Fichier and $entete in (0..1024) and $script and $debut
}

rule OneNote_avec_programme
{
    meta:
        verdict = "malicious"
        description = "Cahier OneNote qui contient un script ou un programme à ouvrir"
    strings:
        $fichier = { e7 16 e3 bd 65 26 11 45 a4 c4 8d 4d 0b 7a 9e ac }
        $pe = { e7 16 e3 bd 65 26 11 45 a4 c4 8d 4d 0b 7a 9e ac [20] 4d 5a }
        $script = /<script|<hta:application|@echo off|WScript\./ nocase
    condition: Fichier and uint32be(0) == 0xe4525c7b and ($pe or ($fichier and ($script or Lance_un_programme)))
}

rule Archive_fausse_extension
{
    meta:
        verdict = "malicious"
        description = "Archive contenant un programme déguisé en document (facture.pdf.exe)"
    strings:
        $a = /PK\x03\x04[\x00-\xff]{26}[^\x00-\x1f]{1,120}\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|html?)[ _]{0,80}\.(exe|scr|pif|com|bat|cmd|js|jse|vbs|vbe|wsf|hta|lnk|msi)/ nocase
    condition: Fichier and uint32be(0) == 0x504b0304 and $a
}

rule Archive_avec_lanceur
{
    meta:
        verdict = "suspicious"
        description = "Petite archive contenant un raccourci ou un script Windows"
    strings:
        $a = /PK\x03\x04[\x00-\xff]{26}[^\x00-\x1f]{1,160}\.(lnk|hta|scr|pif|jse|vbs|vbe|wsf)/ nocase
        $entree = { 50 4b 01 02 }
    condition: Fichier and uint32be(0) == 0x504b0304 and $a and #entree <= 5 and not Archive_fausse_extension
}

rule Archive_a_mot_de_passe
{
    meta:
        verdict = "suspicious"
        description = "Archive chiffrée : son contenu échappe à toute analyse"
    condition: Fichier and uint32be(0) == 0x504b0304 and uint16(6) & 1 == 1
}

rule Image_disque_avec_lanceur
{
    meta:
        verdict = "suspicious"
        description = "Petite image disque contenant un raccourci ou un script Windows"
    strings:
        $a = /\.(lnk|hta|jse|vbs|vbe|wsf)(;1)?/ ascii wide nocase
    condition: Fichier and filesize < 100MB and uint32be(32769) == 0x43443030 and uint8(32773) == 0x31 and $a
}

rule Image_SVG_active
{
    meta:
        verdict = "suspicious"
        description = "Image SVG qui exécute un script ou redirige"
    strings:
        $svg = "<svg" nocase
        $script = /<script/ nocase
        $suite = /atob\s{0,3}\(|eval\s{0,3}\(|fromCharCode|location\s{0,3}(=|\.)|createObjectURL/
    condition: Fichier and filesize < 5MB and $svg in (0..2048) and $script and $suite
}
