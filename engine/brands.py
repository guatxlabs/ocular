# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Marques que l'hameçonnage imite le plus, et les domaines où elles sont chez elles.

Un domaine oublié ici fait prendre la vraie marque pour une imitation : compléter la liste. Ni les
noms qui sont aussi des mots courants (Free, Visa, Chase), ni les logiciels que chacun installe
chez soi (WordPress, GitLab, Outlook sur site) n'y ont leur place ; ni les domaines où une marque
héberge les pages de n'importe qui (`github.io`, `windows.net`), ni ses adresses courtes qui mènent
partout (`lnkd.in`) : on s'y fait passer pour elle."""
from __future__ import annotations

import re
import unicodedata
from typing import NamedTuple, Optional

from engine.page_content import host_of, path_of


class Brand(NamedTuple):
    name: str
    domains: frozenset[str]
    aliases: tuple[str, ...] = ()


def _brand(name: str, domains: str, *aliases: str) -> Brand:
    return Brand(name, frozenset(domains.split()), aliases)


BRANDS: tuple[Brand, ...] = (
    # Achats, services, travail
    _brand("Amazon", "amazon.com amazon.fr amazon.de amazon.es amazon.it amazon.nl amazon.pl amazon.se amazon.ca amazon.in amazon.ae amazon.sa"
           " amazon.eg amazon.sg amazon.ie amazon.com.be amazon.com.br amazon.com.mx amazon.com.au amazon.com.tr amazon.co.uk amazon.co.jp"
           " amazon.co.za amazon.cn amzn.to amzn.eu a.co aws.com aboutamazon.com aboutamazon.fr amazon.jobs"),
    _brand("Fiverr", "fiverr.com fvrr.co"),
    _brand("Upwork", "upwork.com"),
    _brand("Malt", "malt.fr malt.com"),
    _brand("eBay", "ebay.com ebay.fr ebay.de ebay.it ebay.es ebay.nl ebay.pl ebay.ie ebay.at ebay.ch ebay.ca ebay.co.uk ebay.com.au ebay.be"
           " ebay.us ebay.com.hk ebay.com.sg ebay.com.my ebay.ph ebayinc.com"),
    _brand("Vinted", "vinted.com vinted.fr vinted.de vinted.es vinted.it vinted.be vinted.nl vinted.pl vinted.pt vinted.lu vinted.lt vinted.cz"
           " vinted.at vinted.se vinted.dk vinted.fi vinted.ro vinted.hu vinted.sk vinted.gr vinted.hr vinted.ie vinted.co.uk"),
    _brand("leboncoin", "leboncoin.fr leboncoin.com"),
    _brand("Airbnb", "airbnb.com airbnb.fr airbnb.de airbnb.es airbnb.it airbnb.be airbnb.ch airbnb.ca airbnb.nl airbnb.pt airbnb.co.uk"
           " airbnb.com.au airbnb.com.br airbnb.ie airbnb.at airbnb.dk airbnb.se airbnb.no airbnb.fi airbnb.pl airbnb.cz airbnb.gr airbnb.hu"
           " airbnb.mx airbnb.jp airbnb.co.kr airbnb.co.in airbnb.co.nz airbnb.com.sg airbnb.com.hk airbnb.com.tr airbnb.com.ar airbnb.cl abnb.me"),
    _brand("Booking.com", "booking.com"),
    _brand("Netflix", "netflix.com netflix.net nflx.com"),
    _brand("Spotify", "spotify.com spotify.link byspotify.com"),
    _brand("Etsy", "etsy.com etsy.me"),
    _brand("AliExpress", "aliexpress.com aliexpress.us aliexpress.ru"),
    _brand("Cdiscount", "cdiscount.com"),
    # Comptes et outils en ligne
    _brand("Microsoft", "microsoft.com microsoftonline.com live.com office.com office365.com outlook.com msn.com microsoft365.com"
           " onedrive.com azure.com windows.com xbox.com bing.com aka.ms skype.com cloud.microsoft"
           " microsoftonline.us microsoftonline.cn login.windows.net office365.us",
           "Microsoft 365", "Office 365", "OneDrive"),
    _brand("Google", "google.com google.fr google.de google.es google.it google.be google.ch google.ca google.nl google.pt google.pl google.co.uk"
           " google.co.in google.co.jp google.com.br google.com.au google.com.mx google.ie google.lu google.at google.se gmail.com youtube.com"
           " withgoogle.com google g.co google.dev android.com chrome.com", "Gmail", "Google Drive"),
    _brand("Apple", "apple.com icloud.com apple.co me.com apple.news", "iCloud", "Apple ID"),
    _brand("Adobe", "adobe.com adobe.io adobelogin.com acrobat.com", "Adobe Acrobat"),
    _brand("Dropbox", "dropbox.com getdropbox.com"),
    _brand("DocuSign", "docusign.com docusign.net docusign.fr docusign.de docusign.co.uk"),
    _brand("WeTransfer", "wetransfer.com we.tl"),
    _brand("Yahoo", "yahoo.com yahoo.fr yahoo.co.jp yahoo.co.uk yahoo.net"),
    _brand("GitHub", "github.com github.blog git.io"),
    # Réseaux et messageries
    _brand("Facebook", "facebook.com fb.com fb.me messenger.com meta.com facebook.net fb.watch"),
    _brand("Instagram", "instagram.com instagr.am ig.me meta.com facebook.com"),
    _brand("WhatsApp", "whatsapp.com wa.me whatsapp.net"),
    _brand("LinkedIn", "linkedin.com licdn.com"),
    _brand("TikTok", "tiktok.com tiktokv.com"),
    _brand("Discord", "discord.com discord.gg discordapp.com discord.gift discord.media"),
    _brand("Telegram", "telegram.org t.me telegram.me"),
    _brand("Snapchat", "snapchat.com snap.com"),
    _brand("Steam", "steampowered.com steamcommunity.com steamgames.com valvesoftware.com s.team"),
    _brand("Roblox", "roblox.com rbx.com"),
    # Paiement, banque, cryptomonnaie
    _brand("PayPal", "paypal.com paypal.me paypalobjects.com paypal-corp.com py.pl paypal.fr"),
    _brand("Stripe", "stripe.com"),
    _brand("Revolut", "revolut.com revolut.me"),
    _brand("Coinbase", "coinbase.com"),
    _brand("Binance", "binance.com binance.us binance.info"),
    _brand("MetaMask", "metamask.io"),
    _brand("Ledger", "ledger.com ledgerwallet.com"),
    _brand("BNP Paribas", "bnpparibas.com bnpparibas bnpparibas.net bnpparibas.fr"),
    _brand("Crédit Agricole", "credit-agricole.fr credit-agricole.com credit-agricole.it credit-agricole.pl ca-paris.fr"),
    _brand("Société Générale", "societegenerale.fr societegenerale.com sg.fr"),
    _brand("Crédit Mutuel", "creditmutuel.fr creditmutuel.com"),
    _brand("Caisse d'Épargne", "caisse-epargne.fr"),
    _brand("Banque Populaire", "banquepopulaire.fr"),
    _brand("La Banque Postale", "labanquepostale.fr labanquepostale.com"),
    _brand("Boursorama", "boursorama.com boursobank.com boursorama-banque.com", "BoursoBank"),
    _brand("LCL", "lcl.fr lcl.com"),
    # Colis, téléphonie, énergie, administration
    _brand("DHL", "dhl.com dhl.fr dhl.de dhl.it dhl.es dhl.be dhl.nl dhl.co.uk dhl.at dhl.ch dhl.pl dhl.lu dhl.pt dhl"),
    _brand("Chronopost", "chronopost.fr chronopost.com"),
    _brand("La Poste", "laposte.fr laposte.net laposte.com laposte.info lapostegroupe.com"),
    _brand("Colissimo", "colissimo.fr laposte.fr colissimo.com"),
    _brand("Mondial Relay", "mondialrelay.fr mondialrelay.com mondialrelay.be mondialrelay.es"),
    _brand("FedEx", "fedex.com"),
    _brand("Orange", "orange.fr orange.com orange.be orange.es orange.pl orange.ro orange.lu orange.sk orange.md orange.ma orange.tn orange.sn orange.ci orange.cm orange.ml orange.bf orange.mg orange.cd orange.eg orange.jo orange.re"
           " orange-business.com sosh.fr"),
    _brand("SFR", "sfr.fr sfr.com sfr.re"),
    _brand("Bouygues Telecom", "bouyguestelecom.fr bouyguestelecom-pro.fr bouyguestelecom-entreprises.fr bouyguestelecom.com"),
    _brand("OVHcloud", "ovh.com ovhcloud.com ovh.ca ovh.co.uk ovh.de ovh.es ovh.ie ovh.it ovh.nl ovh.pl ovh.pt ovh.us mail.ovh.net", "OVH"),
    _brand("EDF", "edf.fr edf.com"),
    _brand("Ameli", "ameli.fr", "Assurance Maladie"),
    _brand("FranceConnect", "franceconnect.gouv.fr gouv.fr"),
    _brand("Impôts.gouv", "impots.gouv.fr gouv.fr", "impots.gouv.fr"),
    _brand("ANTAI", "antai.gouv.fr gouv.fr", "amendes.gouv.fr"),
)

# Sous le domaine d'une marque, mais au contenu de ses clients.
# `safelinks` et les `l.` renvoient partout.
_HOSTED = ("cloudapp.azure.com", "dev.azure.com", "onedrive.live.com", "safelinks.protection.outlook.com",
           "l.facebook.com", "lm.facebook.com", "l.instagram.com", "l.messenger.com", "sharepoint.com", "forms.office.com", "forms.cloud.microsoft", "sway.office.com", "sway.cloud.microsoft",
           "customervoice.microsoft.com", "sites.google.com", "script.google.com", "docs.google.com",
           "drive.google.com", "groups.google.com", "lookerstudio.google.com", "colab.research.google.com",
           "express.adobe.com", "spark.adobe.com", "indd.adobe.com", "xd.adobe.com", "acrobat.adobe.com", "documentcloud.adobe.com",
           "paper.dropbox.com", "gist.github.com", "perso.orange.fr", "perso.sfr.fr")

# De même, sous un chemin de son site : renvois vers n'importe où, et partages de clients.
_OPEN_PATHS = {"google": ("url", "amp"), "bing.com": ("ck",), "youtube.com": ("redirect",), "linkedin.com": ("redir", "safety"),
               "facebook.com": ("l.php", "flx"), "messenger.com": ("l.php", "flx"), "dropbox.com": ("s", "sh", "scl"), "steamcommunity.com": ("linkfilter",)}

# Autour d'un nom, ce qui ne change pas de qui la page dit être.
_AROUND = frozenset(
    "log login logon in on into sign signin to your my the account accounts welcome secure security verification verify logo home official site website page"
    " inc ltd se connecter connectez vous a au votre vos mon mes compte connexion bienvenue sur espace client clients personnel particuliers"
    " identification authentification securise securisee officiel accueil".split())
_LOOKALIKES = str.maketrans("аеорсухіјѕԁһӏАВЕКМНОРСТУХІЈЅαορνΑΒΕΖΗΙΚΜΝΟΡΤΥΧ", "aeopcyxijsdhlABEKMHOPCTYXIJSaopvABEZHIKMNOPTYX")
_MARKS_RE = re.compile("[™℠®©\u200b-\u200f\u2060\ufeff\u00ad]")
_WORD_RE = re.compile(r"[^\W_]++")
_MAX_NAME = 120
_MAX_TEXT = 20_000


def _words(text: str) -> list[str]:
    text = unicodedata.normalize("NFKD", _MARKS_RE.sub("", text).translate(_LOOKALIKES))
    return _WORD_RE.findall("".join(c for c in text if not unicodedata.combining(c)).casefold())


_BY_KEY = {"".join(_words(name)): brand for brand in BRANDS for name in (brand.name, *brand.aliases)}


def brand_named(text: str) -> Optional[Brand]:
    """La marque que `text` nomme, s'il ne dit rien d'autre : « Payer avec X » n'est pas X."""
    # Mesuré une fois les signes ôtés : une suite de points ne cache pas un nom.
    words = _words(text[:_MAX_TEXT])
    if len(text) > _MAX_TEXT or sum(map(len, words)) > _MAX_NAME:
        return None
    return _BY_KEY.get("".join(words)) or _BY_KEY.get("".join(word for word in words if word not in _AROUND))


def _under(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


def owns(brand: Brand, address: str) -> bool:
    host = host_of(address)
    return any(_under(host, domain) for domain in brand.domains) and not is_shared(address)


def is_shared(address: str) -> bool:
    """Chez une marque, mais au contenu de n'importe qui, ou menant n'importe où."""
    host = host_of(address)
    if any(_under(host, domain) for domain in _HOSTED):
        return True
    first = path_of(address).strip("/").partition("/")[0].lower()
    # Google en a un par pays : `google` vaut pour tous.
    return any((_under(host, domain) or f".{domain}." in f".{host}.") and first in paths for domain, paths in _OPEN_PATHS.items())
