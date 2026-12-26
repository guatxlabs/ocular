# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Ce qu'Ocular change à Playwright, sans effet si la variable de chacun est absente.

- `OCULAR_SHARED_WORKERS` : il s'attache à chaque SharedWorker, le met en route, puis s'en détache. Sa
  première requête partait parfois avant qu'on écoute. Il n'y touche plus (`engine.shared_workers`).
- `OCULAR_SENT_BODIES` : il demande à Chromium les fichiers qu'une page envoie, et signale les envois dont
  Chromium ne rend pas le contenu (`engine.sent_bodies`).

Exécuté au build de l'image, qui échoue si la version de Playwright n'a plus ces lignes.

usage : patch_playwright.py <coreBundle.js>"""
from __future__ import annotations

import sys
from pathlib import Path

_ATTACHED = '''        if (targetInfo.type === "browser")
          return;
        const session = this._session.createChildSession(sessionId);'''
_BODY = '''          postDataBuffer = Buffer.concat(entries.map((entry) => Buffer.from(entry.bytes, "base64")));
        this.request = new Request('''
_BUILT = '''        this.request[kInterceptableRequest] = this;
      }'''

_MARK = '''        const ocularMark = process.env.OCULAR_SENT_BODIES, ocularSent = requestWillBeSentEvent.request;
        const ocularFile = ocularMark && ocularSent.hasPostData && !(entries?.length && entries.length === ocularSent.postDataEntries?.length);
        const ocularStream = ocularMark && !ocularSent.hasPostData && !["GET", "HEAD"].includes(method2) && requestWillBeSentEvent.type !== "Preflight";
        if (ocularFile || ocularStream)
          postDataBuffer = Buffer.from(ocularMark);
'''
# Un fichier est demandé tout de suite : une page partie ne le rendrait plus. Au-delà de 50 par page, dit
# manquant. D'un flux (`ReadableStream`), Chromium ne dit rien ; seul signe, aucune longueur dans les
# en-têtes partis. `_headers` : aucun n'est parti, donc rien n'a été envoyé. Sans réseau, aucun ne part
# jamais : on ne sait pas.
_GIVE = '''        if (ocularFile) {
          context._ocularFiles = (context._ocularFiles || 0) + 1;
          const asked = context._ocularFiles > 50 ? Promise.reject(new Error("too many")) : session.send("Network.getRequestPostData", { requestId: this._requestId });
          const body = asked.then(
            (sent) => [{ name: "body", value: Buffer.from(sent.postData, sent.base64Encoded ? "base64" : "utf8").subarray(0, parseInt(ocularMark, 10)).toString("base64") }],
            () => []);
          this.request.rawRequestHeaders = () => body;
        } else if (ocularStream) {
          this.request.rawRequestHeaders = async () => {
            const sent = await this.request.internalRawRequestHeaders();
            return sent === this.request._headers && !process.env.OCULAR_SENT_OFFLINE || sent.some((header) => header.name.toLowerCase() === "content-length") ? [{ name: "body", value: "" }] : [];
          };
        }
'''
# Un fichier envoyé par WebSocket : un message vide, que Playwright jette.
_FRAME = '''            eventsHelper.addEventListener(session, "Network.webSocketFrameSent", (e) => e.response.payloadData && '''
_FRAME_GIVEN = _FRAME.replace("e.response.payloadData", '(e.response.payloadData ||= e.response.opcode === 2 && Buffer.from(process.env.OCULAR_SENT_BODIES || "").toString("base64"))')

CHANGES = (
    (_ATTACHED, _ATTACHED.replace('"browser")', '"browser" || targetInfo.type === "shared_worker" && process.env.OCULAR_SHARED_WORKERS)')),
    (_BODY, _BODY.replace("        this.request = ", _MARK + "        this.request = ")),
    (_FRAME, _FRAME_GIVEN),
    (_BUILT, _BUILT.replace("\n      }", "\n" + _GIVE + "      }")),
)


def main(path: str) -> None:
    bundle = Path(path)
    text = bundle.read_text(encoding="utf-8")
    for before, after in CHANGES:
        if text.count(before) != 1:
            sys.exit(f"FATAL playwright : à modifier, mais absent ou répété :\n{before}")
        text = text.replace(before, after)
    bundle.write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main(sys.argv[1])
