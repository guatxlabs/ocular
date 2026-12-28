
// SPDX-FileCopyrightText: 2026 GuatX
// SPDX-License-Identifier: AGPL-3.0-or-later
// Ajouté au fichier de configuration de Camoufox (`runner_recon/Dockerfile`) : s'exécute dans le
// navigateur, hors de portée des pages. Dit chaque requête au moment où elle part, une par ligne, à
// `engine.request_journal`. Tout ce qui en vient est écrit par la page : rien n'est interprété ici.
try {
  const path = Services.env.get("OCULAR_REQUEST_JOURNAL");
  if (path) {
    const most = Number(Services.env.get("OCULAR_REQUEST_JOURNAL_BODY")) || 0;
    const mostReceived = Number(Services.env.get("OCULAR_REQUEST_JOURNAL_RECEIVED")) || 0;
    const file = Cc["@mozilla.org/file/local;1"].createInstance(Ci.nsIFile);
    file.initWithPath(path);
    const out = Cc["@mozilla.org/network/file-output-stream;1"].createInstance(Ci.nsIFileOutputStream);
    out.init(file, 0x02 | 0x10, 0, 0);        // écrire à la suite, sans jamais créer de fichier
    const say = (what) => {
      const line = JSON.stringify(what).replace(/[^\x20-\x7e]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
      out.write(line + "\n", line.length + 1);
    };
    const header = (channel, name) => {
      try { return channel.getRequestHeader(name); } catch (e) { return ""; }
    };
    // Un worker sans page (SharedWorker, Service Worker) échappe à Playwright, messages compris. Les siens
    // portent l'identifiant de leur connexion ; `null` : elle est au navigateur lui-même.
    const sockets = new Map(), got = new Map();
    const onFrame = (channelId, frame, received) => {
      if (frame.opCode > 2) return;                              // ni texte ni données
      const socket = sockets.get(channelId);
      if (socket && received) {
        // Un serveur bavard ne doit pas retarder la lecture de ce que la page envoie : passé mille, sans le texte.
        const count = (got.get(socket.page) || 0) + 1;
        got.set(socket.page, count);
        say({ ...socket, received: frame.payload.length, binary: frame.opCode === 2, body: count > 1000 ? "" : frame.payload.slice(0, mostReceived) });
      }
      else if (socket) say({ ...socket, method: "SEND", dest: "", body: frame.payload.slice(0, most) });
      else if (socket === undefined) throw new Error("unknown socket");
    };
    Cc["@mozilla.org/websocketevent/service;1"].getService(Ci.nsIWebSocketEventService).addListener(0, {
      QueryInterface: ChromeUtils.generateQI(["nsIWebSocketEventListener"]),
      webSocketCreated() {}, webSocketOpened() {}, webSocketMessageAvailable() {}, webSocketClosed() {},
      frameReceived(serial, channelId, frame) {
        try { onFrame(channelId, frame, true); } catch (e) { say({ error: String(e?.name || "error") }); }
      },
      frameSent(serial, channelId, frame) {
        try { onFrame(channelId, frame, false); } catch (e) { say({ error: String(e?.name || "error") }); }
      },
    });
    const addBody = (channel, request) => {
      try {
        const sent = channel.QueryInterface(Ci.nsIUploadChannel).uploadStream;
        if (!sent) return;
        if (!(sent instanceof Ci.nsICloneableInputStream) || !sent.cloneable) throw new Error("not cloneable");
        const copy = sent.clone();
        try {
          const reader = Cc["@mozilla.org/binaryinputstream;1"].createInstance(Ci.nsIBinaryInputStream);
          reader.setInputStream(copy);
          let text = "";
          for (let left; text.length < most && (left = copy.available()) > 0;) text += reader.readBytes(Math.min(left, most - text.length));
          request.body = text;
        } finally {
          copy.close();
        }
      } catch (e) {
        request.unread = true;
      }
    };
    globalThis.ocularRequests = {
      observe(subject) {
        try {
          const channel = subject.QueryInterface(Ci.nsIHttpChannel);
          const load = channel.loadInfo;
          const isSocket = load.externalContentPolicyType === Ci.nsIContentPolicy.TYPE_WEBSOCKET;
          if (isSocket) {
            sockets.set(channel.channelId, null);
            if (sockets.size > 1000) sockets.delete(sockets.keys().next().value);
          }
          if (!load.originAttributes.userContextId) return;        // le navigateur, pour lui-même
          // Un rapport d'incident du navigateur n'a pas de page non plus, et ne vient d'aucun worker.
          const reported = header(channel, "Content-Type").startsWith("application/reports+json");
          const request = {
            page: load.originAttributes.userContextId,
            port: subject.QueryInterface(Ci.nsIProxiedChannel).proxyInfo?.port || 0,
            url: channel.URI.spec,
            method: channel.requestMethod,
            dest: header(channel, "Sec-Fetch-Dest"),
            worker: !reported && !load.browsingContextID && !load.frameBrowsingContextID,
            origin: load.loadingPrincipal?.spec || "",
            socket: isSocket,
          };
          if (isSocket) sockets.set(channel.channelId, { ...request });
          addBody(channel, request);
          say(request);
        } catch (e) {
          say({ error: String(e?.name || "error") });
        }
      },
    };
    Services.obs.addObserver(globalThis.ocularRequests, "http-on-before-connect");
    say({ start: 1 });
  }
} catch (e) {
  dump("ocular request observer failed\n");
}
