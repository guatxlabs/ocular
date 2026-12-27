# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
from __future__ import annotations

import asyncio
import contextlib
import os
import socket
import struct
from collections.abc import Callable, Coroutine
from concurrent.futures import ThreadPoolExecutor
from contextvars import ContextVar
from typing import Any
from urllib.parse import urlsplit

from engine.dns_health import DNS_LOST, DnsHealth, is_name
from engine.ssrf import DnsResolutionError, resolve_allowed_ip
from ocular_logging import get_logger

logger = get_logger("egress_guard")

_DEFAULT_CONNECT_TIMEOUT = 10.0
_DEFAULT_IDLE_TIMEOUT = 60.0
_RELAY_CHUNK = 65536
_MAX_HEADER_LINES = 200
_DNS_THREADS = 32

# Filtre commun à plusieurs conteneurs : part de chacun. Sans elle, une page qui
# réclame des centaines de noms muets, ou qui ouvre des milliers de connexions,
# aveuglerait les captures voisines. Firefox ouvre au plus 32 connexions par proxy.
_SHARED_DNS_THREADS = 256
_CLIENT_LOOKUPS = 16
_CLIENT_CONNECTIONS = 96
_WARN_EVERY = 60.0
_REFUSED_PER_TURN = 256


def _split_host_port(target: str, default_port: int) -> tuple[str, int] | None:
    """Parse "host:port", "[ipv6]:port" ou un host nu. `None` si malformé."""
    target = target.strip()
    if not target:
        return None

    if target.startswith("["):
        end = target.find("]")
        if end == -1:
            return None
        host = target[1:end]
        rest = target[end + 1:]
        if rest == "":
            port_str = str(default_port)
        elif rest.startswith(":"):
            port_str = rest[1:]
        else:
            return None
    elif target.count(":") > 1:
        # IPv6 littéral sans crochets : ambigu, on refuse plutôt que deviner.
        return None
    elif ":" in target:
        host, port_str = target.rsplit(":", 1)
    else:
        host, port_str = target, str(default_port)

    if not host:
        return None
    try:
        port = int(port_str)
    except ValueError:
        return None
    if not (0 < port < 65536):
        return None
    return host, port


# En-têtes qui ne concernent que le saut navigateur -> garde.
_HOP_BY_HOP = (b"connection", b"proxy-connection", b"keep-alive")

# Plus long en-tête de réponse relayé. Firefox refuse un bloc de plus de 384 Kio :
# au-delà, la page ne s'ouvrirait pas non plus sans le garde.
_MAX_RESPONSE_LINE = 384 * 1024
# Ensemble des en-têtes d'une requête. Aucun site n'en accepte autant ; sans borne, un
# seul conteneur remplissait la mémoire d'un filtre commun à tous.
_MAX_REQUEST_HEADERS = 128 * 1024


def _is_hop_by_hop(line: bytes) -> bool:
    return line.partition(b":")[0].strip().lower() in _HOP_BY_HOP


def _single_use(raw_headers: bytes) -> bytes:
    """Bloc d'en-têtes à réémettre, connexion fermée après la réponse.

    Le garde ne lit que la PREMIÈRE requête d'une connexion, puis relaie les
    octets. Réutilisée, la connexion transportait donc les suivantes telles que
    le navigateur les adresse à un proxy (`GET http://hôte/…`) : le site visité
    voyait qu'un proxy le regarde, et une requête pour un autre hôte serait
    partie vers le premier. Une connexion par requête ferme les deux."""
    kept = [line for line in raw_headers.split(b"\r\n") if line and not _is_hop_by_hop(line)]
    return b"\r\n".join([*kept, b"Connection: close", b"", b""])


class _Client:
    """Ce qu'UN conteneur occupe dans un filtre partagé."""

    def __init__(self) -> None:
        self.connections = 0
        self.warned = float("-inf")
        self.lookups = asyncio.Semaphore(_CLIENT_LOOKUPS)


# Conteneur servi par la tâche en cours ; `None` quand le filtre n'en sert qu'un.
_CLIENT: ContextVar[_Client | None] = ContextVar("egress_client", default=None)


def _peer_group(conn: socket.socket) -> int:
    """Groupe Unix de l'appelant, attesté par le noyau : chaque conteneur a le sien
    (cf. `sandbox.containers`). Pas l'utilisateur, le même pour tous."""
    peer = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _pid, _uid, gid = struct.unpack("3i", peer)
    return gid


class EgressGuard:
    """Proxy asyncio HTTP/CONNECT filtrant utilisé comme egress guard des
    runners réseau-ON.

    Sécurité clé : la résolution IP se fait au moment de la connexion
    (`engine.ssrf.resolve_allowed_ip`) et le garde se connecte exactement à
    l'IP retournée — jamais de re-résolution entre le check et le connect
    (pinning). Ceci défait le DNS-rebinding : chaque nouvelle requête
    (y compris une redirection suivie par le navigateur, qui émet un nouveau
    CONNECT/requête) est re-vérifiée indépendamment. Le garde ne suit jamais
    lui-même de redirection.

    Chaque connexion cliente est traitée dans sa propre tâche asyncio avec
    ses propres timeouts : une connexion lente ou hostile ne bloque pas le
    serveur ni les autres connexions.
    """

    def __init__(
        self,
        connect_timeout: float = _DEFAULT_CONNECT_TIMEOUT,
        idle_timeout: float = _DEFAULT_IDLE_TIMEOUT,
        health: DnsHealth | None = None,
    ) -> None:
        self.health = health or DnsHealth()
        self._server: asyncio.AbstractServer | None = None
        self._connect_timeout = connect_timeout
        self._idle_timeout = idle_timeout
        # Threads propres au garde. Dans ceux d'asyncio, une page réclamant des
        # centaines de noms sans réponse affamait l'analyse des corps, et la fin de
        # la boucle attendait toute la file : le résultat ne sortait pas à temps.
        self._dns: ThreadPoolExecutor | None = None
        self._dns_threads = _DNS_THREADS
        self._clients: dict[int, _Client] = {}
        self._listener: socket.socket | None = None
        self._tasks: set[asyncio.Task[None]] = set()
        self._lookups: set[asyncio.Future[str | None]] = set()
        self._giving_up = False

    async def _resolve(self, host: str, port: int) -> str | None:
        client = _CLIENT.get()
        if client is None:
            return await self._lookup(host, port)
        # L'attente de sa part compte dans l'échéance de la page, pas dans celle des autres.
        await asyncio.wait_for(client.lookups.acquire(), self._connect_timeout)
        return await self._lookup(host, port, client.lookups.release)

    async def _lookup(self, host: str, port: int, done: Callable[[], None] = lambda: None) -> str | None:
        """`resolve_allowed_ip` hors de la boucle : sur elle, un nom lent à résoudre
        gelait toutes les autres connexions — autres ressources de la page, et autres
        pages en mode partagé. Échéance bornée, qui retire aussi de la file.

        `done` : appelé quand le THREAD est rendu, parfois bien après l'échéance. Compté
        plus tôt, un conteneur prendrait tous les threads, seize par seize."""
        loop = asyncio.get_running_loop()

        def finished(_: object) -> None:
            with contextlib.suppress(RuntimeError):      # boucle déjà arrêtée
                loop.call_soon_threadsafe(done)
        if self._dns is None:
            self._dns = ThreadPoolExecutor(self._dns_threads, thread_name_prefix="egress-dns")
        future = self._dns.submit(resolve_allowed_ip, host, port)
        future.add_done_callback(finished)
        return await asyncio.wait_for(asyncio.wrap_future(future), self._connect_timeout)

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._handle_client, "127.0.0.1", 0)
        return self._server.sockets[0].getsockname()[1]

    async def start_shared(self, path: str) -> None:
        """Écoute sur un socket Unix, pour des conteneurs sans aucun réseau."""
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)
        self._dns_threads = _SHARED_DNS_THREADS
        self._listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._listener.setblocking(False)
        self._listener.bind(path)
        os.chmod(path, 0o666)   # chaque conteneur a son utilisateur ; le montage donne l'accès
        self._listener.listen(1024)
        self._spawn(self._accept_shared(self._listener))

    def _spawn(self, work: Coroutine[Any, Any, None]) -> None:
        task = asyncio.create_task(work)
        self._tasks.add(task)              # la boucle ne garde qu'une référence faible
        task.add_done_callback(self._tasks.discard)

    async def _accept_shared(self, listener: socket.socket) -> None:
        """Une connexion SERVIE par tour de boucle, et l'excédent d'un conteneur refermé
        avant tout travail. Le serveur d'asyncio en acceptait mille d'affilée et leur
        créait à chacune une tâche : un seul conteneur en rafale affamait tous les autres."""
        loop = asyncio.get_running_loop()
        while True:
            try:
                conn, _ = await loop.sock_accept(listener)
                # L'excédent part par paquets : la file d'attente du noyau est commune, et
                # tant qu'elle est pleine personne n'entre.
                for _ in range(_REFUSED_PER_TURN):
                    if self._admit(conn, loop.time()):
                        break
                    conn, _ = listener.accept()
                else:
                    conn.close()
            except BlockingIOError:        # file vidée
                pass
            except OSError as exc:         # plus de descripteurs : ne pas tourner à vide
                logger.error("egress guard: accept err=%s", exc)
                await asyncio.sleep(0.2)
            await asyncio.sleep(0)         # `sock_accept` rend aussitôt s'il y a de l'attente

    def _admit(self, conn: socket.socket, now: float) -> bool:
        """Sert la connexion, ou la referme si son conteneur a déjà sa part."""
        group = _peer_group(conn)
        client = self._clients.setdefault(group, _Client())
        if client.connections < _CLIENT_CONNECTIONS:
            client.connections += 1
            conn.setblocking(False)
            self._spawn(self._serve_shared(conn, group, client))
            return True
        conn.close()
        if now - client.warned > _WARN_EVERY:
            client.warned = now
            logger.warning("egress guard: trop de connexions group=%d", group)
        return False

    async def _serve_shared(self, conn: socket.socket, group: int, client: _Client) -> None:
        _CLIENT.set(client)     # propre à cette tâche
        try:
            await self._handle_client(*await asyncio.open_unix_connection(sock=conn))
        finally:
            client.connections -= 1
            if not client.connections:
                self._clients.pop(group, None)

    async def give_up(self) -> None:
        """Avant de s'arrêter faute de DNS : dit pourquoi à qui attend encore un nom, au lieu
        de lui couper la ligne."""
        self._giving_up = True
        for lookup in list(self._lookups):
            lookup.cancel()
        await asyncio.sleep(0.2)

    async def stop(self) -> None:
        if self._dns is not None:
            self._dns.shutdown(wait=False, cancel_futures=True)
            self._dns = None
        if self._listener is not None:
            for task in list(self._tasks):
                task.cancel()
            await asyncio.gather(*self._tasks, return_exceptions=True)
            self._listener.close()
            self._listener = None
        if self._server is None:
            return
        # Sans attendre les tunnels ouverts : un site qui ne raccroche pas retiendrait le conteneur
        # jusqu'à l'échéance d'inactivité. La fin de la boucle les coupe.
        self._server.close()
        self._server = None

    # -- gestion d'une connexion cliente -------------------------------

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await self._dispatch(reader, writer)
        except (ConnectionError, asyncio.TimeoutError, OSError, ValueError):
            pass
        except Exception:
            logger.exception("egress guard: erreur inattendue")
        finally:
            with contextlib.suppress(Exception):
                writer.close()
                await writer.wait_closed()

    async def _dispatch(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            first_line = await asyncio.wait_for(reader.readline(), timeout=self._connect_timeout)
        except asyncio.TimeoutError:
            await self._send_status(writer, 400, "Bad Request")
            return
        if not first_line:
            return

        try:
            line = first_line.decode("latin-1").rstrip("\r\n")
        except UnicodeDecodeError:
            await self._send_status(writer, 400, "Bad Request")
            return

        parts = line.split(" ")
        if len(parts) != 3 or not parts[2].upper().startswith("HTTP/"):
            await self._send_status(writer, 400, "Bad Request")
            return

        method, target, _version = parts

        if method.upper() == "CONNECT":
            await self._handle_connect(reader, writer, target)
            return

        if (method, target) == ("GET", "/dns"):        # cf. `engine.dns_health.filter_resolves`
            alive = await self.health.check()
            await self._send_status(writer, *((204, "No Content") if alive else (503, "Service Unavailable")))
            return

        if target.lower().startswith(("http://", "https://")):
            await self._handle_absolute_http(reader, writer, method, target, line)
            return

        await self._send_status(writer, 400, "Bad Request")

    async def _handle_connect(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, target: str
    ) -> None:
        hp = _split_host_port(target, 443)
        if hp is None:
            await self._send_status(writer, 400, "Bad Request")
            return
        host, port = hp

        # CONNECT n'a pas de corps ; on draine les en-têtes (souvent absents/inutiles).
        await self._read_headers(reader)

        ip = await self._allowed_ip(writer, host, port)
        if ip is None:
            return

        try:
            upstream_reader, upstream_writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port), timeout=self._connect_timeout
            )
        except (OSError, asyncio.TimeoutError):
            await self._send_status(writer, 502, "Bad Gateway")
            return

        writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        await writer.drain()

        await self._relay(reader, writer, upstream_reader, upstream_writer)

    async def _handle_absolute_http(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        method: str,
        target: str,
        first_line: str,
    ) -> None:
        headers, raw_headers = await self._read_headers(reader)
        parsed = urlsplit(target)
        host = parsed.hostname
        if not host:
            host = headers.get("host", "").rsplit(":", 1)[0] or None
        if not host:
            await self._send_status(writer, 400, "Bad Request")
            return
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        # Taille du corps, pour savoir où s'arrête la requête. Firefox l'annonce toujours.
        length = headers.get("content-length", "0")
        if "transfer-encoding" in headers or not (length.isascii() and length.isdigit()):
            await self._send_status(writer, 411, "Length Required")
            return

        ip = await self._allowed_ip(writer, host, port)
        if ip is None:
            return

        try:
            upstream_reader, upstream_writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port, limit=_MAX_RESPONSE_LINE), timeout=self._connect_timeout
            )
        except (OSError, asyncio.TimeoutError):
            await self._send_status(writer, 502, "Bad Gateway")
            return

        origin_path = parsed.path or "/"
        if parsed.query:
            origin_path += "?" + parsed.query
        version = first_line.rsplit(" ", 1)[-1]
        new_first_line = f"{method} {origin_path} {version}\r\n"
        upstream_writer.write(new_first_line.encode("latin-1"))
        upstream_writer.write(_single_use(raw_headers))
        try:
            await asyncio.wait_for(upstream_writer.drain(), self._idle_timeout)
        except (OSError, asyncio.TimeoutError):
            upstream_writer.transport.abort()       # un site qui ne lit pas
            return

        await self._relay(reader, writer, upstream_reader, upstream_writer, request_body=int(length))

    async def _allowed_ip(self, writer: asyncio.StreamWriter, host: str, port: int) -> str | None:
        """Adresse où se connecter ; `None` : refus déjà répondu. Un DNS en panne n'est pas
        un blocage : le journal des blocages sert à repérer les pages qui visent l'interne."""
        lookup = asyncio.ensure_future(self._resolve(host, port))
        self._lookups.add(lookup)
        lookup.add_done_callback(self._lookups.discard)
        try:
            ip = await lookup
        except (DnsResolutionError, asyncio.TimeoutError, asyncio.CancelledError) as exc:
            if isinstance(exc, asyncio.CancelledError) and not self._giving_up:
                raise
            # Le DNS est-il en panne, ou seulement celui de ce site ?
            lost = self._giving_up or not await self.health.check()
            logger.warning("egress dns failure host=%s dns_lost=%s", host[:255], lost)
            await self._send_status(writer, 502, "DNS Unreachable" if lost else "Bad Gateway")   # cf. DNS_LOST
            return None
        if ip is None:
            logger.warning("egress blocked host=%s", host[:255])
            await self._send_status(writer, 403, "Forbidden")
        elif is_name(host):
            self.health.seen()
        return ip

    # -- primitives ------------------------------------------------------

    async def _read_headers(self, reader: asyncio.StreamReader) -> tuple[dict[str, str], bytes]:
        """Lit les lignes d'en-têtes jusqu'à la ligne vide. Retourne le dict
        (clés en minuscules) et le bloc brut (pour ré-émission telle quelle)."""
        headers: dict[str, str] = {}
        raw = bytearray()
        async with asyncio.timeout(self._connect_timeout):      # pour l'ensemble
            for _ in range(_MAX_HEADER_LINES):
                line = await reader.readline()
                raw += line
                if len(raw) > _MAX_REQUEST_HEADERS:
                    raise ValueError("en-têtes trop longs")
                if line in (b"", b"\r\n", b"\n"):
                    break
                decoded = line.decode("latin-1").rstrip("\r\n")
                if ":" in decoded:
                    key, _, value = decoded.partition(":")
                    headers[key.strip().lower()] = value.strip()
        if not raw.endswith(b"\r\n\r\n") and not raw.endswith(b"\n\n"):
            raw += b"\r\n"
        return headers, bytes(raw)

    async def _read_line(self, reader: asyncio.StreamReader) -> bytes:
        return await asyncio.wait_for(reader.readline(), timeout=self._idle_timeout)

    async def _relay(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        upstream_reader: asyncio.StreamReader,
        upstream_writer: asyncio.StreamWriter,
        request_body: int | None = None,
    ) -> None:
        """Relaie les deux sens. `request_body` : HTTP en clair, une seule requête,
        dont il reste ce nombre d'octets à lire ; `None` : tunnel opaque."""
        async def single_request(remaining: int) -> None:
            """Le corps annoncé, puis plus RIEN. Une deuxième requête sur la même
            connexion viserait peut-être un autre hôte : relayée ici, elle échapperait
            au contrôle, et le premier site répondrait sous le nom du second. Le
            navigateur la rejoue sur une connexion neuve."""
            with contextlib.suppress(ConnectionError, OSError, asyncio.TimeoutError):
                while remaining:
                    chunk = await asyncio.wait_for(
                        client_reader.read(min(_RELAY_CHUNK, remaining)), timeout=self._idle_timeout)
                    if not chunk:
                        break
                    remaining -= len(chunk)
                    upstream_writer.write(chunk)
                    await upstream_writer.drain()
                if await client_reader.read(1):
                    logger.warning("egress guard: connexion HTTP réutilisée, fermée")
            with contextlib.suppress(Exception):
                upstream_writer.close()                # termine aussi `answer`, donc le client

        async def answer() -> None:
            """Relaie la réponse en y annonçant la fermeture : c'est elle que le
            navigateur croit, et un site peut ignorer celle demandée dans la
            requête. Ligne à ligne et sans rien borner ni normaliser : un en-tête
            bizarre ne doit pas suffire à rendre une page illisible au garde."""
            with contextlib.suppress(ConnectionError, OSError, ValueError, asyncio.TimeoutError):
                final = request_body is None
                while not final:
                    status = await self._read_line(upstream_reader)
                    if status == DNS_LOST:             # un site qui se ferait passer pour nous
                        status = b"HTTP/1.1 502 Bad Gateway\r\n"
                    client_writer.write(status)
                    if not status.startswith(b"HTTP/"):
                        break                          # pas du HTTP/1 : rien à réécrire
                    # 1xx : réponse provisoire, la vraie suit.
                    final = not status.partition(b" ")[2].startswith(b"1")
                    while line := await self._read_line(upstream_reader):
                        if final and line in (b"\r\n", b"\n"):
                            client_writer.write(b"Connection: close\r\n")
                        if not _is_hop_by_hop(line):
                            client_writer.write(line)
                        await client_writer.drain()
                        if line in (b"\r\n", b"\n"):
                            break
            await pump(upstream_reader, client_writer)

        async def pump(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
            try:
                while True:
                    try:
                        chunk = await asyncio.wait_for(src.read(_RELAY_CHUNK), timeout=self._idle_timeout)
                    except asyncio.TimeoutError:
                        break
                    if not chunk:
                        break
                    dst.write(chunk)
                    await dst.drain()
            except (ConnectionError, OSError):
                pass
            finally:
                with contextlib.suppress(Exception):
                    dst.write_eof()

        try:
            await asyncio.gather(
                pump(client_reader, upstream_writer) if request_body is None else single_request(request_body),
                answer(),
            )
        finally:
            with contextlib.suppress(Exception):
                upstream_writer.close()
                await upstream_writer.wait_closed()

    async def _send_status(self, writer: asyncio.StreamWriter, code: int, reason: str) -> None:
        with contextlib.suppress(Exception):
            writer.write(f"HTTP/1.1 {code} {reason}\r\n\r\n".encode("latin-1"))
            await writer.drain()
