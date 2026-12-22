# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Seul code d'Ocular qui parle à Docker.

Qui tient le socket Docker tient l'hôte. Ce paquet le tient donc SEUL, dans un
service sans réseau (`sandbox.server`) qui compose lui-même chaque commande : le
broker, qui lit des résultats hostiles et sort sur Internet, ne peut lui demander
qu'un type de job, un identifiant et une URL (`sandbox.client`).

Bibliothèque standard uniquement : rien ici ne doit pouvoir être compromis par une
dépendance."""
