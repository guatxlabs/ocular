#!/bin/bash
rm -f /tmp/.X99-lock /tmp/.X11-unix/X99 2>/dev/null || true
Xvfb :99 -screen 0 1280x720x24 >/dev/null 2>&1 &
# Attend l'écran virtuel au lieu d'un délai fixe : prêt en ~0,1 s, contre 2 s
# d'attente à CHAQUE capture. Borné à 5 s ; au-delà le navigateur échoue et le
# runner rend son résultat d'erreur.
for _ in $(seq 100); do
  [ -S /tmp/.X11-unix/X99 ] && break
  sleep 0.05
done
export DISPLAY=:99
exec python -m runner_recon.capture "$@"
