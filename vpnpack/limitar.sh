#!/bin/bash
# Limitador propio: cierra sesiones SSH que pasen el limite por usuario
# y bloquea cuentas vencidas. Lo corre vpnpack-limite.timer cada minuto.
DB="/etc/vpnpack/usuarios.db"
[ -f "$DB" ] || exit 0
hoy=$(date +%s)
while IFS=: read -r usuario limite vence; do
    [ -n "$usuario" ] || continue
    id "$usuario" >/dev/null 2>&1 || continue
    if [ -n "$vence" ]; then
        vence_s=$(date -d "$vence" +%s 2>/dev/null || echo 0)
        if [ "$vence_s" -gt 0 ] && [ "$hoy" -gt "$vence_s" ]; then
            usermod -L "$usuario" >/dev/null 2>&1
            pkill -u "$usuario" >/dev/null 2>&1
            continue
        fi
    fi
    case "$limite" in ''|*[!0-9]*) continue;; esac
    [ "$limite" -gt 0 ] || continue
    # Procesos sshd de sesion del usuario (hijos de sshd, no el listener)
    mapfile -t pids < <(pgrep -u "$usuario" -x sshd 2>/dev/null)
    total=${#pids[@]}
    if [ "$total" -gt "$limite" ]; then
        exceso=$((total - limite))
        for ((i=0; i<exceso; i++)); do
            kill "${pids[$i]}" >/dev/null 2>&1
        done
    fi
done < "$DB"
exit 0
