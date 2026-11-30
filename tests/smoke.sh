#!/usr/bin/env bash
# =============================================================================
# tests/smoke.sh — Prova completa in un container usa e getta
#
# Va eseguito come root DENTRO un container (Debian o Fedora), con il
# repository montato in /src: modifica il sistema su cui gira.
#
#   tests/run-in-container.sh debian:12
#
# Senza systemd i servizi non partono e il firewall non si attiva: la prova
# riguarda la logica (configurazione SSH, controlli preliminari, backup e
# ripristino), non i servizi.
# =============================================================================

set -uo pipefail

errori=0
ok()   { printf '  ok    %s\n' "$1"; }
ko()   { printf '  ERRORE %s\n' "$1"; errori=$((errori+1)); }
atteso() { [[ "$2" == "$3" ]] && ok "$1" || ko "$1: trovato '$2', atteso '$3'"; }
valore() { sshd -T 2>/dev/null | grep -i "^$1 " | head -1 | awk '{print $2}'; }

# --- Preparazione: un server "appena installato" ----------------------------
cp -r /src /opt/hs && cd /opt/hs || exit 1
if command -v apt-get >/dev/null; then
    apt-get update -qq >/dev/null && apt-get install -y -qq openssh-server >/dev/null 2>&1
    rm -rf /var/lib/apt/lists/*      # come un'immagine appena creata
else
    dnf install -y -q openssh-server >/dev/null 2>&1
fi
ssh-keygen -A >/dev/null 2>&1
mkdir -p /run/sshd

useradd -m admin
install -d -m 700 -o admin -g admin /home/admin/.ssh
ssh-keygen -q -t ed25519 -N '' -f /tmp/admin
install -m 600 -o admin -g admin /tmp/admin.pub /home/admin/.ssh/authorized_keys
ssh-keygen -q -t ed25519 -N '' -f /tmp/ca

# Drop-in delle immagini cloud che riattiva le password, e drop-in
# lasciato dalla versione 2.0 di HardServer.
dropins=/etc/ssh/sshd_config.d
echo "PasswordAuthentication yes" > "$dropins/50-cloud-init.conf"
echo "X11Forwarding yes" > "$dropins/99-hardserver.conf"

printf 'ADMIN_USER="admin"\nSSH_USE_CA=true\nSSH_CA_PUBKEY="/tmp/ca.pub"\n' > hardserver.conf

# --- Analisi e simulazione non modificano nulla ------------------------------
echo "analisi e simulazione"
prima=$(ls "$dropins")
NO_COLOR=1 ./hardserver.sh --audit   >/tmp/audit.log 2>&1; atteso "--audit termina senza errori" "$?" 0
NO_COLOR=1 ./hardserver.sh --dry-run >/tmp/dry.log   2>&1; atteso "--dry-run termina senza errori" "$?" 0
atteso "--dry-run non tocca i drop-in" "$(ls "$dropins")" "$prima"

# --- Applicazione ------------------------------------------------------------
echo "applicazione"
NO_COLOR=1 ./hardserver.sh --apply >/tmp/apply.log 2>&1
atteso "PasswordAuthentication effettiva" "$(valore passwordauthentication)" no
atteso "X11Forwarding effettivo" "$(valore x11forwarding)" no
atteso "PermitRootLogin effettivo" "$(valore permitrootlogin)" no
atteso "TrustedUserCAKeys effettivo" "$(valore trustedusercakeys)" /etc/ssh/ca/hardserver_ca.pub
[[ -e "$dropins/00-hardserver.conf" ]] && ok "drop-in 00-hardserver.conf scritto" || ko "drop-in 00-hardserver.conf assente"
[[ ! -e "$dropins/99-hardserver.conf" ]] && ok "drop-in della 2.0 rimosso" || ko "drop-in della 2.0 ancora presente"
grep -q 'Valori effettivi verificati' /tmp/apply.log && ok "verifica con sshd -T superata" || ko "verifica con sshd -T non superata"

# --- Ripristino --------------------------------------------------------------
echo "ripristino"
NO_COLOR=1 ./hardserver.sh --rollback >/tmp/rollback.log 2>&1; atteso "--rollback termina senza errori" "$?" 0
atteso "PasswordAuthentication dopo il ripristino" "$(valore passwordauthentication)" yes
atteso "drop-in dopo il ripristino" "$(ls "$dropins" | tr '\n' ' ')" "$(echo "$prima" | tr '\n' ' ')"

# --- Controlli anti-lockout --------------------------------------------------
echo "controlli anti-lockout"
rifiuta() {   # <descrizione> <configurazione>
    local segno; segno=$(mktemp); sleep 1   # riferimento per "file modificati"
    printf '%b' "$2" > hardserver.conf
    NO_COLOR=1 ./hardserver.sh --apply >/tmp/neg.log 2>&1
    local codice=$? cambiati
    cambiati=$(find /etc/ssh /etc/sysctl.d -newer "$segno" -type f 2>/dev/null | wc -l)
    rm -f "$segno"
    (( codice != 0 && cambiati == 0 )) && ok "$1" || ko "$1 (exit $codice, $cambiati file modificati)"
}
install -d -m 700 /root/.ssh && cp /tmp/admin.pub /root/.ssh/authorized_keys
rifiuta "root come admin con PermitRootLogin no" 'ADMIN_USER="root"\nSSH_PERMIT_ROOT_LOGIN="no"\n'
rifiuta "admin assente da AllowUsers" 'ADMIN_USER="admin"\nSSH_ALLOW_USERS="deploy"\n'
useradd -m senzachiave
rifiuta "admin senza chiave SSH" 'ADMIN_USER="senzachiave"\n'

echo
(( errori == 0 )) && { echo "Tutte le prove superate."; exit 0; }
echo "$errori prove fallite."; exit 1
