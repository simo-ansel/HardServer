#!/usr/bin/env bash
# =============================================================================
# lib/ssh.sh — Hardening del server OpenSSH
#
# Scelte di fondo:
#   - le direttive vengono scritte in un file drop-in dedicato, non
#     modificando sshd_config: il file originale resta intatto e per
#     annullare tutto basta cancellare un file
#   - la configurazione viene SEMPRE validata con "sshd -t" prima del
#     riavvio: una direttiva sbagliata impedirebbe al servizio di
#     ripartire, chiudendo fuori chiunque
#   - su OpenSSH vince la PRIMA occorrenza di una direttiva, quindi il
#     drop-in deve essere incluso in cima a sshd_config (lo è per
#     impostazione predefinita su Debian/Ubuntu e Fedora recenti)
# =============================================================================

set -euo pipefail

readonly SSH_DROPIN_NAME="99-hardserver.conf"

# Percorso del file di configurazione da scrivere.
ssh::config_target() {
    if [[ -n "${SSH_CONFIG_DIR:-}" ]]; then
        printf '%s/%s' "$SSH_CONFIG_DIR" "$SSH_DROPIN_NAME"
    else
        printf '/etc/ssh/sshd_config'
    fi
}

# Genera il contenuto della configurazione.
ssh::_render_config() {
    cat <<EOF
# =============================================================================
# Generato da HardServer il $(date +"%Y-%m-%d %H:%M:%S")
#
# Per annullare queste impostazioni è sufficiente eliminare questo file
# e riavviare il servizio:
#   rm $(ssh::config_target)
#   systemctl restart ${SSH_SERVICE}
# =============================================================================

# Accesso diretto come root: disattivato.
PermitRootLogin ${SSH_PERMIT_ROOT_LOGIN:-no}

# Autenticazione con password: le chiavi non sono indovinabili,
# le password sì.
PasswordAuthentication ${SSH_PASSWORD_AUTH:-no}
PermitEmptyPasswords no

# Autenticazione a tastiera: altra via d'accesso basata su password.
KbdInteractiveAuthentication no

# Autenticazione con chiave pubblica.
PubkeyAuthentication yes

# Tentativi per connessione e tempo concesso per autenticarsi.
MaxAuthTries ${SSH_MAX_AUTH_TRIES:-3}
LoginGraceTime ${SSH_LOGIN_GRACE_TIME:-30}

# Connessioni non autenticate contemporanee.
MaxStartups 10:30:60

# Funzioni non necessarie su un server.
X11Forwarding no
AllowAgentForwarding ${SSH_ALLOW_AGENT_FORWARDING:-no}
AllowTcpForwarding ${SSH_ALLOW_TCP_FORWARDING:-no}
PermitUserEnvironment no

# Disconnessione delle sessioni inattive.
ClientAliveInterval ${SSH_CLIENT_ALIVE_INTERVAL:-300}
ClientAliveCountMax ${SSH_CLIENT_ALIVE_COUNT:-2}

# Registrazione dettagliata: necessaria a Fail2Ban per riconoscere
# i tentativi falliti.
LogLevel VERBOSE
EOF

    if [[ -n "${SSH_PORT:-}" && "${SSH_PORT}" != "22" ]]; then
        echo ""
        echo "# Porta non standard: riduce il rumore delle scansioni automatiche."
        echo "Port ${SSH_PORT}"
    fi

    if [[ -n "${SSH_ALLOW_USERS:-}" ]]; then
        echo ""
        echo "# Solo questi utenti possono collegarsi."
        echo "AllowUsers ${SSH_ALLOW_USERS}"
    fi

    if [[ "${SSH_USE_CA:-false}" == "true" && -n "${SSH_CA_PUBKEY_PATH:-}" ]]; then
        echo ""
        echo "# Certificate Authority: il server si fida dei certificati"
        echo "# firmati da questa CA invece delle singole chiavi."
        echo "TrustedUserCAKeys ${SSH_CA_PUBKEY_PATH}"
    fi

    if [[ "${SSH_MODERN_CRYPTO:-true}" == "true" ]]; then
        cat <<'EOF'

# Algoritmi crittografici: si escludono quelli obsoleti.
KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com
EOF
    fi
}

# Verifica la configurazione senza applicarla.
# Torna 0 se valida, 1 altrimenti; il messaggio di errore finisce in stdout.
ssh::validate_config() {
    if ! command -v sshd &>/dev/null; then
        # Su alcune distribuzioni sshd non è nel PATH di root
        local sshd_bin
        for sshd_bin in /usr/sbin/sshd /usr/bin/sshd; do
            [[ -x "$sshd_bin" ]] && { "$sshd_bin" -t 2>&1; return $?; }
        done
        return 2   # impossibile verificare
    fi
    sshd -t 2>&1
}

# Applica la configurazione.
ssh::harden() {
    ui::step "Configurazione di OpenSSH"

    local target; target=$(ssh::config_target)

    if [[ -z "${SSH_CONFIG_DIR:-}" ]]; then
        ui::warn "I file drop-in non sono supportati: modifico direttamente sshd_config" "ssh"
    else
        ui::info "File di configurazione: $target"
    fi

    if [[ "${DRY_RUN:-false}" == "true" ]]; then
        ui::dry "Scrittura di $target con le direttive di hardening" "ssh"
        ui::dry "Validazione con 'sshd -t' e riavvio di ${SSH_SERVICE}" "ssh"
        return 0
    fi

    backup::file "$target"

    # Si scrive prima su un file temporaneo: se la validazione fallisce
    # il sistema resta esattamente com'era.
    local tmp; tmp=$(mktemp)

    if [[ -n "${SSH_CONFIG_DIR:-}" ]]; then
        ssh::_render_config > "$tmp"
    else
        # Senza drop-in si rimuovono le direttive che stiamo per ridefinire,
        # per non lasciarne due in conflitto.
        local direttive="PermitRootLogin|PasswordAuthentication|PermitEmptyPasswords"
        direttive+="|KbdInteractiveAuthentication|ChallengeResponseAuthentication"
        direttive+="|PubkeyAuthentication|MaxAuthTries|LoginGraceTime|X11Forwarding"
        direttive+="|AllowAgentForwarding|AllowTcpForwarding|PermitUserEnvironment"
        direttive+="|ClientAliveInterval|ClientAliveCountMax|LogLevel|MaxStartups"

        grep -vE "^\s*#*\s*(${direttive})\b" /etc/ssh/sshd_config > "$tmp" 2>/dev/null || true
        echo "" >> "$tmp"
        ssh::_render_config >> "$tmp"
    fi

    # Validazione su una copia nella posizione definitiva: sshd -t legge
    # sempre /etc/ssh/sshd_config, quindi il file va messo lì e poi
    # eventualmente ritirato.
    local salvataggio=""
    if [[ -e "$target" ]]; then
        salvataggio=$(mktemp)
        cp -a "$target" "$salvataggio"
    fi

    install -m 0600 -o root -g root "$tmp" "$target"
    rm -f "$tmp"

    local esito
    if esito=$(ssh::validate_config); then
        ui::ok "Configurazione SSH valida" "ssh"
    else
        local codice=$?
        if (( codice == 2 )); then
            ui::warn "Impossibile validare la configurazione: sshd non trovato" "ssh"
        else
            # Rollback immediato: meglio nessun hardening che un server
            # irraggiungibile.
            if [[ -n "$salvataggio" ]]; then
                cp -a "$salvataggio" "$target"
            else
                rm -f "$target"
            fi
            rm -f "$salvataggio"
            ui::fail "Configurazione SSH non valida, modifiche annullate" "ssh"
            ui::info "$esito"
            return 1
        fi
    fi
    rm -f "$salvataggio"

    ssh::restart
}

ssh::restart() {
    if [[ "$HAS_SYSTEMD" != "true" ]]; then
        ui::warn "systemd non disponibile: riavvia ${SSH_SERVICE} manualmente" "ssh"
        return 0
    fi

    if systemctl restart "${SSH_SERVICE}" 2>/dev/null; then
        ui::ok "Servizio ${SSH_SERVICE} riavviato" "ssh"
        [[ -n "${SSH_CONNECTION:-}" ]] && \
            ui::warn "Verifica ORA l'accesso da un altro terminale, prima di chiudere questa sessione" "ssh"
    else
        ui::fail "Riavvio di ${SSH_SERVICE} fallito" "ssh"
        ui::info "Controlla con: systemctl status ${SSH_SERVICE}"
        return 1
    fi
    return 0
}

# --------------------------------------------------------------------------
# Verifica dello stato attuale (modalità --audit)
# --------------------------------------------------------------------------

# Legge il valore effettivo di una direttiva come lo interpreta sshd.
# Non deve mai fallire: se sshd non è interrogabile (host key mancanti,
# container, permessi) torna una stringa vuota e chi chiama decide.
ssh::effective_setting() {
    local direttiva="${1,,}"
    local dump

    dump=$(sshd -T 2>/dev/null) || dump=""
    [[ -z "$dump" ]] && { printf ''; return 0; }

    printf '%s' "$dump" \
        | grep -iE "^${direttiva}[[:space:]]" \
        | head -1 \
        | awk '{print $2}' || printf ''
    return 0
}

ssh::audit() {
    ui::step "OpenSSH"

    if ! command -v sshd &>/dev/null && [[ ! -x /usr/sbin/sshd ]]; then
        ui::warn "OpenSSH non installato" "ssh"
        return 0
    fi

    # Se la configurazione non è interrogabile, l'analisi non ha senso.
    if ! sshd -T &>/dev/null; then
        ui::warn "Impossibile leggere la configurazione di sshd" "ssh"
        ui::info "Probabile causa: host key mancanti o sshd non configurato."
        ui::info "Verifica con: sshd -T"
        return 0
    fi

    local valore

    valore=$(ssh::effective_setting "permitrootlogin")
    [[ "$valore" == "no" || "$valore" == "prohibit-password" ]] \
        && ui::ok "Accesso root diretto disattivato ($valore)" "ssh" \
        || ui::warn "Accesso root consentito: ${valore:-non determinato}" "ssh"

    valore=$(ssh::effective_setting "passwordauthentication")
    [[ "$valore" == "no" ]] \
        && ui::ok "Autenticazione con password disattivata" "ssh" \
        || ui::warn "Autenticazione con password attiva" "ssh"

    valore=$(ssh::effective_setting "permitemptypasswords")
    [[ "$valore" == "no" ]] \
        && ui::ok "Password vuote rifiutate" "ssh" \
        || ui::warn "Password vuote consentite" "ssh"

    valore=$(ssh::effective_setting "maxauthtries")
    if [[ -n "$valore" ]] && (( valore <= 4 )); then
        ui::ok "Tentativi di autenticazione limitati a $valore" "ssh"
    else
        ui::warn "MaxAuthTries elevato o non impostato: ${valore:-?}" "ssh"
    fi

    valore=$(ssh::effective_setting "x11forwarding")
    [[ "$valore" == "no" ]] \
        && ui::ok "Inoltro X11 disattivato" "ssh" \
        || ui::warn "Inoltro X11 attivo" "ssh"

    valore=$(ssh::effective_setting "loglevel")
    [[ "${valore^^}" == "VERBOSE" ]] \
        && ui::ok "Registrazione dettagliata attiva (necessaria a Fail2Ban)" "ssh" \
        || ui::warn "LogLevel ${valore:-?}: Fail2Ban potrebbe non rilevare i tentativi" "ssh"

    valore=$(ssh::effective_setting "port")
    ui::info "Porta in ascolto: ${valore:-22}"

    preflight::ca_is_configured \
        && ui::ok "Autenticazione tramite Certificate Authority configurata" "ssh" \
        || ui::skip "Nessuna Certificate Authority configurata" "ssh"

    return 0
}
