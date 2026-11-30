#!/usr/bin/env bash
# =============================================================================
# lib/preflight.sh — Controlli di sicurezza prima di modificare il sistema
#
# Esiste per un motivo preciso: disabilitare l'autenticazione con password
# su un server raggiunto via SSH, senza prima verificare che esista una
# chiave funzionante, significa perdere l'accesso in modo definitivo.
#
# Nessuna modifica viene applicata finché questi controlli non passano.
# =============================================================================

set -euo pipefail

# --------------------------------------------------------------------------
# Privilegi
# --------------------------------------------------------------------------

preflight::check_root() {
    if [[ $EUID -ne 0 ]]; then
        ui::die "Servono i privilegi di root. Esegui: sudo $0 $*"
    fi
}

# --------------------------------------------------------------------------
# Utente amministrativo
#
# Se ADMIN_USER non è impostato si usa l'utente che ha invocato sudo:
# è quello che quasi certamente sta usando la sessione SSH corrente.
# --------------------------------------------------------------------------

preflight::resolve_admin_user() {
    if [[ -n "${ADMIN_USER:-}" ]]; then
        printf '%s' "$ADMIN_USER"
        return 0
    fi

    if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
        printf '%s' "$SUDO_USER"
        return 0
    fi

    printf ''
}

# --------------------------------------------------------------------------
# Chiavi SSH
# --------------------------------------------------------------------------

# Verifica che l'utente abbia almeno una chiave pubblica in authorized_keys.
preflight::user_has_authorized_key() {
    local utente="$1"
    local home
    home=$(getent passwd "$utente" 2>/dev/null | cut -d: -f6)

    [[ -n "$home" && -r "${home}/.ssh/authorized_keys" ]] || return 1

    # Una riga valida non è un commento e contiene un tipo di chiave seguito
    # dai dati in base64 (che iniziano sempre con AAAA). Il tipo può essere
    # preceduto da opzioni come from="..." o restrict.
    grep -vE '^[[:space:]]*(#|$)' "${home}/.ssh/authorized_keys" 2>/dev/null \
        | grep -qE '(^|[[:space:]])(ssh-|ecdsa-|sk-)[[:alnum:]@.-]+[[:space:]]+AAAA'
}

# Verifica che il server sia configurato per accettare certificati di una CA.
preflight::ca_is_configured() {
    grep -rqsE '^\s*TrustedUserCAKeys\s+\S+' \
        /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null
}

# --------------------------------------------------------------------------
# Controllo anti-lockout
#
# È il controllo più importante dell'intero programma.
# --------------------------------------------------------------------------

preflight::check_lockout_risk() {
    local utente="$1"

    # Se le password restano attive non si rischia di restare fuori.
    if [[ "${SSH_PASSWORD_AUTH:-no}" != "no" ]]; then
        ui::skip "Autenticazione con password mantenuta attiva: nessun rischio di lockout" "accesso"
        return 0
    fi

    # Con una CA configurata l'accesso è garantito dai certificati.
    if preflight::ca_is_configured; then
        ui::ok "Certificate Authority SSH già configurata: accesso garantito" "accesso"
        return 0
    fi

    if [[ -z "$utente" ]]; then
        ui::fail "Impossibile determinare l'utente amministrativo" "accesso"
        ui::info "Imposta ADMIN_USER in hardserver.conf con il nome dell'utente"
        ui::info "che usi per collegarti via SSH."
        return 1
    fi

    if preflight::user_has_authorized_key "$utente"; then
        ui::ok "L'utente '$utente' ha una chiave SSH valida in authorized_keys" "accesso"
        return 0
    fi

    # Nessuna chiave e password in procinto di essere disabilitata:
    # è esattamente la condizione che lascia fuori dal server.
    ui::fail "RISCHIO DI PERDITA DELL'ACCESSO" "accesso"
    ui::info ""
    ui::info "L'utente '$utente' non ha nessuna chiave SSH in:"
    ui::info "  $(getent passwd "$utente" | cut -d: -f6)/.ssh/authorized_keys"
    ui::info ""
    ui::info "Disabilitare l'autenticazione con password adesso significa"
    ui::info "non poter più accedere a questo server."
    ui::info ""
    ui::info "Prima di procedere, dal TUO computer:"
    ui::info "  ssh-keygen -t ed25519                  # se non hai già una chiave"
    ui::info "  ssh-copy-id ${utente}@$(hostname -I 2>/dev/null | awk '{print $1}')"
    ui::info ""
    ui::info "Verifica che l'accesso con chiave funzioni, poi rilancia."
    ui::info ""
    ui::info "In alternativa, per procedere comunque (sconsigliato su un"
    ui::info "server remoto), imposta in hardserver.conf:"
    ui::info "  SSH_PASSWORD_AUTH=\"yes\""

    return 1
}

# --------------------------------------------------------------------------
# Regole che chiuderebbero fuori anche chi ha la chiave giusta
# --------------------------------------------------------------------------

preflight::check_access_rules() {
    local utente="$1" problemi=0

    if [[ "$utente" == "root" && "${SSH_PERMIT_ROOT_LOGIN:-no}" == "no" ]]; then
        ui::fail "L'utente amministrativo è root, ma SSH_PERMIT_ROOT_LOGIN=\"no\" gli toglierebbe l'accesso" "accesso"
        ui::info "Usa un utente normale con sudo, oppure SSH_PERMIT_ROOT_LOGIN=\"prohibit-password\"."
        problemi=1
    fi

    if [[ -n "${SSH_ALLOW_USERS:-}" && -n "$utente" && " ${SSH_ALLOW_USERS} " != *" ${utente} "* ]]; then
        ui::fail "L'utente '$utente' non è in SSH_ALLOW_USERS: perderebbe l'accesso" "accesso"
        problemi=1
    fi

    # Con SELinux attivo sshd può ascoltare solo sulle porte etichettate
    # ssh_port_t: su un'altra porta la configurazione è valida, ma il
    # servizio non riparte.
    if [[ "${MAC_TYPE:-none}" == "selinux" && "${SSH_PORT:-22}" != "22" ]] \
       && ! preflight::selinux_allows_ssh_port "$SSH_PORT"; then
        ui::fail "SELinux non consente a sshd la porta ${SSH_PORT}" "accesso"
        ui::info "Prima di procedere:  semanage port -a -t ssh_port_t -p tcp ${SSH_PORT}"
        problemi=1
    fi

    (( problemi == 0 ))
}

# Uso: preflight::selinux_allows_ssh_port 2222
preflight::selinux_allows_ssh_port() {
    command -v semanage &>/dev/null || return 1
    semanage port -l 2>/dev/null \
        | awk '$1 == "ssh_port_t" && $2 == "tcp" { $1 = $2 = ""; print }' \
        | tr -d ',' | tr -s ' ' '\n' | grep -qx "$1"
}

# --------------------------------------------------------------------------
# Sessione corrente
# --------------------------------------------------------------------------

preflight::warn_if_remote() {
    if [[ -n "${SSH_CONNECTION:-}" ]]; then
        ui::warn "Sei collegato via SSH: non chiudere questa sessione finché non hai" "accesso"
        ui::info "verificato, da un secondo terminale, che l'accesso funziona ancora."
    else
        ui::skip "Sessione locale: nessun rischio immediato di perdita di accesso" "accesso"
    fi
    return 0
}

# --------------------------------------------------------------------------
# Verifica generale dell'ambiente
# --------------------------------------------------------------------------

preflight::check_environment() {
    local problemi=0

    if [[ "$PKG_MANAGER" == "none" ]]; then
        ui::fail "Nessun gestore di pacchetti riconosciuto" "ambiente"
        problemi=$((problemi+1))
    else
        ui::ok "Gestore pacchetti: $PKG_MANAGER" "ambiente"
    fi

    if [[ "$HAS_SYSTEMD" != "true" ]]; then
        ui::warn "systemd non attivo: i servizi andranno gestiti manualmente" "ambiente"
    else
        ui::ok "systemd disponibile" "ambiente"
    fi

    if [[ "$DISTRO_FAMILY" == "unknown" ]]; then
        ui::warn "Distribuzione non riconosciuta ($DISTRO_ID): userò impostazioni generiche" "ambiente"
    else
        ui::ok "Distribuzione: $DISTRO_NAME" "ambiente"
    fi

    (( problemi == 0 ))
}

# --------------------------------------------------------------------------
# Esecuzione di tutti i controlli
# --------------------------------------------------------------------------

preflight::run() {
    local utente
    utente=$(preflight::resolve_admin_user)
    export RESOLVED_ADMIN_USER="$utente"

    ui::step "Controlli preliminari"

    [[ -n "$utente" ]] \
        && ui::ok "Utente amministrativo: $utente" "accesso" \
        || ui::warn "Utente amministrativo non determinato" "accesso"

    preflight::check_environment || return 1
    preflight::warn_if_remote
    preflight::check_lockout_risk "$utente" || return 1
    preflight::check_access_rules "$utente" || return 1

    return 0
}
