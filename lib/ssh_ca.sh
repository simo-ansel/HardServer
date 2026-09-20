#!/usr/bin/env bash
# =============================================================================
# lib/ssh_ca.sh — Autenticazione tramite Certificate Authority SSH
#
# Con authorized_keys ogni server va aggiornato a mano quando entra o esce
# una persona. Con una CA il server si fida di una sola chiave: i certificati
# firmati valgono ovunque e scadono da soli alla data stabilita.
#
# La chiave privata della CA non deve stare sul server: si genera e si
# conserva altrove. Qui si installa solo la parte pubblica.
# =============================================================================

set -euo pipefail

readonly CA_DIR="/etc/ssh/ca"
readonly CA_PUBKEY="${CA_DIR}/hardserver_ca.pub"

# Installa la chiave pubblica della CA sul server.
# Uso: ssh_ca::install /percorso/della/ca.pub
ssh_ca::install() {
    local origine="$1"

    ui::step "Certificate Authority SSH"

    if [[ ! -r "$origine" ]]; then
        ui::fail "Chiave pubblica della CA non leggibile: $origine" "ca"
        return 1
    fi

    # Una chiave privata finita qui per errore sarebbe un disastro.
    if grep -q "PRIVATE KEY" "$origine" 2>/dev/null; then
        ui::fail "Il file indicato è una chiave PRIVATA" "ca"
        ui::info "Sul server va installata solo la chiave pubblica (.pub)."
        ui::info "La chiave privata deve restare sulla macchina che firma."
        return 1
    fi

    if ! ssh-keygen -l -f "$origine" &>/dev/null; then
        ui::fail "Il file non è una chiave pubblica SSH valida" "ca"
        return 1
    fi

    if [[ "${DRY_RUN:-false}" == "true" ]]; then
        ui::dry "Installazione della chiave CA in $CA_PUBKEY" "ca"
        return 0
    fi

    mkdir -p "$CA_DIR"
    chmod 0755 "$CA_DIR"
    backup::file "$CA_PUBKEY"
    install -m 0644 -o root -g root "$origine" "$CA_PUBKEY"

    export SSH_CA_PUBKEY_PATH="$CA_PUBKEY"

    local impronta
    impronta=$(ssh-keygen -l -f "$CA_PUBKEY" 2>/dev/null | awk '{print $2}')
    ui::ok "Chiave CA installata in $CA_PUBKEY" "ca"
    ui::info "Impronta: ${impronta:-?}"
    ui::info ""
    ui::info "Da ora il server accetta i certificati firmati da questa CA."
    ui::info "Per firmare la chiave di un utente, sulla macchina della CA:"
    ui::info "  ssh-keygen -s ca_privata -I nome_cert -n UTENTE -V +52w chiave.pub"

    return 0
}

# Genera una nuova coppia di chiavi per la CA.
# Pensato per essere eseguito sulla macchina di gestione, non sul server.
ssh_ca::generate() {
    local destinazione="${1:-./hardserver_ca}"

    ui::step "Generazione di una nuova Certificate Authority"

    if [[ -e "$destinazione" ]]; then
        ui::fail "Esiste già un file in $destinazione" "ca"
        ui::info "Sovrascrivere la CA invaliderebbe tutti i certificati già firmati."
        return 1
    fi

    if [[ "${DRY_RUN:-false}" == "true" ]]; then
        ui::dry "Generazione della coppia di chiavi in $destinazione" "ca"
        return 0
    fi

    mkdir -p "$(dirname "$destinazione")"

    if ssh-keygen -t ed25519 -f "$destinazione" -C "HardServer CA $(date +%Y)" -N "" >/dev/null; then
        chmod 600 "$destinazione"
        chmod 644 "${destinazione}.pub"
        ui::ok "CA generata" "ca"
        ui::info "  Chiave privata: $destinazione"
        ui::info "  Chiave pubblica: ${destinazione}.pub"
        ui::info ""
        ui::warn "La chiave privata va conservata al sicuro e NON copiata sui server." "ca"
        ui::info "Chi la possiede può generare certificati validi per qualsiasi utente."
        ui::info ""
        ui::info "Per proteggerla con una passphrase:"
        ui::info "  ssh-keygen -p -f $destinazione"
    else
        ui::fail "Generazione della CA fallita" "ca"
        return 1
    fi
    return 0
}

ssh_ca::audit() {
    if preflight::ca_is_configured; then
        local percorso
        percorso=$(grep -rhsE '^\s*TrustedUserCAKeys' \
                   /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null \
                   | head -1 | awk '{print $2}')
        ui::ok "CA configurata: ${percorso:-?}" "ca"

        if [[ -r "${percorso:-}" ]]; then
            local impronta
            impronta=$(ssh-keygen -l -f "$percorso" 2>/dev/null | awk '{print $2}')
            ui::info "Impronta: ${impronta:-non leggibile}"
        else
            ui::warn "Il file della CA indicato non è leggibile" "ca"
        fi
    else
        ui::skip "Autenticazione tramite CA non configurata" "ca"
    fi
    return 0
}
