#!/usr/bin/env bash
# =============================================================================
# hardserver.sh — Hardening automatizzato di un server Linux
#
# Applica una serie di controlli di sicurezza a un server appena installato:
# configurazione di OpenSSH, firewall, protezione dagli attacchi a forza
# bruta, sorveglianza dei file di sistema e parametri del kernel.
#
# USO
#   sudo ./hardserver.sh [MODALITÀ]
#
# MODALITÀ
#   --audit        Esamina il sistema e riporta lo stato di ogni controllo.
#                  Non modifica nulla. È il punto di partenza consigliato.
#
#   --dry-run      Mostra ogni modifica che verrebbe applicata, senza
#                  eseguirla.
#
#   --apply        Applica l'hardening. Ogni file modificato viene copiato
#                  prima in /var/backups/hardserver.
#
#   --rollback [sessione]
#                  Ripristina i file dall'ultimo backup, o dalla sessione
#                  indicata (vedi --list-backups), e ricarica i servizi.
#
#   --list-backups Elenca i backup disponibili.
#
#   --gen-ca [percorso]
#                  Genera una nuova Certificate Authority SSH. Da eseguire
#                  sulla macchina di gestione, non sul server.
#
#   --help         Mostra questo messaggio.
#
# PRIMA DI USARLO SU UN SERVER REMOTO
#   Assicurati di poter accedere con una chiave SSH. Lo script si rifiuta
#   di disabilitare le password se non trova una chiave valida, ma è bene
#   verificarlo prima:
#       ssh-copy-id utente@server
#
# =============================================================================

set -euo pipefail

HARDSERVER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly HARDSERVER_DIR
readonly LIB_DIR="${HARDSERVER_DIR}/lib"
readonly CONF_FILE="${HARDSERVER_DIR}/hardserver.conf"
readonly HARDSERVER_VERSION="2.1"

# --------------------------------------------------------------------------
# Caricamento moduli e configurazione
# --------------------------------------------------------------------------

_load_modules() {
    local mod
    for mod in ui distro backup preflight ssh ssh_ca services; do
        local percorso="${LIB_DIR}/${mod}.sh"
        if [[ ! -r "$percorso" ]]; then
            printf 'ERRORE: modulo mancante: %s\n' "$percorso" >&2
            exit 1
        fi
        # shellcheck disable=SC1090
        source "$percorso"
    done
}

_load_config() {
    if [[ -r "$CONF_FILE" ]]; then
        # shellcheck disable=SC1090
        source "$CONF_FILE"
    fi

    # Valori predefiniti: lo script funziona anche senza file di configurazione.
    : "${ADMIN_USER:=}"
    : "${SSH_PORT:=22}"
    : "${SSH_PERMIT_ROOT_LOGIN:=no}"
    : "${SSH_PASSWORD_AUTH:=no}"
    : "${SSH_MAX_AUTH_TRIES:=3}"
    : "${SSH_LOGIN_GRACE_TIME:=30}"
    : "${SSH_ALLOW_USERS:=}"
    : "${SSH_ALLOW_AGENT_FORWARDING:=no}"
    : "${SSH_ALLOW_TCP_FORWARDING:=no}"
    : "${SSH_CLIENT_ALIVE_INTERVAL:=300}"
    : "${SSH_CLIENT_ALIVE_COUNT:=2}"
    : "${SSH_MODERN_CRYPTO:=true}"
    : "${SSH_USE_CA:=false}"
    : "${SSH_CA_PUBKEY:=}"
    : "${FIREWALL_ENABLE:=true}"
    : "${FAIL2BAN_ENABLE:=true}"
    : "${FAIL2BAN_MAXRETRY:=3}"
    : "${FAIL2BAN_BANTIME:=1h}"
    : "${FAIL2BAN_FINDTIME:=10m}"
    : "${FAIL2BAN_IGNORE_IP:=}"
    : "${AUDIT_ENABLE:=true}"
    : "${SYSCTL_ENABLE:=true}"
    : "${AUTO_UPDATES_ENABLE:=true}"
    : "${BACKUP_DIR:=/var/backups/hardserver}"

    # Gli array non si possono impostare con l'espansione ":="
    if [[ -z "${FIREWALL_ALLOW_PORTS+x}" ]]; then
        FIREWALL_ALLOW_PORTS=("${SSH_PORT}/tcp")
    fi
    if [[ -z "${AUDIT_WATCH_FILES+x}" ]]; then
        AUDIT_WATCH_FILES=(
            /etc/passwd /etc/shadow /etc/group /etc/gshadow
            /etc/sudoers /etc/ssh/sshd_config
        )
    fi
}

# --------------------------------------------------------------------------
# Intestazione
# --------------------------------------------------------------------------

_banner() {
    ui::banner "HardServer" "$HARDSERVER_VERSION" "$1" "${DISTRO_NAME:-?}"
}

# --------------------------------------------------------------------------
# Modalità
# --------------------------------------------------------------------------

_run_audit() {
    _banner "analisi"
    ui::title "Analisi dello stato attuale"
    ui::info "Nessuna modifica verrà applicata."

    ssh::audit
    ssh_ca::audit
    firewall::audit
    fail2ban::audit
    audit::audit
    sysctl::audit
    updates::audit

    ui::summary || true

    ui::info "Per applicare le correzioni:"
    ui::info "  sudo $0 --dry-run     # mostra cosa cambierebbe"
    ui::info "  sudo $0 --apply       # applica"
    printf '\n'
    return 0
}

_run_apply() {
    local simulazione="${1:-false}"
    export DRY_RUN="$simulazione"

    [[ "$simulazione" == "true" ]] && _banner "simulazione" || _banner "applicazione"

    if [[ "$simulazione" == "true" ]]; then
        ui::title "Simulazione"
        ui::info "Verranno elencate le modifiche, senza applicarne nessuna."
    else
        ui::title "Applicazione delle misure di sicurezza"
    fi

    preflight::run || {
        printf '\n'
        ui::die "Controlli preliminari non superati. Nessuna modifica applicata."
    }

    backup::init
    [[ "$simulazione" != "true" ]] && ui::info "Backup in: ${BACKUP_SESSION}"

    # L'ordine conta: il firewall apre la porta SSH prima che SSH venga
    # riconfigurato; la chiave della CA va installata prima di scrivere la
    # configurazione SSH, che deve indicarla in TrustedUserCAKeys; SSH viene
    # messo in sicurezza prima di Fail2Ban, che ne osserva i log.
    [[ "${FIREWALL_ENABLE}" == "true" ]]     && { firewall::apply || true; }
    [[ "${SSH_USE_CA}" == "true" && -n "${SSH_CA_PUBKEY}" ]] && { ssh_ca::install "$SSH_CA_PUBKEY" || true; }
    ssh::harden || true
    [[ "${FAIL2BAN_ENABLE}" == "true" ]]     && { fail2ban::apply || true; }
    [[ "${AUDIT_ENABLE}" == "true" ]]        && { audit::apply || true; }
    [[ "${SYSCTL_ENABLE}" == "true" ]]       && { sysctl::apply || true; }
    [[ "${AUTO_UPDATES_ENABLE}" == "true" ]] && { updates::apply || true; }

    local esito=0
    ui::summary || esito=1

    if [[ "$simulazione" == "true" ]]; then
        ui::info "Per applicare davvero: sudo $0 --apply"
    else
        ui::info "Backup dei file originali: ${BACKUP_SESSION}"
        ui::info "Per annullare tutto:      sudo $0 --rollback"
        printf '\n'
        if [[ -n "${SSH_CONNECTION:-}" ]]; then
            printf '  %s%sVERIFICA ORA L'"'"'ACCESSO DA UN ALTRO TERMINALE%s\n' "$C_YELLOW" "$C_BOLD" "$C_RESET"
            printf '  %sprima di chiudere questa sessione.%s\n' "$C_YELLOW" "$C_RESET"
        fi
    fi
    printf '\n'
    return "$esito"
}

# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

main() {
    local modalita="${1:---help}"

    _load_modules
    distro::init
    _load_config

    case "$modalita" in
        --audit)
            preflight::check_root "$@"
            _run_audit ;;
        --dry-run)
            preflight::check_root "$@"
            _run_apply true ;;
        --apply)
            preflight::check_root "$@"
            _run_apply false ;;
        --rollback)
            preflight::check_root "$@"
            _banner "ripristino"
            backup::restore "${2:-}"
            printf '\n' ;;
        --list-backups)
            _banner "backup"
            ui::step "Sessioni disponibili"
            backup::list
            printf '\n' ;;
        --gen-ca)
            _banner "generazione CA"
            ssh_ca::generate "${2:-./hardserver_ca}"
            printf '\n' ;;
        --help|-h)
            # L'aiuto è il commento di intestazione di questo file: una sola
            # fonte, impossibile che diverga dal comportamento reale.
            # Si scartano lo shebang e le righe di separazione.
            ui::banner "HardServer" "$HARDSERVER_VERSION" "aiuto" "${DISTRO_NAME:-?}"
            grep '^#' "${BASH_SOURCE[0]}" \
                | grep -v '^#!/' \
                | grep -vE '^# =+$' \
                | sed 's/^# \?//'
            printf '\n' ;;
        *)
            printf 'Opzione non riconosciuta: %s\n\n' "$modalita" >&2
            printf 'Usa: %s [--audit | --dry-run | --apply | --rollback | --help]\n' "$0" >&2
            exit 1 ;;
    esac
}

main "$@"
