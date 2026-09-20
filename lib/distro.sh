#!/usr/bin/env bash
# =============================================================================
# lib/distro.sh — Rilevamento della distribuzione e degli strumenti disponibili
#
# Esporta:
#   DISTRO_ID        identificatore (ubuntu, debian, fedora, rocky, arch...)
#   DISTRO_FAMILY    famiglia (debian | rhel | arch | suse | unknown)
#   DISTRO_NAME      nome leggibile
#   PKG_MANAGER      apt | dnf | yum | pacman | zypper
#   SSH_SERVICE      nome dell'unità systemd di OpenSSH (ssh o sshd)
#   SSH_CONFIG_DIR   directory dei file drop-in di sshd, se supportata
#   FIREWALL_TOOL    ufw | firewalld | nftables | none
#   AUTH_LOG         percorso del log di autenticazione
#   MAC_TYPE         apparmor | selinux | none
#   HAS_SYSTEMD      true | false
# =============================================================================

set -euo pipefail

distro::detect() {
    local id="unknown" name="Sconosciuta"

    # os-release viene letto con grep invece che con "source": il file
    # definisce variabili comuni (VERSION, NAME...) che potrebbero essere
    # già dichiarate readonly dal programma chiamante, facendolo fallire.
    if [[ -r /etc/os-release ]]; then
        id=$(grep -m1 '^ID=' /etc/os-release | cut -d= -f2- | tr -d '"'"'"'\n')
        name=$(grep -m1 '^PRETTY_NAME=' /etc/os-release | cut -d= -f2- | tr -d '"'"'"'\n')
        id="${id:-unknown}"
        name="${name:-$id}"
    fi

    local family
    case "$id" in
        ubuntu|debian|linuxmint|pop|kali|raspbian|devuan)  family="debian" ;;
        fedora|rhel|centos|rocky|almalinux|oracle|amzn)    family="rhel"   ;;
        arch|manjaro|endeavouros|garuda|cachyos)           family="arch"   ;;
        opensuse*|sles|suse)                               family="suse"   ;;
        *)                                                 family="unknown" ;;
    esac

    export DISTRO_ID="$id"
    export DISTRO_FAMILY="$family"
    export DISTRO_NAME="$name"
}

distro::detect_package_manager() {
    local mgr
    for mgr in apt-get dnf yum pacman zypper; do
        if command -v "$mgr" &>/dev/null; then
            export PKG_MANAGER="${mgr/apt-get/apt}"
            return 0
        fi
    done
    export PKG_MANAGER="none"
}

# Nome dell'unità SSH tipico della famiglia, quando non si può rilevare.
distro::_default_ssh_service() {
    local nome="sshd"
    [[ "$DISTRO_FAMILY" == "debian" ]] && nome="ssh"
    export SSH_SERVICE="$nome"
}

distro::detect_ssh() {
    # Debian chiama l'unità "ssh", il resto del mondo "sshd".
    if command -v systemctl &>/dev/null; then
        if systemctl list-unit-files 2>/dev/null | grep -q '^sshd\.service'; then
            export SSH_SERVICE="sshd"
        elif systemctl list-unit-files 2>/dev/null | grep -q '^ssh\.service'; then
            export SSH_SERVICE="ssh"
        else
            distro::_default_ssh_service
        fi
    else
        distro::_default_ssh_service
    fi

    # I file drop-in richiedono OpenSSH >= 8.2 e la direttiva Include nel
    # file principale: senza, vanno ignorati e si modifica sshd_config.
    export SSH_CONFIG_DIR=""
    if [[ -d /etc/ssh/sshd_config.d ]] \
       && grep -qE '^\s*Include\s+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config 2>/dev/null; then
        export SSH_CONFIG_DIR="/etc/ssh/sshd_config.d"
    fi
}

distro::detect_firewall() {
    if command -v ufw &>/dev/null; then
        export FIREWALL_TOOL="ufw"
    elif command -v firewall-cmd &>/dev/null; then
        export FIREWALL_TOOL="firewalld"
    elif command -v nft &>/dev/null; then
        export FIREWALL_TOOL="nftables"
    else
        # Nessuno installato: si sceglie quello tipico della famiglia,
        # verrà installato durante l'hardening.
        case "$DISTRO_FAMILY" in
            debian) export FIREWALL_TOOL="ufw" ;;
            rhel)   export FIREWALL_TOOL="firewalld" ;;
            *)      export FIREWALL_TOOL="none" ;;
        esac
    fi
}

distro::detect_logs() {
    case "$DISTRO_FAMILY" in
        debian) export AUTH_LOG="/var/log/auth.log" ;;
        rhel)   export AUTH_LOG="/var/log/secure" ;;
        *)      export AUTH_LOG="" ;;   # Arch e simili usano solo journald
    esac

    [[ -n "$AUTH_LOG" && ! -r "$AUTH_LOG" ]] && export AUTH_LOG=""
    return 0
}

distro::detect_mac() {
    if command -v aa-status &>/dev/null && aa-status --enabled 2>/dev/null; then
        export MAC_TYPE="apparmor"
    elif command -v getenforce &>/dev/null && [[ "$(getenforce 2>/dev/null)" != "Disabled" ]]; then
        export MAC_TYPE="selinux"
    else
        export MAC_TYPE="none"
    fi
    return 0
}

distro::detect_init() {
    if [[ -d /run/systemd/system ]]; then
        export HAS_SYSTEMD=true
    else
        export HAS_SYSTEMD=false
    fi
}

# Nome del pacchetto che cambia da una distribuzione all'altra.
# Uso: distro::package_name auditd
distro::package_name() {
    local generico="$1"

    case "$generico" in
        auditd)
            case "$DISTRO_FAMILY" in
                rhel|arch) echo "audit" ;;
                *)         echo "auditd" ;;
            esac ;;
        openssh-server)
            case "$DISTRO_FAMILY" in
                arch) echo "openssh" ;;
                rhel) echo "openssh-server" ;;
                *)    echo "openssh-server" ;;
            esac ;;
        unattended-upgrades)
            case "$DISTRO_FAMILY" in
                debian) echo "unattended-upgrades" ;;
                rhel)   echo "dnf-automatic" ;;
                *)      echo "" ;;
            esac ;;
        *)
            echo "$generico" ;;
    esac
}

distro::init() {
    distro::detect
    distro::detect_package_manager
    distro::detect_ssh
    distro::detect_firewall
    distro::detect_logs
    distro::detect_mac
    distro::detect_init
}
