#!/usr/bin/env bash
# =============================================================================
# lib/services.sh — Firewall, Fail2Ban, auditd e parametri del kernel
#
# Ogni sezione espone due funzioni:
#   <nome>::apply   applica la configurazione
#   <nome>::audit   verifica lo stato attuale senza modificare nulla
# =============================================================================

set -euo pipefail

# --------------------------------------------------------------------------
# Installazione pacchetti
# --------------------------------------------------------------------------

pkg::install() {
    local -a pacchetti=("$@")
    local -a mancanti=()
    local p

    for p in "${pacchetti[@]}"; do
        [[ -z "$p" ]] && continue
        pkg::is_installed "$p" || mancanti+=("$p")
    done

    if (( ${#mancanti[@]} == 0 )); then
        ui::skip "Pacchetti già presenti: ${pacchetti[*]}" "pacchetti"
        return 0
    fi

    if [[ "${DRY_RUN:-false}" == "true" ]]; then
        ui::dry "Installazione di: ${mancanti[*]}" "pacchetti"
        return 0
    fi

    ui::info "Installo: ${mancanti[*]}"

    local esito=0
    case "$PKG_MANAGER" in
        apt)
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${mancanti[@]}" >/dev/null 2>&1 || esito=$? ;;
        dnf)
            dnf install -y -q "${mancanti[@]}" >/dev/null 2>&1 || esito=$? ;;
        yum)
            yum install -y -q "${mancanti[@]}" >/dev/null 2>&1 || esito=$? ;;
        pacman)
            pacman -S --noconfirm --needed "${mancanti[@]}" >/dev/null 2>&1 || esito=$? ;;
        zypper)
            zypper --non-interactive install "${mancanti[@]}" >/dev/null 2>&1 || esito=$? ;;
        *)
            ui::fail "Gestore pacchetti non supportato" "pacchetti"; return 1 ;;
    esac

    if (( esito == 0 )); then
        ui::ok "Installati: ${mancanti[*]}" "pacchetti"
    else
        ui::fail "Installazione fallita: ${mancanti[*]}" "pacchetti"
        return 1
    fi
    return 0
}

pkg::is_installed() {
    local p="$1"
    case "$PKG_MANAGER" in
        apt)    dpkg -s "$p" &>/dev/null ;;
        dnf|yum) rpm -q "$p" &>/dev/null ;;
        pacman) pacman -Qi "$p" &>/dev/null ;;
        zypper) rpm -q "$p" &>/dev/null ;;
        *)      return 1 ;;
    esac
}

# Avvia e abilita un servizio, se systemd è presente.
svc::enable() {
    local nome="$1"

    if [[ "$HAS_SYSTEMD" != "true" ]]; then
        ui::warn "systemd assente: abilita $nome manualmente" "servizi"
        return 0
    fi

    if [[ "${DRY_RUN:-false}" == "true" ]]; then
        ui::dry "Abilitazione e avvio di $nome" "servizi"
        return 0
    fi

    if systemctl enable --now "$nome" &>/dev/null; then
        ui::ok "Servizio $nome attivo e abilitato all'avvio" "servizi"
    else
        ui::warn "Impossibile abilitare $nome" "servizi"
        return 1
    fi
    return 0
}

svc::is_active() {
    [[ "$HAS_SYSTEMD" == "true" ]] || return 1
    systemctl is-active --quiet "$1" 2>/dev/null
}

# ==========================================================================
# FIREWALL
# ==========================================================================

firewall::apply() {
    ui::step "Firewall"

    case "$FIREWALL_TOOL" in
        ufw)       firewall::_apply_ufw ;;
        firewalld) firewall::_apply_firewalld ;;
        *)
            ui::warn "Nessun firewall gestibile rilevato ($FIREWALL_TOOL)" "firewall"
            return 0 ;;
    esac
}

firewall::_apply_ufw() {
    pkg::install ufw || return 1

    if [[ "${DRY_RUN:-false}" == "true" ]]; then
        ui::dry "Politica predefinita: nega in ingresso, consenti in uscita" "firewall"
        ui::dry "Apertura porte: ${FIREWALL_ALLOW_PORTS[*]:-22/tcp}" "firewall"
        ui::dry "Attivazione di UFW" "firewall"
        return 0
    fi

    ufw --force default deny incoming  >/dev/null 2>&1
    ufw --force default allow outgoing >/dev/null 2>&1
    ui::ok "Politica predefinita: tutto bloccato in ingresso" "firewall"

    # La porta SSH va aperta PRIMA di attivare il firewall, altrimenti
    # la sessione corrente cade.
    local porta
    for porta in "${FIREWALL_ALLOW_PORTS[@]:-22/tcp}"; do
        if ufw allow "$porta" >/dev/null 2>&1; then
            ui::ok "Porta aperta: $porta" "firewall"
        else
            ui::warn "Impossibile aprire la porta $porta" "firewall"
        fi
    done

    if ufw --force enable >/dev/null 2>&1; then
        ui::ok "UFW attivo" "firewall"
    else
        ui::fail "Attivazione di UFW fallita" "firewall"
        return 1
    fi
    return 0
}

firewall::_apply_firewalld() {
    pkg::install firewalld || return 1
    svc::enable firewalld || return 1

    if [[ "${DRY_RUN:-false}" == "true" ]]; then
        ui::dry "Apertura porte: ${FIREWALL_ALLOW_PORTS[*]:-22/tcp}" "firewall"
        return 0
    fi

    local porta numero proto
    for porta in "${FIREWALL_ALLOW_PORTS[@]:-22/tcp}"; do
        numero="${porta%%/*}"
        proto="${porta##*/}"
        [[ "$proto" == "$numero" ]] && proto="tcp"

        if firewall-cmd --permanent --add-port="${numero}/${proto}" >/dev/null 2>&1; then
            ui::ok "Porta aperta: ${numero}/${proto}" "firewall"
        else
            ui::warn "Impossibile aprire ${numero}/${proto}" "firewall"
        fi
    done

    firewall-cmd --reload >/dev/null 2>&1 \
        && ui::ok "Regole firewalld ricaricate" "firewall" \
        || ui::warn "Ricarica di firewalld fallita" "firewall"
    return 0
}

firewall::audit() {
    ui::step "Firewall"

    case "$FIREWALL_TOOL" in
        ufw)
            if ufw status 2>/dev/null | grep -q "Status: active"; then
                ui::ok "UFW attivo" "firewall"
                local politica
                politica=$(ufw status verbose 2>/dev/null | grep -i "Default:" | head -1)
                [[ "$politica" == *"deny (incoming)"* ]] \
                    && ui::ok "Traffico in ingresso bloccato per impostazione predefinita" "firewall" \
                    || ui::warn "La politica in ingresso non è 'deny'" "firewall"
            else
                ui::warn "UFW non attivo" "firewall"
            fi ;;
        firewalld)
            svc::is_active firewalld \
                && ui::ok "firewalld attivo" "firewall" \
                || ui::warn "firewalld non attivo" "firewall" ;;
        *)
            ui::warn "Nessun firewall rilevato" "firewall" ;;
    esac
    return 0
}

# ==========================================================================
# FAIL2BAN
# ==========================================================================

fail2ban::apply() {
    ui::step "Fail2Ban"

    pkg::install fail2ban || return 1

    local jail="/etc/fail2ban/jail.local"

    if [[ "${DRY_RUN:-false}" == "true" ]]; then
        ui::dry "Scrittura di $jail con la jail sshd" "fail2ban"
        return 0
    fi

    backup::file "$jail"

    # Su sistemi senza file di log tradizionale (Arch, Fedora recenti)
    # Fail2Ban deve leggere da journald.
    local backend logpath
    if [[ -n "${AUTH_LOG:-}" ]]; then
        backend="auto"
        logpath="logpath  = ${AUTH_LOG}"
    else
        backend="systemd"
        logpath="# nessun file di log: gli eventi arrivano da journald"
    fi

    cat > "$jail" <<EOF
# Generato da HardServer il $(date +"%Y-%m-%d %H:%M:%S")
#
# jail.local ha la precedenza su jail.conf, che non va modificato:
# gli aggiornamenti del pacchetto lo sovrascrivono.

[DEFAULT]
# Reti da non bloccare mai: senza questa riga un errore ripetuto
# dalla propria rete locale porta ad autobloccarsi.
ignoreip = 127.0.0.1/8 ::1 ${FAIL2BAN_IGNORE_IP:-}

bantime  = ${FAIL2BAN_BANTIME:-1h}
findtime = ${FAIL2BAN_FINDTIME:-10m}
maxretry = ${FAIL2BAN_MAXRETRY:-3}
backend  = ${backend}

[sshd]
enabled  = true
port     = ${SSH_PORT:-ssh}
filter   = sshd
${logpath}
maxretry = ${FAIL2BAN_MAXRETRY:-3}
EOF

    ui::ok "Configurazione scritta in $jail" "fail2ban"
    ui::info "Soglia: ${FAIL2BAN_MAXRETRY:-3} tentativi in ${FAIL2BAN_FINDTIME:-10m}, blocco per ${FAIL2BAN_BANTIME:-1h}"

    svc::enable fail2ban || return 1

    if [[ "$HAS_SYSTEMD" == "true" ]] && systemctl restart fail2ban &>/dev/null; then
        ui::ok "Fail2Ban riavviato con la nuova configurazione" "fail2ban"
    fi
    return 0
}

fail2ban::audit() {
    ui::step "Fail2Ban"

    if ! pkg::is_installed fail2ban; then
        ui::warn "Fail2Ban non installato" "fail2ban"
        return 0
    fi

    svc::is_active fail2ban \
        && ui::ok "Fail2Ban attivo" "fail2ban" \
        || ui::warn "Fail2Ban installato ma non attivo" "fail2ban"

    if command -v fail2ban-client &>/dev/null; then
        if fail2ban-client status sshd &>/dev/null; then
            local banditi
            banditi=$(fail2ban-client status sshd 2>/dev/null \
                      | grep -i "Currently banned" | grep -oE '[0-9]+' | head -1)
            ui::ok "Jail sshd attiva (${banditi:-0} IP attualmente bloccati)" "fail2ban"
        else
            ui::warn "Jail sshd non attiva" "fail2ban"
        fi
    fi

    [[ -r /etc/fail2ban/jail.local ]] \
        && ui::ok "jail.local presente" "fail2ban" \
        || ui::warn "jail.local assente: in uso la configurazione predefinita" "fail2ban"
    return 0
}

# ==========================================================================
# AUDITD
# ==========================================================================

audit::apply() {
    ui::step "Auditd"

    local pacchetto; pacchetto=$(distro::package_name auditd)
    pkg::install "$pacchetto" || return 1

    local regole="/etc/audit/rules.d/hardserver.rules"

    if [[ "${DRY_RUN:-false}" == "true" ]]; then
        ui::dry "Scrittura delle regole in $regole" "auditd"
        ui::dry "File sorvegliati: ${AUDIT_WATCH_FILES[*]:-}" "auditd"
        return 0
    fi

    mkdir -p /etc/audit/rules.d
    backup::file "$regole"

    # Le regole vanno in rules.d, non impostate con auditctl: quelle
    # aggiunte a mano si perdono al riavvio.
    {
        echo "# Generato da HardServer il $(date +"%Y-%m-%d %H:%M:%S")"
        echo "# Le regole in questa cartella vengono caricate a ogni avvio."
        echo ""

        local file
        for file in "${AUDIT_WATCH_FILES[@]:-}"; do
            [[ -z "$file" ]] && continue
            if [[ -e "$file" ]]; then
                echo "-w ${file} -p wa -k hardserver_file"
            fi
        done

        echo ""
        echo "# Modifiche a utenti, gruppi e privilegi"
        echo "-w /etc/sudoers.d/ -p wa -k hardserver_sudo"
        echo ""
        echo "# Caricamento e rimozione di moduli del kernel"
        echo "-w /sbin/insmod  -p x -k hardserver_moduli"
        echo "-w /sbin/rmmod   -p x -k hardserver_moduli"
        echo "-w /sbin/modprobe -p x -k hardserver_moduli"
    } > "$regole"

    chmod 0640 "$regole"
    ui::ok "Regole scritte in $regole (persistenti al riavvio)" "auditd"

    local n
    n=$(grep -c '^-w' "$regole" 2>/dev/null) || n=0
    ui::info "$n regole di sorveglianza definite"

    svc::enable auditd || true

    # augenrules ricarica le regole da rules.d senza riavviare il servizio.
    if command -v augenrules &>/dev/null; then
        augenrules --load &>/dev/null \
            && ui::ok "Regole caricate" "auditd" \
            || ui::warn "Caricamento delle regole fallito: riavvia auditd" "auditd"
    fi
    return 0
}

audit::audit() {
    ui::step "Auditd"

    local pacchetto; pacchetto=$(distro::package_name auditd)
    if ! pkg::is_installed "$pacchetto"; then
        ui::warn "auditd non installato" "auditd"
        return 0
    fi

    svc::is_active auditd \
        && ui::ok "auditd attivo" "auditd" \
        || ui::warn "auditd installato ma non attivo" "auditd"

    if command -v auditctl &>/dev/null; then
        local n
        n=$(auditctl -l 2>/dev/null | grep -c '^-w') || n=0
        (( n > 0 )) \
            && ui::ok "$n regole di sorveglianza caricate" "auditd" \
            || ui::warn "Nessuna regola di sorveglianza attiva" "auditd"
    fi

    [[ -r /etc/audit/rules.d/hardserver.rules ]] \
        && ui::ok "Regole persistenti presenti" "auditd" \
        || ui::skip "Nessuna regola persistente di HardServer" "auditd"
    return 0
}

# ==========================================================================
# PARAMETRI DEL KERNEL
# ==========================================================================

sysctl::apply() {
    ui::step "Parametri del kernel"

    local file="/etc/sysctl.d/99-hardserver.conf"

    if [[ "${DRY_RUN:-false}" == "true" ]]; then
        ui::dry "Scrittura dei parametri di rete in $file" "kernel"
        return 0
    fi

    backup::file "$file"

    cat > "$file" <<'EOF'
# Generato da HardServer
# Per annullare: eliminare questo file e riavviare, oppure
#   sysctl --system

# --- Protezione dallo spoofing degli indirizzi ---
# Scarta i pacchetti il cui indirizzo di origine non è raggiungibile
# attraverso l'interfaccia da cui sono arrivati.
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1

# --- Reindirizzamenti ICMP ---
# Un reindirizzamento accettato senza controllo permette di dirottare
# il traffico verso un altro host.
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0

# Un server che non è un router non deve inviarne.
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0

# --- Instradamento dall'origine ---
# Permette a chi invia di scegliere il percorso: si disattiva.
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0

# --- SYN flood ---
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 2048
net.ipv4.tcp_synack_retries = 2

# --- Registrazione dei pacchetti sospetti ---
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1

# --- Broadcast ICMP ---
# Evita che il server sia usato come amplificatore in un attacco.
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1

# --- Protezioni sulla memoria e sui file ---
# Nasconde gli indirizzi del kernel a chi non è root.
kernel.kptr_restrict = 2
# Limita l'accesso al buffer dei messaggi del kernel.
kernel.dmesg_restrict = 1
# Impedisce i link simbolici e fisici usati per attacchi nelle cartelle
# scrivibili da tutti, come /tmp.
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
EOF

    chmod 0644 "$file"
    ui::ok "Parametri scritti in $file" "kernel"

    if sysctl --system &>/dev/null; then
        ui::ok "Parametri applicati" "kernel"
    else
        ui::warn "Alcuni parametri non sono stati applicati (normale nei container)" "kernel"
    fi
    return 0
}

sysctl::audit() {
    ui::step "Parametri del kernel"

    local -A attesi=(
        [net.ipv4.tcp_syncookies]=1
        [net.ipv4.conf.all.accept_redirects]=0
        [net.ipv4.conf.all.accept_source_route]=0
        [net.ipv4.conf.all.rp_filter]=1
        [kernel.dmesg_restrict]=1
    )

    local chiave valore conformi=0 totali=0
    for chiave in "${!attesi[@]}"; do
        totali=$((totali+1))
        valore=$(sysctl -n "$chiave" 2>/dev/null || echo "?")
        if [[ "$valore" == "${attesi[$chiave]}" ]]; then
            conformi=$((conformi+1))
        else
            ui::warn "$chiave = $valore (atteso ${attesi[$chiave]})" "kernel"
        fi
    done

    (( conformi == totali )) \
        && ui::ok "Tutti i $totali parametri verificati sono conformi" "kernel" \
        || ui::info "$conformi parametri su $totali conformi"
    return 0
}

# ==========================================================================
# AGGIORNAMENTI AUTOMATICI DI SICUREZZA
# ==========================================================================

updates::apply() {
    ui::step "Aggiornamenti automatici di sicurezza"

    local pacchetto; pacchetto=$(distro::package_name unattended-upgrades)

    if [[ -z "$pacchetto" ]]; then
        ui::skip "Aggiornamenti automatici non supportati su $DISTRO_ID" "aggiornamenti"
        return 0
    fi

    pkg::install "$pacchetto" || return 1

    if [[ "${DRY_RUN:-false}" == "true" ]]; then
        ui::dry "Attivazione degli aggiornamenti automatici" "aggiornamenti"
        return 0
    fi

    case "$DISTRO_FAMILY" in
        debian)
            local conf="/etc/apt/apt.conf.d/20auto-upgrades"
            backup::file "$conf"
            cat > "$conf" <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
            ui::ok "Aggiornamenti automatici attivi" "aggiornamenti" ;;
        rhel)
            local conf="/etc/dnf/automatic.conf"
            if [[ -w "$conf" ]]; then
                backup::file "$conf"
                sed -i 's/^apply_updates.*/apply_updates = yes/' "$conf"
                sed -i 's/^upgrade_type.*/upgrade_type = security/' "$conf"
            fi
            svc::enable dnf-automatic.timer || true
            ui::ok "Aggiornamenti di sicurezza automatici attivi" "aggiornamenti" ;;
    esac
    return 0
}

updates::audit() {
    ui::step "Aggiornamenti automatici"

    case "$DISTRO_FAMILY" in
        debian)
            if [[ -r /etc/apt/apt.conf.d/20auto-upgrades ]] \
               && grep -q 'Unattended-Upgrade "1"' /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null; then
                ui::ok "Aggiornamenti automatici attivi" "aggiornamenti"
            else
                ui::warn "Aggiornamenti automatici non configurati" "aggiornamenti"
            fi ;;
        rhel)
            svc::is_active dnf-automatic.timer \
                && ui::ok "dnf-automatic attivo" "aggiornamenti" \
                || ui::warn "Aggiornamenti automatici non attivi" "aggiornamenti" ;;
        *)
            ui::skip "Verifica non disponibile su $DISTRO_ID" "aggiornamenti" ;;
    esac
    return 0
}
