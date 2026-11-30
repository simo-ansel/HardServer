#!/usr/bin/env bash
# =============================================================================
# lib/backup.sh — Copie di sicurezza e ripristino
#
# Ogni file di sistema modificato viene prima copiato in una cartella
# con marca temporale, e ogni copia viene annotata in un manifesto.
# Il ripristino rilegge il manifesto e rimette tutto al suo posto,
# così una configurazione sbagliata non è mai definitiva.
#
# Il ripristino riguarda i FILE. Le regole del firewall e i pacchetti
# installati restano come sono: si annullano con gli strumenti propri
# (ufw, firewall-cmd, il gestore dei pacchetti).
# =============================================================================

set -euo pipefail

# Inizializza la sessione di backup. Va chiamata una volta all'avvio.
backup::init() {
    local radice="${BACKUP_DIR:-/var/backups/hardserver}"
    local ts; ts=$(date +"%Y-%m-%d_%H-%M-%S")

    export BACKUP_SESSION="${radice}/${ts}"
    export BACKUP_MANIFEST="${BACKUP_SESSION}/manifesto.txt"

    if [[ "${DRY_RUN:-false}" == "true" ]]; then
        return 0
    fi

    mkdir -p "$BACKUP_SESSION"
    chmod 700 "$BACKUP_SESSION"

    {
        echo "# Backup creato da HardServer"
        echo "# Data:   $(date -R)"
        echo "# Host:   $(hostname)"
        echo "# Distro: ${DISTRO_NAME:-?}"
        echo "# Formato: <originale>|<copia>"
    } > "$BACKUP_MANIFEST"
}

# Salva un file prima di modificarlo.
#
# Se il file NON esiste ancora viene comunque annotato, con il marcatore
# CREATO: durante il ripristino andrà eliminato, non riscritto. Senza
# questa distinzione i file introdotti da HardServer (per esempio il
# drop-in di sshd) sopravvivrebbero al rollback.
#
# Uso: backup::file /etc/ssh/sshd_config
backup::file() {
    local originale="$1"

    if [[ "${DRY_RUN:-false}" == "true" ]]; then
        ui::dry "Copia di sicurezza di $originale" "backup"
        return 0
    fi

    if [[ ! -e "$originale" ]]; then
        printf '%s|CREATO\n' "$originale" >> "$BACKUP_MANIFEST"
        return 0
    fi

    # Il percorso viene appiattito per evitare collisioni fra file
    # con lo stesso nome in cartelle diverse.
    local nome="${originale//\//_}"
    local copia="${BACKUP_SESSION}/${nome#_}"

    cp -a "$originale" "$copia"
    printf '%s|%s\n' "$originale" "$copia" >> "$BACKUP_MANIFEST"
}

# Elenca le sessioni di backup disponibili, dalla più recente.
backup::list() {
    local radice="${BACKUP_DIR:-/var/backups/hardserver}"

    if [[ ! -d "$radice" ]]; then
        ui::info "Nessun backup presente in $radice"
        return 0
    fi

    local trovati=0 dir
    while IFS= read -r dir; do
        [[ -r "${dir}/manifesto.txt" ]] || continue
        local n
        n=$(grep -cv '^#' "${dir}/manifesto.txt" 2>/dev/null) || n=0
        printf '  %s  (%s file)\n' "$(basename "$dir")" "$n"
        trovati=$((trovati+1))
    done < <(find "$radice" -mindepth 1 -maxdepth 1 -type d | sort -r)

    (( trovati == 0 )) && ui::info "Nessuna sessione di backup valida trovata"
    return 0
}

# Ripristina una sessione. Senza argomento usa la più recente.
backup::restore() {
    local radice="${BACKUP_DIR:-/var/backups/hardserver}"
    local sessione="${1:-}"

    if [[ -z "$sessione" ]]; then
        sessione=$(find "$radice" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort -r | head -1)
    else
        sessione="${radice}/${sessione}"
    fi

    [[ -n "$sessione" && -d "$sessione" ]] \
        || ui::die "Nessuna sessione di backup da ripristinare."

    local manifesto="${sessione}/manifesto.txt"
    [[ -r "$manifesto" ]] || ui::die "Manifesto mancante in $sessione"

    ui::step "Ripristino da $(basename "$sessione")"

    local originale copia ripristinati=0 rimossi=0
    local -a toccati=()
    while IFS='|' read -r originale copia; do
        [[ "$originale" == \#* || -z "$originale" ]] && continue

        # File che prima non esisteva: va eliminato, non ripristinato.
        if [[ "$copia" == "CREATO" ]]; then
            if [[ -e "$originale" ]]; then
                rm -f "$originale"
                ui::ok "Rimosso $originale (creato da HardServer)" "ripristino"
                rimossi=$((rimossi+1))
                toccati+=("$originale")
            fi
            continue
        fi

        if [[ ! -r "$copia" ]]; then
            ui::warn "Copia mancante per $originale" "ripristino"
            continue
        fi

        cp -a "$copia" "$originale"
        ui::ok "Ripristinato $originale" "ripristino"
        ripristinati=$((ripristinati+1))
        toccati+=("$originale")
    done < "$manifesto"

    ui::info ""
    ui::info "$ripristinati file ripristinati, $rimossi rimossi."
    (( ${#toccati[@]} > 0 )) && backup::_reload_services "${toccati[@]}"
    return 0
}

# I file ripristinati contano solo quando i servizi li rileggono.
# Uso: backup::_reload_services <percorso>...
backup::_reload_services() {
    local percorsi=" $* "

    ui::step "Servizi"

    if [[ "$percorsi" == *" /etc/ssh/"* ]]; then
        # Un sshd riavviato con una configurazione non valida non riparte:
        # in quel caso meglio lasciare in esecuzione quello attuale.
        if ! ssh::validate_config >/dev/null 2>&1; then
            ui::fail "La configurazione SSH ripristinata non è valida: ${SSH_SERVICE} non riavviato" "ripristino"
            ui::info "Controlla con: sshd -t"
        elif [[ "$HAS_SYSTEMD" == "true" ]]; then
            ssh::restart || true
        else
            ui::warn "systemd assente: riavvia ${SSH_SERVICE} manualmente" "ripristino"
        fi
    fi

    if [[ "$percorsi" == *" /etc/sysctl.d/"* ]]; then
        sysctl --system &>/dev/null || true
        ui::ok "Parametri del kernel ricaricati" "ripristino"
        ui::info "I valori tolti dai file restano attivi fino al prossimo riavvio."
    fi

    if [[ "$percorsi" == *" /etc/audit/"* ]] && command -v augenrules &>/dev/null; then
        augenrules --load &>/dev/null \
            && ui::ok "Regole di auditd ricaricate" "ripristino" \
            || ui::warn "Ricarica delle regole di auditd fallita" "ripristino"
    fi

    if [[ "$percorsi" == *" /etc/fail2ban/"* && "$HAS_SYSTEMD" == "true" ]]; then
        systemctl restart fail2ban &>/dev/null \
            && ui::ok "Fail2Ban riavviato" "ripristino" \
            || ui::warn "Riavvio di Fail2Ban fallito" "ripristino"
    fi

    ui::info "Regole del firewall e pacchetti installati non vengono annullati."
    return 0
}
