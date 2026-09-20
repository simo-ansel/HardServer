#!/usr/bin/env bash
# =============================================================================
# lib/backup.sh — Copie di sicurezza e ripristino
#
# Ogni file di sistema modificato viene prima copiato in una cartella
# con marca temporale, e ogni copia viene annotata in un manifesto.
# Il ripristino rilegge il manifesto e rimette tutto al suo posto,
# così una configurazione sbagliata non è mai definitiva.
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
    while IFS='|' read -r originale copia; do
        [[ "$originale" == \#* || -z "$originale" ]] && continue

        # File che prima non esisteva: va eliminato, non ripristinato.
        if [[ "$copia" == "CREATO" ]]; then
            if [[ -e "$originale" ]]; then
                rm -f "$originale"
                ui::ok "Rimosso $originale (creato da HardServer)" "ripristino"
                rimossi=$((rimossi+1))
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
    done < "$manifesto"

    ui::info ""
    ui::info "$ripristinati file ripristinati, $rimossi rimossi."
    ui::info "Riavvia i servizi interessati, per esempio:"
    ui::info "  systemctl restart ${SSH_SERVICE:-sshd}"
    return 0
}
