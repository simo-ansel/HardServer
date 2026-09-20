#!/usr/bin/env bash
# =============================================================================
# lib/ui.sh — Output a terminale e registrazione dei risultati
#
# Tutti i messaggi passano da qui, per tre motivi:
#   - l'aspetto resta coerente in tutto il programma
#   - i colori si disattivano da soli quando l'output non è un terminale
#     (per esempio quando si scrive su file da cron)
#   - ogni esito viene registrato, così il riepilogo finale e il report
#     si costruiscono senza ripetere la logica
# =============================================================================

set -euo pipefail

# --------------------------------------------------------------------------
# Colori: attivi solo su terminale e se NO_COLOR non è impostata
# --------------------------------------------------------------------------

if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
    readonly C_RESET=$'\033[0m'
    readonly C_BOLD=$'\033[1m'
    readonly C_DIM=$'\033[2m'
    readonly C_RED=$'\033[0;31m'
    readonly C_GREEN=$'\033[0;32m'
    readonly C_YELLOW=$'\033[0;33m'
    readonly C_BLUE=$'\033[0;34m'
    readonly C_CYAN=$'\033[0;36m'
else
    readonly C_RESET='' C_BOLD='' C_DIM='' C_RED='' C_GREEN='' \
             C_YELLOW='' C_BLUE='' C_CYAN=''
fi

# --------------------------------------------------------------------------
# Larghezza dell'output
#
# I riquadri con bordo destro allineato sono una fonte continua di errori:
# printf conta i BYTE, mentre il terminale conta le COLONNE, e un carattere
# come "—" occupa tre byte ma una sola colonna. Per questo l'interfaccia
# usa righe orizzontali piene e testo allineato a sinistra: non c'è nessun
# bordo destro da far quadrare.
# --------------------------------------------------------------------------

# Larghezza utile: si adatta al terminale, entro limiti ragionevoli.
ui::width() {
    local cols="${UI_WIDTH:-0}"

    if (( cols == 0 )); then
        cols=$(tput cols 2>/dev/null || echo 78)
    fi

    (( cols > 78 )) && cols=78
    (( cols < 40 )) && cols=40
    printf '%d' "$cols"
}

# Riga orizzontale della larghezza corrente.
# Uso: ui::rule            → riga leggera
#      ui::rule "━"        → riga marcata
ui::rule() {
    local carattere="${1:-─}" larghezza
    larghezza=$(ui::width)

    local riga=""
    local i
    for (( i = 0; i < larghezza; i++ )); do
        riga+="$carattere"
    done
    printf '%s%s%s\n' "$C_DIM" "$riga" "$C_RESET"
}

# --------------------------------------------------------------------------
# Registro degli esiti, usato dal riepilogo finale e dal report
# Formato: <stato>|<categoria>|<messaggio>
# --------------------------------------------------------------------------

UI_RESULTS=()

ui::record() {
    UI_RESULTS+=("$1|$2|$3")
}

# --------------------------------------------------------------------------
# Messaggi
# --------------------------------------------------------------------------

ui::title() {
    printf '\n%s%s%s\n' "$C_BOLD$C_CYAN" "$1" "$C_RESET"
    ui::rule
}

ui::step() {
    printf '\n%s▶ %s%s\n' "$C_BOLD" "$1" "$C_RESET"
}

# Esito positivo: l'intervento è stato applicato o era già a posto
ui::ok() {
    printf '  %s✓%s %s\n' "$C_GREEN" "$C_RESET" "$1"
    ui::record "ok" "${2:-generale}" "$1"
}

# Nessun intervento necessario
ui::skip() {
    printf '  %s·%s %s%s%s\n' "$C_DIM" "$C_RESET" "$C_DIM" "$1" "$C_RESET"
    ui::record "skip" "${2:-generale}" "$1"
}

# Qualcosa da verificare a mano, ma non bloccante
ui::warn() {
    printf '  %s!%s %s\n' "$C_YELLOW" "$C_RESET" "$1"
    ui::record "warn" "${2:-generale}" "$1"
}

# Intervento fallito
ui::fail() {
    printf '  %s✗%s %s\n' "$C_RED" "$C_RESET" "$1"
    ui::record "fail" "${2:-generale}" "$1"
}

# Informazione senza esito da registrare
ui::info() {
    printf '  %s%s%s\n' "$C_DIM" "$1" "$C_RESET"
}

# Errore irrecuperabile: stampa e termina
ui::die() {
    printf '\n%s✗ %s%s\n\n' "$C_RED$C_BOLD" "$1" "$C_RESET" >&2
    exit "${2:-1}"
}

# Azione che verrebbe eseguita, mostrata in modalità simulazione
ui::dry() {
    printf '  %s→ %s%s\n' "$C_BLUE" "$1" "$C_RESET"
    ui::record "dry" "${2:-generale}" "$1"
}

# --------------------------------------------------------------------------
# Intestazione del programma
# --------------------------------------------------------------------------

# Uso: ui::banner <nome> <versione> <modalità> <sottotitolo>
ui::banner() {
    local nome="$1" versione="$2" modalita="$3" sottotitolo="${4:-}"

    printf '\n'
    ui::rule "━"
    printf '  %s%s%s  %s·  hardening di un server Linux%s\n' \
        "$C_BOLD$C_CYAN" "$nome" "$C_RESET" "$C_DIM" "$C_RESET"
    printf '  %sversione %s  ·  %s  ·  %s%s\n' \
        "$C_DIM" "$versione" "$(hostname)" "$modalita" "$C_RESET"
    [[ -n "$sottotitolo" ]] && \
        printf '  %s%s%s\n' "$C_DIM" "$sottotitolo" "$C_RESET"
    ui::rule "━"
}

# --------------------------------------------------------------------------
# Interazione
# --------------------------------------------------------------------------

# Domanda sì/no. In modalità non interattiva usa il valore predefinito.
# Uso: ui::confirm "Procedere?" "n"
ui::confirm() {
    local domanda="$1" predefinito="${2:-n}"

    if [[ "${ASSUME_YES:-false}" == "true" ]]; then
        printf '  %s? %s → sì (modalità non interattiva)%s\n' "$C_DIM" "$domanda" "$C_RESET"
        return 0
    fi

    if [[ ! -t 0 ]]; then
        printf '  %s? %s → %s (nessun terminale)%s\n' "$C_DIM" "$domanda" "$predefinito" "$C_RESET"
        [[ "$predefinito" == "s" ]] && return 0 || return 1
    fi

    local suggerimento risposta
    [[ "$predefinito" == "s" ]] && suggerimento="[S/n]" || suggerimento="[s/N]"

    read -r -p "  ? $domanda $suggerimento " risposta
    risposta="${risposta:-$predefinito}"
    [[ "${risposta,,}" =~ ^(s|si|sì|y|yes)$ ]]
}

# --------------------------------------------------------------------------
# Riepilogo finale
# --------------------------------------------------------------------------

ui::summary() {
    local ok=0 warn=0 fail=0 skip=0 dry=0 voce stato

    for voce in "${UI_RESULTS[@]:-}"; do
        [[ -z "$voce" ]] && continue
        stato="${voce%%|*}"
        case "$stato" in
            ok)   ok=$((ok+1))   ;;
            warn) warn=$((warn+1)) ;;
            fail) fail=$((fail+1)) ;;
            skip) skip=$((skip+1)) ;;
            dry)  dry=$((dry+1))  ;;
        esac
    done

    ui::title "Riepilogo"

    (( ok   > 0 )) && printf '  %s✓%s %-28s %d\n' "$C_GREEN" "$C_RESET" "interventi riusciti" "$ok"
    (( dry  > 0 )) && printf '  %s→%s %-28s %d\n' "$C_BLUE" "$C_RESET" "modifiche simulate" "$dry"
    (( skip > 0 )) && printf '  %s·%s %-28s %d\n' "$C_DIM" "$C_RESET" "già a posto o saltati" "$skip"
    (( warn > 0 )) && printf '  %s!%s %-28s %d\n' "$C_YELLOW" "$C_RESET" "da verificare" "$warn"
    (( fail > 0 )) && printf '  %s✗%s %-28s %d\n' "$C_RED" "$C_RESET" "falliti" "$fail"

    printf '\n'
    (( fail > 0 )) && return 1
    return 0
}
