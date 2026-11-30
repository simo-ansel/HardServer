#!/usr/bin/env bash
# Esegue tests/smoke.sh in un container usa e getta.
# Uso: tests/run-in-container.sh <immagine>     es. debian:12, fedora:latest
set -euo pipefail
immagine="${1:-}"
[[ -n "$immagine" ]] || { echo "Uso: $0 <immagine>, per esempio debian:12" >&2; exit 1; }
radice="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
motore="$(command -v podman || command -v docker)"
# label=disable evita di rietichettare per SELinux la cartella montata.
exec "$motore" run --rm --security-opt label=disable \
    -v "${radice}:/src:ro" "$immagine" bash /src/tests/smoke.sh
