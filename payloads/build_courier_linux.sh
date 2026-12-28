#!/usr/bin/env bash
# Baut den Linux-Agenten (Test/„aus der Kali-Shell“).
set -euo pipefail
cd "$(dirname "$0")"

gcc -O2 -s -Wall -Wextra -o dist/crl src/courier_linux.c -lutil -lpthread
ls -l dist/crl
file dist/crl
