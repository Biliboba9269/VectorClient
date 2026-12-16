#!/usr/bin/env bash
set -euo pipefail

project=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
if [[ ${1:-} == --help || ${1:-} == -h ]]; then
    exec python3 "$project/tests/acceptance.py" --help
fi

log="$PWD/test.log"
umask 077
printf 'Начало функционального тестирования: %s\n' "$(date --iso-8601=seconds)" > "$log"
if ! make -C "$project" vclient >> "$log" 2>&1; then
    printf 'Сборка не удалась. Пройдено: 0. Не выполнено: 18.\n' >> "$log"
    printf 'Ошибка сборки. Журнал: %s\n' "$log" >&2
    exit 1
fi

printf 'Журнал: %s\n' "$log"
exec python3 "$project/tests/acceptance.py" --client "$project/vclient" "$@" --log "$log"
