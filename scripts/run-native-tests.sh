#!/bin/bash
# Гоняет нативные тесты ПО ОДНОМУ, каждый в своём процессе с таймаутом.
#
# Зачем: на GitHub-раннере прогон зависает на одном тесте (mtls) и висит до
# kill, не сообщая ничего. Локально тот же бинарь проходит всё, включая
# повторы mtls — воспроизвести не удавалось.
#
# Поэтому вместо «всё в одном процессе» — по тесту за раз. Зависший тест
# помечается упавшим по таймауту, прогон идёт дальше, и мы получаем точный
# список того, что не работает на раннере, за минуты вместо часов.
#
# ⚠️ Список тестов берётся У САМОГО БИНАРЯ (`--ktest_list` + парсинг вывода),
# а не хардкодится. В проекте два модуля (core и connector), наборы у них
# разные — хардкод-список приводил к тому, что скрипт искал в ядре тесты
# обвязки и отчитывался «FAIL» на здоровом бинаре.
#
# Использование:
#   scripts/run-native-tests.sh [путь-к-test.kexe]
set -uo pipefail

BIN="${1:-build/bin/linuxX64/debugTest/test.kexe}"
PER_TEST_TIMEOUT="${PER_TEST_TIMEOUT:-120}"

if [ ! -x "$BIN" ]; then
  echo "ERROR: нет исполняемого $BIN"
  exit 1
fi

# ⚠️ Путь без слэша (`test-core.kexe`) оболочка ищет в PATH и не находит —
# на CI это дало «command not found» при существующем файле. Приводим к
# виду, который shell понимает как путь.
case "$BIN" in
  */*) ;;
  *) BIN="./$BIN" ;;
esac

# Имена тестов берём у самого бинаря: --ktest_list_tests печатает класс
# строкой без отступа, а имена тестов — с отступом в два пробела:
#
#   pw.binom.tls.NativeSslContextSmokeTest.
#     openssl3_package_resolvable_and_linkable
#
# Прежний хардкод-список ломался при разделении на модули: скрипт искал в
# ядре тесты обвязки и отчитывался «FAIL» на здоровом бинаре.
mapfile -t TESTS < <(
  "$BIN" --ktest_list_tests 2>/dev/null |
    sed -n 's/^  \{1,\}\([A-Za-z0-9_ ]*\)$/\1/p' |
    sed 's/ *$//' |
    sort -u
)

if [ "${#TESTS[@]}" -eq 0 ]; then
  echo "ERROR: не удалось получить список тестов из $BIN"
  # ⚠️ Показываем ЧТО именно ответил бинарь: без этого «список пуст» ничего
  # не говорит (нет прав, missing .so, упал на старте — всё выглядит одинаково).
  echo "--- диагностика:"
  file "$BIN" || true
  "$BIN" --ktest_list_tests 2>&1 | head -20 || true
  echo "--- rc=$?"
  exit 1
fi

echo "=== $BIN: тестов найдено ${#TESTS[@]}"

total=0
passed=0
failed=0
timed_out=0
failed_list=""
timeout_list=""

for t in "${TESTS[@]}"; do
  total=$((total + 1))
  log="/tmp/native-test-$(echo "$t" | tr ' ' '_').log"
  timeout -s KILL "$PER_TEST_TIMEOUT" "$BIN" --ktest_logger=SIMPLE --ktest_filter="*$t*" > "$log" 2>&1
  code=$?

  if [ "$code" -eq 124 ] || [ "$code" -eq 137 ]; then
    timed_out=$((timed_out + 1))
    timeout_list="$timeout_list\n  - $t (завис, убит по $PER_TEST_TIMEOUT с)"
    echo "TIMEOUT: $t"
  elif [ "$code" -ne 0 ] || grep -qE '^Failed: ' "$log"; then
    failed=$((failed + 1))
    failed_list="$failed_list\n  - $t (exit $code)"
    echo "FAILED: $t"
    grep -E '^Failed: |AssertionFailedError|Exception' "$log" | head -3
  elif grep -qE '^Passed: ' "$log"; then
    passed=$((passed + 1))
    echo "PASSED: $t"
  else
    failed=$((failed + 1))
    failed_list="$failed_list\n  - $t (не исполнился: пустой результат)"
    echo "NO RESULT: $t"
  fi
done

echo
echo "== ИТОГ: всего $total, прошло $passed, упало $failed, зависло $timed_out =="
if [ -n "$failed_list" ]; then echo -e "упали:$failed_list"; fi
if [ -n "$timeout_list" ]; then echo -e "зависли:$timeout_list"; fi

if [ "$failed" -ne 0 ] || [ "$timed_out" -ne 0 ]; then
  echo "РЕЗУЛЬТАТ: FAIL"
  exit 1
fi
echo "РЕЗУЛЬТАТ: OK"
