#!/bin/bash
# Гоняет нативные тесты ПО ОДНОМУ, каждый в своём процессе с таймаутом.
#
# Зачем: на GitHub-раннере прогон зависает на одном тесте (mtls) и висит до
# kill, не сообщая ничего. Локально тот же бинарь проходит 9/9, включая
# 8 повторов одного mtls — воспроизвести не удаётся.
#
# Поэтому вместо «всё в одном процессе» — по тесту за раз. Зависший тест
# помечается упавшим по таймауту, прогон идёт дальше, и мы получаем точный
# список того, что не работает на раннере, за минуты вместо часов.
set -uo pipefail

BIN="build/bin/linuxX64/debugTest/test.kexe"
PER_TEST_TIMEOUT="${PER_TEST_TIMEOUT:-120}"

if [ ! -x "$BIN" ]; then
  echo "ERROR: нет $BIN"
  exit 1
fi

# Имена тестов берём у самого бинаря: --ktest_filter по подстроке.
TESTS=(
  "buffer_is_source_and_sink"
  "ssl_status_toString"
  "e2e_over_loopback"
  "hostname mismatch is rejected"
  "hostname match is accepted"
  "trustAll skips hostname check"
  "mtls requires client certificate"
  "bridge_roundtrip_over_loopback"
  "openssl3_package_resolvable_and_linkable"
)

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
    # Ни Passed, ни Failed: фильтр ничего не выбрал — это тоже поломка гейта,
    # иначе «тест прошёл» означало бы «тест не запускался».
    failed=$((failed + 1))
    failed_list="$failed_list\n  - $t (не исполнился: пустой результат)"
    echo "NOT-RUN: $t"
  fi
done

echo
echo "== ИТОГ: всего $total, прошло $passed, упало $failed, зависло $timed_out =="

if [ -n "$timeout_list" ]; then
  echo -e "Зависли:$timeout_list"
fi
if [ -n "$failed_list" ]; then
  echo -e "Упали:$failed_list"
fi

if [ "$failed" -ne 0 ] || [ "$timed_out" -ne 0 ]; then
  echo "РЕЗУЛЬТАТ: FAIL"
  exit 1
fi

echo "РЕЗУЛЬТАТ: OK"
