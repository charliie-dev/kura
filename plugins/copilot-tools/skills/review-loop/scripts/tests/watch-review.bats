#!/usr/bin/env bats
# One control per outcome class of watch-review.sh. gh and review-comments.sh are stubbed; the
# other sibling scripts run for real from a private copy of the scripts directory.

bats_require_minimum_version 1.5.0
load 'test_helper'

setup() {
  setup_stub_path
  scripts="${BATS_TEST_TMPDIR}/scripts"
  mkdir -p "${scripts}"
  cp "${BATS_TEST_DIRNAME}"/../*.sh "${BATS_TEST_DIRNAME}"/../*.py "${scripts}/"
  cat > "${scripts}/review-comments.sh" <<'STUB'
#!/usr/bin/env bash
printf '{"id":%s,"pull_request_review_id":%s,"path":"a.sh"}\n' "$((100 + $4))" "$4"
STUB

  repo="${BATS_TEST_TMPDIR}/repo"
  git init -q "${repo}"
  git -C "${repo}" -c user.name=t -c user.email=t@t commit -q --allow-empty -m init
  HEAD_SHA=$(git -C "${repo}" rev-parse HEAD)
  state="${BATS_TEST_TMPDIR}/state.json"
  jq -n --arg h "${HEAD_SHA}" '{schema:4, owner:"o", repo:"r", pr:1, baseline:5, round:1,
    phase:"watching", head_sha:$h, loop_start_head:$h, session_head:$h, run_id:null,
    push_base:$h, push_stack:[$h], ledger:[], processed_reviews:[], extra_commits:[],
    updated_at:"2026-01-01T00:00:00Z"}' > "${state}"

  export APPEAR_WINDOW=0 ACTIVE_WINDOW=0 REVIEW_GRACE=0 SETTLE_DELAY=0 WATCH_INTERVAL=1
  export POLL_INTERVAL=0 PR_HEAD="${HEAD_SHA}" RUN_JSON='{"workflow_runs":[]}' REVIEWS_JSON='[]'
  stub_bin gh <<'STUB'
#!/usr/bin/env bash
case "$*" in
  *pulls/1/reviews*) printf '[%s]' "${REVIEWS_JSON}" ;;
  *pulls/1*) printf 'feature/x\t%s\n' "${PR_HEAD}" ;;
  *actions/runs/*) printf '%s' "${RUN_BY_ID}" ;;
  *actions/runs*) printf '[%s]' "${RUN_JSON}" ;;
esac
STUB
}

watch() { run bash "${scripts}/watch-review.sh" "${repo}" o r 1 "${state}"; }

@test "a Copilot review and its settle-poll sibling yield one packet, each with its own comments" {
  export REVIEW_READS="${BATS_TEST_TMPDIR}/review_reads"
  export FIRST_JSON="[{\"id\":7,\"user\":{\"login\":\"copilot-pull-request-reviewer[bot]\"},\"state\":\"COMMENTED\",\"commit_id\":\"${HEAD_SHA}\",\"submitted_at\":\"2026-01-01T00:00:00Z\"}]"
  SETTLED_JSON=$(jq -c '. + [.[0] | .id = 8 | .user.login = "github-advanced-security[bot]"]' <<<"${FIRST_JSON}")
  export SETTLED_JSON
  stub_bin gh <<'STUB'
#!/usr/bin/env bash
case "$*" in
  *pulls/1/reviews*)
    if [ -e "${REVIEW_READS}" ]; then printf '[%s]' "${SETTLED_JSON}"; else printf '[%s]' "${FIRST_JSON}"; : > "${REVIEW_READS}"; fi ;;
  *pulls/1*) printf 'feature/x\t%s\n' "${PR_HEAD}" ;;
  *actions/runs*) printf '[%s]' "${RUN_JSON}" ;;
esac
STUB
  watch
  [ "${status}" -eq 0 ] || { echo "${output}"; false; }
  [ "${lines[0]}" = "baseline=5 head_sha=${HEAD_SHA} run_id=null" ]
  jq -e 'map(.id) == [7, 8] and all(.[]; .id as $r | .comments | map(.pull_request_review_id) == [$r])' \
    <<<"${lines[1]#NEW_REVIEWS=}" >/dev/null || { echo "${output}"; false; }
  [ "$(jq -r .phase "${state}")" = review-received ]
}

@test "a failed current-head run is RUN_FAILED" {
  export RUN_JSON="{\"workflow_runs\":[{\"id\":42,\"name\":\"Running Copilot Code Review\",\"status\":\"completed\",\"conclusion\":\"failure\",\"created_at\":\"2026-01-01T00:00:00Z\",\"head_sha\":\"${HEAD_SHA}\"}]}"
  watch
  [ "${status}" -eq 1 ]
  [ "${lines[1]}" = "RUN_FAILED run_id=42 conclusion=failure" ]
  [ "$(jq -r .phase "${state}")" = error ]
}

@test "an active run past the window is WATCH_TIMEOUT" {
  export RUN_JSON="{\"workflow_runs\":[{\"id\":42,\"name\":\"Running Copilot Code Review\",\"status\":\"in_progress\",\"conclusion\":null,\"created_at\":\"2026-01-01T00:00:00Z\",\"head_sha\":\"${HEAD_SHA}\"}]}"
  watch
  [ "${status}" -eq 3 ]
  [ "${lines[1]}" = "WATCH_TIMEOUT run_id=42 status=in_progress" ]
}

@test "a moved PR head is POLL_ERROR and never reaches discovery" {
  export PR_HEAD=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
  watch
  [ "${status}" -eq 2 ]
  [ "${lines[1]}" = "POLL_ERROR=head moved while waiting for automatic review" ]
}

@test "a persisted run_id resumes by id without branch discovery" {
  jq '.run_id = 42' "${state}" > "${state}.tmp" && mv "${state}.tmp" "${state}"
  export RUN_BY_ID="{\"id\":42,\"name\":\"Running Copilot Code Review\",\"status\":\"completed\",\"conclusion\":\"failure\",\"created_at\":\"2026-01-01T00:00:00Z\",\"head_sha\":\"${HEAD_SHA}\"}"
  export RUN_JSON="{\"workflow_runs\":[{\"id\":99,\"name\":\"Running Copilot Code Review\",\"status\":\"completed\",\"conclusion\":\"success\",\"created_at\":\"2026-01-01T00:00:00Z\",\"head_sha\":\"${HEAD_SHA}\"}]}"
  watch
  [ "${status}" -eq 1 ] || { echo "${output}"; false; }
  [ "${lines[0]}" = "baseline=5 head_sha=${HEAD_SHA} run_id=42" ]
  [ "${lines[1]}" = "RUN_FAILED run_id=42 conclusion=failure" ]
}

@test "a hung GitHub read is stopped and reported as a timed-out POLL_ERROR" {
  stub_bin gh <<'STUB'
#!/usr/bin/env bash
sleep 30
STUB
  export CALL_TIMEOUT=1
  start=${SECONDS}
  watch
  [ "${status}" -eq 2 ]
  [ "${lines[1]}" = "POLL_ERROR=gh api pulls/1 timed out after 1s" ]
  [ $((SECONDS - start)) -lt 10 ]
  [ "$(jq -r .phase "${state}")" = error ]
}

@test "a descendant that holds the read's stdout is stopped at the call timeout" {
  stub_bin gh <<'STUB'
#!/usr/bin/env bash
printf 'feature/x\t%s\n' "${PR_HEAD}"
sleep 30 &
exit 0
STUB
  export CALL_TIMEOUT=1
  start=${SECONDS}
  watch
  [ "${status}" -eq 2 ]
  [ "${lines[1]}" = "POLL_ERROR=gh api pulls/1 timed out after 1s" ]
  [ $((SECONDS - start)) -lt 10 ]
}

@test "child stderr stays out of the output and folds into the one POLL_ERROR line" {
  stub_bin gh <<'STUB'
#!/usr/bin/env bash
case "$*" in
  *pulls/1*) printf 'feature/x\t%s\n' "${PR_HEAD}" ;;
  *actions/runs*) echo 'HTTP 401: Bad credentials' >&2; exit 1 ;;
esac
STUB
  watch
  [ "${status}" -eq 2 ]
  [ "${#lines[@]}" -eq 2 ] || { echo "${output}"; false; }
  [ "${lines[1]}" = "POLL_ERROR=gh api actions/runs fetch failed for branch 'feature/x' and head '${HEAD_SHA}' (stderr: HTTP 401: Bad credentials)" ]
}

@test "a POLL_ERROR carries no stderr from an earlier call that succeeded" {
  stub_bin gh <<'STUB'
#!/usr/bin/env bash
case "$*" in
  *pulls/1/reviews*) printf '[[]]' ;;
  *pulls/1*) echo 'warning: slow response' >&2; printf 'feature/x\t%s\n' "${PR_HEAD}" ;;
  *actions/runs*) printf '[{"workflow_runs":[]}]' ;;
esac
STUB
  watch
  [ "${status}" -eq 2 ]
  [[ "${lines[1]}" == "POLL_ERROR=automatic review did not appear"* ]] || { echo "${output}"; false; }
  [[ "${lines[1]}" != *"slow response"* ]]
}

@test "an invalid state prints its violations on one POLL_ERROR line" {
  jq '.pr = "x" | .baseline = "bad"' "${state}" > "${state}.tmp" && mv "${state}.tmp" "${state}"
  watch
  [ "${status}" -eq 2 ]
  [ "${#lines[@]}" -eq 1 ] || { echo "${output}"; false; }
  [[ "${lines[0]}" == "POLL_ERROR=input state is invalid: "*"; "* ]]
}

@test "a state with no 40- or 64-hex head_sha is POLL_ERROR before any read, with no header" {
  jq '.head_sha = null' "${state}" > "${state}.tmp" && mv "${state}.tmp" "${state}"
  watch
  [ "${status}" -eq 2 ]
  [ "${#lines[@]}" -eq 1 ]
  [[ "${lines[0]}" == "POLL_ERROR=input state has no 40- or 64-hex head_sha"* ]]
  [ "$(jq -r .phase "${state}")" = watching ]
}

@test "a head that moves after the first read is POLL_ERROR before a quiet write" {
  export RUN_JSON="{\"workflow_runs\":[{\"id\":42,\"name\":\"Running Copilot Code Review\",\"status\":\"completed\",\"conclusion\":\"success\",\"created_at\":\"2026-01-01T00:00:00Z\",\"head_sha\":\"${HEAD_SHA}\"}]}"
  export PR_READS="${BATS_TEST_TMPDIR}/pr_reads"
  stub_bin gh <<'STUB'
#!/usr/bin/env bash
case "$*" in
  *pulls/1/reviews*) printf '[%s]' "${REVIEWS_JSON}" ;;
  *pulls/1*)
    if [ -e "${PR_READS}" ]; then sha=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb; else sha="${PR_HEAD}"; : > "${PR_READS}"; fi
    printf 'feature/x\t%s\n' "${sha}" ;;
  *actions/runs/*) printf '%s' "${RUN_BY_ID}" ;;
  *actions/runs*) printf '[%s]' "${RUN_JSON}" ;;
esac
STUB
  watch
  [ "${status}" -eq 2 ]
  [ "${lines[1]}" = "POLL_ERROR=head moved while waiting for automatic review" ]
  [ "$(jq -r .phase "${state}")" = error ]
}

@test "a completed successful run with no review is NO_NEW_REVIEW" {
  export RUN_JSON="{\"workflow_runs\":[{\"id\":42,\"name\":\"Running Copilot Code Review\",\"status\":\"completed\",\"conclusion\":\"success\",\"created_at\":\"2026-01-01T00:00:00Z\",\"head_sha\":\"${HEAD_SHA}\"}]}"
  watch
  [ "${status}" -eq 0 ] || { echo "${output}"; false; }
  [ "${lines[0]}" = "baseline=5 head_sha=${HEAD_SHA} run_id=42" ]
  [ "${lines[1]}" = "NO_NEW_REVIEW evidence=completed-current-head-run" ]
  [ "$(jq -r .phase "${state}")" = quiet ]
}

@test "a cancelled watcher stops the process group of its open GitHub read" {
  export GH_PID_FILE="${BATS_TEST_TMPDIR}/gh.pid"
  stub_bin gh <<'STUB'
#!/usr/bin/env bash
echo "$$" > "${GH_PID_FILE}"
exec sleep 30
STUB
  bash "${scripts}/watch-review.sh" "${repo}" o r 1 "${state}" >/dev/null 3>&- &
  watcher=$!
  for _ in $(seq 50); do [ -s "${GH_PID_FILE}" ] && break; sleep 0.1; done
  gh_pid=$(cat "${GH_PID_FILE}")
  kill -TERM "${watcher}"
  for _ in $(seq 50); do kill -0 "${gh_pid}" 2>/dev/null || break; sleep 0.1; done
  refute kill -0 "${gh_pid}"
}

# Early wake-up (watch-review.sh header: EARLY WAKE-UP). The gh stub sends `gh event listen` to the
# listener stub, logs each PR head read as `head` and every other read as `read`, and serves a
# Copilot review only once the listener has been started REVIEW_AFTER_LISTENS times (default never).
event_fixture() {
  stub_event_waits
  export RUN_JSON="{\"workflow_runs\":[{\"id\":42,\"name\":\"Running Copilot Code Review\",\"status\":\"in_progress\",\"conclusion\":null,\"created_at\":\"2026-01-01T00:00:00Z\",\"head_sha\":\"${HEAD_SHA}\"}]}"
  export RUN_BY_ID="${RUN_JSON#*\[}"; RUN_BY_ID="${RUN_BY_ID%\]*}"
  export COPILOT_JSON="{\"id\":7,\"user\":{\"login\":\"copilot-pull-request-reviewer[bot]\"},\"state\":\"COMMENTED\",\"commit_id\":\"${HEAD_SHA}\",\"submitted_at\":\"2026-01-01T00:00:00Z\"}"
  export APPEAR_WINDOW=120 ACTIVE_WINDOW=5 REVIEW_GRACE=180 WATCH_INTERVAL=30
  # Named gh: the sibling scripts call gh from PATH, not through GH_BIN.
  cat >"${STUB_BIN}/gh" <<'SH'
#!/usr/bin/env bash
[ "$1" != event ] || exec "$(dirname "$0")/listener" "$@"
listens=0; [ ! -e "${EVENT_LOG}" ] || listens=$(wc -l <"${EVENT_LOG}")
case "$*" in
  *pulls/1/reviews*)
    echo read >>"${EVENT_SEQ}"
    if [ "${listens}" -ge "${REVIEW_AFTER_LISTENS:-99}" ]; then printf '[[%s]]' "${COPILOT_JSON}"; else printf '[[]]'; fi ;;
  *pulls/1*)
    echo head >>"${EVENT_SEQ}"
    sha="${PR_HEAD}"
    [ "${listens}" -lt "${HEAD_MOVES_AFTER_LISTENS:-99}" ] || sha=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
    printf 'feature/x\t%s\n' "${sha}" ;;
  *actions/runs/*) echo read >>"${EVENT_SEQ}"; printf '%s' "${RUN_BY_ID}" ;;
  *actions/runs*) echo read >>"${EVENT_SEQ}"; printf '[%s]' "${RUN_JSON}" ;;
esac
SH
  chmod +x "${STUB_BIN}/gh"
}

@test "early wake-up: the listener attaches before the pass reads, and an event starts the next pass early" {
  event_fixture
  export REVIEW_AFTER_LISTENS=2 EVENT_DELAY=0.3
  watch
  [ "${status}" -eq 0 ] || { echo "${output}"; event_seq; false; }
  [ "$(jq -c 'map(.id)' <<<"${lines[1]#NEW_REVIEWS=}")" = "[7]" ] || { echo "${output}"; false; }
  # Pass 1 attaches, then reads; the event starts pass 2 at once, which re-checks the head first.
  [[ "$(event_seq)" =~ ^head\ listen\ ready\ head\ (read\ )+listen\ ready\ head\ (read\ )+head$ ]] || { event_seq; false; }
  [ "$(head -n 1 "${EVENT_LOG}")" = "event listen --resource https://github.com/o/r/pull/1 --event com.github.pull_request.review.submitted.v1,com.github.pull_request.check_suite.status.changed.v1,com.github.pull_request.head.changed.v1,com.github.pull_request.state.changed.v1 --timeout 420s" ] \
    || { cat "${EVENT_LOG}"; false; }
}

@test "early wake-up: at most two event passes per slot, then the slot is waited out" {
  event_fixture
  export ACTIVE_WINDOW=3
  watch
  [ "${status}" -eq 3 ] || { echo "${output}"; false; }
  [ "${lines[1]}" = "WATCH_TIMEOUT run_id=42 status=in_progress" ]
  # Every waited-out slot was preceded by exactly two listeners, and some slot was waited out.
  seq=$(event_seq)
  # A slot's remainder is 30 or 29 seconds, depending on whether its passes crossed a second.
  [[ "${seq}" =~ sleep\ (30|29) ]] || { echo "${seq}"; false; }
  while read -r segment; do
    [ "$(grep -o listen <<<"${segment}" | wc -l)" -eq 2 ] || { echo "${seq}"; false; }
  done < <(sed -E 's/sleep (30|29)/\n/g' <<<"${seq}" | sed '$d')
}

@test "early wake-up: a head that moved wakes the watch and fails it at once" {
  event_fixture
  export HEAD_MOVES_AFTER_LISTENS=1 EVENT_DELAY=0.2
  watch
  [ "${status}" -eq 2 ] || { echo "${output}"; false; }
  [ "${lines[1]}" = "POLL_ERROR=head moved while waiting for automatic review" ]
  [[ "$(event_seq)" != *sleep* ]] || { event_seq; false; }
  [ "$(jq -r .phase "${state}")" = error ]
}

@test "early wake-up: a failing listener stays out of the output, the slot is waited out, and it is not tried again" {
  for mode in fail fail-after; do
    rm -f "${BATS_TEST_TMPDIR}/events"
    jq '.phase = "watching" | .run_id = null' "${state}" >"${state}.tmp" && mv "${state}.tmp" "${state}"
    event_fixture
    export EVENT_MODES="${mode}" WATCH_INTERVAL=1 ACTIVE_WINDOW=3 SLEEP_REAL=1
    watch
    [ "${status}" -eq 3 ] || { echo "${mode}: ${output}"; false; }
    [ "${#lines[@]}" -eq 2 ] || { echo "${mode}: ${output}"; false; }
    [ "${lines[1]}" = "WATCH_TIMEOUT run_id=42 status=in_progress" ]
    [ "$(wc -l <"${EVENT_LOG}")" -eq 1 ]
    [[ "$(event_seq)" == *"sleep 1"* ]] || { echo "${mode}"; event_seq; false; }
  done
}

@test "early wake-up: off when CI_GATE_EVENT_MODE=off or CALL_TIMEOUT is not whole; other modes are refused" {
  event_fixture
  export WATCH_INTERVAL=1 ACTIVE_WINDOW=2 SLEEP_REAL=1
  for setting in CI_GATE_EVENT_MODE=off CALL_TIMEOUT=1.5; do
    : >"${EVENT_SEQ}"
    jq '.phase = "watching" | .run_id = null' "${state}" >"${state}.tmp" && mv "${state}.tmp" "${state}"
    run env "${setting}" bash "${scripts}/watch-review.sh" "${repo}" o r 1 "${state}"
    [ "${status}" -eq 3 ] || { echo "${setting}: ${output}"; false; }
    [ ! -e "${EVENT_LOG}" ] || { echo "${setting}"; false; }
    [[ "$(event_seq)" =~ ^head\ (read\ )+sleep\ 1 ]] || { echo "${setting}"; event_seq; false; }
  done
  for mode in on OFF; do
    CI_GATE_EVENT_MODE="${mode}" watch
    [ "${status}" -eq 2 ]
    [ "${output}" = "POLL_ERROR=CI_GATE_EVENT_MODE must be auto or off" ]
  done
}

@test "early wake-up: SETTLE_DELAY and the windows behave as before with the listener on" {
  event_fixture
  # Settle: the first Copilot review stops the listener, then SETTLE_DELAY is slept in full.
  export REVIEW_AFTER_LISTENS=1 SETTLE_DELAY=7
  watch
  [ "${status}" -eq 0 ] || { echo "${output}"; false; }
  [[ "$(event_seq)" =~ ^head\ listen\ ready\ head\ (read\ )+sleep\ 7\ (read\ ?)+head$ ]] || { event_seq; false; }
  [ "$(wc -l <"${EVENT_LOG}")" -eq 1 ]

  # Grace: a completed run with no review still waits REVIEW_GRACE on the clock.
  rm -f "${EVENT_LOG}"
  jq '.phase = "watching" | .run_id = null' "${state}" >"${state}.tmp" && mv "${state}.tmp" "${state}"
  export REVIEW_AFTER_LISTENS=99 EVENT_MODES=quiet WATCH_INTERVAL=1 REVIEW_GRACE=2 SLEEP_REAL=1
  export RUN_JSON="{\"workflow_runs\":[{\"id\":42,\"name\":\"Running Copilot Code Review\",\"status\":\"completed\",\"conclusion\":\"success\",\"created_at\":\"2026-01-01T00:00:00Z\",\"head_sha\":\"${HEAD_SHA}\"}]}"
  export RUN_BY_ID="${RUN_JSON#*\[}"; RUN_BY_ID="${RUN_BY_ID%\]*}"
  start=${SECONDS}
  watch
  [ "${status}" -eq 0 ] || { echo "${output}"; false; }
  [ "${lines[1]}" = "NO_NEW_REVIEW evidence=completed-current-head-run" ]
  [ $((SECONDS - start)) -ge 2 ]

  # Appearance: no run and no review within APPEAR_WINDOW is still POLL_ERROR.
  jq '.phase = "watching" | .run_id = null' "${state}" >"${state}.tmp" && mv "${state}.tmp" "${state}"
  export RUN_JSON='{"workflow_runs":[]}' APPEAR_WINDOW=0
  watch
  [ "${status}" -eq 2 ]
  [[ "${lines[1]}" == "POLL_ERROR=automatic review did not appear"* ]] || { echo "${output}"; false; }
}

@test "early wake-up: a cancelled watcher stops its attached listener and leaves no listener log" {
  event_fixture
  export EVENT_MODES=quiet ACTIVE_WINDOW=60 TMPDIR="${BATS_TEST_TMPDIR}/tmp"
  mkdir -p "${TMPDIR}"
  bash "${scripts}/watch-review.sh" "${repo}" o r 1 "${state}" >"${BATS_TEST_TMPDIR}/out" 3>&- &
  watcher=$!
  for _ in $(seq 100); do [[ "$(event_seq)" == *"read read"* ]] && break; /bin/sleep 0.1; done
  listener=$(head -n 1 "${EVENT_PIDS}")
  kill -0 "${listener}" || { cat "${BATS_TEST_TMPDIR}/out"; event_seq; cat "${EVENT_LOG}"; false; }
  kill -TERM "${watcher}"
  for _ in $(seq 50); do kill -0 "${listener}" 2>/dev/null || break; /bin/sleep 0.1; done
  refute kill -0 "${listener}"
  wait "${watcher}" || true
  assert_matching_files "${TMPDIR}" 'pr-event.*' ''
}
