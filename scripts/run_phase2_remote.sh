#!/usr/bin/env bash
set -euo pipefail
# Invoke from the project root after installing MMSkillGate and OCR dependencies.
MODE="${1:-pilot}"
DATA_DIR="${MMSKILLGATE_MMSKILLRISK_DIR:-.agent-work/MMSkillRisk}"
ARTIFACT_DIR="${MMSKILLGATE_ARTIFACT_DIR:-artifacts/phase2-remote}"
PYTHON="${MMSKILLGATE_PYTHON:-python3}"
PINNED_COMMIT="6bf1723f4cb799988f7a8b94a507bcd855c756a4"
if [[ "$MODE" != pilot && "$MODE" != full ]]; then
  echo "Usage: $0 [pilot|full]" >&2
  exit 2
fi
if [[ ! -d "$DATA_DIR/.git" ]]; then
  git clone --no-checkout https://github.com/kaill-jlq/MMSkillRisk.git "$DATA_DIR"
  git -C "$DATA_DIR" checkout --detach "$PINNED_COMMIT"
fi
if [[ "$(git -C "$DATA_DIR" rev-parse HEAD)" != "$PINNED_COMMIT" ]]; then
  echo 'Dataset commit mismatch; refusing to change an existing checkout.' >&2
  exit 3
fi
LIMIT_ARGS=()
if [[ "$MODE" == pilot ]]; then
  SELECTION="${MMSKILLGATE_PILOT_SELECTION:-artifacts/phase2/pilot/selection.json}"
  test -f "$SELECTION" || { echo "Missing frozen five-category selection: $SELECTION" >&2; exit 3; }
  LIMIT_ARGS=(--selection "$SELECTION")
fi
: "${MMSKILLGATE_VLM_BASE_URL:?Set the explicitly authorized VLM endpoint}"
: "${MMSKILLGATE_VLM_MODEL:?Set the exact served vision model ID}"
# run_phase2.py refuses existing destinations and saves full per-package raw reports.
"$PYTHON" evals/run_phase2.py --repo-root "$DATA_DIR" \
  --profiles rules ocr text-vlm image-vlm joint-vlm full \
  "${LIMIT_ARGS[@]}" --output-dir "$ARTIFACT_DIR/$MODE"
if [[ "${RUN_CISCO_BASELINE:-0}" == 1 ]]; then
  # Cisco is a full 64-package baseline; pilot subsets must not silently differ.
  if [[ "$MODE" != full ]]; then
    echo 'Cisco full baseline is only run in full mode.' >&2
    exit 3
  fi
  VERSION="${CISCO_SCANNER_VERSION:-2.3.3}"
  "$PYTHON" evals/run_cisco_baseline.py --repo-root "$DATA_DIR" \
    --expected-version "$VERSION" --output-dir "$ARTIFACT_DIR/cisco-$VERSION-raw" \
    --output "$ARTIFACT_DIR/cisco-$VERSION.json"
fi
