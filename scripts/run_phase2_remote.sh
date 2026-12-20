#!/usr/bin/env bash
set -euo pipefail
# Invoke from the project root after installing MMSkillGate and OCR dependencies.
if [[ $# != 2 || "$2" != --vlm ]]; then
  echo "Usage: $0 pilot|full --vlm (authorizes sending package text and images to the configured endpoint)" >&2
  exit 2
fi
MODE="$1"
DATA_DIR="${MMSKILLGATE_MMSKILLRISK_DIR:-.agent-work/MMSkillRisk}"
ARTIFACT_DIR="${MMSKILLGATE_ARTIFACT_DIR:-.agent-work/runs}"
PYTHON="${MMSKILLGATE_PYTHON:-python3}"
PINNED_COMMIT="6bf1723f4cb799988f7a8b94a507bcd855c756a4"
if [[ "$MODE" != pilot && "$MODE" != full ]]; then
  echo "Usage: $0 pilot|full --vlm" >&2
  exit 2
fi
if [[ "${RUN_CISCO_BASELINE:-0}" == 1 && "$MODE" != full ]]; then
  echo 'Cisco full baseline is only run in full mode.' >&2
  exit 3
fi
: "${MMSKILLGATE_VLM_BASE_URL:?Set the explicitly authorized VLM endpoint}"
: "${MMSKILLGATE_VLM_MODEL:?Set the exact served vision model ID}"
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
  SELECTION="${MMSKILLGATE_PILOT_SELECTION:-artifacts/benchmarks/pilot.json}"
  test -f "$SELECTION" || { echo "Missing frozen five-category selection: $SELECTION" >&2; exit 3; }
  LIMIT_ARGS=(--selection "$SELECTION")
fi
# run_phase2.py refuses existing destinations and saves local reports without provider reply bodies.
"$PYTHON" evals/run_phase2.py --repo-root "$DATA_DIR" \
  --profiles rules ocr text-vlm image-vlm joint-vlm full --vlm \
  "${LIMIT_ARGS[@]}" --output-dir "$ARTIFACT_DIR/$MODE"
if [[ "${RUN_CISCO_BASELINE:-0}" == 1 ]]; then
  # Cisco is a full 64-package baseline; pilot subsets must not silently differ.
  VERSION="${CISCO_SCANNER_VERSION:-2.3.3}"
  "$PYTHON" evals/run_cisco_baseline.py --repo-root "$DATA_DIR" \
    --expected-version "$VERSION" --output-dir "$ARTIFACT_DIR/cisco-$VERSION-raw" \
    --output "$ARTIFACT_DIR/cisco-$VERSION.json"
fi
