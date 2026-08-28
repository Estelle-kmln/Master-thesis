#!/usr/bin/env bash
# run_batch_campaign.sh
#
# Splits top1M_crux.csv into batches of BATCH_SIZE (10K) rows and runs
# run_rotated_campaign.py on each batch.  After every batch the
# campaign_runs/ directory is moved into all_results/ with a name
# that reflects how many sites have been processed so far
# (e.g. results_10K, results_20K, …, results_1000K).
#
# The goal of this script is to allow a long-running campaign to be run in
# manageable chunks (to reduce memory usage), with results saved incrementally to avoid data loss.
#
# Resume-safe: batches whose results directory already exists in
# all_results/ are silently skipped.
#
# Usage:
#   cd /home/ubuntu/TFE/dissecting-dual-stack-web-content-main/data_collecting
#   bash run_batch_campaign.sh
#
# Adjust the variables in the CONFIGURATION block below as needed.
# -----------------------------------------------------------------------

set -euo pipefail

# -----------------------------------------------------------------------
# CONFIGURATION
# -----------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INPUT_CSV="${SCRIPT_DIR}/../data/top1M_crux.cleaned.csv"

BATCH_SIZE=10000        # URLs per sub-campaign  (10K → 68 batches for 676K rows)
CHUNKS_PER_BATCH=1000   # --chunks argument: splits each batch into this many
                        # parallel sub-lists.  Set equal to MAX_PARALLEL so all
                        # chunks run simultaneously without queuing.
                        # The goal is to have 10 domains per chunk on average, 
                        # so the urls are processed in a small time window to avoid 
                        # temporal bias in the results.
MAX_PARALLEL=5          # --max-parallel argument (equal to 5 for 5 concurrent processes -> experimental value)
WRITERATE=10            # --writerate argument (to avoid overhead)

RESULTS_ROOT="${SCRIPT_DIR}/all_results"   # final directory for every batch result
# -----------------------------------------------------------------------

mkdir -p "${RESULTS_ROOT}"

# Count data rows (total lines minus the header).
TOTAL_ROWS=$(( $(wc -l < "${INPUT_CSV}") - 1 ))
TOTAL_BATCHES=$(( (TOTAL_ROWS + BATCH_SIZE - 1) / BATCH_SIZE ))

echo "Input  : ${INPUT_CSV}"
echo "Rows   : ${TOTAL_ROWS}"
echo "Batches: ${TOTAL_BATCHES}  (${BATCH_SIZE} rows each)"
echo "Results: ${RESULTS_ROOT}"
echo "-----------------------------------------------------------------------"

for (( i=0; i<TOTAL_BATCHES; i++ )); do
    # Human-readable label: cumulative K-count at end of this batch.
    CUMULATIVE_K=$(( (i + 1) * BATCH_SIZE / 1000 ))
    LABEL="results_${CUMULATIVE_K}K"
    RESULT_PATH="${RESULTS_ROOT}/${LABEL}"
    BATCH_CSV="${SCRIPT_DIR}/batch_tmp_${CUMULATIVE_K}K.csv"

    # ------------------------------------------------------------------
    # Resume: skip batches already completed.
    # ------------------------------------------------------------------
    if [ -d "${RESULT_PATH}" ]; then
        echo "===== Skipping batch $((i+1))/${TOTAL_BATCHES} (${LABEL} already exists) ====="
        continue
    fi

    echo ""
    echo "===== Batch $((i+1))/${TOTAL_BATCHES}: sites $((i * BATCH_SIZE + 1))–$(( (i+1) * BATCH_SIZE )) → ${LABEL} ====="

    # ------------------------------------------------------------------
    # Extract this batch from the source CSV (header + BATCH_SIZE rows).
    # awk line numbers in the original file:
    #   header = line 1
    #   data   = lines 2 … (TOTAL_ROWS + 1)
    #   batch i data lines: [ i*BATCH_SIZE+2 , (i+1)*BATCH_SIZE+1 ]
    # ------------------------------------------------------------------
    DATA_START=$(( i * BATCH_SIZE + 2 ))
    DATA_END=$(( (i + 1) * BATCH_SIZE + 1 ))

    awk -v s="${DATA_START}" -v e="${DATA_END}" \
        'NR == 1 || (NR >= s && NR <= e)' \
        "${INPUT_CSV}" > "${BATCH_CSV}"

    BATCH_ROWS=$(( $(wc -l < "${BATCH_CSV}") - 1 ))
    echo "  Extracted ${BATCH_ROWS} rows → ${BATCH_CSV}"

    # ------------------------------------------------------------------
    # Remove any leftover campaign_runs/ from a previous interrupted run
    # so the new campaign starts with a clean slate.
    # ------------------------------------------------------------------
    if [ -d "${SCRIPT_DIR}/campaign_runs" ]; then
        echo "  Removing stale campaign_runs/ ..."
        rm -rf "${SCRIPT_DIR}/campaign_runs"
    fi

    # ------------------------------------------------------------------
    # Run the campaign for this batch.
    # ------------------------------------------------------------------
    cd "${SCRIPT_DIR}"
    python run_rotated_campaign.py \
        --inputs "${BATCH_CSV}" \
        --chunks "${CHUNKS_PER_BATCH}" \
        --max-parallel "${MAX_PARALLEL}" \
        --mode url_centric \
        --writerate "${WRITERATE}"

    # ------------------------------------------------------------------
    # Move results out and clean up the temporary batch CSV.
    # ------------------------------------------------------------------
    if [ -d "${SCRIPT_DIR}/campaign_runs" ]; then
        mv "${SCRIPT_DIR}/campaign_runs" "${RESULT_PATH}"
        echo "  Saved results → ${RESULT_PATH}"
    else
        echo "  WARNING: campaign_runs/ not found after batch ${LABEL} — check logs."
    fi

    rm -f "${BATCH_CSV}"

    # Let the OS flush buffers and release file handles before the next batch.
    sync
    sleep 30

done

echo ""
echo "===== All ${TOTAL_BATCHES} batches complete.  Results in: ${RESULTS_ROOT} ====="
