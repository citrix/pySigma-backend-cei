#!/bin/bash

set -euo pipefail

# -----------------------------------------------------------------------------
# Script: Sigma Rule Converter
# -----------------------------------------------------------------------------
#
# Description:
#     This script automates the conversion of Sigma rules to a specific output
#     format suitable for uberAgent.
#
#     The script traverses through a set of predefined Sigma rule directories,
#     converts the rules using the Sigma converter tool, and then writes the
#     converted rules to an output file. Each output file is named according
#     to the severity and platform of the rules it contains.
#
#     If an output file contains no convertible rules, it is included in the empty summary.
#
# Usage:
#     ./convert-rules.sh <base_directory> [pipeline]
#
#     - <base_directory>: Mandatory. The absolute path to the base directory
#                         containing the Sigma rule directories.
#     - [pipeline]: Optional. Specifies the pipeline argument for the Sigma
#                   converter command. Defaults to 'uberagent' if not provided.
#
# Sigma Rule Directory Layout (requirement for this script):
#     The base directory should contain Sigma rule directories with the following naming convention:
#     - sigma-<severity>-<platform>/
#     where:
#       <severity>: Represents the severity of the rules (e.g., critical, high, medium, low, informational).
#       <platform>: Represents the platform for the rules (e.g., windows, macos, common).
#
#     Example:
#       - sigma-critical-windows/
#       - sigma-high-macos/
#       - sigma-medium-common/
#
# -----------------------------------------------------------------------------

# Check if base directory is provided
if [[ $# -lt 1 ]]; then
    echo "Usage: $0 <base_directory> [pipeline] [backend]"
    exit 1
fi

# Assign base directory from argument
BASE_DIR="$1"

# Pattern and target are the same for all commands
TARGET="uberagent"

# Assign pipeline version from second argument or default to "uberagent"
PIPELINE="${2:-uberagent}"

# Assign backend version from third argument or default to "main"
BACKEND="${3:-main}"

# Initialize an empty array to store summary messages
declare -a summaryMessages=()
declare -a summaryEmptyMessages=()

# Loop over the directories and run the sigma converter command
for dir in "$BASE_DIR"/*; do

    if [ -d "$dir" ]; then
        DIR_NAME=$(basename "$dir")
        OUTPUT_FILE="uberAgent-ESA-am-$DIR_NAME.conf"

        # Keep the previous output intact until the whole conversion succeeds.
        TEMP_OUTPUT_FILE="${OUTPUT_FILE}.tmp"
        rm -f "$TEMP_OUTPUT_FILE"
        if sigma convert -s -f conf -p "$PIPELINE" -O backend_version="$BACKEND" -t "$TARGET" "$dir" > "$TEMP_OUTPUT_FILE"; then
            # Count rules before publishing the output file.
            RULE_COUNT_AMR=$(grep -o 'ActivityMonitoringRule' "$TEMP_OUTPUT_FILE" | wc -l || true)
            RULE_COUNT_TDR=$(grep -o 'ThreatDetectionRule' "$TEMP_OUTPUT_FILE" | wc -l || true)
            RULE_COUNT=$((RULE_COUNT_AMR + RULE_COUNT_TDR))

            if [ "$RULE_COUNT" -eq 0 ]; then
                rm -f "$TEMP_OUTPUT_FILE" "$OUTPUT_FILE"
                summaryEmptyMessages+=("File $OUTPUT_FILE contains 0 rules.")
                continue
            fi

            mv "$TEMP_OUTPUT_FILE" "$OUTPUT_FILE"
        else
            status=$?
            rm -f "$TEMP_OUTPUT_FILE"
            exit "$status"
        fi

        summaryMessages+=("File $OUTPUT_FILE contains $RULE_COUNT rules.")
    fi
done

# Print the summary messages
echo -e "\nSummary:"
for message in "${summaryMessages[@]-}"; do
    echo "$message"
done

echo -e "\nSummary (empty):"
for message in "${summaryEmptyMessages[@]-}"; do
    echo "$message"
done
