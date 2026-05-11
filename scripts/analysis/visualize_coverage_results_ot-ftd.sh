#!/bin/bash
base_dir="experiment_logs/virtual_nodes/OT-FTD/"
no_fuzz_dir="${base_dir}/No_fuzzing/"
bb_dir="${base_dir}/Coverage-based_BB_fuzzing"
gb_dir="${base_dir}/Coverage-based_GB_fuzzing"
random_dir="${base_dir}/Random_fuzzing"

python3 scripts/analysis/coverage_dir_visualizer.py -i \
    ${no_fuzz_dir}/Coverage_logs/ \
    ${random_dir}/Coverage_logs/ \
    ${gb_dir}/Coverage_logs/ \
    ${bb_dir}/Coverage_logs/ \
    -l \
    "NO FUZZING" \
    "RANDOM FUZZER (\$k\$=2)" \
    "GREY-BOX FUZZER (\$\beta\$=4, \$k\$=2)" \
    "BLACK-BOX FUZZER (\$\beta\$=4, \$k\$=2)" \
    -y \
    "OT-FTD COVERAGE" \
    -s \
    -c \
    "pink" \
    "orange" \
    "green" \
    "red"