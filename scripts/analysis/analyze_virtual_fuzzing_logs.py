#!/usr/bin/env python3
import os
import re
import glob
import argparse
import statistics
from collections import defaultdict
from datetime import datetime

def extract_dt(text: str) -> datetime:
    """Extracts the start timestamp from the error/asan filename."""
    pattern = r"(\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2})"
    matches = re.findall(pattern, text)
    if not matches:
        raise ValueError(f"No timestamp found in string: {text!r}")
    return datetime.strptime(matches[-1], "%Y-%m-%d_%H-%M-%S")

def get_campaign_metrics(main_log_path: str):
    """
    Scans the main log to find the total duration of the campaign 
    and the total number of iterations processed.
    """
    if not main_log_path or not os.path.exists(main_log_path):
        return None, 0

    start_dt = None
    end_dt = None
    iteration_count = 0
    
    with open(main_log_path, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            if "START OF A NEW FUZZING ITERATION" in line:
                match = re.search(r'^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})', line)
                if match:
                    dt = datetime.strptime(match.group(1), "%Y-%m-%d %H:%M:%S")
                    if start_dt is None:
                        start_dt = dt
                    end_dt = dt
                    iteration_count += 1
                    
    if start_dt and end_dt and iteration_count > 0:
        return (end_dt - start_dt).total_seconds(), iteration_count
    
    return None, 0

def find_iteration_via_memory(target_dt: datetime, main_log_path: str):
    """
    Fast-forwards to the target start time, remembers the current iteration 
    as it reads, and returns it the moment 'dut is dead' is found.
    """
    if not main_log_path or not os.path.exists(main_log_path):
        return None

    passed_target = False
    current_iteration = None
    
    with open(main_log_path, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            # 1. Update our "memory" if we see a new iteration start
            if "START OF A NEW FUZZING ITERATION" in line:
                match_iter = re.search(r'ITERATION\s+(\d+)\s*====', line)
                if match_iter:
                    current_iteration = int(match_iter.group(1))

            # 2. Check if we have fast-forwarded past the anchor time yet
            if not passed_target:
                match_time = re.search(r'^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})', line)
                if match_time:
                    line_dt = datetime.strptime(match_time.group(1), "%Y-%m-%d %H:%M:%S")
                    if line_dt >= target_dt:
                        passed_target = True

            # 3. If we are in the right time window and the DUT dies, return our memory
            if passed_target and "dut is dead" in line:
                return current_iteration
                
    return None

def get_crash_by_error(error):
    crash_dict = {
        "V1": "Assertion `aMaxSize <= Address::kSize' failed",
        "V2": "third-party/openthread/src/core/common/data.hpp:194:45",
        "V3": "Assertion `(aRemoveLength <= mLength) && (GetBytes() <= removeStart) && (removeEnd <= end)' failed",
        "V4": "aFrame.IsEmpty() || ackRequested",
        "V5": "Assertion `leader != nullptr' failed"
    }
    for crash, msg in crash_dict.items():
        if msg in error: return crash
    return "UNKNOWN CRASH"

def get_files_and_creation_times(directory):
    return {os.path.join(directory, f): os.path.getmtime(os.path.join(directory, f)) 
            for f in os.listdir(directory)}

def get_unique_error_logs(error_files):
    sorted_files = [k for k, v in sorted(error_files.items(), key=lambda item: item[1])]
    unique_outputs = {}
    for file in sorted_files:
        with open(file, 'r') as f:
            content = f.read()
            if content not in unique_outputs.values():
                unique_outputs[file] = content
    return unique_outputs

def get_unique_asan_logs(asan_files):
    sorted_files = [k for k, v in sorted(asan_files.items(), key=lambda item: item[1])]
    unique_outputs = {}
    for file in sorted_files:
        with open(file, 'r') as f:
            lines = [l for l in f.readlines() if "#1 " in l]
            if not lines: continue
            content = lines[0][lines[0].find("in"):]
            if content not in unique_outputs.values():
                unique_outputs[file] = content
    return unique_outputs

def main():
    parser = argparse.ArgumentParser(description="Process fuzzing runs for crash metrics.")
    parser.add_argument("base_dir", help="Parent directory containing the run folders")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose output.")
    args = parser.parse_args()

    crash_iterations = defaultdict(list)
    crash_counts = defaultdict(int)
    crash_folders = defaultdict(list)
    unknown_crash_files = []
    
    run_avg_iteration_times = []
    campaign_durations = [] 

    print(f"Scanning base directory: {args.base_dir}\n")

    for run_folder in os.listdir(args.base_dir):
        if "run" not in run_folder:
            # Skip non-run folders
            print(f"Skipping {run_folder}")
            continue
        run_dir = os.path.join(args.base_dir, run_folder)
        if not os.path.isdir(run_dir): continue

        print(f"Parsing {run_dir}")

        ASAN_LOG_DIR = os.path.join(run_dir, "DUT", "asan_log")
        ERROR_LOG_DIR = os.path.join(run_dir, "DUT", "error_logs")
        
        main_logs = glob.glob(os.path.join(run_dir, "fuzzer_logs", "info", "threadfuzzer_info*"))
        MAIN_LOG = main_logs[0] if main_logs else None

        if not MAIN_LOG and args.verbose:
            print(f"Note: No threadfuzzer_info log found for '{run_folder}'.")

        # --- Campaign & Iteration Math ---
        if MAIN_LOG:
            duration, total_iters = get_campaign_metrics(MAIN_LOG)
            if duration is not None:
                campaign_durations.append(duration)
                if total_iters >= 2:
                    run_avg_iteration_times.append(duration / total_iters)
                else:
                    run_avg_iteration_times.append(0.0)

        # --- Parse Error & ASAN Logs ---
        unique_errors = {}
        if os.path.exists(ERROR_LOG_DIR):
            unique_errors.update(get_unique_error_logs(get_files_and_creation_times(ERROR_LOG_DIR)))
        if os.path.exists(ASAN_LOG_DIR):
            unique_errors.update(get_unique_asan_logs(get_files_and_creation_times(ASAN_LOG_DIR)))

        if not unique_errors: continue

        # Sort combined logs chronologically by anchor timestamp
        def safe_extract_dt(filepath):
            try: return extract_dt(filepath)
            except ValueError: return datetime.min
            
        combined_crashes = sorted(unique_errors.items(), key=lambda item: safe_extract_dt(item[0]))
        seen_crash_types_in_run = set()

        for file, error in combined_crashes:
            crash_type = get_crash_by_error(error)
            if crash_type == "UNKNOWN CRASH":
                unknown_crash_files.append(file)

            if crash_type not in seen_crash_types_in_run:
                crash_counts[crash_type] += 1
                seen_crash_types_in_run.add(crash_type)
                
                iteration_num = None
                try:
                    anchor_dt = extract_dt(file)
                    iteration_num = find_iteration_via_memory(anchor_dt, MAIN_LOG)
                    if iteration_num is not None:
                        crash_iterations[crash_type].append(iteration_num)
                except ValueError:
                    pass 
                
                crash_folders[crash_type].append((run_folder, iteration_num))

    # --- FINAL OUTPUT GENERATION ---
    print("\n" + "-" * 50 + "\nCAMPAIGN DURATION METRICS\n" + "-" * 50)
    if campaign_durations:
        print(f"Runs Parsed       : {len(campaign_durations)}")
        print(f"Total Average Time: {statistics.mean(campaign_durations):.2f} seconds/campaign")
        print(f"Standard Deviation: {statistics.stdev(campaign_durations) if len(campaign_durations) > 1 else 0.0:.2f} seconds")
    else:
        print("Could not calculate campaign durations.")

    print("\n" + "-" * 50 + "\nITERATION TIME METRICS\n" + "-" * 50)
    if run_avg_iteration_times:
        print(f"Runs Parsed       : {len(run_avg_iteration_times)}")
        print(f"Total Average Time: {statistics.mean(run_avg_iteration_times):.4f} seconds/iteration")
        print(f"Standard Deviation: {statistics.stdev(run_avg_iteration_times) if len(run_avg_iteration_times) > 1 else 0.0:.4f} seconds")
    else:
        print("Could not calculate iteration times.")
    
    print("\n" + "-" * 50 + "\nCRASH METRICS (First Occurrence Iterations)\n" + "-" * 50)
    if not crash_counts:
        print("No recognized crashes found across any runs.")
    else:
        for crash_type in sorted(crash_counts.keys()):
            runs_count = crash_counts[crash_type]
            iters = crash_iterations[crash_type]
            if iters:
                avg_iter = statistics.mean(iters)
                std_dev = statistics.stdev(iters) if len(iters) > 1 else 0.0
                print(f"{crash_type:<15} | Avg Iter: {avg_iter:>8.2f} | StdDev: {std_dev:>7.2f} | (Spotted in {runs_count} runs)")
            else:
                print(f"{crash_type:<15} | Avg Iter:      N/A | StdDev:     N/A | (Spotted in {runs_count} runs)")

            if args.verbose:
                print("    -> Occurred in folders:")
                for folder, iter_num in crash_folders[crash_type]:
                    print(f"       - {folder} (Iteration {iter_num if iter_num is not None else 'N/A'})")
                print() 

    print("-" * 50)
    if unknown_crash_files:
        print(f"\nFound {len(unknown_crash_files)} 'UNKNOWN CRASH' instances. Files to inspect:")
        for f in unknown_crash_files: print(f"  -> {f}")
    else:
        print("\nNo 'UNKNOWN CRASH' instances found! Everything was cleanly categorized.")

if __name__ == "__main__":
    main()