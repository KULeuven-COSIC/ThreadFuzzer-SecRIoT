import sys
import re
from datetime import datetime

def calculate_iteration_timing(logfile_path):
    # Regex to capture the bracketed timestamp at the start of lines
    ts_pattern = re.compile(r"^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+)\]")
    iter_marker = "START OF A NEW FUZZING ITERATION"
    
    first_ts_str = None
    last_ts_str = None
    total_iterations = 0

    try:
        with open(logfile_path, 'r') as f:
            for line in f:
                # Count total iterations
                if iter_marker in line:
                    total_iterations += 1
                
                # Check for timestamp
                match = ts_pattern.search(line)
                if match:
                    timestamp = match.group(1)
                    if first_ts_str is None:
                        first_ts_str = timestamp
                    last_ts_str = timestamp # Continuously update to keep the final one

        if not first_ts_str or not last_ts_str:
            print("Error: No timestamps found in the log file.")
            return

        if total_iterations == 0:
            print("Error: No 'START OF A NEW FUZZING ITERATION' markers found.")
            return

        # Convert strings to datetime objects
        # %f handles the fractional seconds (milliseconds/microseconds)
        fmt = "%Y-%m-%d %H:%M:%S.%f"
        start_dt = datetime.strptime(first_ts_str, fmt)
        end_dt = datetime.strptime(last_ts_str, fmt)
        
        # Calculate duration and average
        total_duration_seconds = (end_dt - start_dt).total_seconds()
        avg_iteration_time = total_duration_seconds / total_iterations

        print(f"--- Fuzzing Session Timing ---")
        print(f"First Line TS:    [{first_ts_str}]")
        print(f"Last Line TS:     [{last_ts_str}]")
        print(f"Total Duration:   {total_duration_seconds:.2f} seconds")
        print(f"Total Iterations: {total_iterations}")
        print(f"Average Time:     {avg_iteration_time:.2f} seconds per iteration")

    except FileNotFoundError:
        print(f"Error: The file '{logfile_path}' was not found.")
    except Exception as e:
        print(f"An unexpected error occurred: {e}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python iteration_timer.py <path_to_log_file>")
    else:
        calculate_iteration_timing(sys.argv[1])