import argparse
import re
import sys
from dataclasses import dataclass, field
from typing import Set, List, Tuple, Dict, Counter, Iterable
from datetime import datetime

@dataclass(frozen=True)
class Mutation:
    field: str
    new_val: str
    index: int = -1

@dataclass
class MutatedPacket:
    name: str
    packet_type: str
    mutations: List[Mutation]
    iteration: int = -1
    direction: str = "--->"         
    requires_followup: str = None   

@dataclass
class EpochData:
    epoch_id: int
    start_reboots: int = 0
    end_reboots: int = 0
    normal_iterations: int = 0
    start_iteration: int = -1
    end_iteration: int = -1
    end_timestamp: str = "Unknown"
    packets: List[MutatedPacket] = field(default_factory=list)

    @property
    def real_reboot_diff(self):
        return self.end_reboots - self.start_reboots

# --- CRASH SIGNATURES ---
CRASH_SIGNATURES = [
    # V1
    MutatedPacket("V1", "Child ID Response", [Mutation("thread_nwd.tlv.prefix.length", "New value range=129-255")]),
    MutatedPacket("V1", "Data Response", [Mutation("thread_nwd.tlv.prefix.length", "New value range=129-255")]),
    MutatedPacket("V1", "Child Update Request", [Mutation("thread_nwd.tlv.prefix.length", "New value range=129-255")]),
    
    # V2
    MutatedPacket("V2", "Child ID Response", [Mutation("thread_nwd.tlv.len", "New value range=0-1", 2)]),
    MutatedPacket("V2", "Data Response", [Mutation("thread_nwd.tlv.len", "New value range=0-1", 2)]),

    # V3
    MutatedPacket("V3", "Child ID Response", [Mutation("thread_nwd.tlv.len", "New value range=0-255")]),
    MutatedPacket("V3", "Child ID Response", [
        Mutation("mle.tlv.len", "New value range=0-255", 4),
    ]),

    MutatedPacket("V3", "Child ID Response", [Mutation("thread_nwd.tlv.prefix.length", "New value range=0-255")]), #8

    MutatedPacket("V3", "Child ID Response", [
        Mutation("thread_nwd.tlv.stable", "New value=0", 1),
        Mutation("thread_nwd.tlv.type", "New value=0", 0),
        Mutation("mle.tlv.len", "New value=3", 3),
    ]),
    
    MutatedPacket("V3", "Child ID Response", [
        Mutation("thread_nwd.tlv.service.t", "New value=0", 0),
        Mutation("thread_nwd.tlv.service.s_data", "New value=even", 0)
    ]),

    MutatedPacket("V3", "Child ID Response", [
        Mutation("thread_nwd.tlv.service.t", "New value=0", 0),
        Mutation("thread_nwd.tlv.server.16", "New value range=0-2047", 0)
    ]),

    MutatedPacket("V3", "Child ID Response", [
        Mutation("mle.tlv.type", "New value=12", 1),
        Mutation("mle.tlv.type", "New value=11", 4),
    ]),

    MutatedPacket("V3", "Child ID Response", [
        Mutation("thread_nwd.tlv.service.t", "New value=0", 0),
        Mutation("thread_nwd.tlv.type", "New value range=0-4", 1)
    ]),

    MutatedPacket("V3", "Child ID Response", [
        Mutation("mle.tlv.type", "New value=12", 2),
    ]),
    
    MutatedPacket("V3", "Child Update Request", [Mutation("thread_nwd.tlv.len", "New value range=0-255")]),
    MutatedPacket("V3", "Child ID Response", [Mutation("thread_nwd.tlv.service.s_data_len", "New value range=0-255")]),
    MutatedPacket("V3", "Data Response", [Mutation("thread_nwd.tlv.len", "New value range=0-255")], requires_followup="Data Request"),
    MutatedPacket("V3", "Data Response", [Mutation("thread_nwd.tlv.type", "New value range=0-4", 1)], requires_followup="Data Request"),

    # V3 for FTD only!
    MutatedPacket("V3", "Child ID Request", [Mutation("mle.tlv.mode.nwk_data", "New value=0", 0)]),

    # V4
    MutatedPacket("V4", "Child ID Response", [
        Mutation("mle.tlv.addr16", "New value range=64800-65535"), 
        Mutation("mle.tlv.source_addr", "New value=65535")
    ]),

    # V5
    MutatedPacket("V5", "Advertisement", [Mutation("mle.tlv.leader_data.router_id", "New value range=0-255")]),
    MutatedPacket("V5", "Data Response", [Mutation("mle.tlv.leader_data.router_id", "New value range=0-255")]),
]

# --- MATCHING LOGIC ---
def values_match(sig_val: str, log_val: str) -> bool:
    """Checks if a log value satisfies an exact match, range, or even/odd conditions."""
    log_num_match = re.search(r'(\d+)', log_val)
    if not log_num_match: return sig_val == log_val
    log_n = int(log_num_match.group(1))

    # Range Check
    if "range=" in sig_val:
        range_match = re.findall(r'(\d+)', sig_val)
        if len(range_match) == 2:
            low, high = int(range_match[0]), int(range_match[1])
            return low <= log_n <= high
            
    # Even / Odd Check
    sig_lower = sig_val.lower()
    if "even" in sig_lower:
        return log_n % 2 == 0
    if "odd" in sig_lower:
        return log_n % 2 != 0
        
    # Exact Match Fallback
    return sig_val == log_val

def check_packet_match(sig: MutatedPacket, packet: MutatedPacket) -> bool:
    if normalize_str(sig.packet_type) not in normalize_str(packet.packet_type): return False

    for s_mut in sig.mutations:
        match_found = False
        for p_mut in packet.mutations:
            if s_mut.field == p_mut.field:
                if s_mut.index == p_mut.index or s_mut.index == -1:
                    if values_match(s_mut.new_val, p_mut.new_val):
                        match_found = True
                        break
        if not match_found: return False
    return True

def normalize_str(text: str) -> str:
    return re.sub(r'[^a-zA-Z0-9]', '', text).lower()

# --- PARSING ---
def parse_log_file(filepath: str) -> Tuple[List[EpochData], List[str], str, str, int]:
    epochs = []
    broken_epochs_info = []
    current_epoch = EpochData(epoch_id=1)
    waiting_for_baseline = False
    waiting_for_final = False
    current_summary = ""
    current_direction = "--->" 
    current_mutations = [] 
    current_iteration = -1

    ts_pattern = re.compile(r"^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+)\]")
    mutation_pattern = re.compile(r"Fuzzed field\s+([a-zA-Z0-9_.]+)\s*\(index=(\d+)\).*?Old value=\s*([^;]+);\s*New value=\s*([^;\n]+)")
    iteration_pattern = re.compile(r"START OF A NEW FUZZING ITERATION\s+(\d+)")
    reboot_pattern = re.compile(r"COLLECTED RBT CNT FOR NODE \d+:\s+(\d+)")

    first_ts_str, last_ts_str, total_global_iterations = None, None, 0

    try:
        with open(filepath, "r") as file:
            for line in file:
                match_ts = ts_pattern.search(line)
                if match_ts:
                    ts = match_ts.group(1)
                    if first_ts_str is None: first_ts_str = ts
                    last_ts_str = ts

                if "START OF A NEW FUZZING ITERATION" in line:
                    total_global_iterations += 1
                    current_epoch.normal_iterations += 1
                    match_iter = iteration_pattern.search(line)
                    if match_iter:
                        current_iteration = int(match_iter.group(1))
                        if current_epoch.start_iteration == -1: current_epoch.start_iteration = current_iteration
                        current_epoch.end_iteration = current_iteration

                if "Failed to parse reboot count for Node" in line:
                    broken_epochs_info.append(f"Attempted Epoch {len(epochs) + 1}")
                    current_epoch = EpochData(epoch_id=len(epochs) + 1)
                    waiting_for_baseline = waiting_for_final = False
                    current_summary, current_mutations, current_iteration = "", [], -1
                    continue

                if "CHIP pairing successful" in line:
                    waiting_for_baseline = True
                elif "Fetching current_reboot_count to check for crashes" in line:
                    waiting_for_final = True
                elif "COLLECTED RBT CNT" in line:
                    match_rbt = reboot_pattern.search(line)
                    if match_rbt:
                        val = int(match_rbt.group(1))
                        if waiting_for_baseline:
                            current_epoch.start_reboots = val
                            waiting_for_baseline = False
                        elif waiting_for_final:
                            current_epoch.end_reboots = val
                            if match_ts: current_epoch.end_timestamp = ts
                            epochs.append(current_epoch)
                            current_epoch = EpochData(epoch_id=len(epochs) + 1)
                            waiting_for_final = False

                elif "Dissector's summary:" in line:
                    if current_summary:
                        current_epoch.packets.append(MutatedPacket(
                            name="parsed_input", packet_type=current_summary,
                            mutations=list(current_mutations), iteration=current_iteration,
                            direction=current_direction
                        ))
                    
                    current_direction = "<---" if "<---" in line else "--->"
                    
                    try: current_summary = line.split("summary: ")[1].strip()
                    except IndexError: current_summary = "Unknown"
                    current_mutations = []

                elif "Mutator" in line and current_summary:
                    match_mut = mutation_pattern.search(line)
                    if match_mut:
                        old_val = match_mut.group(3).strip()
                        new_val = match_mut.group(4).strip()
                        
                        if old_val != new_val:
                            current_mutations.append(Mutation(
                                field=match_mut.group(1),
                                index=int(match_mut.group(2)),
                                new_val=f"New value={new_val}"
                            ))
                            
    except FileNotFoundError: sys.exit(1)
    return epochs, broken_epochs_info, first_ts_str, last_ts_str, total_global_iterations

# --- ANALYSIS ---
def analyze_crashes(epochs: List[EpochData], active_signatures: List[MutatedPacket], device_type: str, broken_epochs: List[str], first_ts: str, last_ts: str, total_iters: int, verbose_level: int):
    if not epochs and not broken_epochs: return
    first_occurrence = {}
    crash_counts = {c.name: 0 for c in active_signatures}
    total_unexpected_reboots, total_crashes = 0, 0
    anomalies, crashed_verbose, non_crashing_verbose = [], [], []
    global_packet_index = 0

    for epoch in epochs:
        epoch_sigs = []
        for i, packet in enumerate(epoch.packets):
            global_packet_index += 1
            for sig in active_signatures:
                if check_packet_match(sig, packet):
                    
                    if sig.requires_followup:
                        has_followup = False
                        if i + 1 < len(epoch.packets):
                            next_pkt = epoch.packets[i + 1]
                            if (next_pkt.iteration == packet.iteration and 
                                next_pkt.direction == "<---" and 
                                normalize_str(sig.requires_followup) in normalize_str(next_pkt.packet_type)):
                                has_followup = True
                        
                        if not has_followup:
                            continue

                    epoch_sigs.append({"v_id": sig.name, "display": f"{sig.name} [{sig.packet_type}]", "idx": global_packet_index, "it": max(0, packet.iteration)})
                    break # Priority match

        epoch_total_crashes = max(0, epoch.real_reboot_diff - epoch.normal_iterations)
        total_crashes += epoch_total_crashes
        
        if epoch_total_crashes > 0:
            epoch_definitive = []
            
            # 1. SIGN OF LIFE CHECK
            # If the DUT didn't send a single message this epoch, it was already dead.
            has_sign_of_life = any(p.direction == "<---" for p in epoch.packets)
            valid_sigs = epoch_sigs if has_sign_of_life else []

            # 2. CHRONOLOGICAL PRIORITY
            # We sort the matched signatures by their appearance order
            valid_sigs.sort(key=lambda x: x["idx"])
            
            # We explicitly blame only the FIRST `epoch_total_crashes` signatures
            prioritized_sigs = valid_sigs[:epoch_total_crashes]

            for sig in prioritized_sigs:
                v_id = sig["v_id"]
                crash_counts[v_id] += 1
                epoch_definitive.append(f"{sig['display']} (Iter. {sig['it']})")
                if v_id not in first_occurrence: 
                    first_occurrence[v_id] = (sig["idx"], sig["it"])

            if epoch_definitive:
                crashed_verbose.append({"info": f"Epoch {epoch.epoch_id} [{epoch.end_timestamp}]: {epoch_total_crashes} crash(es)", "sigs": sorted(list(set(epoch_definitive)))})

            # Any remaining unassigned crashes are logged as anomalies
            unexpected = epoch_total_crashes - len(prioritized_sigs)
            if unexpected > 0:
                total_unexpected_reboots += unexpected
                anomalies.append(f"Epoch {epoch.epoch_id}: {unexpected} unexpected reboot(s)")
                
        elif epoch_sigs:
            non_crashing_verbose.append({"info": f"Epoch {epoch.epoch_id} [{epoch.end_timestamp}]", "sigs": sorted(list(set(f"{s['display']} (Iter. {s['it']})" for s in epoch_sigs)))})

    print(f"\n1. SUMMARY\n   - Total Crashes: {total_crashes}\n   - Total Iterations: {total_iters}")

    print(f"\n2. DEFINITIVE VULNERABILITIES PROVEN")
    for vid in sorted(crash_counts.keys()):
        if crash_counts[vid] > 0:
            occ = first_occurrence[vid]
            print(f"   - {vid}: {crash_counts[vid]} definitive | First: Packet #{occ[0]} (Iter {occ[1]})")

    if verbose_level >= 1:
        print(f"\n3. ANOMALIES: {total_unexpected_reboots}")
        for a in anomalies: print(f"   - [!] {a}")

    if verbose_level >= 2:
        print("\n4. VERBOSE DETAILS")
        if crashed_verbose:
            print("\n   [Definitive Crash Locations]")
            for c in crashed_verbose: print(f"   - {c['info']}\n     -> Confirmed: {', '.join(c['sigs'])}")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("logfile")
    parser.add_argument("--device", "-d", choices=["MTD", "FTD"], required=True)
    parser.add_argument("-v", "--verbose", action="count", default=0)
    args = parser.parse_args()

    mapping = {"MTD": ["V1", "V3", "V4"], "FTD": ["V1", "V3", "V5"]}
    active = [c for c in CRASH_SIGNATURES if c.name in mapping[args.device]]

    print("\n--- FUZZING ANALYSIS REPORT ---")
    print(f"Analyzing log: {args.logfile} for device type: {args.device} with verbosity level: {args.verbose}")
    epochs, broken, f_ts, l_ts, total_iters = parse_log_file(args.logfile)
    analyze_crashes(epochs, active, args.device, broken, f_ts, l_ts, total_iters, args.verbose)

if __name__ == "__main__": main()