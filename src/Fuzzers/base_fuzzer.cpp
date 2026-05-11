#include "Fuzzers/base_fuzzer.h"

#include "Configs/Fuzzing_Strategies/fuzz_strategy_config.h"

#include "my_logger.h"
#include "packet.h"
#include "seed.h"

#include <iostream>
#include <map>
#include <memory>
#include <unordered_map>
#include <unordered_set>

extern My_Logger my_logger_g;
extern Fuzz_Strategy_Config fuzz_strategy_config_g;

std::unordered_map<std::string, std::vector<std::vector<uint8_t>>> Base_Fuzzer::TLV_buffer; /* TLV name : data */
std::unordered_map<std::string, std::unordered_set<Packet, PacketHash> > Base_Fuzzer::packet_buffer;
std::shared_ptr<Seed> Base_Fuzzer::current_seed = std::make_shared<Seed>();
std::shared_ptr<Seed> Base_Fuzzer::previous_seed = std::make_shared<Seed>();
std::unordered_map<std::string, std::shared_ptr<Field_Tree> > Base_Fuzzer::packet_field_tree_database;
std::vector<std::shared_ptr<Field>> Base_Fuzzer::mutated_fields;
size_t Base_Fuzzer::mutated_fields_num = 0;
Mutated_Field_Num_Tracker Base_Fuzzer::mut_field_num_tracker;

static std::vector<std::shared_ptr<Patch>> deepCopy(const std::vector<std::shared_ptr<Patch>>& original) {
    std::vector<std::shared_ptr<Patch>> copy;
    copy.reserve(original.size()); // Good practice to prevent reallocations

    for (const auto& ptr : original) {
        if (ptr) {
            // Dereference the pointer (*ptr) to invoke the Patch copy constructor,
            // then wrap the new object in a new shared_ptr.
            copy.push_back(std::make_shared<Patch>(*ptr));
        } else {
            // Handle nullptrs if your vector might contain them
            copy.push_back(nullptr);
        }
    }

    return copy;
}

bool Base_Fuzzer::init()
{
	if (!fuzz_strategy_config_g.seed_paths.empty()) {
		for (const auto& seed_path : fuzz_strategy_config_g.seed_paths) {
			if (seed_path.empty()) continue;
			Seed s;
			if (!helpers::parse_json_file_into_class_instance(seed_path, s)) {
				my_logger_g.logger->error("Could not read a predefined seed from : {}", seed_path);
				return false;
			}
			auto patches = s.get_patches();
			predefined_patches.insert(predefined_patches.end(), patches.begin(), patches.end());
			local_patches = deepCopy(predefined_patches);
			my_logger_g.logger->info("Read {} patches from {}", predefined_patches.size(), seed_path);
		}
    }
    return true;
}

bool Base_Fuzzer::prepare_new_iteration() {
    previous_seed = current_seed;
	current_seed = std::make_shared<Seed>();
	local_patches = deepCopy(predefined_patches);
	return true;
}

bool Base_Fuzzer::apply_local_patches(Packet& packet)
{
	if (!local_patches.empty()) {
		auto it = std::find_if(local_patches.begin(), local_patches.end(), [&](const std::shared_ptr<Patch>& patch) {
			// Returns the first patch that meets the following conditions.
			return ((patch->get_packet_summary_short() == packet.get_summary_short() && !packet.get_summary_short().empty())
					|| (patch->get_packet_summary() == packet.get_summary() && !packet.get_summary().empty()))
					&& (patch->get_layer() == packet.get_layer());
			});
		if (it != local_patches.end()) {
			std::shared_ptr<Patch>& patch = *it;
			my_logger_g.logger->info("Applying local patch: {} (lives_left: {})", *(patch.get()), patch->lives_left);
			if (!patch->apply(&packet)) {
				my_logger_g.logger->warn("Couldn't apply patch {}", patch->get_id());
				return false;
			}
			log_patch(patch);
			if (--((*it)->lives_left) == 0) {
				local_patches.erase(it);
			}
			return true;
		}
		my_logger_g.logger->debug("No local patches to the current packet");
	}
	my_logger_g.logger->debug("No local patches to apply");
    return false;
};

void print_field_mutation_probabilities() {
    printf("Mutation probabilities:\n");
    for (const auto& [name, field_tree] : Base_Fuzzer::packet_field_tree_database) {
        printf("%s:\n", name.c_str());
        for (const auto& f : field_tree->get_field_nodes()) {
            printf("\t%s: %.2f\n", f->field->field_name.c_str(), f->field->mutation_probability);
        }
        printf("\n");
    }
}

void log_field_mutation_probabilities() {
    printf("Mutation probabilities:\n");
    for (const auto& [name, field_tree] : Base_Fuzzer::packet_field_tree_database) {
        my_logger_g.logger->debug("{}", name);
        for (const auto& f : field_tree->get_field_nodes()) {
            my_logger_g.logger->debug("\t{}: {:2f}\n", f->field->field_name, f->field->mutation_probability);
        }
        printf("\n");
    }
}
