#pragma once

#include "coverage_tracker.h"
#include "coverage_targets.h"

class Coverage_Tracker_Factory {
    public:
        static std::unique_ptr<Coverage_Tracker> get_coverage_tracker_by_coverage_target(Coverage_Target);
};