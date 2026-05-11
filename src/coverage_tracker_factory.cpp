#include "coverage_tracker_factory.h"

std::unique_ptr<Coverage_Tracker> Coverage_Tracker_Factory::get_coverage_tracker_by_coverage_target(Coverage_Target t) {
    switch(t) {
        case Coverage_Target::PG:
            return std::make_unique<Coverage_Tracker>("PG_COVERAGE_TRACKER", "tcp://127.0.0.1:5567");
        case Coverage_Target::DUT:
            return std::make_unique<Coverage_Tracker>("DUT_COVERAGE_TRACKER", "tcp://127.0.0.1:5577");
        default: break;
    }
    throw std::runtime_error("Cannot create Coverage Tracker: Unknown target");
}