#pragma once

#include <nlohmann/json.hpp>

enum class Coverage_Target {
    PG,
    DUT
};

NLOHMANN_JSON_SERIALIZE_ENUM( Coverage_Target, {
    {Coverage_Target::PG, "PG"},
	{Coverage_Target::DUT, "DUT"}
})
