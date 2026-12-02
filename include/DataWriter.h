#pragma once

#include "Types.h"

class DataWriter {
public:
    void write(const std::string& path, const Results& results);
};
