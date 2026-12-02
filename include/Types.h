#pragma once

#include <cstdint>
#include <string>
#include <vector>

using Vector = std::vector<std::int32_t>;
using Vectors = std::vector<Vector>;
using Results = std::vector<std::int32_t>;

struct Params {
    std::string address;
    std::uint16_t port = 33333;
    std::string inputPath;
    std::string outputPath;
    std::string credentialsPath;
    bool help = false;
};

struct Credentials {
    std::string login;
    std::string password;
};
