#pragma once

#include <stdexcept>
#include <string>
#include <utility>

class ProgramError : public std::runtime_error {
public:
    ProgramError(std::string kind, std::string operation, std::string context)
        : std::runtime_error(kind + " | " + operation + " | " + context),
          kind(std::move(kind)), operation(std::move(operation)), context(std::move(context)) {}

    const std::string kind;
    const std::string operation;
    const std::string context;
};
