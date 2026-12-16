/// @file
/// @brief Разбор параметров запуска и выдача диагностики.

#include "UserInterface.h"

#include <array>
#include <charconv>
#include <cstdlib>
#include <iostream>
#include <string_view>

/// @brief Внутренние элементы разбора аргументов.
namespace {
/// Поддерживаемые ключи, которым требуется значение.
constexpr std::array<std::string_view, 5> options = {"-a", "-p", "-i", "-o", "-c"};

/// @brief Заменяет начальное ~/ домашним каталогом.
/// @param[in,out] path Путь к файлу учётных данных.
/// @throws ProgramError Переменная HOME не задана.
void expandHome(std::string& path) {
    if (path.compare(0, 2, "~/") != 0) {
        return;
    }
    const char* home = std::getenv("HOME");
    if (home == nullptr || *home == '\0') {
        throw ProgramError("arguments", "UserInterface::parseArgs", "HOME is unset for " + path);
    }
    path.replace(0, 1, home);
}
}

Params UserInterface::parseArgs(int argc, char** argv) {
    Params params;
    params.help = argc == 1;
    for (int i = 1; i < argc; ++i) {
        if (std::string_view(argv[i]) == "-h") {
            params.help = true;
        }
    }
    if (params.help) {
        return params;
    }

    std::array<std::string*, 5> values = {
        &params.address, nullptr, &params.inputPath, &params.outputPath, &params.credentialsPath
    };
    /// Признаки уже обработанных ключей для отслеживания повторов.
    std::array<bool, options.size()> seen{};
    for (int i = 1; i < argc; ++i) {
        const std::string key = argv[i];
        std::size_t option = 0;
        while (option < options.size() && options[option] != key) {
            ++option;
        }
        if (option == options.size()) {
            throw ProgramError("arguments", "UserInterface::parseArgs", "unknown option " + key);
        }
        if (seen[option]) {
            throw ProgramError("arguments", "UserInterface::parseArgs", "duplicate option " + key);
        }
        if (++i == argc || argv[i][0] == '\0' ||
            (argv[i][0] == '-' && (key != "-p" || argv[i][1] < '0' || argv[i][1] > '9'))) {
            throw ProgramError("arguments", "UserInterface::parseArgs", "missing value for " + key);
        }
        seen[option] = true;
        if (values[option] != nullptr) {
            *values[option] = argv[i];
            continue;
        }

        const std::string_view value = argv[i];
        unsigned int port = 0;
        const auto end = value.data() + value.size();
        const auto parsed = std::from_chars(value.data(), end, port);
        if (parsed.ec != std::errc{} || parsed.ptr != end || port == 0 || port > 65535) {
            throw ProgramError("arguments", "UserInterface::parseArgs", "invalid -p value " + std::string(value));
        }
        params.port = static_cast<std::uint16_t>(port);
    }
    if (params.credentialsPath.empty()) {
        params.credentialsPath = "~/.config/vclient.conf";
    }
    expandHome(params.credentialsPath);
    return params;
}

void UserInterface::validate(const Params& params) {
    if (params.address.empty() || params.inputPath.empty() || params.outputPath.empty()) {
        std::string missing;
        if (params.address.empty()) {
            missing += " -a";
        }
        if (params.inputPath.empty()) {
            missing += " -i";
        }
        if (params.outputPath.empty()) {
            missing += " -o";
        }
        throw ProgramError("arguments", "UserInterface::validate", "required option(s):" + missing);
    }
}

void UserInterface::showHelp() {
    std::cout << "Usage: vclient -a ADDRESS -i INPUT -o OUTPUT [-p PORT] [-c FILE]\n"
                 "       vclient -h\n"
                 "  -a ADDRESS  Server DNS name or IP address (required)\n"
                 "  -i INPUT    Binary vector file (required)\n"
                 "  -o OUTPUT   Text result file (required)\n"
                 "  -p PORT     TCP port, 1-65535 (default 33333)\n"
                 "  -c FILE     LOGIN:PASSWORD file (default ~/.config/vclient.conf)\n"
                 "  -h          Show help, also shown without arguments\n";
}

void UserInterface::reportError(const ProgramError& error) {
    std::cerr << error.what() << '\n';
}
