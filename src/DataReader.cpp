/// @file
/// @brief Проверка и декодирование входного двоичного файла.

#include "DataReader.h"

#include "ProgramError.h"
#include "WireInt32.h"

#include <fstream>

Vectors DataReader::readVectors(const std::string& path) {
    constexpr auto operation = "DataReader::readVectors";
    std::ifstream input(path, std::ios::binary | std::ios::ate);
    if (!input) {
        throw ProgramError("input", operation, "cannot open " + path);
    }

    std::streamoff remaining = input.tellg();
    if (remaining < 0 || !input.seekg(0)) {
        throw ProgramError("input", operation, "cannot determine file size: " + path);
    }
    /// Читает четырёхбайтовое поле и уменьшает число оставшихся байтов.
    const auto readNumber = [&](const std::string& field) {
        wire::Bytes bytes{};
        if (!input.read(reinterpret_cast<char*>(bytes.data()), bytes.size())) {
            throw ProgramError("input", operation, path + ": incomplete " + field);
        }
        remaining -= static_cast<std::streamoff>(bytes.size());
        return wire::decode(bytes);
    };

    const auto count = readNumber("N");
    constexpr std::streamoff minVectorBytes = 8; // S и хотя бы один элемент
    if (count <= 0 || count > remaining / minVectorBytes) {
        throw ProgramError("input", operation, path + ": invalid N=" + std::to_string(count)
                           + ", remaining bytes=" + std::to_string(remaining));
    }

    Vectors vectors;
    for (std::int32_t i = 0; i < count; ++i) {
        const auto index = std::to_string(i + 1);
        const auto size = readNumber("S at vector " + index);
        if (size <= 0 || size > remaining / 4) {
            throw ProgramError("input", operation, path + ": invalid S=" + std::to_string(size)
                               + " at vector " + index + ", remaining bytes=" + std::to_string(remaining));
        }
        Vector vector;
        vector.reserve(static_cast<std::size_t>(size));
        for (std::int32_t j = 0; j < size; ++j) {
            wire::Bytes bytes{};
            if (!input.read(reinterpret_cast<char*>(bytes.data()), bytes.size())) {
                throw ProgramError("input", operation, path + ": incomplete vector " + index
                                   + ", element " + std::to_string(j + 1));
            }
            vector.push_back(wire::decode(bytes));
        }
        remaining -= static_cast<std::streamoff>(size) * 4;
        vectors.push_back(std::move(vector));
    }
    if (remaining != 0 || input.peek() != std::char_traits<char>::eof()) {
        throw ProgramError("input", operation, path + ": trailing bytes after N=" + std::to_string(count));
    }
    if (input.bad()) {
        throw ProgramError("input", operation, path + ": cannot finish reading");
    }
    return vectors;
}
