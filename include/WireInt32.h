/// @file
/// @brief Кодирование полей int32_t для протокола и файлов.

#pragma once

#include <array>
#include <cstdint>
#include <limits>

/// @brief Преобразования четырёхбайтовых полей little-endian.
namespace wire {
/// Четыре байта одного поля int32_t.
using Bytes = std::array<unsigned char, 4>;

/// @brief Представляет поле в порядке little-endian.
/// @param value Знаковое 32-битное значение.
/// @return Младший байт первым.
inline Bytes encode(std::int32_t value) {
    const auto bits = static_cast<std::uint32_t>(value);
    return {static_cast<unsigned char>(bits), static_cast<unsigned char>(bits >> 8),
            static_cast<unsigned char>(bits >> 16), static_cast<unsigned char>(bits >> 24)};
}

/// @brief Восстанавливает знаковое значение из little-endian.
/// @param bytes Четыре байта, начиная с младшего.
/// @return Исходное значение int32_t.
inline std::int32_t decode(const Bytes& bytes) {
    const std::uint32_t bits = static_cast<std::uint32_t>(bytes[0])
                             | static_cast<std::uint32_t>(bytes[1]) << 8
                             | static_cast<std::uint32_t>(bytes[2]) << 16
                             | static_cast<std::uint32_t>(bytes[3]) << 24;
    if (bits <= static_cast<std::uint32_t>(std::numeric_limits<std::int32_t>::max())) {
        return static_cast<std::int32_t>(bits);
    }
    // Расширяем тип, чтобы восстановить знак без преобразования вне диапазона.
    return static_cast<std::int32_t>(static_cast<std::int64_t>(bits) - (std::int64_t{1} << 32));
}
}
