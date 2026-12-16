/// @file
/// @brief Интерфейс чтения входных векторов.

#pragma once

#include "Types.h"

/// @brief Читает двоичный файл векторов.
/// @details После числа векторов N ожидает N записей из длины S и S элементов. N и S положительны, все поля занимают четыре байта.
class DataReader {
public:
    /// @brief Читает и проверяет полное содержимое файла.
    /// @param path Путь к файлу.
    /// @return Векторы в исходном порядке.
    /// @throws ProgramError Ошибка открытия, чтения или формата файла.
    Vectors readVectors(const std::string& path);
};
