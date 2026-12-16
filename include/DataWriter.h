/// @file
/// @brief Интерфейс записи результатов.

#pragma once

#include "Types.h"

/// @brief Сохраняет результаты в текстовый файл.
/// @details Пишет одну строку с количеством результатов и их значениями через пробел.
class DataWriter {
public:
    /// @brief Записывает одну текстовую строку с переводом строки.
    /// @param path Путь назначения.
    /// @param results Ответы сервера в порядке обработки.
    /// @throws ProgramError Файл невозможно открыть или запись не завершилась.
    void write(const std::string& path, const Results& results);
};
