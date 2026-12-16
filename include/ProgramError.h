/// @file
/// @brief Диагностическое исключение программы.

#pragma once

#include <stdexcept>
#include <string>
#include <utility>

/// @brief Ошибка с диагностической информацией.
/// @details Объединяет вид ошибки, место возникновения и контекст для вывода в stderr.
class ProgramError : public std::runtime_error {
public:
    /// @brief Формирует исключение и текст для what().
    /// @param kind Категория ошибки.
    /// @param operation Имя операции.
    /// @param context Детали, необходимые для диагностики.
    ProgramError(std::string kind, std::string operation, std::string context)
        : std::runtime_error(kind + " | " + operation + " | " + context),
          kind(std::move(kind)), operation(std::move(operation)), context(std::move(context)) {}

    /// Категория ошибки.
    const std::string kind;
    /// Операция, в которой произошла ошибка.
    const std::string operation;
    /// Диагностические данные об ошибке.
    const std::string context;
};
