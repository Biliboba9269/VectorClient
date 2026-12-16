/// @file
/// @brief Типы данных клиента и параметры запуска.

#pragma once

#include <cstdint>
#include <string>
#include <vector>

/// Один вектор знаковых 32-битных чисел.
using Vector = std::vector<std::int32_t>;
/// Векторы в порядке следования во входном файле.
using Vectors = std::vector<Vector>;
/// Результаты сервера в порядке отправки векторов.
using Results = std::vector<std::int32_t>;

/// @brief Параметры командной строки.
/// @details Хранит пути и параметры подключения для одного запуска.
struct Params {
    /// DNS-имя или адрес сервера.
    std::string address;
    /// Порт TCP, от 1 до 65535.
    std::uint16_t port = 33333;
    /// Путь к двоичному файлу с векторами.
    std::string inputPath;
    /// Путь к текстовому файлу с результатами.
    std::string outputPath;
    /// Путь к одной строке LOGIN:PASSWORD.
    std::string credentialsPath;
    /// Признак режима вывода справки.
    bool help = false;
};

/// @brief Данные аутентификации.
/// @details Логин передаётся серверу, пароль участвует только в вычислении хеша.
struct Credentials {
    /// Имя пользователя.
    std::string login;
    /// Пароль из файла учётных данных.
    std::string password;
};
