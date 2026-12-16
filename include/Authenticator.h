/// @file
/// @brief Интерфейс формирования сообщения аутентификации.

#pragma once

#include "Types.h"

/// Доступ модульных тестов к внутренним операциям аутентификации.
struct AuthenticatorTestAccess;

/// @brief Формирует сообщение клиентской аутентификации.
/// @details Генерирует 64-битную соль и вычисляет SHA-1 в соответствии с учебным протоколом.
class Authenticator {
public:
    /// @brief Загружает одну строку LOGIN:PASSWORD.
    /// @param path Путь к файлу учётных данных.
    /// @return Непустые логин и пароль.
    /// @throws ProgramError Ошибка открытия, чтения или формата файла.
    Credentials readCredentials(const std::string& path);
    /// @brief Собирает LOGIN, SALT16 и HASH без разделителей.
    /// @param credentials Логин и пароль.
    /// @return Готовое строковое сообщение.
    /// @throws ProgramError Не удалось сформировать соль или вычислить SHA-1.
    std::string buildMessage(const Credentials& credentials);

private:
    /// Доступ тестов к генератору соли и вычислению хеша.
    friend struct AuthenticatorTestAccess;
    /// @brief Формирует сообщение с заданной солью.
    /// @param credentials Логин и пароль.
    /// @param salt Текст из 16 шестнадцатеричных цифр.
    /// @return Строка LOGIN + SALT16 + HASH.
    /// @throws ProgramError Не удалось вычислить SHA-1.
    std::string buildMessage(const Credentials& credentials, const std::string& salt);
    /// @brief Генерирует восемь случайных байтов с помощью RAND_bytes.
    /// @return Строка из 16 цифр верхнего регистра с сохранением ведущих нулей.
    /// @throws ProgramError Генератор OpenSSL вернул ошибку.
    std::string generateSalt();
    /// @brief Считает SHA-1 от соли и пароля в указанном порядке.
    /// @param salt Текстовое представление соли.
    /// @param password Пароль без перевода строки.
    /// @return Строка из 40 шестнадцатеричных цифр верхнего регистра.
    /// @throws ProgramError OpenSSL не вернул 20 байтов хеша.
    std::string hash(const std::string& salt, const std::string& password);
};
