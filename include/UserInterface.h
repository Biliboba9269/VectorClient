/// @file
/// @brief Интерфейс командной строки и координация модулей.

#pragma once

#include "Authenticator.h"
#include "Communicator.h"
#include "DataReader.h"
#include "DataWriter.h"
#include "ProgramError.h"
#include "Types.h"

/// Доступ модульных тестов к разбору аргументов.
struct UserInterfaceTestAccess;

/// @brief Координирует работу клиента.
/// @details Разбирает аргументы, передаёт управление модулям ввода, сети и вывода и сообщает об ошибках.
class UserInterface {
public:
    /// @brief Выполняет один запуск программы.
    /// @param argc Число аргументов.
    /// @param argv Аргументы, включая имя программы.
    /// @return 0 при успешной работе или справке. При ошибке возвращает 1.
    int run(int argc, char** argv);

private:
    /// Доступ тестов к приватному разбору параметров.
    friend struct UserInterfaceTestAccess;

    /// Модуль чтения двоичных данных.
    DataReader reader;
    /// Модуль работы с учётными данными и SHA-1.
    Authenticator auth;
    /// Владелец TCP-соединения.
    Communicator comm;
    /// Модуль записи текстового результата.
    DataWriter writer;

    /// @brief Разбирает короткие ключи и назначает значения по умолчанию.
    /// @param argc Число аргументов.
    /// @param argv Аргументы.
    /// @return Параметры запуска или признак справки.
    /// @throws ProgramError Некорректные параметры или не задан HOME для пути с ~/ .
    Params parseArgs(int argc, char** argv);
    /// @brief Проверяет обязательные параметры.
    /// @param params Результат разбора аргументов.
    /// @throws ProgramError Не указан адрес или один из двух путей данных.
    void validate(const Params& params);
    /// Выводит синтаксис команды в stdout.
    void showHelp();
    /// @brief Выводит диагностическое сообщение в stderr.
    /// @param error Перехваченное исключение.
    void reportError(const ProgramError& error);
};
