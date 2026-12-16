/// @file
/// @brief Интерфейс TCP-взаимодействия с сервером.

#pragma once

#include "Types.h"

#include <cstddef>

/// @brief Владеет TCP-сокетом клиента.
/// @details После аутентификации отправляет число векторов и каждый вектор, а затем получает результаты. Частичные чтения и записи обрабатываются в цикле.
class Communicator {
public:
    /// Создаёт объект без открытого соединения.
    Communicator() = default;
    /// Запрещает копирование владельца дескриптора.
    Communicator(const Communicator&) = delete;
    /// Запрещает присваивание владельца дескриптора.
    Communicator& operator=(const Communicator&) = delete;
    /// Закрывает соединение при уничтожении объекта.
    ~Communicator() noexcept;

    /// @brief Устанавливает TCP-соединение.
    /// @param address DNS-имя, IPv4 или IPv6.
    /// @param port Порт сервера.
    /// @throws ProgramError Адрес не разрешается или соединение не установлено.
    void connect(const std::string& address, std::uint16_t port);
    /// @brief Отправляет сообщение и проверяет ответ.
    /// @param message Готовая строка аутентификации.
    /// @pre TCP-соединение установлено.
    /// @throws ProgramError Отказ, некорректный ответ или ошибка обмена.
    void authenticate(const std::string& message);
    /// @brief Отправляет число векторов как один int32_t.
    /// @param count Положительное число векторов.
    /// @pre Сервер подтвердил аутентификацию.
    /// @throws ProgramError Некорректное число или сбой отправки.
    void sendCount(std::int32_t count);
    /// @brief Передаёт длину и элементы и получает один результат.
    /// @param vector Непустой вектор длиной не более INT32_MAX.
    /// @return Знаковый 32-битный ответ сервера.
    /// @pre Клиент передал число векторов.
    /// @throws ProgramError Некорректная длина или сбой обмена.
    std::int32_t exchangeVector(const Vector& vector);
    /// @brief Закрывает сокет и сбрасывает дескриптор.
    /// @post Повторный вызов безопасен.
    void disconnect() noexcept;

private:
    /// Дескриптор соединения или -1, если сокет закрыт.
    int socketFd = -1;
    /// @brief Отправляет весь заданный диапазон буфера.
    /// @param buffer Данные для отправки.
    /// @param bytes Число доступных байтов.
    /// @throws ProgramError Отправка невозможна или остановилась.
    void sendAll(const void* buffer, std::size_t bytes);
    /// @brief Заполняет буфер указанным числом байтов.
    /// @param[out] buffer Выходной буфер достаточной ёмкости.
    /// @param bytes Число ожидаемых байтов.
    /// @throws ProgramError Соединение закрылось раньше срока или recv завершился ошибкой.
    void receiveExact(void* buffer, std::size_t bytes);
    /// @brief Читает ответ переменной длины.
    /// @return Строка OK или ERR.
    /// @throws ProgramError Некорректный или неполный ответ либо ошибка чтения.
    std::string readAuthReply();
};
