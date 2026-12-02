#pragma once

#include "Types.h"

#include <cstddef>

class Communicator {
public:
    Communicator() = default;
    Communicator(const Communicator&) = delete;
    Communicator& operator=(const Communicator&) = delete;
    ~Communicator() noexcept;

    void connect(const std::string& address, std::uint16_t port);
    void authenticate(const std::string& message);
    void sendCount(std::int32_t count);
    std::int32_t exchangeVector(const Vector& vector);
    void disconnect() noexcept;

private:
    int socketFd = -1;
    void sendAll(const void* buffer, std::size_t bytes);
    void receiveExact(void* buffer, std::size_t bytes);
    std::string readAuthReply();
};
