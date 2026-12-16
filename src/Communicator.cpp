/// @file
/// @brief Соединение, аутентификация и двоичный обмен по TCP.

#include "Communicator.h"

#include "ProgramError.h"
#include "WireInt32.h"

#include <cerrno>
#include <limits>
#include <memory>
#include <netdb.h>
#include <string_view>
#include <system_error>
#include <sys/socket.h>
#include <unistd.h>

/// @brief Внутренние средства сетевой диагностики.
namespace {
/// @brief Получает текст системной ошибки.
/// @param error Сохранённое errno.
/// @return Диагностическое сообщение.
std::string systemMessage(int error) {
    return std::error_code(error, std::generic_category()).message();
}
}

Communicator::~Communicator() noexcept {
    disconnect();
}

void Communicator::connect(const std::string& address, std::uint16_t port) {
    constexpr auto operation = "Communicator::connect";
    const auto service = std::to_string(port);
    const auto endpoint = address + ":" + service;
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    hints.ai_flags = AI_NUMERICSERV;

    addrinfo* list = nullptr;
    const int status = getaddrinfo(address.c_str(), service.c_str(), &hints, &list);
    if (status != 0) {
        const int error = errno;
        const std::string detail = status == EAI_SYSTEM ? systemMessage(error) : gai_strerror(status);
        throw ProgramError("network", operation, endpoint + ": " + detail);
    }
    /// Владелец списка адресов с освобождением через freeaddrinfo.
    const std::unique_ptr<addrinfo, decltype(&freeaddrinfo)> candidates(list, freeaddrinfo);

    disconnect();
    int lastError = EADDRNOTAVAIL;
    for (const auto* candidate = candidates.get(); candidate != nullptr; candidate = candidate->ai_next) {
        const int fd = socket(candidate->ai_family, candidate->ai_socktype, candidate->ai_protocol);
        if (fd < 0) {
            lastError = errno;
            continue;
        }
        if (::connect(fd, candidate->ai_addr, candidate->ai_addrlen) == 0) {
            socketFd = fd;
            return;
        }
        lastError = errno;
        close(fd);
    }
    throw ProgramError("network", operation, endpoint + ": " + systemMessage(lastError));
}

void Communicator::disconnect() noexcept {
    if (socketFd >= 0) {
        close(socketFd);
        socketFd = -1;
    }
}

void Communicator::sendAll(const void* buffer, std::size_t bytes) {
    const auto* data = static_cast<const unsigned char*>(buffer);
    std::size_t sent = 0;
    while (sent < bytes) {
        const auto written = send(socketFd, data + sent, bytes - sent, MSG_NOSIGNAL);
        if (written > 0) {
            sent += static_cast<std::size_t>(written);
            continue;
        }
        const int error = errno;
        if (written < 0 && error == EINTR) {
            continue;
        }
        throw ProgramError("network", "Communicator::sendAll", std::to_string(sent)
                           + "/" + std::to_string(bytes) + " bytes sent: "
                           + (written == 0 ? "send returned 0" : systemMessage(error)));
    }
}

void Communicator::receiveExact(void* buffer, std::size_t bytes) {
    auto* data = static_cast<unsigned char*>(buffer);
    std::size_t received = 0;
    while (received < bytes) {
        const auto count = recv(socketFd, data + received, bytes - received, 0);
        if (count > 0) {
            received += static_cast<std::size_t>(count);
            continue;
        }
        const int error = errno;
        if (count < 0 && error == EINTR) {
            continue;
        }
        throw ProgramError("network", "Communicator::receiveExact", std::to_string(received)
                           + "/" + std::to_string(bytes) + " bytes received: "
                           + (count == 0 ? "unexpected EOF" : systemMessage(error)));
    }
}

std::string Communicator::readAuthReply() {
    char reply[3]{};
    receiveExact(reply, 2);
    const std::string_view prefix(reply, 2);
    if (prefix == "OK") {
        return "OK";
    }
    if (prefix == "ER") {
        receiveExact(reply + 2, 1);
        if (reply[2] == 'R') {
            return "ERR";
        }
    }
    throw ProgramError("protocol", "Communicator::readAuthReply", "expected OK or ERR");
}

void Communicator::authenticate(const std::string& message) {
    sendAll(message.data(), message.size());
    if (readAuthReply() == "ERR") {
        throw ProgramError("authentication", "Communicator::authenticate", "server reply ERR");
    }
}

void Communicator::sendCount(std::int32_t count) {
    if (count <= 0) {
        throw ProgramError("protocol", "Communicator::sendCount", "invalid N=" + std::to_string(count));
    }
    const auto bytes = wire::encode(count);
    sendAll(bytes.data(), bytes.size());
}

std::int32_t Communicator::exchangeVector(const Vector& vector) {
    if (vector.empty() ||
        vector.size() > static_cast<std::size_t>(std::numeric_limits<std::int32_t>::max())) {
        throw ProgramError("protocol", "Communicator::exchangeVector", "invalid S=" + std::to_string(vector.size()));
    }
    const auto size = wire::encode(static_cast<std::int32_t>(vector.size()));
    /// Последовательность кодов элементов, передаваемая одним логическим блоком.
    std::vector<wire::Bytes> payload;
    payload.reserve(vector.size());
    for (const auto item : vector) {
        payload.push_back(wire::encode(item));
    }

    sendAll(size.data(), size.size());
    sendAll(payload.data(), payload.size() * sizeof(wire::Bytes));

    wire::Bytes result{};
    receiveExact(result.data(), result.size());
    return wire::decode(result);
}
