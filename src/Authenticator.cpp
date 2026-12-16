/// @file
/// @brief Чтение учётных данных, генерация соли и вычисление SHA-1.

#include "Authenticator.h"

#include "ProgramError.h"

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <array>
#include <fstream>

/// @brief Внутреннее преобразование результата OpenSSL.
namespace {
/// @brief Кодирует байты двумя цифрами каждый.
/// @param bytes Исходный буфер.
/// @param size Число байтов.
/// @return Строка верхнего регистра.
std::string toHex(const unsigned char* bytes, std::size_t size) {
    /// Таблица шестнадцатеричных цифр.
    constexpr char digits[] = "0123456789ABCDEF";
    std::string hex;
    hex.reserve(size * 2);
    for (std::size_t i = 0; i < size; ++i) {
        hex.push_back(digits[bytes[i] >> 4]);
        hex.push_back(digits[bytes[i] & 15]);
    }
    return hex;
}
}

Credentials Authenticator::readCredentials(const std::string& path) {
    constexpr auto operation = "Authenticator::readCredentials";
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw ProgramError("credentials", operation, "cannot open " + path);
    }
    std::string line;
    if (!std::getline(input, line)) {
        throw ProgramError("credentials", operation, path + ": cannot read the first line");
    }
    if (!line.empty() && line.back() == '\r') {
        line.pop_back();
    }
    const auto separator = line.find(':');
    if (separator == std::string::npos || separator == 0 || separator + 1 == line.size() ||
        line.find('\0') != std::string::npos || line.find('\r') != std::string::npos) {
        throw ProgramError("credentials", operation, path + ": expected LOGIN:PASSWORD");
    }
    if (input.peek() != std::char_traits<char>::eof() || input.bad()) {
        throw ProgramError("credentials", operation, path + ": expected exactly one line");
    }
    return {line.substr(0, separator), line.substr(separator + 1)};
}

std::string Authenticator::generateSalt() {
    std::array<unsigned char, 8> bytes{};
    if (RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) != 1) {
        throw ProgramError("crypto", "Authenticator::generateSalt", "RAND_bytes failed for 8 bytes");
    }
    return toHex(bytes.data(), bytes.size());
}

std::string Authenticator::hash(const std::string& salt, const std::string& password) {
    const auto message = salt + password;
    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned int length = 0;
    if (EVP_Digest(message.data(), message.size(), digest.data(), &length, EVP_sha1(), nullptr) != 1 ||
        length != 20) {
        throw ProgramError("crypto", "Authenticator::hash", "SHA-1 failed, digest bytes=" + std::to_string(length));
    }
    return toHex(digest.data(), length);
}

std::string Authenticator::buildMessage(const Credentials& credentials) {
    return buildMessage(credentials, generateSalt());
}

std::string Authenticator::buildMessage(const Credentials& credentials, const std::string& salt) {
    return credentials.login + salt + hash(salt, credentials.password);
}
