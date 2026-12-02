#pragma once

#include "Types.h"

struct AuthenticatorTestAccess;

class Authenticator {
public:
    Credentials readCredentials(const std::string& path);
    std::string buildMessage(const Credentials& credentials);

private:
    friend struct AuthenticatorTestAccess;
    std::string buildMessage(const Credentials& credentials, const std::string& salt);
    std::string generateSalt();
    std::string hash(const std::string& salt, const std::string& password);
};
