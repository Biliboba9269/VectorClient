#include <UnitTest++/UnitTest++.h>

#include "Authenticator.h"
#include "DataReader.h"
#include "DataWriter.h"
#include "ProgramError.h"
#include "UserInterface.h"
#include "WireInt32.h"

#include <array>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iostream>
#include <iterator>
#include <limits>
#include <set>
#include <sstream>
#include <string_view>

struct UserInterfaceTestAccess {
    static Params parse(UserInterface& ui, int argc, char** argv) { return ui.parseArgs(argc, argv); }
    static void validate(UserInterface& ui, const Params& params) { ui.validate(params); }
};

struct AuthenticatorTestAccess {
    static std::string salt(Authenticator& auth) { return auth.generateSalt(); }
    static std::string hash(Authenticator& auth, const std::string& salt, const std::string& password) {
        return auth.hash(salt, password);
    }
    static std::string message(Authenticator& auth, const Credentials& credentials, const std::string& salt) {
        return auth.buildMessage(credentials, salt);
    }
};

namespace {
class Arguments {
public:
    Arguments(std::initializer_list<std::string> arguments, const std::string& appended = {})
        : data{"vclient"} {
        data.insert(data.end(), arguments);
        if (!appended.empty()) {
            data.push_back(appended);
        }
        for (auto& argument : data) {
            pointers.push_back(argument.data());
        }
        pointers.push_back(nullptr);
    }

    Params parse(UserInterface& ui) {
        return UserInterfaceTestAccess::parse(ui, argc(), pointers.data());
    }

    int run(UserInterface& ui) { return ui.run(argc(), pointers.data()); }

private:
    int argc() const { return static_cast<int>(data.size()); }
    std::vector<std::string> data;
    std::vector<char*> pointers;
};

class CaptureOutput {
public:
    explicit CaptureOutput(std::ostream& stream) : stream(stream), original(stream.rdbuf(data.rdbuf())) {}
    ~CaptureOutput() { stream.rdbuf(original); }
    std::string str() const { return data.str(); }

private:
    std::ostringstream data;
    std::ostream& stream;
    std::streambuf* original;
};

class TempFiles {
public:
    TempFiles() {
        const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
        for (int attempt = 0; attempt < 100; ++attempt) {
            folder = std::filesystem::temp_directory_path()
                   / ("vectorclient-unit-" + std::to_string(now) + "-" + std::to_string(attempt));
            if (std::filesystem::create_directory(folder)) {
                return;
            }
        }
        throw std::runtime_error("cannot create test directory");
    }

    ~TempFiles() {
        std::error_code error;
        std::filesystem::remove_all(folder, error);
    }

    std::string path(std::string_view name = "data") const { return (folder / name).string(); }

    void put(std::string_view data) const {
        std::ofstream out(path(), std::ios::binary);
        out.exceptions(std::ios::badbit | std::ios::failbit);
        out.write(data.data(), static_cast<std::streamsize>(data.size()));
        out.close();
    }

    void binary(std::initializer_list<unsigned char> data) const {
        put(std::string_view(reinterpret_cast<const char*>(data.begin()), data.size()));
    }

    std::string text() const {
        std::ifstream input(path());
        if (!input) {
            throw std::runtime_error("cannot open test file");
        }
        return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
    }

private:
    std::filesystem::path folder;
};

bool isUpperHex(std::string_view text) {
    return text.find_first_not_of("0123456789ABCDEF") == std::string_view::npos;
}

constexpr auto referenceSalt = "00000000000000AF";
constexpr auto referencePassword = "UnitExample!";
// Независимый эталон SHA-1 от байтов строки без перевода строки.
constexpr auto referenceHash = "B183BA89915C33DA79ECEB563CB6EA073CBB8717";
}

SUITE(UserInterfaceTests) {
TEST(T1_1_NoArguments) {
    UserInterface ui;
    CaptureOutput output(std::cout);
    CHECK_EQUAL(0, Arguments({}).run(ui));
    CHECK(output.str().find("Usage: vclient") != std::string::npos);
}

TEST(T1_2_HelpFlag) {
    UserInterface ui;
    CaptureOutput output(std::cout);
    CHECK_EQUAL(0, Arguments({"-h"}).run(ui));
    CHECK(output.str().find("33333") != std::string::npos);
    CHECK(output.str().find("~/.config/vclient.conf") != std::string::npos);
}

TEST(T1_3_HelpWithOptions) {
    UserInterface ui;
    CaptureOutput output(std::cout);
    CHECK_EQUAL(0, Arguments({"-a", "missing.invalid", "-h"}).run(ui));
    CHECK(output.str().find("Usage: vclient") != std::string::npos);
}

TEST(T2_1_ExplicitOptions) {
    UserInterface ui;
    const auto params = Arguments({"-o", "out.txt", "-p", "40500", "-i", "in.bin",
                                   "-c", "test.conf", "-a", "127.0.0.1"}).parse(ui);
    UserInterfaceTestAccess::validate(ui, params);
    CHECK(!params.help);
    CHECK_EQUAL("127.0.0.1", params.address.c_str());
    CHECK_EQUAL(40500, params.port);
    CHECK_EQUAL("in.bin", params.inputPath.c_str());
    CHECK_EQUAL("out.txt", params.outputPath.c_str());
    CHECK_EQUAL("test.conf", params.credentialsPath.c_str());
}

TEST(T2_2_DefaultOptions) {
    UserInterface ui;
    const char* home = std::getenv("HOME");
    CHECK(home && *home);
    if (home && *home) {
        const auto params = Arguments({"-a", "localhost", "-i", "in.bin", "-o", "out.txt"}).parse(ui);
        UserInterfaceTestAccess::validate(ui, params);
        CHECK_EQUAL(33333, params.port);
        const auto expected = std::string(home) + "/.config/vclient.conf";
        CHECK_EQUAL(expected.c_str(), params.credentialsPath.c_str());
    }
}

TEST(T2_3_PortBounds) {
    UserInterface ui;
    CHECK_EQUAL(1, Arguments({"-c", "test.conf", "-p", "1"}).parse(ui).port);
    CHECK_EQUAL(65535, Arguments({"-c", "test.conf", "-p", "65535"}).parse(ui).port);
}

TEST(T3_1_UnknownOption) {
    UserInterface ui;
    CaptureOutput errors(std::cerr);
    CHECK_EQUAL(1, Arguments({"-x"}).run(ui));
    CHECK(errors.str().find("arguments | UserInterface::parseArgs | unknown option -x") != std::string::npos);
}

TEST(T3_2_InvalidPorts) {
    UserInterface ui;
    for (const auto* port : {"0", "-1", "65536", "abc", "33x", "99999999999999"}) {
        CHECK_THROW(Arguments({"-p"}, port).parse(ui), ProgramError);
    }
}

TEST(T3_3_RequiredOptions) {
    UserInterface ui;
    CaptureOutput errors(std::cerr);
    CHECK_EQUAL(1, Arguments({"-c", "test.conf", "-i", "in.bin"}).run(ui));
    CHECK(errors.str().find("UserInterface::validate | required option(s): -a -o") != std::string::npos);
}

TEST(T3_4_MissingValue) {
    UserInterface ui;
    CHECK_THROW(Arguments({"-a"}).parse(ui), ProgramError);
    CHECK_THROW(Arguments({"-i", "-o", "out.txt"}).parse(ui), ProgramError);
}

TEST(T3_5_DuplicateOption) {
    UserInterface ui;
    CHECK_THROW(Arguments({"-p", "33333", "-p", "44444"}).parse(ui), ProgramError);
}
}

SUITE(DataReaderTests) {
TEST_FIXTURE(TempFiles, T4_1_MultipleVectors) {
    binary({2,0,0,0, 3,0,0,0, 4,3,2,1, 0,0,0,128, 255,255,255,127,
                        2,0,0,0, 255,255,255,255, 0,0,0,0});
    DataReader reader;
    const Vectors expected = {{0x01020304, std::numeric_limits<std::int32_t>::min(),
                                std::numeric_limits<std::int32_t>::max()}, {-1, 0}};
    CHECK(reader.readVectors(path()) == expected);
}

TEST_FIXTURE(TempFiles, T4_2_OneElement) {
    binary({1,0,0,0, 1,0,0,0, 42,0,0,0});
    DataReader reader;
    const Vectors expected = {{42}};
    CHECK(reader.readVectors(path()) == expected);
}

TEST_FIXTURE(TempFiles, T5_1_MissingInput) {
    DataReader reader;
    CHECK_THROW(reader.readVectors(path()), ProgramError);
}

TEST_FIXTURE(TempFiles, T5_2_TruncatedCount) {
    binary({1,0,0});
    DataReader reader;
    CHECK_THROW(reader.readVectors(path()), ProgramError);
}

TEST_FIXTURE(TempFiles, T5_3_TruncatedVector) {
    binary({1,0,0,0, 2,0,0,0, 5,0,0,0, 6,0});
    DataReader reader;
    CHECK_THROW(reader.readVectors(path()), ProgramError);
}

TEST_FIXTURE(TempFiles, T5_4_InvalidDimensions) {
    DataReader reader;
    binary({0,0,0,0});
    CHECK_THROW(reader.readVectors(path()), ProgramError);
    binary({255,255,255,255, 1,0,0,0, 0,0,0,0});
    CHECK_THROW(reader.readVectors(path()), ProgramError);
    for (const auto bad : {std::array<unsigned char,4>{0,0,0,0},
                            std::array<unsigned char,4>{255,255,255,255},
                            std::array<unsigned char,4>{255,255,255,127}}) {
        binary({1,0,0,0, bad[0],bad[1],bad[2],bad[3], 0,0,0,0});
        CHECK_THROW(reader.readVectors(path()), ProgramError);
    }
}

TEST_FIXTURE(TempFiles, T5_5_TrailingBytes) {
    binary({1,0,0,0, 1,0,0,0, 42,0,0,0, 0});
    DataReader reader;
    CHECK_THROW(reader.readVectors(path()), ProgramError);
}

TEST_FIXTURE(TempFiles, T5_6_FewerVectorsThanDeclared) {
    binary({2,0,0,0, 1,0,0,0, 42,0,0,0});
    DataReader reader;
    CHECK_THROW(reader.readVectors(path()), ProgramError);
}
}

SUITE(DataWriterTests) {
TEST_FIXTURE(TempFiles, T6_1_TextFile) {
    DataWriter writer;
    writer.write(path(), {42, -7, 0, std::numeric_limits<std::int32_t>::min()});
    CHECK(std::filesystem::is_regular_file(path()));
    CHECK_EQUAL("4 42 -7 0 -2147483648\n", text().c_str());
}

TEST_FIXTURE(TempFiles, T6_2_EmptyResults) {
    DataWriter writer;
    writer.write(path(), {});
    CHECK_EQUAL("0\n", text().c_str());
}

TEST_FIXTURE(TempFiles, T7_1_InvalidDestination) {
    DataWriter writer;
    CHECK_THROW(writer.write(path("no-directory/output"), {1}), ProgramError);
    std::filesystem::create_directory(path());
    CHECK_THROW(writer.write(path(), {1}), ProgramError);
}
}

SUITE(CommunicatorEncodingTests) {
TEST(T8_1_WireEncoding) {
    const wire::Bytes positive = {4, 3, 2, 1};
    const wire::Bytes negative = {0, 0, 0, 128};
    const auto minimum = std::numeric_limits<std::int32_t>::min();
    CHECK(wire::encode(0x01020304) == positive);
    CHECK(wire::encode(minimum) == negative);
    CHECK_EQUAL(0x01020304, wire::decode(positive));
    CHECK_EQUAL(minimum, wire::decode(negative));
}
}

SUITE(AuthenticatorTests) {
TEST_FIXTURE(TempFiles, T9_1_ReadCredentials) {
    put("example:part:more\r\n");
    Authenticator auth;
    const auto credentials = auth.readCredentials(path());
    CHECK_EQUAL("example", credentials.login.c_str());
    CHECK_EQUAL("part:more", credentials.password.c_str());
}

TEST_FIXTURE(TempFiles, T9_2_NoNewline) {
    put("example:test");
    Authenticator auth;
    const auto credentials = auth.readCredentials(path());
    CHECK_EQUAL("example", credentials.login.c_str());
    CHECK_EQUAL("test", credentials.password.c_str());
}

TEST_FIXTURE(TempFiles, T10_1_InvalidCredentials) {
    Authenticator auth;
    for (const auto* line : {"", "example", ":test", "example:", "example:test\nextra:value\n"}) {
        put(line);
        CHECK_THROW(auth.readCredentials(path()), ProgramError);
    }
}

TEST_FIXTURE(TempFiles, T10_2_MissingCredentials) {
    Authenticator auth;
    CHECK_THROW(auth.readCredentials(path()), ProgramError);
}

TEST(T11_1_SaltFormat) {
    Authenticator auth;
    const auto salt = AuthenticatorTestAccess::salt(auth);
    CHECK_EQUAL(16U, salt.size());
    CHECK(isUpperHex(salt));
}

TEST(T11_2_ConsecutiveSalts) {
    Authenticator auth;
    std::set<std::string> salts;
    for (int i = 0; i < 8; ++i) {
        salts.insert(AuthenticatorTestAccess::salt(auth));
    }
    CHECK_EQUAL(8U, salts.size());
}

TEST(T12_1_KnownSha1) {
    Authenticator auth;
    const auto hash = AuthenticatorTestAccess::hash(auth, referenceSalt, referencePassword);
    CHECK_EQUAL(referenceHash, hash.c_str());
    CHECK_EQUAL(40U, hash.size());
    CHECK(isUpperHex(hash));
}

TEST(T12_2_ExactMessage) {
    Authenticator auth;
    const auto message = AuthenticatorTestAccess::message(auth, {"example", referencePassword}, referenceSalt);
    const auto expected = std::string("example") + referenceSalt + referenceHash;
    CHECK_EQUAL(expected.c_str(), message.c_str());
}

TEST(T12_3_GeneratedMessage) {
    Authenticator auth;
    const std::string login = "example";
    const auto message = auth.buildMessage({login, referencePassword});
    CHECK_EQUAL(login.size() + 16 + 40, message.size());
    CHECK(message.compare(0, login.size(), login) == 0);
    if (message.size() == login.size() + 56) {
        const auto salt = message.substr(login.size(), 16);
        const auto hash = message.substr(login.size() + 16);
        CHECK(isUpperHex(salt));
        CHECK(isUpperHex(hash));
        CHECK(hash == AuthenticatorTestAccess::hash(auth, salt, referencePassword));
    }
}
}

int main() {
    return UnitTest::RunAllTests();
}
