#pragma once

#include "Authenticator.h"
#include "Communicator.h"
#include "DataReader.h"
#include "DataWriter.h"
#include "ProgramError.h"
#include "Types.h"

struct UserInterfaceTestAccess;

class UserInterface {
public:
    int run(int argc, char** argv);

private:
    friend struct UserInterfaceTestAccess;

    DataReader reader;
    Authenticator auth;
    Communicator comm;
    DataWriter writer;

    Params parseArgs(int argc, char** argv);
    void validate(const Params& params);
    void showHelp();
    void reportError(const ProgramError& error);
};
