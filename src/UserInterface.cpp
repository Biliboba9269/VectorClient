/// @file
/// @brief Последовательность операций клиента и обработка ошибок.

#include "UserInterface.h"

int UserInterface::run(int argc, char** argv) {
    try {
        const auto params = parseArgs(argc, argv);
        if (params.help) {
            showHelp();
            return 0;
        }

        validate(params);
        const auto credentials = auth.readCredentials(params.credentialsPath);
        const auto vectors = reader.readVectors(params.inputPath);
        comm.connect(params.address, params.port);
        comm.authenticate(auth.buildMessage(credentials));
        comm.sendCount(static_cast<std::int32_t>(vectors.size()));

        Results results;
        results.reserve(vectors.size());
        for (const auto& vector : vectors) {
            results.push_back(comm.exchangeVector(vector));
        }
        comm.disconnect();
        writer.write(params.outputPath, results);
        return 0;
    } catch (const ProgramError& error) {
        comm.disconnect();
        reportError(error);
    } catch (const std::exception& error) {
        comm.disconnect();
        reportError({"internal", "UserInterface::run", error.what()});
    }
    return 1;
}
