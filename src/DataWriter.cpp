/// @file
/// @brief Запись текстовых результатов и проверка завершения записи.

#include "DataWriter.h"

#include "ProgramError.h"

#include <fstream>
#include <locale>

void DataWriter::write(const std::string& path, const Results& results) {
    constexpr auto operation = "DataWriter::write";
    std::ofstream output(path);
    if (!output) {
        throw ProgramError("output", operation, "cannot open " + path);
    }
    output.imbue(std::locale::classic());
    output << results.size();
    for (const auto result : results) {
        output << ' ' << result;
    }
    output << '\n';
    output.close();
    if (!output) {
        throw ProgramError("output", operation, "cannot write " + path
                           + ", result count=" + std::to_string(results.size()));
    }
}
