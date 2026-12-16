/// @file
/// @brief Точка входа VectorClient.

#include "UserInterface.h"

/// @brief Передаёт управление командному интерфейсу.
/// @param argc Число аргументов.
/// @param argv Массив аргументов.
/// @return Код завершения UserInterface::run().
int main(int argc, char** argv) {
    UserInterface interface;
    return interface.run(argc, argv);
}
