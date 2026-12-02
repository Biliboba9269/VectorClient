CXX ?= g++
CPPFLAGS += -Iinclude
CXXFLAGS ?= -O2 -Wall -Wextra -Wpedantic
CXXFLAGS += -std=c++17
LDLIBS += -lcrypto

BUILD := build
SOURCES := $(wildcard src/*.cpp)
OBJECTS := $(SOURCES:src/%.cpp=$(BUILD)/%.o)
MODULES := $(filter-out $(BUILD)/main.o,$(OBJECTS))

.PHONY: all test clean
all: vclient

vclient: $(OBJECTS)
	$(CXX) $(LDFLAGS) $^ $(LDLIBS) -o $@

test: $(BUILD)/unit_tests
	./$(BUILD)/unit_tests

$(BUILD)/unit_tests: $(BUILD)/unit_tests.o $(MODULES)
	$(CXX) $(LDFLAGS) $^ -lUnitTest++ $(LDLIBS) -o $@

$(BUILD)/%.o: src/%.cpp | $(BUILD)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD)/unit_tests.o: tests/unit_tests.cpp | $(BUILD)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD):
	mkdir -p $@

clean:
	rm -rf $(BUILD) vclient

-include $(OBJECTS:.o=.d) $(BUILD)/unit_tests.d
