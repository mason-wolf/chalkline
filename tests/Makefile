# Builds build/chalkline-tests. Use tests/run.sh rather than calling this directly.
# Object files are cached in build/obj, so only changed files are recompiled.

CXX      ?= g++
CXXFLAGS ?= -std=c++20 -O1 -g -MMD -MP
ROOT     := ..
OBJ      := $(ROOT)/build/obj

APP_SRC  := $(filter-out $(ROOT)/main.cpp,$(wildcard $(ROOT)/*.cpp $(ROOT)/*/*.cpp))
APP_SRC  := $(filter-out $(ROOT)/tests/%,$(APP_SRC))
TEST_SRC := $(wildcard $(ROOT)/tests/*.cpp)
OBJS     := $(patsubst $(ROOT)/%.cpp,$(OBJ)/%.o,$(APP_SRC) $(TEST_SRC))

# Always relinked (cheap), so a deleted test file never lingers in the binary.
.PHONY: link
link: $(OBJS)
	$(CXX) $(OBJS) -pthread -o $(ROOT)/build/chalkline-tests

$(OBJ)/%.o: $(ROOT)/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c $< -o $@

-include $(OBJS:.o=.d)
