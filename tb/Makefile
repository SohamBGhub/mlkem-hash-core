# cocotb testbench
#   make                    -> mlkem_hash tests (default)
#   make TOP=keccak_f1600   -> permutation unit tests
#   make SIM=verilator      -> same tests on Verilator

SIM           ?= icarus
TOPLEVEL_LANG ?= verilog
TOP           ?= mlkem_hash

RTL_DIR = $(PWD)/../rtl
VERILOG_SOURCES = $(RTL_DIR)/keccak_round.v $(RTL_DIR)/keccak_f1600.v $(RTL_DIR)/mlkem_hash.v

TOPLEVEL            = $(TOP)
COCOTB_TEST_MODULES = test_$(TOP)
SIM_BUILD           = sim_build/$(TOP)

ifeq ($(SIM),icarus)
COMPILE_ARGS += -g2012
endif

# Code coverage (Verilator only): make SIM=verilator CODE_COVERAGE=1
# writes coverage.dat; see scripts/coverage.sh. (Not named COVERAGE: cocotb
# reads that environment variable as a request for Python code coverage.)
ifeq ($(SIM)$(CODE_COVERAGE),verilator1)
EXTRA_ARGS += --coverage-line --coverage-toggle
SIM_BUILD   = sim_build/$(TOP)_cov
endif

include $(shell cocotb-config --makefiles)/Makefile.sim
