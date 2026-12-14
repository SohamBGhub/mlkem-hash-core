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

include $(shell cocotb-config --makefiles)/Makefile.sim
