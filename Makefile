#  DIYPG - Makefile
#
#  Cibles :
#    make              compile bin/diypg (programme principal), bin/bc (blockchain) et bin/phase1
#    make run          compile et lance l'interprete interactif DIYPG
#    make run_bc       compile et lance l'autorite de certification (blockchain, phase 5)
#    make test         lance les tests de la phase 1
#    make test_conv    lance les tests de conversions base64 / clefs publiques
#    make test_phase2  lance les tests de la phase 2 (GMP & blocs de 4 octets)
#    make test_phase3  lance les tests de la phase 3 (interprete & trousseau)
#    make test_phase4  lance les tests de la phase 4 (signatures SHA-256)
#    make test_phase5  lance les tests de la phase 5 (blockchain)
#    make test_all     lance l'ensemble des suites de tests (phases 1 a 5 et conv)
#    make overflow     bilan du depassement de capacite (MAX_PRIME)
#    make sha_test     compile et lance test/test_sha.c (SHA-256)
#    make ctrl_c       compile la demo de gestion de Ctrl-C (phase 3)
#    make clean        supprime build/, bin/ et les fichiers temporaires

CC       = gcc
CFLAGS   = -Wall -Wextra -g -O0
CPPFLAGS = -Iinclude  -MMD -MP
LDFLAGS  =
LDLIBS   = -lgmp

# --- Detection automatique de GMP (gmp.h et libgmp) ---
# 1) pkg-config, s'il connait GMP ; 2) sinon Homebrew (Mac) ; 3) sinon les chemins par defaut (Linux).
GMP_CFLAGS := $(shell pkg-config --cflags gmp 2>/dev/null)
GMP_LIBS   := $(shell pkg-config --libs gmp 2>/dev/null)
ifneq ($(GMP_LIBS),)
  CPPFLAGS += $(GMP_CFLAGS)
  LDLIBS    = $(GMP_LIBS)
else
  GMP_PREFIX := $(shell brew --prefix gmp 2>/dev/null)
  ifneq ($(GMP_PREFIX),)
    CPPFLAGS += -I$(GMP_PREFIX)/include
    LDFLAGS  += -L$(GMP_PREFIX)/lib
  endif
endif

BUILD = build
BIN   = bin

# --- sources ---
# tout le code (le notre et le code fourni) est dans src/
SHA_SRC  = src/sha256.c src/sha256_utils.c
# ctrl_c.c, main_diypg.c et main_bc.c ont leur propre main() : exclus du socle commun CORE_SRC
NOT_CORE = src/ctrl_c.c src/main_diypg.c src/main_bc.c
CORE_SRC = $(filter-out $(NOT_CORE),$(wildcard src/*.c))

DIYPG_SRC        = $(CORE_SRC) src/main_diypg.c
BC_SRC           = $(CORE_SRC) src/main_bc.c
PHASE1_SRC       = $(CORE_SRC) test/main.c test/tests.c
TEST_CONV_SRC    = $(CORE_SRC) test/tests_conversions.c
TEST_PHASE2_SRC  = $(CORE_SRC) test/tests_phase2.c
TEST_PHASE3_SRC  = $(CORE_SRC) test/tests_phase3.c
TEST_PHASE4_SRC  = $(CORE_SRC) test/tests_phase4.c
TEST_PHASE5_SRC  = $(CORE_SRC) test/tests_phase5.c
SHA_TEST_SRC     = $(SHA_SRC) test/test_sha.c

obj = $(patsubst %.c,$(BUILD)/%.o,$(1))
DIYPG_OBJ        = $(call obj,$(DIYPG_SRC))
BC_OBJ           = $(call obj,$(BC_SRC))
PHASE1_OBJ       = $(call obj,$(PHASE1_SRC))
TEST_CONV_OBJ    = $(call obj,$(TEST_CONV_SRC))
TEST_PHASE2_OBJ  = $(call obj,$(TEST_PHASE2_SRC))
TEST_PHASE3_OBJ  = $(call obj,$(TEST_PHASE3_SRC))
TEST_PHASE4_OBJ  = $(call obj,$(TEST_PHASE4_SRC))
TEST_PHASE5_OBJ  = $(call obj,$(TEST_PHASE5_SRC))
SHA_TEST_OBJ     = $(call obj,$(SHA_TEST_SRC))
CTRL_C_OBJ       = $(call obj,src/ctrl_c.c)

DEPS = $(DIYPG_OBJ:.o=.d) $(BC_OBJ:.o=.d) $(PHASE1_OBJ:.o=.d) $(TEST_CONV_OBJ:.o=.d) \
       $(TEST_PHASE2_OBJ:.o=.d) $(TEST_PHASE3_OBJ:.o=.d) \
       $(TEST_PHASE4_OBJ:.o=.d) $(TEST_PHASE5_OBJ:.o=.d) \
       $(SHA_TEST_OBJ:.o=.d) $(CTRL_C_OBJ:.o=.d)

# On masque uniquement les warnings des fichiers fournis :
PROVIDED_OBJ = $(call obj,src/rsa_tools.c src/bezout.c src/other_base64.c src/int2char.c)
$(PROVIDED_OBJ): CFLAGS += -Wno-format -Wno-sign-compare -Wno-char-subscripts

.PHONY: all run run_bc test test_conv test_phase2 test_phase3 test_phase4 test_phase5 test_all overflow sha_test ctrl_c clean help
.DEFAULT_GOAL := all

all: $(BIN)/diypg $(BIN)/bc $(BIN)/phase1

# --- executables ---
$(BIN)/diypg: $(DIYPG_OBJ)
	@mkdir -p $(@D)
	$(CC) $(LDFLAGS) $^ -o $@ $(LDLIBS)

$(BIN)/bc: $(BC_OBJ)
	@mkdir -p $(@D)
	$(CC) $(LDFLAGS) $^ -o $@ $(LDLIBS)

$(BIN)/phase1: $(PHASE1_OBJ)
	@mkdir -p $(@D)
	$(CC) $(LDFLAGS) $^ -o $@ $(LDLIBS)

$(BIN)/tests_conversions: $(TEST_CONV_OBJ)
	@mkdir -p $(@D)
	$(CC) $(LDFLAGS) $^ -o $@ $(LDLIBS)

$(BIN)/tests_phase2: $(TEST_PHASE2_OBJ)
	@mkdir -p $(@D)
	$(CC) $(LDFLAGS) $^ -o $@ $(LDLIBS)

$(BIN)/tests_phase3: $(TEST_PHASE3_OBJ)
	@mkdir -p $(@D)
	$(CC) $(LDFLAGS) $^ -o $@ $(LDLIBS)

$(BIN)/tests_phase4: $(TEST_PHASE4_OBJ)
	@mkdir -p $(@D)
	$(CC) $(LDFLAGS) $^ -o $@ $(LDLIBS)

$(BIN)/tests_phase5: $(TEST_PHASE5_OBJ)
	@mkdir -p $(@D)
	$(CC) $(LDFLAGS) $^ -o $@ $(LDLIBS)

$(BIN)/sha_test: $(SHA_TEST_OBJ)
	@mkdir -p $(@D)
	$(CC) $(LDFLAGS) $^ -o $@ $(LDLIBS)

$(BIN)/ctrl_c: $(CTRL_C_OBJ)
	@mkdir -p $(@D)
	$(CC) $(LDFLAGS) $^ -o $@ $(LDLIBS)

# --- compilation d'un .c -> .o (build/ reproduit l'arborescence) ---
$(BUILD)/%.o: %.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

# --- raccourcis d'execution et de tests ---
run: $(BIN)/diypg
	./$(BIN)/diypg

run_bc: $(BIN)/bc
	./$(BIN)/bc

test: $(BIN)/phase1
	./$(BIN)/phase1 tests

test_conv: $(BIN)/tests_conversions
	./$(BIN)/tests_conversions

test_phase2: $(BIN)/tests_phase2
	./$(BIN)/tests_phase2

test_phase3: $(BIN)/tests_phase3
	./$(BIN)/tests_phase3

test_phase4: $(BIN)/tests_phase4
	./$(BIN)/tests_phase4

test_phase5: $(BIN)/tests_phase5
	./$(BIN)/tests_phase5

test_all: test test_conv test_phase2 test_phase3 test_phase4 test_phase5

overflow: $(BIN)/phase1
	./$(BIN)/phase1 overflow 30

sha_test: $(BIN)/sha_test
	./$(BIN)/sha_test

ctrl_c: $(BIN)/ctrl_c

clean:
	rm -rf $(BUILD) $(BIN) log.txt test_keys.bin trousseau.diypg requetes_ac.txt

help:
	@sed -n '4,18p' Makefile

# dependances automatiques (modifier un .h recompile les .c concernes)
-include $(DEPS)