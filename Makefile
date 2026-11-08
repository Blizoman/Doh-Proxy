###---###---###---###---###---###---###
###- @auth.: Andrej Bliznak (xblizna00)
###---###---###---###---###---###---###
CC = gcc
CFLAGS = -std=c17 -D_POSIX_C_SOURCE=200809L -O2 -Wall -Wextra -Werror
LDFLAGS = -lcurl -lssl -lcrypto  
INCLUDES = -Isrc $(addprefix -I,$(wildcard src/*/))

###---###---###---###---###---###---###
EXECUTABLE = isa-dnsproxy

###---###---###---###---###---###---###
SOURCES  = $(wildcard src/*.c src/*/*.c)
HEADERS  = $(wildcard src/*.h src/*/*.h)
OBJECTS = $(SOURCES:.c=.o)

###---###---###---###---###---###---###
TEST_DIR = tests
BUILD_DIR = build
E2E_SRCS = $(wildcard $(TEST_DIR)/test_e2e_*.c)
UNIT_SRCS = $(filter-out $(E2E_SRCS),$(wildcard $(TEST_DIR)/test_*.c))
TEST_SRCS = $(UNIT_SRCS) $(E2E_SRCS)
TEST_BINS = $(patsubst $(TEST_DIR)/%.c,$(BUILD_DIR)/%,$(TEST_SRCS))
LIB_OBJS = $(filter-out src/main.o,$(OBJECTS))
TEST_CFLAGS = $(CFLAGS) -g -fsanitize=address,undefined -fno-omit-frame-pointer

###---###---###---###---###---###---###
VALGRIND_FLAGS = --leak-check=full --show-leak-kinds=all --track-origins=yes --errors-for-leak-kinds=definite,indirect,possible --error-exitcode=1 --child-silent-after-fork=yes
VG_PORT = 25353
ZIP_NAME = xblizna00.zip
ZIP_FILES = Makefile README.md LICENSE CHANGELOG.md src tests
VM_PORT = 2222
VM_USER = student
VM_HOST = localhost
VM_DEST = /home/student/isa-project/
SSH_OPTS = -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null

###---###---###---###---###---###---###
.PHONY: all clean test unit valgrind zip NixDevShellName sync run-vm reset ssh vm-shell

all: $(EXECUTABLE)

$(EXECUTABLE): $(OBJECTS)
	$(CC) $(CFLAGS) $(OBJECTS) -o $(EXECUTABLE) $(LDFLAGS)
	chmod +x $(EXECUTABLE)

%.o: %.c $(HEADERS)
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

NixDevShellName:
	@echo "c"
#########################################################################################
# Unit tests (tests/test_*.c, greatest.h) are linked against every object except main.o
# and built with the sanitizers; then the integration script is run against the real binary.
# `make test` lists every test of every module (one block per tests/test_<module>.c, separated by a line).
# Colours are used only when the output is a terminal; set NO_COLOR=1 to turn them off.
test: all unit

unit: $(TEST_BINS)
	@status=0; line=$$(printf '%100s' '' | tr ' ' '-'); \
	if [ -t 1 ] && [ -z "$$NO_COLOR" ]; then \
		esc=$$(printf '\033'); R="$$esc[0m"; G="$$esc[32m"; RD="$$esc[31m"; \
		B="$$esc[34m"; Y="$$esc[33m"; BD="$$esc[1m"; \
	else R=; G=; RD=; B=; Y=; BD=; fi; \
	for t in $(TEST_BINS); do \
		echo "$$B$$line$$R"; echo "$$BD$$B""MODULE: $${t#$(BUILD_DIR)/test_}$$R"; echo "$$B$$line$$R"; \
		out=$$(mktemp); ./$$t -v > "$$out" 2>&1 || status=1; \
		sed -e "s/^PASS /$${G}PASS$${R} /" -e "s/^FAIL .*/$${RD}&$${R}/" \
		    -e "s/^\* Suite.*/$${Y}&$${R}/" "$$out"; \
		rm -f "$$out"; echo; \
	done; \
	echo "$$B$$line$$R"; \
	if [ $$status -eq 0 ]; then echo "$$BD$$G""ALL TEST MODULES PASSED$$R"; \
	else echo "$$BD$$RD""SOME TESTS FAILED$$R"; fi; \
	echo "$$B$$line$$R"; exit $$status

# Helper program for the end-to-end tests: a tiny DoH upstream (not part of the proxy).
$(BUILD_DIR)/mock_upstream: $(TEST_DIR)/mock_upstream.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -g $< -o $@ $(LDFLAGS)

# End-to-end tests start the real ./isa-dnsproxy, so they are not linked with the sources.
$(BUILD_DIR)/test_e2e_%: $(TEST_DIR)/test_e2e_%.c $(TEST_DIR)/e2e_common.c $(TEST_DIR)/e2e_common.h $(TEST_DIR)/greatest.h $(BUILD_DIR)/mock_upstream | $(BUILD_DIR)
	$(CC) $(CFLAGS) -g -I$(TEST_DIR) $< $(TEST_DIR)/e2e_common.c -o $@

$(BUILD_DIR)/%: $(TEST_DIR)/%.c $(TEST_DIR)/greatest.h $(TEST_DIR)/test_util.h $(LIB_OBJS) | $(BUILD_DIR)
	$(CC) $(TEST_CFLAGS) $(INCLUDES) -I$(TEST_DIR) $< $(LIB_OBJS) -o $@ $(LDFLAGS)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)
#########################################################################################
valgrind: $(EXECUTABLE)
	@log=$$(mktemp); \
	valgrind $(VALGRIND_FLAGS) ./$(EXECUTABLE) -u http://127.0.0.1:1/dns-query -p $(VG_PORT) \
	    -z tests/data/zones/ok/valid.zone -b tests/data/blocklists/valid.txt >/dev/null 2>$$log & pid=$$!; \
	until grep -q "listening on" $$log || ! kill -0 $$pid 2>/dev/null; do sleep 0.2; done; \
	for args in "router.home.lan A" "media.home.lan A" "missing.home.lan A" "www.ads.example.com AAAA" \
	            "www.fit.vut.cz A" "router.home.lan MX +tcp" "www.fit.vut.cz A +tcp"; do \
	    dig @127.0.0.1 -p $(VG_PORT) +tries=1 +time=5 +noall $$args >/dev/null; \
	done; \
	kill -TERM $$pid; wait $$pid; status=$$?; \
	cat $$log; rm -f $$log; \
	if [ $$status -eq 0 ]; then echo "valgrind: no errors, no definite, indirect or possible leaks"; else echo "valgrind: FAILED (exit $$status)"; fi; \
	exit $$status

zip: clean
	@for f in $(ZIP_FILES); do [ -e $$f ] || { echo "zip: missing $$f"; exit 1; }; done
	@rm -f $(ZIP_NAME)
	zip -r -q $(ZIP_NAME) $(ZIP_FILES) -x '*.o' '*.d' '*~' '*.swp'
	@unzip -tq $(ZIP_NAME)
	@echo "zip: $(ZIP_NAME) created, top level: $$(unzip -Z1 $(ZIP_NAME) | sed 's|/.*||' | sort -u | tr '\n' ' ')"
	@grep -rn "TODO" src README.md >/dev/null 2>&1 && echo "zip: WARNING, TODO is still present in src or README.md" || true

clean:
	rm -f $(EXECUTABLE) $(OBJECTS)
	rm -rf $(BUILD_DIR)

sync:
	ssh -p $(VM_PORT) $(SSH_OPTS) $(VM_USER)@$(VM_HOST) "mkdir -p $(VM_DEST)"
	rsync -av --delete -e "ssh -p $(VM_PORT) $(SSH_OPTS)" Makefile src tests $(VM_USER)@$(VM_HOST):$(VM_DEST)

run-vm:
	nix run --refresh "git+https://git.fit.vutbr.cz/NESFIT/dev-envs.git#run-vm-qemu" -- --no-build --no-reset

reset:
	nix run --refresh "git+https://git.fit.vutbr.cz/NESFIT/dev-envs.git#run-vm-qemu" -- --reset

ssh:
	ssh -p $(VM_PORT) $(SSH_OPTS) $(VM_USER)@$(VM_HOST)

vm-shell:
	nix develop dev-envs#isa -c nix develop dev-envs#c

