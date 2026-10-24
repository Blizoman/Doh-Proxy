###---###---###---###---###---###---###
###- @auth.: Andrej Bliznak (xblizna00)
###---###---###---###---###---###---###
CC = gcc
CFLAGS = -std=c17 -D_POSIX_C_SOURCE=200809L -O2 -Wall -Wextra -Werror
LDFLAGS = -lcurl -lssl -lcrypto  
INCLUDES = -Isrc -Isrc/cli -Isrc/trie -Isrc/parsers -Isrc/net -Isrc/forwarding -Isrc/logger

###---###---###---###---###---###---###
EXECUTABLE = isa-dnsproxy

###---###---###---###---###---###---###
SOURCES = $(wildcard src/*.c src/cli/*.c src/trie/*.c src/parsers/*.c src/net/*.c src/forwarding/*.c src/logger/*.c)
HEADERS = $(wildcard src/*.h src/cli/*.h src/trie/*.h src/parsers/*.h src/net/*.h src/forwarding/*.h src/logger/*.h)
OBJECTS = $(SOURCES:.c=.o)

###---###---###---###---###---###---###
VALGRIND_FLAGS = --leak-check=full --show-leak-kinds=all --track-origins=yes --errors-for-leak-kinds=all --error-exitcode=1
VM_PORT = 2222
VM_USER = student
VM_HOST = localhost
VM_DEST = /home/student/isa-project/
SSH_OPTS = -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null

###---###---###---###---###---###---###
.PHONY: all clean valgrind NixDevShellName sync run-vm refresh ssh

all: $(EXECUTABLE)

$(EXECUTABLE): $(OBJECTS)
	$(CC) $(CFLAGS) $(OBJECTS) -o $(EXECUTABLE) $(LDFLAGS)
	chmod +x $(EXECUTABLE)

%.o: %.c $(HEADERS)
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

NixDevShellName:
	@echo "c"

## test: all
## TODO

valgrind: $(EXECUTABLE)
	valgrind $(VALGRIND_FLAGS) ./$(EXECUTABLE) -u https://1.1.1.1/dns-query -b test_block.txt -z test_zone.txt

clean:
	rm -f $(EXECUTABLE) $(OBJECTS)

sync:
	ssh -p $(VM_PORT) $(SSH_OPTS) $(VM_USER)@$(VM_HOST) "mkdir -p $(VM_DEST)"
	rsync -av -e "ssh -p $(VM_PORT) $(SSH_OPTS)" Makefile src $(VM_USER)@$(VM_HOST):$(VM_DEST)

run-vm:
	nix run --refresh "git+https://git.fit.vutbr.cz/NESFIT/dev-envs.git#run-vm-qemu" -- --no-build --no-reset

reset:
	nix run --refresh "git+https://git.fit.vutbr.cz/NESFIT/dev-envs.git#run-vm-qemu" -- --reset

ssh:
	ssh -p $(VM_PORT) $(SSH_OPTS) $(VM_USER)@$(VM_HOST)

