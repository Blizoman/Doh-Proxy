CC = gcc
CFLAGS = -std=c17 -Wall -Wextra -Werror -D_POSIX_C_SOURCE=200112L -D_DEFAULT_SOURCE
# LDFLAGS = -lcurl -lssl -lcrypto  
EXECUTABLE = isa-project

SOURCES = $(wildcard src/*.c)
OBJECTS = $(SOURCES:.c=.o)

VALGRIND_FLAGS = --leak-check=full --show-leak-kinds=all --track-origins=yes --errors-for-leak-kinds=all --error-exitcode=1
VM_PORT = 2222
VM_USER = student
VM_HOST = localhost
VM_DEST = /home/student/isa-project/
SSH_OPTS = -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null

.PHONY: all clean valgrind NixDevShellName sync run-vm refresh ssh

all: $(EXECUTABLE)

$(EXECUTABLE): $(OBJECTS)
	$(CC) $(CFLAGS) $(OBJECTS) -o $(EXECUTABLE) $(LDFLAGS)

src/%.o: src/%.c
	$(CC) $(CFLAGS) -c $< -o $@

NixDevShellName:
	@echo "c"

valgrind: $(EXECUTABLE)
	valgrind $(VALGRIND_FLAGS) ./$(EXECUTABLE) -h

clean:
	rm -f $(EXECUTABLE) src/*.o

sync:
	ssh -p $(VM_PORT) $(SSH_OPTS) $(VM_USER)@$(VM_HOST) "mkdir -p $(VM_DEST)"
	rsync -av -e "ssh -p $(VM_PORT) $(SSH_OPTS)" Makefile src $(VM_USER)@$(VM_HOST):$(VM_DEST)

run-vm:
	nix run --refresh "git+https://git.fit.vutbr.cz/NESFIT/dev-envs.git#run-vm-qemu" -- --no-build --no-reset

refresh:
	nix run --refresh "git+https://git.fit.vutbr.cz/NESFIT/dev-envs.git#run-vm-qemu" -- --reset

ssh:
	ssh -p $(VM_PORT) $(SSH_OPTS) $(VM_USER)@$(VM_HOST)