CC := /usr/bin/gcc
TARGET := build/proofgraph-lrat-conformance-c
CFLAGS := -std=c11 -O2 -Wall -Wextra -Wpedantic -Wconversion -Wshadow
CFLAGS += -Wstrict-prototypes -Werror -fno-common -fstack-protector-strong
CFLAGS += -D_FORTIFY_SOURCE=3 -fPIE
LDFLAGS := -Wl,-z,relro,-z,now -pie

.PHONY: all

all: $(TARGET)

$(TARGET): checker.c
	mkdir -p build
	$(CC) $(CFLAGS) checker.c $(LDFLAGS) -o $(TARGET)
