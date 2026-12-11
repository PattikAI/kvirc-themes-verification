PREFIX ?= /usr/local
CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -std=c99 -Iinclude

SRCS = src/scanner.c src/report.c src/yara_engine.c src/semgrep_engine.c src/clamav_engine.c src/arxiv_rules.c
OBJS = $(SRCS:.c=.o)
BIN = kvirc-scanner

all: $(BIN)

$(BIN): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) -lm

src/%.o: src/%.c include/kvscanner.h
	$(CC) $(CFLAGS) -c $< -o $@

install: $(BIN)
	install -D -m 0755 $(BIN) $(DESTDIR)$(PREFIX)/bin/$(BIN)

clean:
	rm -f $(OBJS) $(BIN)

.PHONY: all install clean
