CC      ?= cc
CFLAGS  ?= -O3 -Wall -Wextra -Wno-deprecated-declarations
LDLIBS  ?= -lcrypto -lpthread

PREFIX  ?= /usr/local

all: pdfotp

pdfotp: src/pdfotp.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LDLIBS)

install: pdfotp
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 755 pdfotp $(DESTDIR)$(PREFIX)/bin/pdfotp

test: pdfotp
	bash tests/test.sh

clean:
	rm -f pdfotp

.PHONY: all install test clean
