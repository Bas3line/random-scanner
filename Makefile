CC = gcc
CFLAGS = -Wall -Wextra -O3 -D_GNU_SOURCE -pthread
LDFLAGS = -lssl -lcrypto -lcurl -lpthread -lm -lsqlite3 -ljson-c -lpcap

SRCDIR = src
INCDIR = include
OBJDIR = obj
BINDIR = bin

SOURCES = $(shell find $(SRCDIR) -name '*.c' -not -name 'os_detection.c')
OBJECTS = $(SOURCES:$(SRCDIR)/%.c=$(OBJDIR)/%.o)
TARGET = $(BINDIR)/vulnscan

.PHONY: all clean install uninstall debug release

all: $(TARGET)

$(TARGET): $(OBJECTS) | $(BINDIR)
	$(CC) $(OBJECTS) -o $@ $(LDFLAGS)

$(OBJDIR)/%.o: $(SRCDIR)/%.c | $(OBJDIR)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -I$(INCDIR) -c $< -o $@

$(OBJDIR):
	mkdir -p $(OBJDIR)

$(BINDIR):
	mkdir -p $(BINDIR)

debug: CFLAGS += -g -DDEBUG -O0
debug: $(TARGET)

release: CFLAGS += -DNDEBUG -flto -march=native
release: $(TARGET)

clean:
	rm -rf $(OBJDIR) $(BINDIR)

install: $(TARGET)
	cp $(TARGET) /usr/local/bin/
	chmod +x /usr/local/bin/vulnscan
	mkdir -p /usr/local/share/vulnscan/data
	cp -r data/* /usr/local/share/vulnscan/data/

uninstall:
	rm -f /usr/local/bin/vulnscan
	rm -rf /usr/local/share/vulnscan

test: $(TARGET)
	./$(TARGET) -t 127.0.0.1 -p 80 -v

check-deps:
	@which gcc > /dev/null || (echo "gcc not found" && exit 1)
	@pkg-config --exists libssl || (echo "OpenSSL development headers not found" && exit 1)
	@pkg-config --exists libcurl || (echo "libcurl development headers not found" && exit 1)
	@pkg-config --exists sqlite3 || (echo "SQLite3 development headers not found" && exit 1)
	@pkg-config --exists json-c || (echo "JSON-C development headers not found" && exit 1)
	@ldconfig -p | grep -q libpcap || (echo "libpcap development headers not found" && exit 1)
	@echo "All dependencies satisfied"

.SECONDARY: $(OBJECTS)