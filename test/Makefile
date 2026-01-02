CC=gcc
CFLAGS=-Wall -O0 -fno-inline-functions -fno-optimize-sibling-calls
TARGET=test_binary
SRC=create_test_binary.c

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $(TARGET) $(SRC)

clean:
	rm -f $(TARGET)

.PHONY: all clean
