CC=gcc
CFLAGS=-Wall -O2 -fno-inline-functions
TARGET=test_binary
SRC=create_test_binary.c

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $(TARGET) $(SRC)

clean:
	rm -f $(TARGET)

.PHONY: all clean
