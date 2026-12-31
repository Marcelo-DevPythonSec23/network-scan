# Componentes nativos opcionais do módulo traffic.
#   make            compila libtraffic_fast.so
#   make sanitize   executa o fuzzing sob AddressSanitizer + UBSan
#   make valgrind   executa o fuzzing sob Valgrind (memória não inicializada, vazamentos)
CC ?= gcc
CFLAGS ?= -O2
WARNINGS = -std=c99 -Wall -Wextra -Wconversion -Werror=implicit-function-declaration
FUZZ_ITERATIONS ?= 2000000
VALGRIND ?= valgrind
VALGRIND_ITERATIONS ?= 100000

all: libtraffic_fast.so

libtraffic_fast.so: traffic_fast.c
	$(CC) $(CFLAGS) $(WARNINGS) -fPIC -shared -o $@ $<

fuzz_traffic_fast: fuzz_traffic_fast.c traffic_fast.c
	$(CC) -g -O1 $(WARNINGS) -fno-omit-frame-pointer \
	    -fsanitize=address,undefined -fno-sanitize-recover=all -o $@ $<

sanitize: fuzz_traffic_fast
	./fuzz_traffic_fast $(FUZZ_ITERATIONS)

fuzz_valgrind: fuzz_traffic_fast.c traffic_fast.c
	$(CC) -g -O1 $(WARNINGS) -o $@ $<

valgrind: fuzz_valgrind
	$(VALGRIND) --error-exitcode=1 --leak-check=full --track-origins=yes \
	    ./fuzz_valgrind $(VALGRIND_ITERATIONS)

clean:
	rm -f libtraffic_fast.so fuzz_traffic_fast fuzz_valgrind

.PHONY: all sanitize valgrind clean
