CFLAGS=-g  -Wall -O2

PROGS=packet-forwarder 

all: ${PROGS}

packet-forwarder:	packet-forwarder.o	socket_io.o rings.v2.o
	${CC} ${CFLAGS} -o $@ $^

clean:
	-rm packet-forwarder
	-rm *.o

