CFLAGS=-g -O2

PROGS=packet-forwarder tuntap

all: ${PROGS}

packet-forwarder:	packet-forwarder.c
	${CC} ${CFLAGS} -o $@ $^

tuntap:	tuntap.c
	${CC} ${CFLAGS} -o $@ $^
