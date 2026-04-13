CFLAGS=-g -O2

PROGS=packet-forwarder tuntap

all: ${PROGS}

packet-forwarder:	packet-forwarder.c
	${CC} ${CFLAGS} -o $@ $^

tuntap:	tuntap.c
	${CC} ${CFLAGS} -o $@ $^

test_arp_parsing:	test_arp_parsing.c
	${CC} ${CFLAGS} -o $@ $^

test: test_arp_parsing
	./test_arp_parsing
