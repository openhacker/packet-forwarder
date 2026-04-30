#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <net/if.h>
#include <sys/socket.h>
#include <time.h>
#include <sys/time.h>
#include <linux/if_packet.h>
#include <linux/if_arp.h>
#include <net/ethernet.h>
#include <arpa/inet.h>
#include <stdbool.h>
#include <fcntl.h>
#include "packet_forward.h"


/* socket io */
int create_raw_socket(const char *device, struct io *p)
{

	int fd;
	int result;
//	struct ifreq ifopts;
	struct sockaddr_ll socket_address;
	int flags;

	fd = socket(PF_PACKET, SOCK_RAW, 0);
	if(fd < 0) {
		fprintf(stderr, "cannot create socket for %s: %s\n", device, strerror(errno));
		exit(1);
	}

	memset(&socket_address, 0, sizeof socket_address);
	socket_address.sll_family = PF_PACKET;
	socket_address.sll_protocol = htons(ETH_P_ALL);
	socket_address.sll_ifindex = if_nametoindex(device);
	if(socket_address.sll_ifindex == 0) {
		fprintf(stderr, "cannot find %s\n", device);
		exit(1);
	}
	
	result = bind(fd, (struct sockaddr *) &socket_address, sizeof socket_address);
	if(result < 0) {
		fprintf(stderr, "bind failed: %s\n", strerror(errno));
		exit(1);
	}

	flags = fcntl(fd, F_GETFL, 0);
	result = fcntl(fd, F_SETFL, flags | O_NONBLOCK);
	if(result < 0) {
		fprintf(stderr, "fcntl O_NONBLOCK failed: %s\n", strerror(errno));
		exit(1);
	}

	p->fd = fd;
	return true;
}



int read_raw_socket(struct io *my_io, uint8_t *buffer, size_t size)
{
	int result;

	result = read(my_io->fd, buffer, size);
	return result;
}

int write_raw_socket(struct io *my_io, uint8_t *buffer, size_t size)
{
	int result;

	result = write(my_io->fd, buffer, size);
	return result;
}
	


