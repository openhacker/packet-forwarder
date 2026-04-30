#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <linux/if_packet.h>
#include <linux/if.h>
#include <net/ethernet.h>
#include <poll.h>
#include <string.h>
#include <errno.h>
#include "packet_forward.h"


int create_tpacket_v2_socket(const char *device, struct io *p)
{
	int fd;
	int result;

	fd = socket(PF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
	if(fd < 0) {
		fprintf(stderr, "cannot create raw socket for %s: %s\n", device,
				strerror(errno));
		exit(1);
	}

	struct sockaddr_ll myaddr;
	struct ifreq s_ifr;

	strncpy(s_ifr.ifr_name, device, sizeof s_ifr.ifr_name);

	result = ioctl(fd, SIOCGIFINDEX, &s_ifr);
	if(result < 0) {
		fprintf(stderr, "ioctl SIOGCGIFINDEX for %s failed: %s\n",
				device, strerror(errno));
	
		exit(1);
	}

	exit(0);


}

int tpacket_v2_read(struct io *io, uint8_t *buffer, size_t size)
{
	return 0;
}


int tpacket_v2_write(struct io *io, uint8_t *buffer, size_t size)
{
	return 0;
}






