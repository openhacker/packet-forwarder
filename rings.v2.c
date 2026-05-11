#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/ioctl.h>
#include <stdbool.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <linux/if_packet.h>
#include <linux/if.h>
#include <net/ethernet.h>
#include <poll.h>
#include <string.h>
#include <errno.h>
#include "packet_forward.h"


static int debug = 0;

struct ring {
	void *arena;
	struct tpacket_req req;
	int current_frame;
};

int create_tpacket_v2_socket(const char *device, struct io *p)
{
	int fd;
	int result;
	int version;
	struct ring *ring;

#define FRAME_SIZE 2048
#define BLOCK_SIZE (FRAME_SIZE * 8)

#define BLOCK_NR	4

	fd = socket(PF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
	if(fd < 0) {
		fprintf(stderr, "cannot create raw socket for %s: %s\n", device,
				strerror(errno));
		exit(1);
	}

	version = TPACKET_V2;
	result = setsockopt(fd, SOL_PACKET, PACKET_VERSION, &version, sizeof version);

	if(result < 0) {
		fprintf(stderr, "setsockopt PACKET_VERSION: %s\n", strerror(errno));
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

	myaddr.sll_family = AF_PACKET;
	myaddr.sll_protocol = htons(ETH_P_ALL);
	myaddr.sll_ifindex =  s_ifr.ifr_ifindex;

	result = bind(fd, (struct sockaddr *)&myaddr, sizeof(struct sockaddr_ll));
	if(result < 0) {
		fprintf(stderr, "bind for %s failed: %s\n", device, strerror(errno));
		exit(1);
	}


	ring = calloc(sizeof(struct ring), 1);
	ring->req.tp_block_size = BLOCK_SIZE;
	ring->req.tp_frame_size = FRAME_SIZE;
	ring->req.tp_block_nr   = BLOCK_NR;
	ring->req.tp_frame_nr   = (BLOCK_SIZE * BLOCK_NR) / FRAME_SIZE;
	
	result = setsockopt(fd, SOL_PACKET, PACKET_RX_RING, &ring->req, sizeof(ring->req));
	if(result < 0) {
		fprintf(stderr, "setsockopt for %s PACKET_RX_RING failed: %s\n", device,
			strerror(errno));
		exit(1);
	}
	
	ring->arena = mmap(NULL, ring->req.tp_block_size * ring->req.tp_block_nr,
				PROT_READ | PROT_WRITE,
				MAP_SHARED, fd, 0);
	if(ring->arena == MAP_FAILED) {
		fprintf(stderr, "mmap failed: %s\n", strerror(errno));
		exit(1);
	}

	
	p->fd = fd;
	p->input_ring = ring;
	return true;
	
}

int tpacket_v2_read(struct io *io, uint8_t *buffer, size_t size)
{
	int result = -1;
	struct ring *ring;

	ring = io->input_ring;

#if 0
	result = read(io->fd, buffer, size);
	return result;
#else
	struct tpacket2_hdr *hdr = (struct tpacket2_hdr *) (ring->arena + (ring->current_frame * ring->req.tp_frame_size));
	
	if((hdr->tp_status & TP_STATUS_USER) == TP_STATUS_USER)  {
		
		if(size < hdr->tp_len)
			result = hdr->tp_len;	
		else result  = hdr->tp_len;

		memcpy(buffer, ((uint8_t *) hdr) + hdr->tp_mac, result);
		hdr->tp_status = TP_STATUS_KERNEL;
		ring->current_frame = (ring->current_frame + 1) % ring->req.tp_frame_nr;
	}

	if(result < 0) {
		errno = EAGAIN;
	}
	if(debug) 
		printf("%s: read %d bytes\n", __func__, result);
	return result;
#endif
}


int tpacket_v2_write(struct io *io, uint8_t *buffer, size_t size)
{
	int result;

	result = write(io->fd, buffer, size);
	return result;
	
}






