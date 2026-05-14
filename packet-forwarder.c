#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/select.h>
#include <stdint.h>
#include <signal.h>
#include <errno.h>
#include <string.h>
#include <time.h>
#include <sys/time.h>
#include <stdbool.h>
#include <getopt.h>
#include "packet_forward.h"



/* distinct between in and out is just semmantic -- we direct in->out and out->in */
static struct io in;
static struct io out;


static enum type_io { SOCKET_IO, RING_V2, RING_V3 } type_io = SOCKET_IO;

static bool verbose = false;

static int consecutive_reads = 10;



static void setup_socket_io(struct io *p)
{
	p->read_func = read_raw_socket;
	p->write_func = write_raw_socket;
	p->initialize = create_raw_socket;
}

static void setup_packet_v2_io(struct io *p)
{
	p->initialize = create_tpacket_v2_socket;
	p->read_func = tpacket_v2_read;
	p->write_func = tpacket_v2_write;
}

static void initialize_io(enum type_io type_io)
{
	switch(type_io) {
		case SOCKET_IO:
			setup_socket_io(&in);
			setup_socket_io(&out);
			break;
		case RING_V2:
			setup_packet_v2_io(&in);
			setup_packet_v2_io(&out);
			break;
		case RING_V3:
			
			exit(1);
	}

	
			
}

static void print_bytes(const char *string, void *p, int bytes)
{
	int i;

	printf("%s\n", string);
	for(i = 0; i < bytes; i++, p++) {
		printf("0x%02x ", *(unsigned char *) p);
		if((i % 8 ) == 0)
			printf("\n");
	}
	printf("\n");
}


#if 0
static void print_mac(const char *string, unsigned char mac[6])
{
	printf("%s: %02x:%02x:%02x:%02x:%02x:%02x\n",
			string,
			mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static void print_ip(const char  *string, unsigned char ip[4])
{
	printf("%s: %d.%d.%d.%d\n",
			string,
			ip[0], ip[1], ip[2], ip[3]);
}

static void decompose_arp_packet(void *p, int bytes)
{
	struct arphdr *parphdr;
	char *arp_string;
	int arp_op;
	struct __attribute__ ((packed)) {
		unsigned char source_ether[6];
		unsigned char sip[4];
		unsigned char dest_ether[6];
		unsigned char dip[4];
	} *arp_addresses;	

	print_bytes("arp", p, bytes);

	parphdr = p;
	arp_op = htons(parphdr->ar_op);
	switch(arp_op) {
		case ARPOP_REQUEST:
			arp_string = "arp request";
			break;
		case ARPOP_REPLY:
			arp_string = "arp response";
			break;
		default:
			arp_string = "unknown";
			break;
	}

			
	printf("ar_hrd = 0x%02x, ar_pro = 0x%02x, ar_hln = 0x%x ar_pln = 0x%x, ar_op = %s\n",
			htons(parphdr->ar_hrd), htons(parphdr->ar_pro), parphdr->ar_hln, 
			parphdr->ar_pln, arp_string); 

	if(bytes - sizeof(*parphdr) < 4 * 2 + 6 * 2) {
		printf("not enough bytes\n");
		return;
	}
	arp_addresses = p + sizeof(parphdr);
	print_mac("source mac", arp_addresses->source_ether);
	print_ip("source ip", arp_addresses->sip);
	print_mac("dest mac", arp_addresses->dest_ether);
	print_ip("dest ip", arp_addresses->dip);
	printf("\n");
}

static void decompose_ip_packet(void *p, int bytes)
{
	print_bytes("ipv4", p, bytes);
}


static void show_time(void)
{
	struct timeval tv;
	struct tm *tm_info;
	char buffer[30];
	static char static_buffer[40];

	gettimeofday(&tv, NULL);

	tm_info = localtime(&tv.tv_sec);

	strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M:%S", tm_info);

	printf("%s.%06ld\n", buffer, tv.tv_usec);

}
	

static void decompose_packet(unsigned char *buffer, int bytes)
{
	static int i = 0;
	struct ethhdr *eth = (struct ethhdr *)(buffer);
	void *extra_bytes;


	printf("\nEthernet Header transfer #%05d\t", i++);
	show_time();
	printf("\t|-Source Address : %.2X-%.2X-%.2X-%.2X-%.2X-%.2X\n", eth->h_source[0],eth->h_source[1],eth->h_source[2],eth->h_source[3],eth->h_source[4],eth->h_source[5]);
	printf("\t|-Destination Address : %.2X-%.2X-%.2X-%.2X-%.2X-%.2X\n", eth->h_dest[0],eth->h_dest[1],eth->h_dest[2],eth->h_dest[3],eth->h_dest[4],eth->h_dest[5]);
	printf("\t|-Protocol : 0x%x\n", ntohs(eth->h_proto));

	extra_bytes = buffer + sizeof *eth;

	switch(ntohs(eth->h_proto)) {
		case ETH_P_ARP:
			decompose_arp_packet(extra_bytes, bytes - sizeof *eth);
			break;
		case ETH_P_IP:
			decompose_ip_packet(extra_bytes, bytes - sizeof *eth);
			break;
		default:
			printf("unknown packet %d\n", htons(eth->h_proto));
			break;
	}
}
#endif


static void copy_packet(struct io *in, struct io *out)
{
	const int MIN_RAW_ETHERNET_LENGTH = 62;
	int bytes;
	int sent_bytes;
	unsigned char buffer[10000];
	int count = 0;	// num loops per try
	size_t total_bytes = 0;
	
	static bool show_multiple = false;


	while(1) {
		if(count > consecutive_reads)
			break;

		bytes = in->read_func(in, buffer, sizeof buffer);
		if(bytes < 0) {
			if(EAGAIN == errno) {
				if(show_multiple == true &&  count > 1)
					fprintf(stderr, "processed %d packets\n", count);
			} else {
				fprintf(stderr, "count = %d: read from %d error: %s\n", count, in->fd, strerror(errno));
			}
			break;
		}
		if(bytes == 0) {
			fprintf(stderr, "read 0 bytes, ending\n");
			exit(1);
		}

	#if 0
		if(true == verbose)
			decompose_packet(buffer, bytes);
	#endif
	#if 0
		if(bytes < MIN_RAW_ETHERNET_LENGTH)
			bytes = MIN_RAW_ETHERNET_LENGTH;
	#endif

		sent_bytes = out->write_func(out, buffer, bytes);
		if(sent_bytes < 0) {
			fprintf(stderr, "write failed to send %d bytes to %d, error: %s\n",
					bytes, out->fd, strerror(errno));
			return;
		}
		count++;
		total_bytes += bytes;
	}
	in->num_reads += count;
	in->num_loops++;
	in->bytes_read += total_bytes;
}

static void wait_for_data(void)
{
	fd_set read_fds;
	int max_fd;
	int result;

	FD_ZERO(&read_fds);
	FD_SET(in.fd, &read_fds);
	FD_SET(out.fd, &read_fds);
	if(in.fd > out.fd)
		max_fd = in.fd;
	else	max_fd = out.fd;

	max_fd++;
	
	result = select(max_fd, &read_fds, NULL, NULL, NULL);
	if(result < 0) {
		fprintf(stderr, "select problem: %s\n", strerror(errno));
		return;
	} else if(result == 0) {
		fprintf(stderr, "selec timeout?\n");
		return;
	}

	if(FD_ISSET(in.fd, &read_fds)) {
		copy_packet(&in,  &out);
	}

	if(FD_ISSET(out.fd, &read_fds)) {
		copy_packet(&out, &in);
	}
}


static void usage(void)
{
	fprintf(stderr, "-2\tuse tpacket_v2\n");
	fprintf(stderr, "-3\tuse tpacket_v3\n");
	fprintf(stderr, "-l #\tlimit for consecutive reads (currently %d)\n", consecutive_reads);	
	exit(1);
}


static void multiple_types(void)
{
	fprintf(stderr, "problem with multiple types\n");
	usage();
}


static void print_device_stats(struct io *io)
{

	printf("%s:    loops = %d, packets = %d, bytes = %ld, reads/loop = %.2f\n",
				io->device_name, io->num_loops, io->num_reads, io->bytes_read,
	     					io->num_reads/(double) io->num_loops );
}

static void device_stats(void)
{
	printf("\n");
	print_device_stats(&in);
	print_device_stats(&out);
	fflush(stdout);
}


static void clean_exit(void)
{
	exit(0);
}


int main(int argc, char *argv[])
{
	char *device_1;
	char *device_2;
	enum type_io type_io = SOCKET_IO;
		
	while(1) {
		int c;
		bool seen_type = false;

		c = getopt(argc, argv, "23l:");
		if(-1 == c)
			break;

		switch(c) {
			case '2':
				if(true == seen_type) {
					multiple_types();
				}
				type_io = RING_V2;
				seen_type = true;
				break;
			case '3':
				if(true == seen_type) {
					multiple_types();
				}
				type_io = RING_V3;
				seen_type = true;
				break;
			case 'l':
				consecutive_reads = strtol(optind, NULL, 10);
				break;
			default:
				usage();
				break;
		}
	}	



	printf("argc = %d, optind = %d\n", argc, optind);
		

	if(optind + 2 != argc) {
		fprintf(stderr, "need to specify 2 ethernet devices\n");
		usage();
		exit(1);
	}

	device_1 = argv[optind];
	device_2 = argv[optind + 1];
	printf("device 1 = %s, device 2 = %s\n", device_1, device_2);

	initialize_io(type_io);
	in.initialize(device_1, &in);
	out.initialize(device_2, &out);

	in.device_name = strdup(device_1);
	out.device_name = strdup (device_2);

	atexit(device_stats);
	signal(SIGINT, clean_exit);

	while (1) {
		wait_for_data();
	}

	// 6. Cleanup
	close(in.fd);
	close(out.fd);
	return 0;
}

