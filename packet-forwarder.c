#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/select.h>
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
#include <signal.h>
#include <pwd.h>
#include <getopt.h>

struct sock_info {
	int fd;
	char *device;
};

/* not important order -- first and second arguments */
static struct sock_info sock_in;
static struct sock_info sock_out;


static bool verbose = false;
static volatile sig_atomic_t running = 1;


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
	arp_addresses = p + sizeof(*parphdr);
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

	gettimeofday(&tv, NULL);

	tm_info = localtime(&tv.tv_sec);

	strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M:%S", tm_info);

	printf("%s.%06ld\n", buffer, tv.tv_usec);

}
	

static void decompose_packet(unsigned char *buffer, int bytes)
{
	static int i = 0;
	struct ethhdr *eth;
	void *extra_bytes;

	if(bytes < (int)sizeof(struct ethhdr)) {
		fprintf(stderr, "packet too short for ethernet header: %d bytes\n", bytes);
		return;
	}

	eth = (struct ethhdr *)(buffer);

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

static void copy_packet(int from_fd, int to_fd)
{
	int bytes;
	int sent_bytes;
	unsigned char buffer[10000];

	bytes = read(from_fd, buffer, sizeof buffer);
	if(bytes < 0) {
		fprintf(stderr, "read from %d error: %s\n", from_fd, strerror(errno));
		return;
	}
	if(bytes == 0) {
		fprintf(stderr, "read 0 bytes, ending\n");
		exit(1);
	}

	if(true == verbose)
		decompose_packet(buffer, bytes);
#if 0
	if(bytes < MIN_RAW_ETHERNET_LENGTH)
		bytes = MIN_RAW_ETHERNET_LENGTH;
#endif

//	sent_bytes = sendto(to_fd, buffer, bytes, 0, NULL, 0);
//	sent_bytes = sendto(to_fd, buffer, bytes, 0, (struct sockaddr *) &sockaddr, sockaddr_size);
	sent_bytes = write(to_fd, buffer, bytes);
	if(sent_bytes < 0) {
		fprintf(stderr, "write failed to send %d bytes to %d, error: %s\n",
				bytes, to_fd, strerror(errno));
		return;
	}
}

static void wait_for_data(void)
{
	fd_set read_fds;
	int max_fd;
	int result;

	FD_ZERO(&read_fds);
	FD_SET(sock_in.fd, &read_fds);
	FD_SET(sock_out.fd, &read_fds);
	if(sock_in.fd > sock_out.fd)
		max_fd = sock_in.fd;
	else	max_fd = sock_out.fd;

	max_fd++;
	
	result = select(max_fd, &read_fds, NULL, NULL, NULL);
	if(result < 0) {
		fprintf(stderr, "select problem: %s\n", strerror(errno));
		return;
	} else if(result == 0) {
		fprintf(stderr, "selec timeout?\n");
		return;
	}

	if(FD_ISSET(sock_in.fd, &read_fds)) {
		if(verbose)
			printf("from %s to %s\n", sock_in.device, sock_out.device);
		copy_packet(sock_in.fd,  sock_out.fd);
	}

	if(FD_ISSET(sock_out.fd, &read_fds)) {
		if(verbose)
			printf("from %s to %s\n", sock_out.device, sock_in.device);
		copy_packet(sock_out.fd, sock_in.fd);
	}
}

static void signal_handler(int sig)
{
	(void)sig;
	running = 0;
}

static void drop_privileges(void)
{
	struct passwd *pw;

	if(getuid() != 0)
		return;

	pw = getpwnam("nobody");
	if(pw == NULL) {
		fprintf(stderr, "warning: could not find 'nobody' user, not dropping privileges\n");
		return;
	}

	if(setgid(pw->pw_gid) != 0) {
		fprintf(stderr, "failed to setgid: %s\n", strerror(errno));
		exit(1);
	}
	if(setuid(pw->pw_uid) != 0) {
		fprintf(stderr, "failed to setuid: %s\n", strerror(errno));
		exit(1);
	}
}

static int create_raw_socket(const char *device)
{

	int fd;
	int result;
//	struct ifreq ifopts;
	struct sockaddr_ll socket_address;
#if 0
	fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
//	fd = socket(AF_PACKET, SOCK_RAW, IPPROTO_RAW);

	if (fd < 0) {
		fprintf(stderr, "cannot create socket for %s: %s\n", device, strerror(errno));
		exit(1);
	}
	result = setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, device, strlen(device) + 1);
	if(result < 0) {
		fprintf(stderr, "cannot bind to %s: %s\n", device, strerror(errno));
		exit(1);
	}

#if 0
	result = setsockopt(fd, IPPROTO_IP, IP_HDRINCL, &one, sizeof one);
	if(result < 0) {
		fprintf(stderr, "cannot setsockopt IP_HDRINCL %s: %s\n", device, strerror(errno));
		exit(1);
	}
#endif
#endif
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

	return fd;
}

static void usage(const char *progname)
{
	fprintf(stderr, "usage: %s [-v] <device1> <device2>\n", progname);
	exit(1);
}

int main(int argc, char *argv[])
{
	char *device_1;
	char *device_2;
	int opt;

	while((opt = getopt(argc, argv, "v")) != -1) {
		switch(opt) {
		case 'v':
			verbose = true;
			break;
		default:
			usage(argv[0]);
		}
	}

	if(argc - optind != 2)
		usage(argv[0]);

	device_1 = argv[optind];
	device_2 = argv[optind + 1];

	// 1. Create raw sockets
	sock_in.fd = create_raw_socket(device_1);
	sock_in.device = device_1;
	sock_out.fd = create_raw_socket(device_2);
	sock_out.device = device_2;

	// Drop root privileges now that sockets are created
	drop_privileges();

	// Handle signals for clean shutdown
	signal(SIGINT, signal_handler);
	signal(SIGTERM, signal_handler);

	while (running) {
		wait_for_data();
	}

	// 6. Cleanup
	close(sock_in.fd);
	close(sock_out.fd);
	return 0;
}

