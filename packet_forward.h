#pragma once


struct io {
	int (*read_func)(struct io *p,  uint8_t *buffer, size_t bytes);
	int (*write_func)(struct io *p, uint8_t *buffer, size_t bytes);
	int (*initialize)(const char *device, struct io *p);
	int fd;	/* output of initialize */
	int num_reads;
	size_t bytes_read;
	int num_loops;
	char *device_name;
	/* used with tpacket_v2/v3 */
	struct ring *input_ring;
	struct ring *output_ring;
};

int create_raw_socket(const char *name, struct io *p);
int read_raw_socket(struct io *io, uint8_t *buffer, size_t bytes);
int write_raw_socket(struct io *io, uint8_t *buffer, size_t bytes);


// for tpacket_v2
int create_tpacket_v2_socket(const char *name, struct io *p);
int tpacket_v2_read(struct io  *io, uint8_t *buffer, size_t bytes);
int tpacket_v2_write(struct io *io, uint8_t *buffer, size_t bytes);



