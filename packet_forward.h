#pragma once


struct io {
	int (*read_func)(struct io *p,  uint8_t *buffer, size_t bytes);
	int (*write_func)(struct io *p, uint8_t *buffer, size_t bytes);
	int (*initialize)(const char *device, struct io *p);
	int fd;	/* output of initialize */
};

int create_raw_socket(const char *name, struct io *p);
int read_raw_socket(struct io *io, uint8_t *buffer, size_t bytes);
int write_raw_socket(struct io *io, uint8_t *buffer, size_t bytes);



