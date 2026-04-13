/*
 * Regression test for bug in decompose_arp_packet():
 *
 * The original code used:
 *     arp_addresses = p + sizeof(parphdr);
 * where parphdr is a 'struct arphdr *'.  sizeof(parphdr) evaluates to the
 * size of the *pointer* (8 on LP64, 4 on ILP32), not the size of the
 * struct arphdr (always 8 bytes).
 *
 * On 64-bit platforms the two sizes happen to be equal, masking the bug.
 * On 32-bit platforms sizeof(pointer) == 4, so the ARP address fields
 * would be read from the wrong offset, producing garbage.
 *
 * The fix is:
 *     arp_addresses = p + sizeof(*parphdr);
 *
 * This test constructs a known ARP packet, parses it with the same logic
 * used in decompose_arp_packet(), and verifies the extracted addresses
 * match the expected values.  It also includes a compile-time check that
 * documents the expected struct size.
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <linux/if_arp.h>
#include <arpa/inet.h>

/* Same packed layout used in decompose_arp_packet() */
struct __attribute__((packed)) arp_addresses {
	unsigned char source_ether[6];
	unsigned char sip[4];
	unsigned char dest_ether[6];
	unsigned char dip[4];
};

/* struct arphdr is 8 bytes (2+2+1+1+2) */
_Static_assert(sizeof(struct arphdr) == 8,
	       "struct arphdr expected to be 8 bytes");

static int test_correct_offset_parses_arp(void)
{
	unsigned char packet[sizeof(struct arphdr) +
			     sizeof(struct arp_addresses)];
	memset(packet, 0, sizeof(packet));

	/* Fill ARP header */
	struct arphdr *hdr = (struct arphdr *)packet;
	hdr->ar_hrd = htons(ARPHRD_ETHER);
	hdr->ar_pro = htons(0x0800);
	hdr->ar_hln = 6;
	hdr->ar_pln = 4;
	hdr->ar_op  = htons(ARPOP_REQUEST);

	/* Known test values placed right after the header */
	unsigned char src_mac[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
	unsigned char src_ip[4]  = {192, 168, 1, 100};
	unsigned char dst_mac[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
	unsigned char dst_ip[4]  = {192, 168, 1, 200};

	struct arp_addresses *payload =
		(struct arp_addresses *)(packet + sizeof(struct arphdr));
	memcpy(payload->source_ether, src_mac, 6);
	memcpy(payload->sip,          src_ip,  4);
	memcpy(payload->dest_ether,   dst_mac, 6);
	memcpy(payload->dip,          dst_ip,  4);

	/*
	 * Parse using the FIXED expression: sizeof(*parphdr), which
	 * dereferences the pointer to get the struct size.
	 */
	struct arphdr *parphdr = (struct arphdr *)packet;
	struct arp_addresses *parsed =
		(struct arp_addresses *)((char *)packet + sizeof(*parphdr));

	if (memcmp(parsed->source_ether, src_mac, 6) != 0) {
		fprintf(stderr, "FAIL: source MAC mismatch\n");
		return 1;
	}
	if (memcmp(parsed->sip, src_ip, 4) != 0) {
		fprintf(stderr, "FAIL: source IP mismatch\n");
		return 1;
	}
	if (memcmp(parsed->dest_ether, dst_mac, 6) != 0) {
		fprintf(stderr, "FAIL: dest MAC mismatch\n");
		return 1;
	}
	if (memcmp(parsed->dip, dst_ip, 4) != 0) {
		fprintf(stderr, "FAIL: dest IP mismatch\n");
		return 1;
	}

	printf("PASS: correct offset (sizeof *parphdr) parses ARP correctly\n");
	return 0;
}

/*
 * Demonstrate the bug: using sizeof(parphdr) — the pointer size — as the
 * offset.  On 32-bit this would read from byte 4 instead of byte 8,
 * producing wrong results.  We simulate the 32-bit scenario by using an
 * explicit wrong offset of 4.
 */
static int test_wrong_offset_produces_garbage(void)
{
	const size_t WRONG_OFFSET = 4;  /* sizeof(pointer) on 32-bit */

	/*
	 * Build a packet large enough so that reading at the wrong offset
	 * doesn't segfault but does read the wrong bytes.
	 */
	unsigned char packet[64];
	memset(packet, 0, sizeof(packet));

	struct arphdr *hdr = (struct arphdr *)packet;
	hdr->ar_hrd = htons(ARPHRD_ETHER);
	hdr->ar_pro = htons(0x0800);
	hdr->ar_hln = 6;
	hdr->ar_pln = 4;
	hdr->ar_op  = htons(ARPOP_REQUEST);

	unsigned char src_mac[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
	unsigned char src_ip[4]  = {192, 168, 1, 100};
	unsigned char dst_mac[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
	unsigned char dst_ip[4]  = {192, 168, 1, 200};

	struct arp_addresses *payload =
		(struct arp_addresses *)(packet + sizeof(struct arphdr));
	memcpy(payload->source_ether, src_mac, 6);
	memcpy(payload->sip,          src_ip,  4);
	memcpy(payload->dest_ether,   dst_mac, 6);
	memcpy(payload->dip,          dst_ip,  4);

	/* Parse at the WRONG (simulated 32-bit buggy) offset */
	struct arp_addresses *bad_parsed =
		(struct arp_addresses *)((char *)packet + WRONG_OFFSET);

	/*
	 * The wrong offset reads from the middle of the ARP header, so the
	 * source MAC should NOT match the intended value.
	 */
	if (memcmp(bad_parsed->source_ether, src_mac, 6) != 0) {
		printf("PASS: wrong offset (simulated 32-bit bug) produces "
		       "mismatched source MAC, confirming the bug\n");
		return 0;
	}

	fprintf(stderr, "FAIL: wrong offset unexpectedly matched — test "
			"data may need adjustment\n");
	return 1;
}

static int test_sizeof_distinction(void)
{
	struct arphdr *ptr = NULL;

	printf("sizeof(struct arphdr)   = %zu\n", sizeof(struct arphdr));
	printf("sizeof(struct arphdr *) = %zu\n", sizeof(struct arphdr *));
	printf("sizeof(ptr)             = %zu  (same as pointer size)\n",
	       sizeof(ptr));
	printf("sizeof(*ptr)            = %zu  (same as struct size)\n",
	       sizeof(*ptr));

	if (sizeof(*ptr) != sizeof(struct arphdr)) {
		fprintf(stderr, "FAIL: sizeof(*ptr) != sizeof(struct arphdr)\n");
		return 1;
	}

	printf("PASS: sizeof(*parphdr) == sizeof(struct arphdr) confirmed\n");
	return 0;
}

int main(void)
{
	int failures = 0;

	printf("=== ARP parsing regression tests ===\n\n");

	printf("--- Test 1: correct offset parses ARP addresses ---\n");
	failures += test_correct_offset_parses_arp();

	printf("\n--- Test 2: wrong offset (simulated 32-bit bug) ---\n");
	failures += test_wrong_offset_produces_garbage();

	printf("\n--- Test 3: sizeof distinction ---\n");
	failures += test_sizeof_distinction();

	printf("\n=== Results: %d failure(s) ===\n", failures);
	return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
