/*
 * Mayhem harness: DNS messages received from the network.
 *
 * The first input byte selects the path, the rest is one DNS message:
 *
 *  - selector bit 0 clear: a reply from a DNS server. It goes to
 *    dns_validate_msg(), the resolver's reply validator that dns_read() calls
 *    on every datagram from a server socket (header, question and answer
 *    unpacking, name decompression, A/AAAA/TXT/SRV/PTR records, CNAME
 *    chasing via dns_copy_qname() and DNS-SD additional records). One query
 *    for www.zephyrproject.org is outstanding, with the message's own id;
 *    bits 1-3 pick its type (A, AAAA, ANY, PTR, TXT, SRV, CNAME). This is how
 *    upstream's tests/net/lib/dns_packet drives the function.
 *  - selector bit 0 set: a query received by the mDNS / LLMNR responder. It
 *    is parsed the way mdns_responder.c's dns_read() does it:
 *    mdns_unpack_query_header() then dns_unpack_query() for every question.
 *
 * State: the resolver context is zeroed and set up again for every input,
 * and the resolver cache is off, so nothing is kept between inputs.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdint.h>
#include <string.h>
#include <stdbool.h>

#include <zephyr/kernel.h>
#include <zephyr/irq.h>
#include <zephyr/net_buf.h>
#include <zephyr/sys/crc.h>
#include <zephyr/net/dns_resolve.h>

#include <dns_pack.h>
#include <dns_internal.h>

#include <irq_ctrl.h>
#include <nsi_cpu_if.h>
#include <nsi_main_semipublic.h>

/* The resolver and the mDNS responder receive at most
 * CONFIG_DNS_RESOLVER_MAX_ANSWER_SIZE / CONFIG_MDNS_RESOLVER_BUF_SIZE bytes
 * (both default to 512; the responder itself is not built here) per message; longer datagrams are truncated to that before
 * parsing, so longer inputs are rejected.
 */
#define MAX_MSG CONFIG_DNS_RESOLVER_MAX_ANSWER_SIZE
#define FUZZ_IRQ 31
#define FUZZ_TICKS 100

static uint8_t msg[MAX_MSG];
static size_t msg_len;
static uint8_t selector;

/* Question name of the outstanding query: www.zephyrproject.org, followed by
 * the 2-byte query type (the resolver hashes labels + type).
 */
static uint8_t query[] = {
	0x03, 'w', 'w', 'w', 0x0d, 'z', 'e', 'p', 'h', 'y', 'r', 'p', 'r', 'o',
	'j', 'e', 'c', 't', 0x03, 'o', 'r', 'g', 0x00,
	0x00, 0x00,
};

static const enum dns_query_type qtypes[8] = {
	DNS_QUERY_TYPE_A, DNS_QUERY_TYPE_AAAA, DNS_QUERY_TYPE_ANY, DNS_QUERY_TYPE_PTR,
	DNS_QUERY_TYPE_TXT, DNS_QUERY_TYPE_SRV, DNS_QUERY_TYPE_CNAME, DNS_QUERY_TYPE_A,
};

static struct dns_resolve_context ctx;

/* Same sizes as resolve.c's dns_qname_pool and mdns_responder.c's mdns_msg_pool. */
NET_BUF_POOL_DEFINE(fuzz_name_pool, 1, CONFIG_DNS_RESOLVER_MAX_QUERY_LEN, 0, NULL);
NET_BUF_POOL_DEFINE(fuzz_query_pool, 1, MAX_MSG, 0, NULL);

static void resolve_cb(enum dns_resolve_status status, struct dns_addrinfo *info,
		       void *user_data)
{
	ARG_UNUSED(status);
	ARG_UNUSED(info);
	ARG_UNUSED(user_data);
}

static void server_reply(void)
{
	struct dns_msg_t dns_msg = {.msg = msg, .msg_size = msg_len};
	enum dns_query_type qt = qtypes[(selector >> 1) & 7];
	struct net_buf *cname;
	uint16_t dns_id = 0;
	uint16_t query_hash = 0;
	int query_idx = -1;

	if (msg_len < 2) {
		return;
	}

	memset(&ctx, 0, sizeof(ctx));
	query[sizeof(query) - 2] = (uint8_t)((unsigned int)qt >> 8);
	query[sizeof(query) - 1] = (uint8_t)qt;
	ctx.queries[0].cb = resolve_cb;
	ctx.queries[0].id = dns_unpack_header_id(msg);
	ctx.queries[0].query = (const char *)query;
	ctx.queries[0].query_type = qt;
	ctx.queries[0].query_hash = crc16_ansi(query, sizeof(query));
	ctx.state = DNS_RESOLVE_CONTEXT_ACTIVE;

	cname = net_buf_alloc(&fuzz_name_pool, K_NO_WAIT);
	(void)dns_validate_msg(&ctx, &dns_msg, &dns_id, &query_idx, cname, &query_hash, -1);
	if (cname != NULL) {
		net_buf_unref(cname);
	}
}

static void responder_query(void)
{
	struct dns_msg_t dns_msg = {.msg = msg, .msg_size = msg_len};
	struct net_buf *result;
	uint16_t dns_id;
	int queries;

	result = net_buf_alloc(&fuzz_query_pool, K_NO_WAIT);
	if (result == NULL) {
		return;
	}
	queries = mdns_unpack_query_header(&dns_msg, &dns_id);
	while (queries-- > 0) {
		enum dns_rr_type qtype;
		enum dns_class qclass;

		(void)memset(result->data, 0, net_buf_tailroom(result));
		result->len = 0U;
		if (dns_unpack_query(&dns_msg, result, &qtype, &qclass) < 0) {
			break;
		}
	}
	net_buf_unref(result);
}

K_SEM_DEFINE(fuzz_sem, 0, K_SEM_MAX_LIMIT);

static void fuzz_isr(const void *arg)
{
	ARG_UNUSED(arg);
	k_sem_give(&fuzz_sem);
}

int main(void)
{
	IRQ_CONNECT(FUZZ_IRQ, 0, fuzz_isr, NULL, 0);
	irq_enable(FUZZ_IRQ);

	while (true) {
		/* Bounded wait, not K_FOREVER (see upstream dhcpv4 harness). */
		if (k_sem_take(&fuzz_sem, K_TICKS(FUZZ_TICKS)) != 0) {
			continue;
		}
		if (selector & 1) {
			responder_query();
		} else {
			server_reply();
		}
	}
	return 0;
}

NATIVE_SIMULATOR_IF int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static bool runner_initialized;

	if (!runner_initialized) {
		nsi_init(0, NULL);
		runner_initialized = true;
	}
	if (size < 1 || size - 1 > MAX_MSG) {
		return -1;
	}
	selector = data[0];
	msg_len = size - 1;
	memcpy(msg, data + 1, msg_len);
	hw_irq_ctrl_set_irq(FUZZ_IRQ);
	nsi_exec_for(k_ticks_to_us_ceil64(FUZZ_TICKS));
	return 0;
}
