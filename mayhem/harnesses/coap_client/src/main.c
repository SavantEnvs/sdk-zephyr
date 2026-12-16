/*
 * Mayhem harness: the CoAP client library (coap_client_req) receiving replies
 * from a hostile server.
 *
 * A UDP socket on a dummy L2 interface (structure from upstream's
 * tests/net/fuzz/dhcpv4/server harness) carries a request to 192.0.2.2:5683
 * through coap_client_req(); the library's own thread polls the socket. Each
 * time the client transmits (request, block continuation, ACK, retransmission)
 * the next server datagram from the input is delivered to the client's port
 * through net_recv_data(), so coap_client.c's receive path (response
 * matching, separate responses, Block2/Block1 continuation, malformed-packet
 * handling) runs on attacker bytes.
 *
 * Input: byte 0 selects GET (bit0=0) or a block-wise POST (bit0=1), and
 * confirmable (bit1=0) or not. Then datagrams, each as
 * [flags][len_hi][len_lo][payload]. An on-path server sees the request, so
 * flags let it answer it: bit0 copies the request's message ID into payload
 * bytes 2-3, bit1 copies the request's token after the 4-byte header (and its
 * length into the TKL nibble), bit2 sends from a stranger address, bit3 from
 * another port.
 *
 * Per-case state: requests are cancelled after each case and the duplicate
 * cache is disabled (CONFIG_COAP_CLIENT_DEDUP_CACHE_SIZE=0).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/irq.h>
#include <zephyr/net/net_core.h>
#include <zephyr/net/net_pkt.h>
#include <zephyr/net/net_ip.h>
#include <zephyr/net/net_if.h>
#include <zephyr/net/dummy.h>
#include <zephyr/net/socket.h>
#include <zephyr/net/coap.h>
#include <zephyr/net/coap_client.h>

#include "ipv4.h"
#include "udp_internal.h"

#include <irq_ctrl.h>
#include <nsi_cpu_if.h>
#include <nsi_main_semipublic.h>

#define FUZZ_MAX_INPUT 4096
#define FUZZ_IRQ 31
#define FUZZ_TICKS 100

static const struct net_in_addr my_addr = {{{192, 0, 2, 1}}};
static const struct net_in_addr netmask = {{{255, 255, 255, 0}}};
static const struct net_in_addr server_addr = {{{192, 0, 2, 2}}};
static const struct net_in_addr stranger_addr = {{{192, 0, 2, 3}}};

static uint8_t fuzz_mac[6] = {0x00, 0x00, 0x5e, 0x00, 0x53, 0x04};
static struct net_if *fuzz_iface;

static uint8_t fuzz_case[FUZZ_MAX_INPUT];
static size_t fuzz_sz;
static size_t fuzz_pos;
static uint16_t client_port;
static uint8_t req_hdr[4 + COAP_TOKEN_MAX_LEN];
static size_t req_hdr_len;
static volatile bool case_done;
static volatile bool main_done;

K_SEM_DEFINE(fuzz_sem, 0, K_SEM_MAX_LIMIT);
K_SEM_DEFINE(tx_sem, 0, K_SEM_MAX_LIMIT);

static int fuzz_dev_init(const struct device *dev)
{
	ARG_UNUSED(dev);
	return 0;
}

static void fuzz_iface_init(struct net_if *iface)
{
	net_if_set_link_addr(iface, fuzz_mac, sizeof(fuzz_mac), NET_LINK_ETHERNET);
	(void)net_if_ipv4_addr_add(iface, &my_addr, NET_ADDR_MANUAL, 0);
	(void)net_if_ipv4_set_netmask_by_addr(iface, &my_addr, &netmask);
}

/* Client transmit: note its UDP source port and wake the "server". */
static int fuzz_send(const struct device *dev, struct net_pkt *pkt)
{
	uint16_t port;

	ARG_UNUSED(dev);
	net_pkt_cursor_init(pkt);
	if (net_pkt_skip(pkt, NET_IPV4H_LEN) == 0 && net_pkt_read_be16(pkt, &port) == 0 &&
	    net_pkt_skip(pkt, 6) == 0) {
		size_t avail = net_pkt_remaining_data(pkt);

		client_port = port;
		req_hdr_len = MIN(avail, sizeof(req_hdr));
		if (net_pkt_read(pkt, req_hdr, req_hdr_len) != 0) {
			req_hdr_len = 0;
		}
		k_sem_give(&tx_sem);
	}
	return 0;
}

static const struct dummy_api fuzz_if_api = {
	.iface_api.init = fuzz_iface_init,
	.send = fuzz_send,
};

NET_DEVICE_INIT(coap_client_fuzz, "coap_client_fuzz", fuzz_dev_init, NULL, NULL, NULL,
		CONFIG_KERNEL_INIT_PRIORITY_DEFAULT, &fuzz_if_api, DUMMY_L2,
		NET_L2_GET_CTX_TYPE(DUMMY_L2), NET_IPV4_MTU);

static uint8_t dgram[FUZZ_MAX_INPUT];

static void inject_next(void)
{
	struct net_pkt *pkt;
	uint8_t flags;
	size_t len;

	if (fuzz_pos + 3 > fuzz_sz) {
		return;
	}
	flags = fuzz_case[fuzz_pos];
	len = ((size_t)fuzz_case[fuzz_pos + 1] << 8) | fuzz_case[fuzz_pos + 2];
	fuzz_pos += 3;
	if (len > fuzz_sz - fuzz_pos) {
		len = fuzz_sz - fuzz_pos;
	}
	if (len > sizeof(dgram)) {
		len = sizeof(dgram);
	}
	memcpy(dgram, &fuzz_case[fuzz_pos], len);
	if ((flags & 1) && len >= 4 && req_hdr_len >= 4) {
		dgram[2] = req_hdr[2];
		dgram[3] = req_hdr[3];
	}
	if ((flags & 2) && req_hdr_len >= 4) {
		size_t tkl = MIN(req_hdr[0] & 0x0f, req_hdr_len - 4);

		if (len >= 4 + tkl) {
			dgram[0] = (dgram[0] & 0xf0) | tkl;
			memcpy(&dgram[4], &req_hdr[4], tkl);
		}
	}

	pkt = net_pkt_rx_alloc_with_buffer(fuzz_iface, len, NET_AF_INET, NET_IPPROTO_UDP,
					   K_NO_WAIT);
	if (pkt != NULL) {
		net_pkt_set_ipv4_ttl(pkt, 64);
		if (net_ipv4_create(pkt, (flags & 4) ? &stranger_addr : &server_addr,
				    &my_addr) == 0 &&
		    net_udp_create(pkt, net_htons((flags & 8) ? 5684 : 5683), net_htons(client_port)) ==
			    0 &&
		    net_pkt_write(pkt, dgram, len) == 0) {
			net_pkt_cursor_init(pkt);
			net_ipv4_finalize(pkt, NET_IPPROTO_UDP);
			if (net_recv_data(fuzz_iface, pkt) != 0) {
				net_pkt_unref(pkt);
			}
		} else {
			net_pkt_unref(pkt);
		}
	}
	fuzz_pos += len;
}

/* The "server": answers every client transmission with the next datagram. */
static void server_thread(void *a, void *b, void *c)
{
	ARG_UNUSED(a);
	ARG_UNUSED(b);
	ARG_UNUSED(c);
	while (true) {
		k_sem_take(&tx_sem, K_FOREVER);
		inject_next();
	}
}

K_THREAD_DEFINE(server_tid, 8192, server_thread, NULL, NULL, NULL, K_PRIO_COOP(2), 0, 0);

static size_t received;

static void coap_cb(const struct coap_client_response_data *data, void *user_data)
{
	ARG_UNUSED(user_data);
	received += data->payload_len;
	if (data->result_code < 0 || data->last_block) {
		case_done = true;
	}
}

static struct coap_client client;
static uint8_t post_buf[600];

static void fuzz_isr(const void *arg)
{
	ARG_UNUSED(arg);
	k_sem_give(&fuzz_sem);
}

int main(void)
{
	struct net_sockaddr_in server = {
		.sin_family = NET_AF_INET,
		.sin_port = net_htons(5683),
		.sin_addr = server_addr,
	};
	struct coap_transmission_parameters params = {
		.ack_timeout = 100,
		.coap_backoff_percent = 200,
		.max_retransmission = 1,
	};
	int sock;

	fuzz_iface = net_if_get_first_by_type(&NET_L2_GET_NAME(DUMMY));
	memset(post_buf, 'P', sizeof(post_buf));
	if (coap_client_init(&client, "fuzz") != 0) {
		return -1;
	}
	sock = zsock_socket(NET_AF_INET, NET_SOCK_DGRAM, NET_IPPROTO_UDP);

	IRQ_CONNECT(FUZZ_IRQ, 0, fuzz_isr, NULL, 0);
	irq_enable(FUZZ_IRQ);

	while (true) {
		struct coap_client_request req = {
			.method = COAP_METHOD_GET,
			.confirmable = true,
			.path = "sensors/temp",
			.fmt = COAP_CONTENT_FORMAT_TEXT_PLAIN,
			.cb = coap_cb,
		};

		if (k_sem_take(&fuzz_sem, K_TICKS(FUZZ_TICKS)) != 0) {
			continue;
		}
		k_sem_reset(&tx_sem);
		fuzz_pos = 1;
		req_hdr_len = 0;
		if (fuzz_case[0] & 1) {
			req.method = COAP_METHOD_POST;
			req.payload = post_buf;
			req.len = sizeof(post_buf);
		}
		req.confirmable = !(fuzz_case[0] & 2);
		if (coap_client_req(&client, sock, (struct net_sockaddr *)&server, &req,
				    &params) != 0) {
			case_done = true;
		}
		/* A confirmable request ends by its callback (response or the
		 * library's retransmission timeout). A non-confirmable one has
		 * no library timeout, so the case is given the same simulated
		 * time a confirmable exchange can take (deterministic: simulated
		 * time, not host time) and then cancelled.
		 */
		for (int i = 0; i < 100 && !case_done; i++) {
			k_sleep(K_MSEC(10));
		}
		coap_client_cancel_requests(&client);
		k_sem_reset(&tx_sem);
		main_done = true;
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
	if (size < 1 || size > FUZZ_MAX_INPUT) {
		return -1;
	}
	memcpy(fuzz_case, data, size);
	fuzz_sz = size;
	case_done = false;
	main_done = false;
	hw_irq_ctrl_set_irq(FUZZ_IRQ);
	/* Run simulated time until the transfer returned: a transfer ends by
	 * completion, error, or the client's own (simulated-time) timeout.
	 */
	while (!main_done) {
		nsi_exec_for(k_ticks_to_us_ceil64(FUZZ_TICKS));
	}
	return 0;
}
