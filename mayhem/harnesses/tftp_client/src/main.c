/*
 * Mayhem harness: a TFTP client (tftp_get / tftp_put) talking to a hostile
 * server.
 *
 * The client runs the public API against 192.0.2.2:69 over a dummy L2
 * interface (structure from upstream's tests/net/fuzz/dhcpv4/server harness).
 * Each time the client transmits (RRQ/WRQ, ACK, DATA, retransmissions), the
 * next server datagram from the input is delivered to the client's port
 * through net_recv_data(), the driver receive entry point, so the reply
 * parsing, TID/source checks and error handling in tftp_client.c run on
 * attacker bytes.
 *
 * Input: byte 0 selects get (bit0=0) or put (bit0=1). Then datagrams, each
 * as [flags][len_hi][len_lo][payload]: flags bits 0-1 pick the source port
 * (69 / 1069 / 2069 / 3069), bit 2 picks the source address (the server
 * 192.0.2.2 or a stranger 192.0.2.3).
 *
 * Per-case state: the client struct and the input cursor are reset; the
 * library keeps no state between transfers.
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
#include <zephyr/net/tftp.h>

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
static const uint16_t src_ports[4] = {69, 1069, 2069, 3069};

static uint8_t fuzz_mac[6] = {0x00, 0x00, 0x5e, 0x00, 0x53, 0x03};
static struct net_if *fuzz_iface;

static uint8_t fuzz_case[FUZZ_MAX_INPUT];
static size_t fuzz_sz;
static size_t fuzz_pos;
static uint16_t client_port;
static volatile bool case_done;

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
	if (net_pkt_skip(pkt, NET_IPV4H_LEN) == 0 && net_pkt_read_be16(pkt, &port) == 0) {
		client_port = port;
		k_sem_give(&tx_sem);
	}
	return 0;
}

static const struct dummy_api fuzz_if_api = {
	.iface_api.init = fuzz_iface_init,
	.send = fuzz_send,
};

NET_DEVICE_INIT(tftp_fuzz, "tftp_fuzz", fuzz_dev_init, NULL, NULL, NULL,
		CONFIG_KERNEL_INIT_PRIORITY_DEFAULT, &fuzz_if_api, DUMMY_L2,
		NET_L2_GET_CTX_TYPE(DUMMY_L2), NET_IPV4_MTU);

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

	pkt = net_pkt_rx_alloc_with_buffer(fuzz_iface, len, NET_AF_INET, NET_IPPROTO_UDP,
					   K_NO_WAIT);
	if (pkt != NULL) {
		net_pkt_set_ipv4_ttl(pkt, 64);
		if (net_ipv4_create(pkt, (flags & 4) ? &stranger_addr : &server_addr,
				    &my_addr) == 0 &&
		    net_udp_create(pkt, net_htons(src_ports[flags & 3]), net_htons(client_port)) ==
			    0 &&
		    net_pkt_write(pkt, &fuzz_case[fuzz_pos], len) == 0) {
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

static void tftp_cb(const struct tftp_evt *evt)
{
	if (evt->type == TFTP_EVT_DATA) {
		received += evt->param.data.len;
	}
}

static struct tftpc client;
static uint8_t put_buf[1100];

static void fuzz_isr(const void *arg)
{
	ARG_UNUSED(arg);
	k_sem_give(&fuzz_sem);
}

int main(void)
{
	struct net_sockaddr_in *sa = (struct net_sockaddr_in *)&client.server_addr;

	fuzz_iface = net_if_get_first_by_type(&NET_L2_GET_NAME(DUMMY));
	memset(put_buf, 'P', sizeof(put_buf));

	IRQ_CONNECT(FUZZ_IRQ, 0, fuzz_isr, NULL, 0);
	irq_enable(FUZZ_IRQ);

	while (true) {
		if (k_sem_take(&fuzz_sem, K_TICKS(FUZZ_TICKS)) != 0) {
			continue;
		}
		k_sem_reset(&tx_sem);
		memset(&client, 0, sizeof(client));
		sa->sin_family = NET_AF_INET;
		sa->sin_port = net_htons(69);
		sa->sin_addr = server_addr;
		client.callback = tftp_cb;
		fuzz_pos = 1;

		if (fuzz_sz > 0 && (fuzz_case[0] & 1)) {
			(void)tftp_put(&client, "upload.bin", "octet", put_buf,
				       (fuzz_case[0] & 2) ? sizeof(put_buf) : 100);
		} else {
			(void)tftp_get(&client, "file.bin", (fuzz_case[0] & 2) ? "netascii" : "octet");
		}
		case_done = true;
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
	hw_irq_ctrl_set_irq(FUZZ_IRQ);
	/* Run simulated time until the transfer returned: a transfer ends by
	 * completion, error, or the client's own (simulated-time) timeout.
	 */
	while (!case_done) {
		nsi_exec_for(k_ticks_to_us_ceil64(FUZZ_TICKS));
	}
	return 0;
}
