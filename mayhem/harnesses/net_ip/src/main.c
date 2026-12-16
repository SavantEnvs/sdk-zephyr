/*
 * Mayhem harness: raw IP packets received on a network interface.
 *
 * Modelled on upstream's tests/net/fuzz/dhcpv4/server harness. A dummy L2
 * interface (192.0.2.1/24, 2001:db8::1/64 + link-local) receives the input
 * through net_recv_data(), the driver entry point, so the whole IPv4/IPv6
 * input path runs: header and extension-header parsing, ICMPv4/ICMPv6
 * (echo, errors, ND NS/NA/RA/redirect, MLD), IGMP, UDP and TCP input and
 * connection lookup (UDP sockets are bound on port 5000; TCP segments reach
 * the TCP input and RST path, with no listener, because a listener would
 * carry half-open connections from one input to the next).
 *
 * Input: up to 8 packets, each prefixed by a 2-byte big-endian length, so a
 * sequence (e.g. TCP SYN then data) lives inside one input.
 *
 * State reset per case (reset_iface()): the IPv6 neighbour cache is cleared,
 * and everything a Router Advertisement can change is put back to what it was
 * at startup: routers learned from the input are removed, IPv6 addresses that
 * were not there at startup (SLAAC) are removed and the startup ones re-added
 * if an input removed them, the prefix list is reset to 2001:db8::/64, and the
 * MTU, hop limit, base reachable time, reachable time and retrans timer are
 * restored. Kept on purpose: the two bound UDP sockets, which are stateless
 * receivers and are drained after every case.
 *
 * Multicast groups need no separate reset: received packets (MLD queries,
 * IGMP) never make the stack join a group, the only input-driven joins are
 * the solicited-node groups of SLAAC addresses, and net_if_ipv6_addr_rm()
 * (remove_ipv6_ifaddr()) leaves that group when no other address uses it.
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

#include "ipv6.h"

#include <irq_ctrl.h>
#include <nsi_cpu_if.h>
#include <nsi_main_semipublic.h>

#define FUZZ_MAX_INPUT 4096
#define FUZZ_MAX_PKTS 8
#define FUZZ_IRQ 31
#define FUZZ_TICKS 100

static const struct net_in_addr my_v4 = {{{192, 0, 2, 1}}};
static const struct net_in_addr netmask = {{{255, 255, 255, 0}}};
static const struct net_in6_addr my_v6 = {{{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}}};

static uint8_t fuzz_mac[6] = {0x00, 0x00, 0x5e, 0x00, 0x53, 0x02};

static int fuzz_dev_init(const struct device *dev)
{
	ARG_UNUSED(dev);
	return 0;
}

static void fuzz_iface_init(struct net_if *iface)
{
	net_if_set_link_addr(iface, fuzz_mac, sizeof(fuzz_mac), NET_LINK_ETHERNET);
	(void)net_if_ipv4_addr_add(iface, &my_v4, NET_ADDR_MANUAL, 0);
	(void)net_if_ipv4_set_netmask_by_addr(iface, &my_v4, &netmask);
	(void)net_if_ipv6_addr_add(iface, &my_v6, NET_ADDR_MANUAL, 0);
	(void)net_if_ipv6_prefix_add(iface, &my_v6, 64, 0xffffffff);
}

static int fuzz_send(const struct device *dev, struct net_pkt *pkt)
{
	/* Replies come from stack state, not attacker input. */
	ARG_UNUSED(dev);
	ARG_UNUSED(pkt);
	return 0;
}

static const struct dummy_api fuzz_if_api = {
	.iface_api.init = fuzz_iface_init,
	.send = fuzz_send,
};

NET_DEVICE_INIT(net_ip_fuzz, "net_ip_fuzz", fuzz_dev_init, NULL, NULL, NULL,
		CONFIG_KERNEL_INIT_PRIORITY_DEFAULT, &fuzz_if_api, DUMMY_L2,
		NET_L2_GET_CTX_TYPE(DUMMY_L2), 1500);

static uint8_t fuzz_case[FUZZ_MAX_INPUT];
static size_t fuzz_sz;

K_SEM_DEFINE(fuzz_sem, 0, K_SEM_MAX_LIMIT);

static void fuzz_isr(const void *arg)
{
	ARG_UNUSED(arg);
	k_sem_give(&fuzz_sem);
}

static void drain_sockets(void);

/* Interface state captured at startup, restored before every case. */
static struct {
	uint16_t mtu;
	uint8_t hop_limit;
	uint32_t base_reachable_time;
	uint32_t reachable_time;
	uint32_t retrans_timer;
	int n_addrs;
	struct {
		struct net_in6_addr addr;
		enum net_addr_type type;
	} addrs[NET_IF_MAX_IPV6_ADDR];
} startup;

/* Source addresses of the IPv6 packets injected in this case: the only
 * routers a case can create are RA senders, so these are the candidates to
 * remove (routers added with lifetime 0 are not "default" and cannot be
 * found by net_if_ipv6_router_find_default()).
 */
static struct net_in6_addr seen_src[FUZZ_MAX_PKTS];
static int n_seen_src;

static void capture_startup(struct net_if *iface)
{
	struct net_if_ipv6 *ipv6 = iface->config.ip.ipv6;

	startup.mtu = net_if_get_mtu(iface);
	startup.hop_limit = net_if_ipv6_get_hop_limit(iface);
	startup.base_reachable_time = ipv6->base_reachable_time;
	startup.reachable_time = ipv6->reachable_time;
	startup.retrans_timer = ipv6->retrans_timer;
	for (int i = 0; i < NET_IF_MAX_IPV6_ADDR; i++) {
		if (!ipv6->unicast[i].is_used) {
			continue;
		}
		startup.addrs[startup.n_addrs].addr = ipv6->unicast[i].address.in6_addr;
		startup.addrs[startup.n_addrs].type = ipv6->unicast[i].addr_type;
		startup.n_addrs++;
	}
}

static bool is_startup_addr(const struct net_in6_addr *a)
{
	for (int i = 0; i < startup.n_addrs; i++) {
		if (net_ipv6_addr_cmp(a, &startup.addrs[i].addr)) {
			return true;
		}
	}
	return false;
}

static void reset_iface(struct net_if *iface)
{
	struct net_if_ipv6 *ipv6 = iface->config.ip.ipv6;
	struct net_if_router *r;

	net_ipv6_nbr_clear_cache(iface);

	for (int i = 0; i < n_seen_src; i++) {
		r = net_if_ipv6_router_lookup(iface, &seen_src[i]);
		if (r != NULL) {
			(void)net_if_ipv6_router_rm(r);
		}
	}
	n_seen_src = 0;
	while ((r = net_if_ipv6_router_find_default(iface, NULL)) != NULL) {
		(void)net_if_ipv6_router_rm(r);
	}

	for (int i = 0; i < NET_IF_MAX_IPV6_PREFIX; i++) {
		struct net_in6_addr p = ipv6->prefix[i].prefix;
		uint8_t len = ipv6->prefix[i].len;

		if (ipv6->prefix[i].is_used) {
			(void)net_if_ipv6_prefix_rm(iface, &p, len);
		}
	}
	/* Removing a prefix also drops its autoconf addresses. */
	(void)net_if_ipv6_prefix_add(iface, &my_v6, 64, 0xffffffff);

	for (int i = 0; i < NET_IF_MAX_IPV6_ADDR; i++) {
		struct net_in6_addr a = ipv6->unicast[i].address.in6_addr;

		if (ipv6->unicast[i].is_used && !is_startup_addr(&a)) {
			(void)net_if_ipv6_addr_rm(iface, &a);
		}
	}
	for (int i = 0; i < startup.n_addrs; i++) {
		if (net_if_ipv6_addr_lookup_by_iface(iface, &startup.addrs[i].addr) == NULL) {
			(void)net_if_ipv6_addr_add(iface, &startup.addrs[i].addr,
						   startup.addrs[i].type, 0);
		}
	}

	net_if_set_mtu(iface, startup.mtu);
	net_if_ipv6_set_hop_limit(iface, startup.hop_limit);
	ipv6->base_reachable_time = startup.base_reachable_time;
	ipv6->reachable_time = startup.reachable_time;
	ipv6->retrans_timer = startup.retrans_timer;
}

static void inject(struct net_if *iface, const uint8_t *data, size_t size)
{
	struct net_pkt *pkt;
	net_sa_family_t family;

	if (size == 0) {
		return;
	}
	family = (data[0] >> 4) == 6 ? NET_AF_INET6 : NET_AF_INET;
	if (family == NET_AF_INET6 && size >= 24 && n_seen_src < FUZZ_MAX_PKTS) {
		memcpy(&seen_src[n_seen_src++], data + 8, sizeof(struct net_in6_addr));
	}
	pkt = net_pkt_rx_alloc_with_buffer(iface, size, family, 0, K_NO_WAIT);
	if (pkt == NULL) {
		return;
	}
	if (net_pkt_write(pkt, data, size) != 0) {
		net_pkt_unref(pkt);
		return;
	}
	net_pkt_cursor_init(pkt);
	if (net_recv_data(iface, pkt) != 0) {
		net_pkt_unref(pkt);
	}
}

static void run_one(struct net_if *iface, const uint8_t *data, size_t size)
{
	int n = 0;

	reset_iface(iface);

	while (size >= 2 && n++ < FUZZ_MAX_PKTS) {
		size_t len = ((size_t)data[0] << 8) | data[1];

		data += 2;
		size -= 2;
		if (len > size) {
			len = size;
		}
		inject(iface, data, len);
		data += len;
		size -= len;
	}
	drain_sockets();
}

static int udp_socks[2] = {-1, -1};

/* Drain what the UDP sockets queued, so packets don't pile up in the RX pool
 * across cases.
 */
static void drain_sockets(void)
{
	static uint8_t buf[1500];

	for (int i = 0; i < ARRAY_SIZE(udp_socks); i++) {
		while (udp_socks[i] >= 0 &&
		       zsock_recv(udp_socks[i], buf, sizeof(buf), ZSOCK_MSG_DONTWAIT) >= 0) {
		}
	}
}

static void open_sockets(void)
{
	struct net_sockaddr_in6 a6 = {.sin6_family = NET_AF_INET6, .sin6_port = net_htons(5000)};
	struct net_sockaddr_in a4 = {.sin_family = NET_AF_INET, .sin_port = net_htons(5000)};
	int s;

	s = zsock_socket(NET_AF_INET6, NET_SOCK_DGRAM, NET_IPPROTO_UDP);
	(void)zsock_bind(s, (struct net_sockaddr *)&a6, sizeof(a6));
	udp_socks[0] = s;
	s = zsock_socket(NET_AF_INET, NET_SOCK_DGRAM, NET_IPPROTO_UDP);
	(void)zsock_bind(s, (struct net_sockaddr *)&a4, sizeof(a4));
	udp_socks[1] = s;
}

int main(void)
{
	struct net_if *iface = net_if_get_first_by_type(&NET_L2_GET_NAME(DUMMY));

	open_sockets();
	capture_startup(iface);

	IRQ_CONNECT(FUZZ_IRQ, 0, fuzz_isr, NULL, 0);
	irq_enable(FUZZ_IRQ);

	while (true) {
		/* Bounded wait, not K_FOREVER (see upstream dhcpv4 harness). */
		if (k_sem_take(&fuzz_sem, K_TICKS(FUZZ_TICKS)) != 0) {
			continue;
		}
		run_one(iface, fuzz_case, fuzz_sz);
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
	if (size > FUZZ_MAX_INPUT) {
		return -1;
	}
	memcpy(fuzz_case, data, size);
	fuzz_sz = size;
	hw_irq_ctrl_set_irq(FUZZ_IRQ);
	nsi_exec_for(k_ticks_to_us_ceil64(FUZZ_TICKS));
	return 0;
}
