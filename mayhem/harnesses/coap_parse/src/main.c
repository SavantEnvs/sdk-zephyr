/*
 * Mayhem harness: a CoAP PDU received from the network.
 *
 * Parses the input with coap_packet_parse() (what every Zephyr CoAP server
 * and client does with a received datagram), then runs the receive-side
 * public API over it: option lookup, Block1/Block2/Size accessors,
 * coap_update_from_block() on a block-wise context, and
 * coap_handle_request() against a resource table that includes
 * .well-known/core (link-format response generation).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdint.h>
#include <string.h>
#include <stdbool.h>

#include <zephyr/kernel.h>
#include <zephyr/net/coap.h>
#include <zephyr/net/coap_link_format.h>

#include <nsi_cpu_if.h>
#include <nsi_main_semipublic.h>

#define MAX_OPTS 16
#define MAX_PDU 1280

static uint8_t pdu[MAX_PDU];
static uint8_t resp_buf[MAX_PDU];

static int walk_request(struct coap_packet *request)
{
	struct coap_option opts[MAX_OPTS];
	uint8_t token[COAP_TOKEN_MAX_LEN];
	uint16_t plen;
	const uint8_t *payload;
	int n;

	(void)coap_header_get_token(request, token);
	payload = coap_packet_get_payload(request, &plen);
	(void)payload;
	n = coap_find_options(request, COAP_OPTION_URI_QUERY, opts, MAX_OPTS);
	(void)n;
	(void)coap_get_option_int(request, COAP_OPTION_CONTENT_FORMAT);
	(void)coap_get_option_int(request, COAP_OPTION_OBSERVE);
	return 0;
}

static int res_get(struct coap_resource *resource, struct coap_packet *request,
		   struct net_sockaddr *addr, net_socklen_t addr_len)
{
	ARG_UNUSED(resource);
	ARG_UNUSED(addr);
	ARG_UNUSED(addr_len);
	return walk_request(request);
}

static int wk_get(struct coap_resource *resource, struct coap_packet *request,
		  struct net_sockaddr *addr, net_socklen_t addr_len)
{
	struct coap_packet response;

	ARG_UNUSED(addr);
	ARG_UNUSED(addr_len);
	return coap_well_known_core_get(resource, request, &response, resp_buf,
					sizeof(resp_buf));
}

static const char *const test_path[] = {"test", NULL};
static const char *const seg_path[] = {"seg1", "seg2", "large", NULL};
static const char *const q_path[] = {"query", NULL};

static struct coap_resource resources[] = {
	{.get = wk_get, .path = COAP_WELL_KNOWN_CORE_PATH},
	{.get = res_get, .put = res_get, .post = res_get, .del = res_get,
	 .fetch = res_get, .patch = res_get, .ipatch = res_get, .path = test_path},
	{.get = res_get, .post = res_get, .path = seg_path},
	{.get = res_get, .put = res_get, .path = q_path},
	{},
};

NATIVE_SIMULATOR_IF int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static bool runner_initialized;
	struct coap_packet cpkt;
	struct coap_option options[MAX_OPTS];
	struct coap_block_context blk;
	bool more;
	uint32_t num;
	int ret;

	if (!runner_initialized) {
		nsi_init(0, NULL);
		runner_initialized = true;
	}

	/* A CoAP datagram length is a uint16_t in coap_packet_parse()'s
	 * contract, and no link Zephyr supports carries more than MAX_PDU.
	 */
	if (size > MAX_PDU) {
		return -1;
	}
	memcpy(pdu, data, size);

	ret = coap_packet_parse(&cpkt, pdu, (uint16_t)size, options, MAX_OPTS);
	if (ret < 0) {
		return 0;
	}

	(void)coap_get_block1_option(&cpkt, &more, &num);
	(void)coap_get_block2_option(&cpkt, &more, &num);
	(void)coap_get_option_int(&cpkt, COAP_OPTION_SIZE1);
	(void)coap_get_option_int(&cpkt, COAP_OPTION_SIZE2);

	/* Server receiving a Block1 upload / client receiving Block2. */
	(void)coap_block_transfer_init(&blk, COAP_BLOCK_64, 0);
	(void)coap_update_from_block(&cpkt, &blk);
	(void)coap_next_block(&cpkt, &blk);

	/* Re-parse: coap_handle_request consumes the option array. */
	memcpy(pdu, data, size);
	ret = coap_packet_parse(&cpkt, pdu, (uint16_t)size, options, MAX_OPTS);
	if (ret == 0 && coap_header_get_type(&cpkt) != COAP_TYPE_RESET) {
		(void)coap_handle_request(&cpkt, resources, options, MAX_OPTS, NULL, 0);
	}
	return 0;
}

int main(void)
{
	return 0;
}
