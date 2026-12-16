/*
 * Mayhem harness: HTTP/1.x bytes from a peer, through Zephyr's http_parser
 * (used by the HTTP client, websocket upgrade and LwM2M) and its URL parser.
 * First byte selects request / response / both / URL; the rest is the stream,
 * fed in two chunks to exercise the parser's resumable state machine.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdint.h>
#include <string.h>
#include <stdbool.h>

#include <zephyr/kernel.h>
#include <zephyr/net/http/parser.h>
#include <zephyr/net/http/parser_url.h>

#include <nsi_cpu_if.h>
#include <nsi_main_semipublic.h>

static size_t sink;

static int on_data(struct http_parser *p, const char *at, size_t len)
{
	ARG_UNUSED(p);
	if (len) {
		sink += (unsigned char)at[0] + (unsigned char)at[len - 1];
	}
	return 0;
}

static int on_cb(struct http_parser *p)
{
	ARG_UNUSED(p);
	return 0;
}

static const struct http_parser_settings settings = {
	.on_message_begin = on_cb,
	.on_url = on_data,
	.on_status = on_data,
	.on_header_field = on_data,
	.on_header_value = on_data,
	.on_headers_complete = on_cb,
	.on_body = on_data,
	.on_message_complete = on_cb,
	.on_chunk_header = on_cb,
	.on_chunk_complete = on_cb,
};

NATIVE_SIMULATOR_IF int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static bool runner_initialized;
	struct http_parser parser;
	struct http_parser_url url;
	const char *buf;
	size_t len, split, n;
	uint8_t sel;

	if (!runner_initialized) {
		nsi_init(0, NULL);
		runner_initialized = true;
	}
	if (size < 1) {
		return -1;
	}
	sel = data[0];
	buf = (const char *)data + 1;
	len = size - 1;

	if ((sel & 3) == 3) {
		http_parser_url_init(&url);
		(void)http_parser_parse_url(buf, len, (sel >> 2) & 1, &url);
		return 0;
	}

	http_parser_init(&parser, (sel & 3) == 0 ? HTTP_REQUEST
				  : (sel & 3) == 1 ? HTTP_RESPONSE : HTTP_BOTH);
	split = len ? (sel >> 2) % (len + 1) : 0;
	n = http_parser_execute(&parser, &settings, buf, split);
	if (n == split && parser.http_errno == HPE_OK) {
		(void)http_parser_execute(&parser, &settings, buf + split, len - split);
		/* EOF */
		(void)http_parser_execute(&parser, &settings, NULL, 0);
	}
	return 0;
}

int main(void)
{
	return 0;
}
