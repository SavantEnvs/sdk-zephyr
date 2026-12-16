/*
 * Mayhem harness: an MQTT client receiving bytes from a hostile broker.
 *
 * The client runs over CONFIG_MQTT_LIB_CUSTOM_TRANSPORT, the library's hook
 * for a user-provided transport: connect succeeds, everything the client
 * writes (CONNECT, PUBACK, PUBREC, PUBCOMP, DISCONNECT) is dropped, and reads
 * return the input. For every input the harness:
 *
 *  1. initialises a fresh client (mqtt_client_init) and picks MQTT 3.1.1 or
 *     5.0 from bit 0 of the first byte;
 *  2. calls mqtt_connect(), which sends CONNECT;
 *  3. calls mqtt_input() until the client disconnects (the input ran out or
 *     the stack rejected a packet), so the receive path runs on the rest of
 *     the input as a stream of broker packets: fixed header, CONNACK,
 *     PUBLISH (topic aliases, MQTT 5 properties), PUBACK/PUBREC/PUBREL/PUBCOMP,
 *     SUBACK, UNSUBACK, PINGRESP, DISCONNECT and AUTH decoding;
 *  4. in the event callback, reads each PUBLISH payload with
 *     mqtt_read_publish_payload_blocking() and acknowledges QoS 1/2 the way
 *     an application does.
 *
 * State: the client, its buffers and its topic-alias table are re-initialised
 * for every input; nothing is kept between inputs.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdint.h>
#include <string.h>
#include <stdbool.h>

#include <zephyr/kernel.h>
#include <zephyr/irq.h>
#include <zephyr/net/mqtt.h>

#include <irq_ctrl.h>
#include <nsi_cpu_if.h>
#include <nsi_main_semipublic.h>

#define FUZZ_MAX_INPUT 8192
#define FUZZ_IRQ 31
#define FUZZ_TICKS 100
/* Each mqtt_input() call consumes at least one byte or ends the session;
 * this only bounds a library loop that would not.
 */
#define MAX_INPUT_CALLS (FUZZ_MAX_INPUT + 8)

static uint8_t fuzz_case[FUZZ_MAX_INPUT];
static size_t fuzz_sz;
static size_t fuzz_pos;

static struct mqtt_client client;
static uint8_t rx_buf[512];
static uint8_t tx_buf[512];
static uint8_t payload_buf[256];
static const uint8_t client_id[] = "zephyr-fuzz";

/* Custom transport (declared by the library, mqtt_transport.h). */
int mqtt_client_custom_transport_connect(struct mqtt_client *c)
{
	ARG_UNUSED(c);
	return 0;
}

int mqtt_client_custom_transport_write(struct mqtt_client *c, const uint8_t *data,
				       uint32_t datalen)
{
	ARG_UNUSED(c);
	ARG_UNUSED(data);
	return (int)datalen;
}

int mqtt_client_custom_transport_write_msg(struct mqtt_client *c,
					   const struct net_msghdr *message)
{
	size_t len = 0;

	ARG_UNUSED(c);
	for (size_t i = 0; i < message->msg_iovlen; i++) {
		len += message->msg_iov[i].iov_len;
	}
	return (int)len;
}

int mqtt_client_custom_transport_read(struct mqtt_client *c, uint8_t *data, uint32_t buflen,
				      bool shall_block)
{
	size_t n = MIN((size_t)buflen, fuzz_sz - fuzz_pos);

	ARG_UNUSED(c);
	ARG_UNUSED(shall_block);
	/* 0 = the broker closed the connection. */
	memcpy(data, fuzz_case + fuzz_pos, n);
	fuzz_pos += n;
	return (int)n;
}

int mqtt_client_custom_transport_disconnect(struct mqtt_client *c)
{
	ARG_UNUSED(c);
	return 0;
}

static void mqtt_evt_handler(struct mqtt_client *c, const struct mqtt_evt *evt)
{
	switch (evt->type) {
	case MQTT_EVT_PUBLISH: {
		const struct mqtt_publish_param *p = &evt->param.publish;
		uint32_t left = p->message.payload.len;

		while (left > 0) {
			int r = mqtt_read_publish_payload_blocking(
				c, payload_buf, MIN(left, sizeof(payload_buf)));

			if (r <= 0) {
				break;
			}
			left -= MIN((uint32_t)r, left);
		}
		if (p->message.topic.qos == MQTT_QOS_1_AT_LEAST_ONCE) {
			struct mqtt_puback_param ack = {.message_id = p->message_id};

			(void)mqtt_publish_qos1_ack(c, &ack);
		} else if (p->message.topic.qos == MQTT_QOS_2_EXACTLY_ONCE) {
			struct mqtt_pubrec_param rec = {.message_id = p->message_id};

			(void)mqtt_publish_qos2_receive(c, &rec);
		}
		break;
	}
	case MQTT_EVT_PUBREL: {
		struct mqtt_pubcomp_param comp = {.message_id = evt->param.pubrel.message_id};

		(void)mqtt_publish_qos2_complete(c, &comp);
		break;
	}
	default:
		break;
	}
}

static void run_one(const uint8_t *data, size_t size)
{
	if (size < 1) {
		return;
	}

	mqtt_client_init(&client);
	client.protocol_version = (data[0] & 1) ? MQTT_VERSION_5_0 : MQTT_VERSION_3_1_1;
	client.evt_cb = mqtt_evt_handler;
	client.client_id.utf8 = client_id;
	client.client_id.size = sizeof(client_id) - 1;
	client.transport.type = MQTT_TRANSPORT_CUSTOM;
	client.rx_buf = rx_buf;
	client.rx_buf_size = sizeof(rx_buf);
	client.tx_buf = tx_buf;
	client.tx_buf_size = sizeof(tx_buf);

	fuzz_pos = 1;
	if (mqtt_connect(&client) != 0) {
		return;
	}
	for (int i = 0; i < MAX_INPUT_CALLS; i++) {
		if (mqtt_input(&client) < 0) {
			break;
		}
	}
	(void)mqtt_abort(&client);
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
		run_one(fuzz_case, fuzz_sz);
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
