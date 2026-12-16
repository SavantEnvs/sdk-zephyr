/*
 * Mayhem harness: a JSON document from an untrusted peer, decoded by Zephyr's
 * descriptor-driven JSON library (lib/utils/json.c, used by hawkbit, LwM2M,
 * MCP, OCPP...). First byte selects object decode / array decode / incremental
 * member walk; the rest is the document (copied to a mutable, NUL-terminated
 * buffer, as json_obj_parse() parses in place).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>

#include <zephyr/kernel.h>
#include <zephyr/data/json.h>

#include <nsi_cpu_if.h>
#include <nsi_main_semipublic.h>

struct inner {
	const char *name;
	int32_t height;
	bool flag;
};

static const struct json_obj_descr inner_descr[] = {
	JSON_OBJ_DESCR_PRIM(struct inner, name, JSON_TOK_STRING),
	JSON_OBJ_DESCR_PRIM(struct inner, height, JSON_TOK_NUMBER),
	JSON_OBJ_DESCR_PRIM(struct inner, flag, JSON_TOK_TRUE),
};

struct doc {
	const char *str;
	int32_t num;
	int64_t big;
	uint32_t unum;
	bool yes;
	struct json_obj_token fl;
	struct json_obj_token opaque;
	double dbl;
	struct inner obj;
	int32_t arr[8];
	size_t arr_len;
	struct inner objs[4];
	size_t objs_len;
};

static const struct json_obj_descr doc_descr[] = {
	JSON_OBJ_DESCR_PRIM(struct doc, str, JSON_TOK_STRING),
	JSON_OBJ_DESCR_PRIM(struct doc, num, JSON_TOK_NUMBER),
	JSON_OBJ_DESCR_PRIM(struct doc, big, JSON_TOK_INT64),
	JSON_OBJ_DESCR_PRIM(struct doc, unum, JSON_TOK_UINT),
	JSON_OBJ_DESCR_PRIM(struct doc, yes, JSON_TOK_TRUE),
	JSON_OBJ_DESCR_PRIM(struct doc, fl, JSON_TOK_FLOAT),
	JSON_OBJ_DESCR_PRIM(struct doc, opaque, JSON_TOK_OPAQUE),
	JSON_OBJ_DESCR_PRIM(struct doc, dbl, JSON_TOK_DOUBLE_FP),
	JSON_OBJ_DESCR_OBJECT(struct doc, obj, inner_descr),
	JSON_OBJ_DESCR_ARRAY(struct doc, arr, 8, arr_len, JSON_TOK_NUMBER),
	JSON_OBJ_DESCR_OBJ_ARRAY(struct doc, objs, 4, objs_len, inner_descr,
				 ARRAY_SIZE(inner_descr)),
};

struct arr_doc {
	struct inner elems[4];
	size_t elems_len;
};

static const struct json_obj_descr arr_descr[] = {
	JSON_OBJ_DESCR_OBJ_ARRAY(struct arr_doc, elems, 4, elems_len, inner_descr,
				 ARRAY_SIZE(inner_descr)),
};

NATIVE_SIMULATOR_IF int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static bool runner_initialized;
	char *buf;
	size_t len;

	if (!runner_initialized) {
		nsi_init(0, NULL);
		runner_initialized = true;
	}
	if (size < 1) {
		return -1;
	}
	len = size - 1;
	/* Exact-size heap copy so ASan sees any overread past the document. */
	buf = malloc(len + 1);
	if (buf == NULL) {
		return 0;
	}
	memcpy(buf, data + 1, len);
	buf[len] = '\0';

	switch (data[0] % 3) {
	case 0: {
		struct doc d;

		memset(&d, 0, sizeof(d));
		(void)json_obj_parse(buf, len, doc_descr, ARRAY_SIZE(doc_descr), &d);
		break;
	}
	case 1: {
		struct arr_doc a;

		memset(&a, 0, sizeof(a));
		(void)json_arr_parse(buf, len, arr_descr, &a);
		break;
	}
	default: {
		struct json_obj obj;
		struct json_obj_key_value kv;
		int n = 0;

		if (json_obj_separate_parse_init(&obj, buf, len) == 0) {
			while (n++ < 256 && json_obj_next_key_value(&obj, &kv) == 0 &&
			       kv.key != NULL) {
			}
		}
		break;
	}
	}
	free(buf);
	return 0;
}

int main(void)
{
	return 0;
}
