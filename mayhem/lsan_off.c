/* Turns LeakSanitizer off for every fuzz binary (SPEC §6.2 item 15); ASan and UBSan stay on.
 * Linked into the native_simulator runner (not the Zephyr image, whose symbols are localized). */
int __lsan_is_turned_off(void) { return 1; }
