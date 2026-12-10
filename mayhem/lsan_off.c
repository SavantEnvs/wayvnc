/* Leak detection is not the bug class this fleet fuzzes for; ASan and UBSan stay on. */
int __lsan_is_turned_off(void) { return 1; }
