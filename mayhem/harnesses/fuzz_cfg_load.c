/*
 * Fuzz wayvnc's config-file parser through its public entry point,
 * cfg_load(), exactly as main.c calls it with the -C/--config path.
 * The input is written to a private temp file that cfg_load() then reads.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "cfg.h"

static char path[4096];
static int fd = -1;

int LLVMFuzzerInitialize(int* argc, char*** argv)
{
	const char* tmp = getenv("TMPDIR");
	if (!tmp || !*tmp)
		tmp = "/tmp";
	snprintf(path, sizeof(path), "%s/wayvnc-cfg-XXXXXX", tmp);
	fd = mkstemp(path);
	if (fd < 0) {
		perror("mkstemp");
		abort();
	}
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	if (ftruncate(fd, 0) != 0 || pwrite(fd, data, size, 0) != (ssize_t)size)
		abort();

	struct cfg cfg = { 0 };
	/* cfg_load() cleans up after itself on a parse error (it calls
	 * cfg_destroy() and returns the line number); destroy only on success,
	 * as main.c does. */
	if (cfg_load(&cfg, path) == 0)
		cfg_destroy(&cfg);
	return 0;
}
