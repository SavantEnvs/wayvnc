/* Known-answer test for wayvnc's config parser, cfg_load() (src/cfg.c). Output format matches
 * upstream's test/tst.h so mayhem/test.sh counts "<name> passed" lines the same way. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "cfg.h"
#include "tst.h"

static int write_cfg(char* path, const char* text)
{
	strcpy(path, "/tmp/wayvnc-cfg-test-XXXXXX");
	int fd = mkstemp(path);
	if (fd < 0)
		return -1;
	ssize_t n = write(fd, text, strlen(text));
	close(fd);
	return n == (ssize_t)strlen(text) ? 0 : -1;
}

static int test_load_values(void)
{
	char path[64];
	ASSERT_INT_EQ(0, write_cfg(path,
		"# comment\n"
		"  address = 0.0.0.0  \n"
		"port=5901\n"
		"enable_auth=true\n"
		"relax_encryption=false\n"
		"username = luser\n"
		"xkb_layout=is\n"
		"\n"));
	struct cfg cfg = { 0 };
	ASSERT_INT_EQ(0, cfg_load(&cfg, path));
	unlink(path);
	ASSERT_STR_EQ("0.0.0.0", cfg.address);
	ASSERT_UINT32_EQ(5901, cfg.port);
	ASSERT_TRUE(cfg.enable_auth);
	ASSERT_FALSE(cfg.relax_encryption);
	ASSERT_STR_EQ("luser", cfg.username);
	ASSERT_STR_EQ("is", cfg.xkb_layout);
	ASSERT_STR_EQ("/tmp", cfg.directory);
	ASSERT_FALSE(cfg.password);
	cfg_destroy(&cfg);
	return 0;
}

static int test_hex_port(void)
{
	char path[64];
	ASSERT_INT_EQ(0, write_cfg(path, "port=0x1710\n"));
	struct cfg cfg = { 0 };
	ASSERT_INT_EQ(0, cfg_load(&cfg, path));
	unlink(path);
	ASSERT_UINT32_EQ(5904, cfg.port);
	cfg_destroy(&cfg);
	return 0;
}

static int test_bad_line(void)
{
	char path[64];
	ASSERT_INT_EQ(0, write_cfg(path, "port=1\nthis line has no equals sign\n"));
	struct cfg cfg = { 0 };
	ASSERT_INT_EQ(2, cfg_load(&cfg, path));
	unlink(path);
	return 0;
}

static int test_unknown_key(void)
{
	char path[64];
	ASSERT_INT_EQ(0, write_cfg(path, "address=x\nno_such_key=1\n"));
	struct cfg cfg = { 0 };
	ASSERT_INT_EQ(2, cfg_load(&cfg, path));
	unlink(path);
	return 0;
}

static int test_missing_file(void)
{
	struct cfg cfg = { 0 };
	ASSERT_INT_EQ(-1, cfg_load(&cfg, "/nonexistent/wayvnc/config"));
	return 0;
}

int main()
{
	int r = 0;
	RUN_TEST(test_load_values);
	RUN_TEST(test_hex_port);
	RUN_TEST(test_bad_line);
	RUN_TEST(test_unknown_key);
	RUN_TEST(test_missing_file);
	return r;
}
