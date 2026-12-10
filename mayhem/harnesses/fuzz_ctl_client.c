/*
 * Fuzz wayvncctl's handling of what the wayvnc control socket sends back
 * (src/ctl-client.c): the response/event stream parser, jsonipc response
 * and event parsing, error printing and the human-readable/JSON printers
 * for version, client-list, output-list and events.
 *
 * Input layout: byte 0 selects the wayvncctl command line (command, and
 * whether --json is given); the rest is what the "server" sends. Per input
 * the harness listens on a private unix socket, a feeder thread accepts the
 * wayvncctl connection, sends the bytes, half-closes and drains the request,
 * while the main thread runs ctl_client_run_command() exactly as
 * wayvncctl's main() does. stdout goes to /dev/null.
 *
 * Kept across inputs on purpose: only the socket path. The SIGINT/SIGTERM
 * handlers that the event-receive loop installs are restored after each
 * input so libFuzzer keeps its own.
 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "ctl-client.h"
#include "option-parser.h"

static char sock_path[108];

struct feed {
	int listen_fd;
	const uint8_t* data;
	size_t size;
};

static void* feeder(void* arg)
{
	struct feed* f = arg;
	int fd = accept(f->listen_fd, NULL, NULL);
	if (fd < 0)
		return NULL; /* listener shut down: wayvncctl never connected */

	size_t sent = 0;
	while (sent < f->size) {
		ssize_t n = send(fd, f->data + sent, f->size - sent, MSG_NOSIGNAL);
		if (n <= 0)
			break;
		sent += n;
	}
	shutdown(fd, SHUT_WR);
	/* Read the request(s) until wayvncctl closes, so close() can't
	 * reset the connection before wayvncctl has read our bytes. */
	char sink[1024];
	while (recv(fd, sink, sizeof(sink), 0) > 0)
		;
	close(fd);
	return NULL;
}

static const struct wv_option wayvncctl_opts[] = {
	{ .positional = "command", .is_subcommand = true },
	{ 'S', "socket", "<path>", "Control socket path." },
	{ 'w', "wait", NULL, "Wait for wayvnc to start up if it's not already running." },
	{ 'r', "reconnect", NULL,
	  "If disconnected while waiting for events, wait for wayvnc to restart." },
	{ 'j', "json", NULL, "Output json on stdout." },
	{ 'V', "version", NULL, "Show version info." },
	{ 'v', "verbose", NULL, "Be more verbose." },
	{ 'h', "help", NULL, "Get help (this text)." },
	{ }
};

/* No "attach": it connects to a Wayland display before talking to wayvnc. */
static const char* const commands[][3] = {
	{ "version" },
	{ "client-list" },
	{ "output-list" },
	{ "event-receive" },
	{ "output-set", "HDMI-A-1" },
	{ "client-disconnect", "1" },
	{ "set-desktop-name", "fuzz" },
	{ "output-cycle" },
	{ "detach" },
	{ "wayvnc-exit" },
};
#define N_COMMANDS (sizeof(commands) / sizeof(commands[0]))

int LLVMFuzzerInitialize(int* argc, char*** argv)
{
	const char* tmp = getenv("TMPDIR");
	if (!tmp || !*tmp)
		tmp = "/tmp";
	char dir[64];
	snprintf(dir, sizeof(dir), "%.40s/wvcliXXXXXX", tmp);
	if (!mkdtemp(dir)) {
		snprintf(dir, sizeof(dir), "/tmp/wvcliXXXXXX");
		if (!mkdtemp(dir))
			abort();
	}
	snprintf(sock_path, sizeof(sock_path), "%s/s", dir);

	int null = open("/dev/null", O_WRONLY);
	if (null >= 0) {
		fflush(stdout);
		dup2(null, STDOUT_FILENO);
		close(null);
	}
	ctl_client_debug_log(false);
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	if (size < 1)
		return -1;
	unsigned sel = data[0];

	struct feed f = { .data = data + 1, .size = size - 1 };
	f.listen_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (f.listen_fd < 0)
		abort();
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	strcpy(addr.sun_path, sock_path);
	unlink(sock_path);
	if (bind(f.listen_fd, (struct sockaddr*)&addr, sizeof(addr)) != 0 ||
	    listen(f.listen_fd, 4) != 0)
		abort();

	pthread_t thread;
	if (pthread_create(&thread, NULL, feeder, &f) != 0)
		abort();

	const char* const* cmd = commands[(sel & 0x7f) % N_COMMANDS];
	const char* argv[8];
	int argc = 0;
	argv[argc++] = "wayvncctl";
	argv[argc++] = "-S";
	argv[argc++] = sock_path;
	if (sel & 0x80)
		argv[argc++] = "--json";
	for (int i = 0; i < 3 && cmd[i]; ++i)
		argv[argc++] = cmd[i];
	argv[argc] = NULL;

	struct sigaction old_int, old_term;
	sigaction(SIGINT, NULL, &old_int);
	sigaction(SIGTERM, NULL, &old_term);

	struct option_parser parser;
	option_parser_init(&parser, wayvncctl_opts);
	if (option_parser_parse(&parser, argc, argv) != 0)
		abort(); /* fixed, valid command lines */

	unsigned flags = option_parser_get_value(&parser, "json")
		? CTL_CLIENT_PRINT_JSON : 0;
	struct ctl_client* ctl = ctl_client_new(sock_path, NULL);
	if (!ctl)
		abort();
	ctl_client_run_command(ctl, &parser, flags);
	ctl_client_destroy(ctl);
	fflush(stdout);

	sigaction(SIGINT, &old_int, NULL);
	sigaction(SIGTERM, &old_term, NULL);

	/* Wakes the feeder if wayvncctl never connected. */
	shutdown(f.listen_fd, SHUT_RDWR);
	pthread_join(thread, NULL);
	close(f.listen_fd);
	unlink(sock_path);
	return 0;
}
