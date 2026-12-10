/*
 * Fuzz wayvnc's hand-written command-line parser (option-parser.c, used by
 * both wayvnc and wayvncctl). The input is split on NUL bytes into argv;
 * the first byte picks which binary's option table is used. The tables are
 * copies of the ones in src/main.c and src/wayvncctl.c.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "option-parser.h"

static const struct wv_option wayvnc_opts[] = {
	{ .positional = "address", .help = "An address to listen on.",
	  .default_ = "localhost", .is_repeating = true },
	{ 'a', "desktop", NULL, "Capture all outputs." },
	{ 'C', "config", "<path>", "Select a config file." },
	{ 'd', "disable-input", NULL, "Disable all remote input." },
	{ 'D', "detached", NULL, "Start detached from a compositor." },
	{ 'e', "exit-on-disconnect", NULL, "Exit when last client disconnects." },
	{ 'f', "max-fps", "<fps>", "Set rate limit.", .default_ = "30" },
	{ 'F', "log-filter", "<string>", "Set log filter." },
	{ 'g', "gpu", NULL, "Enable features that need GPU." },
	{ 'h', "help", NULL, "Get help (this text)." },
	{ 'k', "keyboard", "<layout>[-<variant>]",
	  "Select keyboard layout with an optional variant." },
	{ 'L', "log-level", "<level>",
	  "Set log level. The levels are: error, warning, info, debug trace and quiet.",
	  .default_ = "warning" },
	{ 'n', "name", "<name>", "Set the desktop name.", .default_ = "WayVNC" },
	{ 'o', "output", "<name>", "Select output to capture." },
	{ 'p', "show-performance", NULL, "Show performance counters." },
	{ 'q', "with-quirks", NULL, "Enable compatibility mode" },
	{ 'r', "render-cursor", NULL, "Enable overlay cursor rendering." },
	{ 'R', "disable-resizing", NULL, "Disable automatic resizing." },
	{ 's', "seat", "<name>", "Select seat by name." },
	{ 'S', "socket", "<path>", "Control socket path." },
	{ 't', "transient-seat", NULL, "Use transient seat." },
	{ 'T', "toplevel", "<identifier>", "Capture a toplevel" },
	{ 'u', "unix-socket", NULL, "Create unix domain socket." },
	{ 'v', "verbose", NULL, "Be more verbose. Same as setting --log-level=info" },
	{ 'V', "version", NULL, "Show version info." },
	{ 'w', "websocket", NULL, "Create a websocket." },
	{ 'x', "external-listener-fd", NULL,
	  "The address is a pre-bound file descriptor.", },
	{ }
};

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

/* wayvncctl's sub-command parser shape (see ctl_client_init_cmd_parser). */
static const struct wv_option subcmd_opts[] = {
	{ .positional = "output-name" },
	{ 'h', "help", NULL, "Display this help text" },
	{ 0, "show", "<event-name>", "Display details about the given event" },
	{ 0, "id", "<id>", "client id" },
	{ 0, "display", "<name>", "display" },
	{ }
};

#define MAX_ARGS 64

static FILE* devnull;

int LLVMFuzzerInitialize(int* argc, char*** argv)
{
	devnull = fopen("/dev/null", "w");
	return 0;
}

static void query_all(struct option_parser* p, const struct wv_option* opts)
{
	for (const struct wv_option* o = opts;
	     o->short_opt || o->long_opt || o->positional; ++o) {
		const char* name = o->long_opt ? o->long_opt : o->positional;
		if (name) {
			(void)option_parser_get_value(p, name);
			(void)option_parser_get_value_no_default(p, name);
			for (int i = 0; i < 4; ++i)
				(void)option_parser_get_value_with_offset(p, name, i);
		}
		if (o->short_opt) {
			char s[2] = { o->short_opt, 0 };
			(void)option_parser_get_value(p, s);
		}
	}
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	if (size < 1)
		return -1;
	unsigned sel = data[0] % 3;
	data++;
	size--;

	char* buf = malloc(size + 1);
	memcpy(buf, data, size);
	buf[size] = '\0';

	const char* argv[MAX_ARGS + 1];
	int argc = 0;
	argv[argc++] = "wayvnc";
	size_t start = 0;
	for (size_t i = 0; i <= size && argc < MAX_ARGS; ++i) {
		if (i == size || buf[i] == '\0') {
			if (i != size || i > start)
				argv[argc++] = buf + start;
			start = i + 1;
		}
	}
	argv[argc] = NULL;

	const struct wv_option* opts = sel == 0 ? wayvnc_opts :
		sel == 1 ? wayvncctl_opts : subcmd_opts;

	struct option_parser parser;
	option_parser_init(&parser, opts);
	if (option_parser_parse(&parser, argc, argv) == 0) {
		query_all(&parser, opts);
		if (sel == 1 && parser.remaining_argc > 0) {
			struct option_parser sub;
			option_parser_init(&sub, subcmd_opts);
			if (option_parser_parse(&sub, parser.remaining_argc,
					parser.remaining_argv) == 0)
				query_all(&sub, subcmd_opts);
			option_parser_print_usage(&sub, devnull);
			option_parser_print_options(&sub, devnull);
		}
	}
	option_parser_print_usage(&parser, devnull);
	option_parser_print_arguments(&parser, devnull);
	option_parser_print_options(&parser, devnull);

	free(buf);
	return 0;
}
