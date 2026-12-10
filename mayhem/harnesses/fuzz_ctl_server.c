/*
 * Fuzz wayvnc's JSON-IPC control socket server (src/ctl-server.c, the server
 * side of wayvncctl) through its public entry point: a real control socket
 * created by ctl_server_new(), with the fuzz input written to it by a
 * connected unix-socket client. This reaches client_read(), the jansson
 * stream parser, jsonipc_request_parse_new(), parse_command() and every
 * cmd_*_new() argument parser, ctl_server_dispatch_cmd() and the response
 * queue/send path.
 *
 * Per input: create the server on a private socket path, connect, write the
 * input, shut down the write side, and run wayvnc's aml main loop until the
 * server closes the connection (on EOF, or after an error response). The
 * server is then destroyed, so no state carries over between inputs.
 * The ctl_server_actions callbacks are minimal stand-ins for wayvnc's main.c
 * (which needs a live Wayland compositor): they return fixed results.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>

#include <aml.h>
#include <neatvnc.h>

#include "ctl-server.h"

static struct aml* aml;
static char sock_path[108];

struct fake_client {
	int id;
};
static struct fake_client fake_clients[2] = { { 1 }, { 2 } };

static struct cmd_response* on_attach(struct ctl* ctl, const char* display,
		int display_fd, enum image_source_type type, const char* name)
{
	if (display_fd >= 0)
		close(display_fd);
	return cmd_failed("cannot attach in the fuzzer");
}

static struct cmd_response* on_detach(struct ctl* ctl)
{
	return cmd_ok();
}

static struct cmd_response* on_output_cycle(struct ctl* ctl,
		enum output_cycle_direction direction)
{
	return cmd_ok();
}

static struct cmd_response* on_output_switch(struct ctl* ctl,
		const char* output_name)
{
	if (strcmp(output_name, "HDMI-A-1") == 0)
		return cmd_ok();
	return cmd_failed("No such output \"%s\"", output_name);
}

static struct cmd_response* on_disconnect_client(struct ctl* ctl,
		const char* id)
{
	char* end;
	long n = strtol(id, &end, 10);
	if (*end == '\0' && (n == 1 || n == 2))
		return cmd_ok();
	return cmd_failed("No such client with id \"%s\"", id);
}

static struct cmd_response* on_set_desktop_name(struct ctl* ctl,
		const char* name)
{
	return cmd_ok();
}

static struct cmd_response* on_wayvnc_exit(struct ctl* ctl)
{
	return cmd_ok();
}

static struct ctl_server_client* client_next(struct ctl* ctl,
		struct ctl_server_client* prev)
{
	if (!prev)
		return (struct ctl_server_client*)&fake_clients[0];
	if (prev == (struct ctl_server_client*)&fake_clients[0])
		return (struct ctl_server_client*)&fake_clients[1];
	return NULL;
}

static void client_info(const struct ctl_server_client* client,
		struct ctl_server_client_info* info)
{
	const struct fake_client* c = (const struct fake_client*)client;
	info->id = c->id;
	if (c->id == 1) {
		struct sockaddr_in* in = (struct sockaddr_in*)&info->address_storage;
		in->sin_family = AF_INET;
		in->sin_port = htons(5900);
		in->sin_addr.s_addr = htonl(0x7f000001);
		info->username = "user";
		info->seat = "seat0";
	} else {
		info->address_storage.ss_family = AF_UNIX;
	}
}

static int get_output_list(struct ctl* ctl, struct ctl_server_output** outputs)
{
	*outputs = calloc(2, sizeof(**outputs));
	snprintf((*outputs)[0].name, sizeof((*outputs)[0].name), "HDMI-A-1");
	snprintf((*outputs)[0].description, sizeof((*outputs)[0].description), "Monitor");
	(*outputs)[0].width = 1920;
	(*outputs)[0].height = 1080;
	(*outputs)[0].captured = true;
	snprintf((*outputs)[0].power, sizeof((*outputs)[0].power), "ON");
	snprintf((*outputs)[1].name, sizeof((*outputs)[1].name), "DP-1");
	snprintf((*outputs)[1].power, sizeof((*outputs)[1].power), "OFF");
	return 2;
}

static const struct ctl_server_actions actions = {
	.on_attach = on_attach,
	.on_detach = on_detach,
	.on_output_cycle = on_output_cycle,
	.on_output_switch = on_output_switch,
	.on_disconnect_client = on_disconnect_client,
	.on_set_desktop_name = on_set_desktop_name,
	.on_wayvnc_exit = on_wayvnc_exit,
	.client_next = client_next,
	.client_info = client_info,
	.get_output_list = get_output_list,
};

int LLVMFuzzerInitialize(int* argc, char*** argv)
{
	nvnc_set_log_level(NVNC_LOG_PANIC);

	aml = aml_new();
	if (!aml)
		abort();
	aml_set_default(aml);

	const char* tmp = getenv("TMPDIR");
	if (!tmp || !*tmp)
		tmp = "/tmp";
	char dir[64];
	snprintf(dir, sizeof(dir), "%.40s/wvctlXXXXXX", tmp);
	if (!mkdtemp(dir)) {
		snprintf(dir, sizeof(dir), "/tmp/wvctlXXXXXX");
		if (!mkdtemp(dir))
			abort();
	}
	snprintf(sock_path, sizeof(sock_path), "%s/s", dir);
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	struct ctl* server = ctl_server_new(sock_path, &actions);
	if (!server)
		abort();

	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		abort();
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	strcpy(addr.sun_path, sock_path);
	if (connect(fd, (struct sockaddr*)&addr, sizeof(addr)) != 0)
		abort();

	size_t sent = 0;
	bool write_open = true;
	char sink[4096];
	for (;;) {
		if (write_open && sent < size) {
			ssize_t n = send(fd, data + sent, size - sent,
					MSG_NOSIGNAL | MSG_DONTWAIT);
			if (n > 0)
				sent += n;
			else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)
				write_open = false;
		}
		if (write_open && sent == size) {
			shutdown(fd, SHUT_WR);
			write_open = false;
		}

		/* Drain whatever the server has answered so far; EOF means
		 * the server closed the connection and the input is done. */
		ssize_t r;
		while ((r = recv(fd, sink, sizeof(sink), MSG_DONTWAIT)) > 0)
			;
		if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK))
			break;

		/* The server always watches the connection for reading and
		 * has unread data or EOF pending, so this cannot block
		 * forever unless the server itself stops making progress. */
		aml_poll(aml, -1);
		aml_dispatch(aml);
	}

	close(fd);
	ctl_server_destroy(server);
	/* Let aml release the handlers stopped by the destroy. */
	aml_poll(aml, 0);
	aml_dispatch(aml);
	return 0;
}
