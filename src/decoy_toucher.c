// decoy_toucher.c
#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <ctype.h>
#include <dirent.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/xattr.h>
#include <time.h>
#include <fcntl.h>
#include <limits.h>

#define MAX_PATH 4096

// Дефолты только как fallback (в норме берём из config)
#define DEFAULT_ATTR_KEY          "trusted.decoy"
#define DEFAULT_ATTR_VALUE        "honeypot_file"
#define DEFAULT_TOUCH_ATTR_KEY    "trusted.decoy_touch"
#define DEFAULT_TOUCH_ATTR_VALUE  "1"

static char g_attr_key[128]        = DEFAULT_ATTR_KEY;
static char g_attr_value[256]      = DEFAULT_ATTR_VALUE;
static char g_touch_attr_key[128]  = DEFAULT_TOUCH_ATTR_KEY;
static char g_touch_attr_value[256]= DEFAULT_TOUCH_ATTR_VALUE;

static int g_verbose = 0;

/* ------------------------ helpers: secure path checks ------------------------ */

static int path_exists(const char *p) {
	struct stat st;
	return (lstat(p, &st) == 0);
}

static int is_dir(const char *p) {
	struct stat st;
	if (stat(p, &st) != 0) return 0;
	return S_ISDIR(st.st_mode);
}

static int skip_fs(const char *p) {
	return !strcmp(p, "/proc") ||
	       !strcmp(p, "/sys")  ||
	       !strcmp(p, "/dev")  ||
	       !strcmp(p, "/run")  ||
	       !strcmp(p, "/snap");
}

static int check_secure_dir(const char *dir_path) {
	struct stat st;
	if (stat(dir_path, &st) != 0) return -1;

	if (!S_ISDIR(st.st_mode)) return -1;
	if (st.st_uid != 0 || st.st_gid != 0) return -1;
	if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0) return -1;
	return 0;
}

static int check_secure_file_root_root(const char *file_path) {
	struct stat st;
	if (stat(file_path, &st) != 0) return -1;

	if (!S_ISREG(st.st_mode)) return -1;
	if (st.st_uid != 0 || st.st_gid != 0) return -1;
	if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0) return -1;
	return 0;
}

static int get_parent_dir(const char *path, char out[MAX_PATH]) {
	if (!path || !out) return -1;

	char tmp[MAX_PATH];
	strncpy(tmp, path, sizeof(tmp) - 1);
	tmp[sizeof(tmp) - 1] = '\0';

	char *slash = strrchr(tmp, '/');
	if (!slash) {
		strcpy(out, ".");
		return 0;
	}
	if (slash == tmp) {
		strcpy(out, "/");
		return 0;
	}
	*slash = '\0';
	strncpy(out, tmp, MAX_PATH - 1);
	out[MAX_PATH - 1] = '\0';
	return 0;
}

/* ------------------------ JSON parsing (minimal) ------------------------ */

static int json_extract_string(const char *json, const char *key, char *out, size_t out_sz) {
	if (!json || !key || !out || out_sz == 0) return -1;

	char pattern[128];
	snprintf(pattern, sizeof(pattern), "\"%s\"", key);

	const char *p = strstr(json, pattern);
	if (!p) return -1;

	p += strlen(pattern);
	while (*p && isspace((unsigned char)*p)) p++;
	if (*p != ':') return -1;
	p++;
	while (*p && isspace((unsigned char)*p)) p++;
	if (*p != '"') return -1;
	p++;

	const char *start = p;
	while (*p && *p != '"') p++;
	if (*p != '"') return -1;

	size_t len = (size_t)(p - start);
	if (len >= out_sz) len = out_sz - 1;
	memcpy(out, start, len);
	out[len] = '\0';
	return 0;
}

static int load_config_json(const char *config_path) {
	FILE *f = fopen(config_path, "rb");
	if (!f) return -1;

	if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
	long sz = ftell(f);
	if (sz < 0 || sz > 1024 * 1024) { fclose(f); return -1; }
	rewind(f);

	char *buf = (char *)malloc((size_t)sz + 1);
	if (!buf) { fclose(f); return -1; }
	size_t rd = fread(buf, 1, (size_t)sz, f);
	buf[rd] = '\0';
	fclose(f);

	char k1[128]={0}, v1[256]={0}, k2[128]={0}, v2[256]={0};

	int ok1 = json_extract_string(buf, "ATTR_KEY", k1, sizeof(k1));
	int ok2 = json_extract_string(buf, "ATTR_VALUE", v1, sizeof(v1));
	int ok3 = json_extract_string(buf, "TOUCH_ATTR_KEY", k2, sizeof(k2));
	int ok4 = json_extract_string(buf, "TOUCH_ATTR_VALUE", v2, sizeof(v2));

	free(buf);

	if (ok1 || ok2 || ok3 || ok4) return -1;

	if (strncmp(k1, "trusted.", 8) != 0) return -1;
	if (strncmp(k2, "trusted.", 8) != 0) return -1;
	if (v1[0] == '\0' || v2[0] == '\0') return -1;

	strncpy(g_attr_key, k1, sizeof(g_attr_key) - 1);
	g_attr_key[sizeof(g_attr_key) - 1] = '\0';
	strncpy(g_attr_value, v1, sizeof(g_attr_value) - 1);
	g_attr_value[sizeof(g_attr_value) - 1] = '\0';

	strncpy(g_touch_attr_key, k2, sizeof(g_touch_attr_key) - 1);
	g_touch_attr_key[sizeof(g_touch_attr_key) - 1] = '\0';
	strncpy(g_touch_attr_value, v2, sizeof(g_touch_attr_value) - 1);
	g_touch_attr_value[sizeof(g_touch_attr_value) - 1] = '\0';

	return 0;
}

static int load_config_secure(const char *config_path) {
	char cfg_dir[MAX_PATH];
	if (get_parent_dir(config_path, cfg_dir) != 0) {
		fprintf(stderr, "cannot get config parent dir\n");
		return -1;
	}

	if (!path_exists(config_path)) {
		fprintf(stderr, "config not found: %s\n", config_path);
		return -1;
	}

	if (check_secure_dir(cfg_dir) != 0) {
		fprintf(stderr, "Config directory is not secure (root:root, no g/o-w): %s\n", cfg_dir);
		return -1;
	}
	if (check_secure_file_root_root(config_path) != 0) {
		fprintf(stderr, "Config file is not secure (root:root, no g/o-w): %s\n", config_path);
		return -1;
	}

	if (load_config_json(config_path) != 0) {
		fprintf(stderr, "Failed to parse config: %s\n", config_path);
		return -1;
	}
	return 0;
}

/* ------------------------ xattr match ------------------------ */

static int xattr_equals(const char *path, const char *key, const char *expected) {
	char buf[512];
	ssize_t n = lgetxattr(path, key, buf, (ssize_t)sizeof(buf) - 1);
	if (n <= 0) return 0;
	buf[n] = '\0';
	return (strcmp(buf, expected) == 0);
}

static int is_target_for_touch(const char *path)
{
	if (!xattr_equals(path, g_attr_key, g_attr_value)) return 0;
	if (!xattr_equals(path, g_touch_attr_key, g_touch_attr_value)) return 0;
	return 1;
}

/* ------------------------ update atime only ------------------------ */

static int bump_atime_now(const char *path)
{
	// Обновляем atime, mtime не трогаем.
	// Это минимизирует шум для детектора и исключает влияние на "mtime-паттерны".
	struct timespec ts[2];
	ts[0].tv_sec  = time(NULL);
	ts[0].tv_nsec = 0;
	ts[1].tv_sec  = 0;
	ts[1].tv_nsec = UTIME_OMIT;

	if (utimensat(AT_FDCWD, path, ts, 0) != 0) {
		return -1;
	}
	return 0;
}

/* ------------------------ traversal ------------------------ */

static void touch_walk(const char *root) {
	if (!root || root[0] == '\0') return;
	if (skip_fs(root)) return;

	DIR *d = opendir(root);
	if (!d) return;

	struct dirent *e;
	while ((e = readdir(d)) != NULL) {
		if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;

		char full[MAX_PATH];
		int n = snprintf(full, sizeof(full), "%s/%s", root, e->d_name);
		if (n <= 0 || n >= (int)sizeof(full)) continue;

		struct stat st;
		if (lstat(full, &st) != 0) continue;

		// Если это целевой объект — bump atime
		if (S_ISREG(st.st_mode) || S_ISDIR(st.st_mode)) {
			if (is_target_for_touch(full)) {
				if (bump_atime_now(full) == 0) {
					if (g_verbose) fprintf(stderr, "[touch] %s\n", full);
				} else {
					if (g_verbose) fprintf(stderr, "[touch-fail] %s: %s\n", full, strerror(errno));
				}
			}
		}

		// Рекурсивно в директории (не следуем по ссылкам — lstat + S_ISDIR)
		if (S_ISDIR(st.st_mode)) {
			if (!skip_fs(full)) touch_walk(full);
		}
	}

	closedir(d);
}

/* ------------------------ CLI ------------------------ */

static void usage(const char *prog) {
	fprintf(stderr,
		"usage:\n"
		"  %s --config <conf.json> [--verbose] <root1> [root2 ...]\n"
		"\n"
		"notes:\n"
		"  - run as root (systemd service)\n"
		"  - touches ONLY objects where:\n"
		"      ATTR_KEY == ATTR_VALUE AND TOUCH_ATTR_KEY == TOUCH_ATTR_VALUE\n",
		prog);
}

int main(int argc, char **argv) {
	const char *config_path = NULL;

	int i = 1;
	while (i < argc) {
		if (strcmp(argv[i], "--config") == 0) {
			if (i + 1 >= argc) { usage(argv[0]); return 1; }
			config_path = argv[i + 1];
			i += 2;
			continue;
		}
		if (strcmp(argv[i], "--verbose") == 0) {
			g_verbose = 1;
			i++;
			continue;
		}
		break;
	}

	if (!config_path) {
		config_path = "/etc/decoy_placer/decoy_config.json";
	}

	if (i >= argc) {
		usage(argv[0]);
		return 1;
	}

	if (geteuid() != 0) {
		fprintf(stderr, "must be run as root (euid=0)\n");
		return 1;
	}

	if (load_config_secure(config_path) != 0) {
		return 1;
	}

	if (g_verbose) {
		fprintf(stderr, "Loaded config: %s\n", config_path);
		fprintf(stderr, "ATTR_KEY=%s\nATTR_VALUE=%s\n", g_attr_key, g_attr_value);
		fprintf(stderr, "TOUCH_ATTR_KEY=%s\nTOUCH_ATTR_VALUE=%s\n", g_touch_attr_key, g_touch_attr_value);
	}

	for (; i < argc; i++) {
		if (!is_dir(argv[i])) {
			if (g_verbose) fprintf(stderr, "skip (not dir): %s\n", argv[i]);
			continue;
		}
		char *rp = realpath(argv[i], NULL);
		if (!rp) {
			if (g_verbose) fprintf(stderr, "realpath failed: %s: %s\n", argv[i], strerror(errno));
			continue;
		}
		touch_walk(rp);
		free(rp);
	}

	return 0;
}
