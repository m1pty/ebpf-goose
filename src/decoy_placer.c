#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L

// decoy_placer.c
#include <stdio.h>
#include <sys/types.h>
#include <errno.h>
#include <time.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <utime.h>
#include <sys/xattr.h>
#include <locale.h>
#include <limits.h>
#include <ctype.h>
#include <libgen.h>
#include <sys/random.h>

#define MAX_PATH            4096
#define INITIAL_CHILD_CAP   256

#define DEFAULT_ATTR_KEY    "trusted.decoy"
#define DEFAULT_ATTR_VALUE  "honeypot_file"

#define DEFAULT_TOUCH_ATTR_KEY    "trusted.decoy_touch"
#define DEFAULT_TOUCH_ATTR_VALUE  "1"

static char g_attr_key[128]          = DEFAULT_ATTR_KEY;
static char g_attr_value[256]        = DEFAULT_ATTR_VALUE;
static char g_touch_attr_key[128]    = DEFAULT_TOUCH_ATTR_KEY;
static char g_touch_attr_value[64]   = DEFAULT_TOUCH_ATTR_VALUE;

typedef struct {
	char name[128];
	char type[16];     // "file" / "directory"
	int last_touched;
} decoy_file_t;

typedef struct node {
	char path[MAX_PATH];
	struct node *parent;
	struct node **children;
	size_t child_count;
	size_t child_capacity;
	int depth;
	int decoys_placed;
	decoy_file_t *decoys;
	size_t decoy_count;
} node_t;

/* ------------------------ Utility helpers ------------------------ */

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

// PATH_B is inside PATH_A?
static int is_nested_path(const char *a, const char *b) {
	size_t la = strlen(a);
	size_t lb = strlen(b);

	if (la == 0 || lb == 0) return 0;
	if (strcmp(a, "/") == 0) return (strcmp(b, "/") != 0);

	if (lb < la) return 0;
	if (strncmp(a, b, la) != 0) return 0;

	if (lb == la) return 1;
	if (b[la] == '/') return 1;
	return 0;
}

static int split_parent_and_name(const char *full_path, char parent[MAX_PATH], char name[256]) {
	if (!full_path || !parent || !name) return -1;

	strncpy(parent, full_path, MAX_PATH - 1);
	parent[MAX_PATH - 1] = '\0';

	char *slash = strrchr(parent, '/');
	if (!slash) {
		strcpy(parent, ".");
		strncpy(name, full_path, 255);
		name[255] = '\0';
		return 0;
	}

	strncpy(name, slash + 1, 255);
	name[255] = '\0';

	*slash = '\0';
	if (parent[0] == '\0') strcpy(parent, "/");
	return 0;
}

static int ensure_parent_dirs(const char *dir_path, mode_t mode) {
	char tmp[MAX_PATH];
	strncpy(tmp, dir_path, sizeof(tmp) - 1);
	tmp[sizeof(tmp) - 1] = '\0';

	if (tmp[0] == '\0') return -1;

	for (char *p = tmp + 1; *p; p++) {
		if (*p == '/') {
			*p = '\0';
			if (!path_exists(tmp)) {
				if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -1;
			}
			*p = '/';
		}
	}
	if (!path_exists(tmp)) {
		if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -1;
	}
	return 0;
}

/* ------------------------ RNG helpers ------------------------ */

static int secure_random_bytes(unsigned char *buf, size_t len) {
	if (!buf || len == 0) return -1;

	ssize_t n = getrandom(buf, len, 0);
	if (n == (ssize_t)len) return 0;

	// Fallback на /dev/urandom
	int fd = open("/dev/urandom", O_RDONLY);
	if (fd < 0) return -1;

	size_t off = 0;
	while (off < len) {
		ssize_t r = read(fd, buf + off, len - off);
		if (r <= 0) {
			close(fd);
			return -1;
		}
		off += (size_t)r;
	}
	close(fd);
	return 0;
}

static void bytes_to_hex(const unsigned char *in, size_t in_len, char *out, size_t out_sz) {
	static const char *hex = "0123456789abcdef";
	if (!in || !out || out_sz == 0) return;

	size_t need = in_len * 2 + 1;
	if (out_sz < need) {
		in_len = (out_sz - 1) / 2;
	}

	for (size_t i = 0; i < in_len; i++) {
		out[i * 2]     = hex[(in[i] >> 4) & 0xF];
		out[i * 2 + 1] = hex[in[i] & 0xF];
	}
	out[in_len * 2] = '\0';
}

/*
 * Генерация пары xattr:
 *  key   = trusted.<16 hex>  (8 байт -> 16 hex)
 *  value = <32 hex>          (16 байт -> 32 hex)
 */
static int generate_random_attr_pair_into(char *key_out, size_t key_out_sz,
                                         char *val_out, size_t val_out_sz) {
	unsigned char r1[8];
	unsigned char r2[16];

	if (!key_out || !val_out || key_out_sz == 0 || val_out_sz == 0) return -1;

	if (secure_random_bytes(r1, sizeof(r1)) != 0) return -1;
	if (secure_random_bytes(r2, sizeof(r2)) != 0) return -1;

	char key_sfx[32];
	char val_hex[64];

	bytes_to_hex(r1, sizeof(r1), key_sfx, sizeof(key_sfx));
	bytes_to_hex(r2, sizeof(r2), val_hex, sizeof(val_hex));

	snprintf(key_out, key_out_sz, "trusted.%s", key_sfx);
	snprintf(val_out, val_out_sz, "%s", val_hex);

	return 0;
}

static int generate_random_attr_pair(void) {
	return generate_random_attr_pair_into(
		g_attr_key, sizeof(g_attr_key),
		g_attr_value, sizeof(g_attr_value)
	);
}

static int generate_random_touch_attr_pair(void) {
	return generate_random_attr_pair_into(
		g_touch_attr_key, sizeof(g_touch_attr_key),
		g_touch_attr_value, sizeof(g_touch_attr_value)
	);
}

static int set_mtime_epoch(const char *path, time_t sec) {
	struct timespec ts[2];
	ts[0].tv_sec = sec; ts[0].tv_nsec = 0;
	ts[1].tv_sec = sec; ts[1].tv_nsec = 0;
	return utimensat(AT_FDCWD, path, ts, 0);
}

static int write_small_payload(int fd) {
	const char data[] = "data";
	ssize_t w = write(fd, data, (ssize_t)sizeof(data) - 1);
	return (w > 0) ? 0 : -1;
}

static int set_decoy_xattr_path(const char *path) {
	if (lsetxattr(path, g_attr_key, g_attr_value, strlen(g_attr_value), 0) != 0) {
		return -1;
	}
	return 0;
}

static int set_decoy_xattr_fd(int fd) {
	if (fsetxattr(fd, g_attr_key, g_attr_value, strlen(g_attr_value), 0) != 0) {
		return -1;
	}
	return 0;
}

static int set_touch_xattr_path(const char *path) {
	if (lsetxattr(path, g_touch_attr_key, g_touch_attr_value, strlen(g_touch_attr_value), 0) != 0) {
		return -1;
	}
	return 0;
}

static int set_touch_xattr_fd(int fd) {
	if (fsetxattr(fd, g_touch_attr_key, g_touch_attr_value, strlen(g_touch_attr_value), 0) != 0) {
		return -1;
	}
	return 0;
}

/*
 * ИСПРАВЛЕНИЕ (владение/права):
 *  - добавлены target_uid/target_gid
 *  - права выставляются через fchmod(fd, 0777)
 *  - владение выставляется через fchown(fd, target_uid, target_gid)
 *
 * ДОБАВЛЕНО:
 *  - need_touch: если 1, ставим также TOUCH_ATTR_KEY/TOUCH_ATTR_VALUE
 */
static int create_sparse_with_rules(
	const char *full_path,
	long long size,
	int set_mtime,
	time_t mtime_sec,
	int write_payload,
	uid_t target_uid,
	gid_t target_gid,
	int need_touch
) {
	int fd = open(full_path, O_CREAT | O_EXCL | O_WRONLY, 0777);
	if (fd < 0) return -1;

	(void)fchown(fd, target_uid, target_gid);
	(void)fchmod(fd, 0777);

	if (ftruncate(fd, size) != 0) {
		close(fd);
		unlink(full_path);
		return -1;
	}

	(void)set_decoy_xattr_fd(fd);
	if (need_touch) {
		(void)set_touch_xattr_fd(fd);
	}

	if (write_payload) {
		(void)write_small_payload(fd);
	}

	close(fd);

	if (set_mtime) {
		(void)set_mtime_epoch(full_path, mtime_sec);
	}

	return 0;
}

static int has_prefix(const char *leaf, const char *pfx) {
	size_t lp = strlen(pfx);
	return (strncmp(leaf, pfx, lp) == 0);
}

/* ------------------------ Tree helpers ------------------------ */

static node_t *node_create(const char *path, node_t *parent, int depth) {
	node_t *n = (node_t *)calloc(1, sizeof(node_t));
	if (!n) return NULL;

	strncpy(n->path, path, MAX_PATH - 1);
	n->path[MAX_PATH - 1] = '\0';

	n->parent = parent;
	n->depth = depth;

	n->children = NULL;
	n->child_count = 0;
	n->child_capacity = 0;

	n->decoys_placed = 0;
	n->decoys = NULL;
	n->decoy_count = 0;

	return n;
}

static int node_add_child(node_t *parent, node_t *child) {
	if (!parent || !child) return -1;

	if (parent->child_count >= parent->child_capacity) {
		size_t new_cap = parent->child_capacity ? parent->child_capacity * 2 : INITIAL_CHILD_CAP;
		node_t **tmp = (node_t **)realloc(parent->children, new_cap * sizeof(node_t *));
		if (!tmp) return -1;
		parent->children = tmp;
		parent->child_capacity = new_cap;
	}
	parent->children[parent->child_count++] = child;
	return 0;
}

static void free_tree(node_t *n) {
	if (!n) return;
	for (size_t i = 0; i < n->child_count; i++) {
		free_tree(n->children[i]);
	}
	free(n->children);
	free(n->decoys);
	free(n);
}

static node_t *find_node_by_path(node_t *n, const char *path) {
	if (!n || !path) return NULL;
	if (strcmp(n->path, path) == 0) return n;

	for (size_t i = 0; i < n->child_count; i++) {
		node_t *r = find_node_by_path(n->children[i], path);
		if (r) return r;
	}
	return NULL;
}

static int node_add_decoy(node_t *n, const char *leaf_name, const char *type) {
	if (!n || !leaf_name || !type) return -1;

	for (size_t i = 0; i < n->decoy_count; i++) {
		if (strcmp(n->decoys[i].name, leaf_name) == 0 &&
		    strcmp(n->decoys[i].type, type) == 0) {
			return 0;
		}
	}

	decoy_file_t *tmp = (decoy_file_t *)realloc(n->decoys, (n->decoy_count + 1) * sizeof(decoy_file_t));
	if (!tmp) return -1;
	n->decoys = tmp;

	memset(&n->decoys[n->decoy_count], 0, sizeof(decoy_file_t));
	strncpy(n->decoys[n->decoy_count].name, leaf_name, sizeof(n->decoys[n->decoy_count].name) - 1);
	strncpy(n->decoys[n->decoy_count].type, type, sizeof(n->decoys[n->decoy_count].type) - 1);
	n->decoys[n->decoy_count].last_touched = 0;
	n->decoy_count++;

	n->decoys_placed = 1;
	return 0;
}

/* ------------------------ Build tree + marking ------------------------ */

static void build_tree(node_t *root) {
	if (!root) return;
	if (skip_fs(root->path)) return;

	DIR *d = opendir(root->path);
	if (!d) return;

	struct dirent *e;
	while ((e = readdir(d)) != NULL) {
		if (e->d_name[0] == '.') continue;

		char full[MAX_PATH];
		snprintf(full, sizeof(full), "%s/%s", root->path, e->d_name);

		struct stat st;
		if (lstat(full, &st) != 0) continue;
		if (!S_ISDIR(st.st_mode)) continue;

		node_t *child = node_create(full, root, root->depth + 1);
		if (!child) continue;

		if (node_add_child(root, child) != 0) {
			free(child);
			continue;
		}

		build_tree(child);
	}

	closedir(d);
}

static void mark_decoys(node_t *n, int k) {
	if (!n) return;

	if (n->decoy_count > 0) n->decoys_placed = 1;

	int is_leaf = (n->child_count == 0);

	if (n->parent == NULL) {
		n->decoys_placed = 1;
	} else if (is_leaf) {
		n->decoys_placed = 1;
	} else if (k > 0 && n->depth % k == 0) {
		n->decoys_placed = 1;
	}

	for (size_t i = 0; i < n->child_count; i++) {
		mark_decoys(n->children[i], k);
	}
}

static void resolve_conflicts(node_t *n) {
	if (!n) return;

	for (size_t i = 0; i < n->child_count; i++) {
		node_t *c = n->children[i];
		if (n->decoys_placed && c->decoys_placed && n->decoy_count == 0) {
			n->decoys_placed = 0;
		}
		resolve_conflicts(c);
	}
}

static void find_min_max_name(node_t *n, node_t **min_dir, node_t **max_dir) {
	if (!n || !min_dir || !max_dir || !*min_dir || !*max_dir) return;

	const char *name = strrchr(n->path, '/') ? strrchr(n->path, '/') + 1 : n->path;

	const char *min_name = strrchr((*min_dir)->path, '/') ? strrchr((*min_dir)->path, '/') + 1 : (*min_dir)->path;
	if (strcoll(name, min_name) < 0) *min_dir = n;

	const char *max_name = strrchr((*max_dir)->path, '/') ? strrchr((*max_dir)->path, '/') + 1 : (*max_dir)->path;
	if (strcoll(name, max_name) > 0) *max_dir = n;

	for (size_t i = 0; i < n->child_count; i++) {
		find_min_max_name(n->children[i], min_dir, max_dir);
	}
}

/* ------------------------ Proposed list generation ------------------------ */

static void free_collected(char **items, size_t count) {
	if (!items) return;
	for (size_t i = 0; i < count; i++) free(items[i]);
	free(items);
}

static int str_cmp(const void *a, const void *b) {
	return strcoll(*(const char **)a, *(const char **)b);
}

/*
 * ИСПРАВЛЕНИЕ: most_common_ext теперь считается по ПОЛНОМУ расширению (а не по первому символу).
 * Это необходимо для требования таблицы: "Наиболее частое расширение ... в рамках вхождений файлов текущей директории".
 */
typedef struct {
	char ext[32];
	size_t cnt;
} ext_count_t;

static void ext_to_lower(char *s) {
	for (; *s; s++) *s = (char)tolower((unsigned char)*s);
}

static void update_ext_count(ext_count_t **arr, size_t *n, const char *ext) {
	if (!arr || !n || !ext || ext[0] == '\0') return;

	for (size_t i = 0; i < *n; i++) {
		if (strcmp((*arr)[i].ext, ext) == 0) {
			(*arr)[i].cnt++;
			return;
		}
	}

	ext_count_t *tmp = (ext_count_t *)realloc(*arr, (*n + 1) * sizeof(ext_count_t));
	if (!tmp) return;
	*arr = tmp;

	memset(&(*arr)[*n], 0, sizeof(ext_count_t));
	strncpy((*arr)[*n].ext, ext, sizeof((*arr)[*n].ext) - 1);
	(*arr)[*n].cnt = 1;
	(*n)++;
}

static const char *pick_most_common_ext(ext_count_t *arr, size_t n) {
	if (!arr || n == 0) return NULL;
	size_t best = 0;
	for (size_t i = 1; i < n; i++) {
		if (arr[i].cnt > arr[best].cnt) best = i;
	}
	return arr[best].ext;
}

static void collect_files_dirs(
	const char *path,
	char ***files, size_t *file_count,
	char ***dirs, size_t *dir_count,
	long long *max_size, long long *min_size,
	time_t *max_mtime,
	char **most_common_ext
) {
	*files = NULL;
	*dirs = NULL;
	*file_count = 0;
	*dir_count = 0;
	*max_size = 0;
	*min_size = -1;
	*max_mtime = 0;
	*most_common_ext = NULL;

	ext_count_t *exts = NULL;
	size_t exts_n = 0;

	DIR *d = opendir(path);
	if (!d) return;

	struct dirent *e;
	while ((e = readdir(d)) != NULL) {
		if (e->d_name[0] == '.') continue;

		char full[MAX_PATH];
		snprintf(full, sizeof(full), "%s/%s", path, e->d_name);

		struct stat st;
		if (lstat(full, &st) != 0) continue;

		if (S_ISDIR(st.st_mode)) {
			char **tmp = (char **)realloc(*dirs, (*dir_count + 1) * sizeof(char *));
			if (!tmp) continue;
			*dirs = tmp;
			(*dirs)[*dir_count] = strdup(e->d_name);
			if ((*dirs)[*dir_count]) (*dir_count)++;
			continue;
		}

		if (!S_ISREG(st.st_mode)) continue;

		char **tmp = (char **)realloc(*files, (*file_count + 1) * sizeof(char *));
		if (!tmp) continue;
		*files = tmp;
		(*files)[*file_count] = strdup(e->d_name);
		if ((*files)[*file_count]) (*file_count)++;

		if (st.st_size > *max_size) *max_size = st.st_size;
		if (*min_size == -1 || st.st_size < *min_size) *min_size = st.st_size;
		if (st.st_mtime > *max_mtime) *max_mtime = st.st_mtime;

		const char *dot = strrchr(e->d_name, '.');
		if (dot && dot[1] != '\0') {
			char ext[32];
			strncpy(ext, dot + 1, sizeof(ext) - 1);
			ext[sizeof(ext) - 1] = '\0';
			ext_to_lower(ext);
			update_ext_count(&exts, &exts_n, ext);
		}
	}

	closedir(d);

	if (*file_count > 0) qsort(*files, *file_count, sizeof(char *), str_cmp);
	if (*dir_count > 0) qsort(*dirs, *dir_count, sizeof(char *), str_cmp);

	const char *best = pick_most_common_ext(exts, exts_n);
	if (best) {
		*most_common_ext = strdup(best);
	} else {
		*most_common_ext = strdup("txt");
	}

	free(exts);
}

static void collect_proposed_decoys(node_t *n, FILE *prop_f) {
	if (!n) return;

	if (strcmp(n->path, "__roots__") == 0) {
		for (size_t i = 0; i < n->child_count; i++) {
			collect_proposed_decoys(n->children[i], prop_f);
		}
		return;
	}

	if (n->decoys_placed) {
		char **files = NULL;
		size_t file_count = 0;

		char **dirs = NULL;
		size_t dir_count = 0;

		long long max_size = 0;
		long long min_size = -1;

		time_t max_mtime = 0;
		char *most_common_ext = NULL;

		collect_files_dirs(n->path, &files, &file_count, &dirs, &dir_count,
		                   &max_size, &min_size, &max_mtime, &most_common_ext);

		if (min_size < 0) min_size = 0;
		if (max_size < 0) max_size = 0;

		const char *attractive_words[] = {"report", "passwords", "certificates", "отчёт", "пароли"};
		size_t aw_count = sizeof(attractive_words) / sizeof(attractive_words[0]);

		const char *common_enc_exts[] = {"pdf", "docx", "xlsx", "jpg", "zip"};
		size_t ce_count = sizeof(common_enc_exts) / sizeof(common_enc_exts[0]);

		char full[MAX_PATH];

		/*
		 * По таблице:
		 *  - директория z_* должна иметь "наиболее поздний mtime" => type=directory_latest
		 *  - директория a_* mtime не контролируем => type=directory
		 *  - внутри каждой директории-приманки создаём 1 file_in_dir с ext из common_enc_exts
		 */
		{
			char dir_name[128] = "z_";
			strcat(dir_name, attractive_words[rand() % aw_count]);
			snprintf(full, sizeof(full), "%s/%s", n->path, dir_name);
			if (!path_exists(full)) {
				fprintf(prop_f, "%s:directory_latest\n", full);
				fprintf(prop_f, "%s/honeypot.%s:file_in_dir\n", full, common_enc_exts[rand() % ce_count]);
			}
		}
		{
			char dir_name[128] = "a_";
			strcat(dir_name, attractive_words[rand() % aw_count]);
			snprintf(full, sizeof(full), "%s/%s", n->path, dir_name);
			if (!path_exists(full)) {
				fprintf(prop_f, "%s:directory\n", full);
				fprintf(prop_f, "%s/honeypot.%s:file_in_dir\n", full, common_enc_exts[rand() % ce_count]);
			}
		}

		/*
		 * Файлы-приманки по таблице:
		 *  z_*: ext common_enc, size max+2, mtime max_mtime+1
		 *  y_*: ext most_common, size min-1, mtime epoch(0)
		 *  b_*: ext most_common, size max+1, mtime не контролируется
		 *  a_*: ext common_enc, size min-1, mtime не контролируется
		 */
		{
			char base[128] = "z_";
			strcat(base, attractive_words[rand() % aw_count]);
			snprintf(full, sizeof(full), "%s/%s.%s", n->path, base, common_enc_exts[rand() % ce_count]);
			if (!path_exists(full)) fprintf(prop_f, "%s:file\n", full);
		}
		{
			char base[128] = "y_";
			strcat(base, attractive_words[rand() % aw_count]);
			snprintf(full, sizeof(full), "%s/%s.%s", n->path, base, most_common_ext ? most_common_ext : "txt");
			if (!path_exists(full)) fprintf(prop_f, "%s:file\n", full);
		}
		{
			char base[128] = "b_";
			strcat(base, attractive_words[rand() % aw_count]);
			snprintf(full, sizeof(full), "%s/%s.%s", n->path, base, most_common_ext ? most_common_ext : "txt");
			if (!path_exists(full)) fprintf(prop_f, "%s:file\n", full);
		}
		{
			char base[128] = "a_";
			strcat(base, attractive_words[rand() % aw_count]);
			snprintf(full, sizeof(full), "%s/%s.%s", n->path, base, common_enc_exts[rand() % ce_count]);
			if (!path_exists(full)) fprintf(prop_f, "%s:file\n", full);
		}

		free_collected(files, file_count);
		free_collected(dirs, dir_count);
		free(most_common_ext);
	}

	for (size_t i = 0; i < n->child_count; i++) {
		collect_proposed_decoys(n->children[i], prop_f);
	}
}

/* ------------------------ Create from proposed (таблица) ------------------------ */

/*
 * ИСПРАВЛЕНИЕ (владение/права):
 *  - для каждого создаваемого пути вычисляем владельца/группу родительского каталога
 *  - каталоги: mkdir(0777) + chown/chmod(0777)
 *  - файлы: create_sparse_with_rules(..., uid, gid) выставляет fchown/fchmod(0777)
 *  - main(): umask(0) — чтобы не “урезались” права на этапе создания
 *
 * ДОБАВЛЕНО:
 *  - need_touch: ставим TOUCH_ATTR_* тем объектам, которым нужно периодически обновлять метки времени.
 *
 * ИСПРАВЛЕНИЕ БАГА:
 *  - раньше ставили need_touch = set_mtime, из-за чего и z_* (mtime=max+1), и y_* (mtime=epoch=0) получали TOUCH_ATTR_*.
 *  - теперь: need_touch = (set_mtime == 1 && mtime_sec != 0).
 *    То есть epoch(0) больше не подписывается на обновление.
 */
static int create_from_proposed(const char *prop_file, FILE *backup) {
	FILE *f = fopen(prop_file, "r");
	if (!f) return -1;

	char line[4096];
	while (fgets(line, sizeof(line), f)) {
		char *colon = strchr(line, ':');
		if (!colon) continue;

		*colon = '\0';
		char *full_path = line;
		char *type = colon + 1;
		type[strcspn(type, "\n")] = '\0';

		if (full_path[0] == '\0' || type[0] == '\0') continue;
		if (path_exists(full_path)) continue;

		char parent_dir[MAX_PATH];
		char leaf[256];
		if (split_parent_and_name(full_path, parent_dir, leaf) != 0) continue;

		// Владелец/группа защищаемой директории (по родительскому каталогу целевого пути)
		struct stat pst;
		if (stat(parent_dir, &pst) != 0) {
			continue;
		}
		uid_t target_uid = pst.st_uid;
		gid_t target_gid = pst.st_gid;

		// Статистика по родительскому каталогу (для max/min/max_mtime/most_common_ext)
		char **files = NULL; size_t file_count = 0;
		char **dirs  = NULL; size_t dir_count = 0;
		long long max_size = 0;
		long long min_size = -1;
		time_t max_mtime = 0;
		char *most_common_ext = NULL;

		collect_files_dirs(parent_dir, &files, &file_count, &dirs, &dir_count,
		                   &max_size, &min_size, &max_mtime, &most_common_ext);

		if (min_size < 0) min_size = 0;
		if (max_size < 0) max_size = 0;

		// directory_latest: mtime=max_mtime+1
		if (strcmp(type, "directory_latest") == 0) {
			int need_touch = 1;
			if (mkdir(full_path, 0777) == 0) {
				(void)chown(full_path, target_uid, target_gid);
				(void)chmod(full_path, 0777);

				(void)set_decoy_xattr_path(full_path);
				if (need_touch) (void)set_touch_xattr_path(full_path);

				(void)set_mtime_epoch(full_path, max_mtime + 1);
			}
			goto cleanup;
		}

		// directory: mtime не контролируем
		if (strcmp(type, "directory") == 0) {
			int need_touch = 0;
			if (mkdir(full_path, 0777) == 0) {
				(void)chown(full_path, target_uid, target_gid);
				(void)chmod(full_path, 0777);

				(void)set_decoy_xattr_path(full_path);
				if (need_touch) (void)set_touch_xattr_path(full_path);
			}
			goto cleanup;
		}

		// file_in_dir: произвольный размер/содержимое, ext уже задан в proposed
		if (strcmp(type, "file_in_dir") == 0) {
			unsigned char rb[4];
			long long sz = 1024 * 1024;
			if (secure_random_bytes(rb, sizeof(rb)) == 0) {
				unsigned v = ((unsigned)rb[0] << 24) | ((unsigned)rb[1] << 16) | ((unsigned)rb[2] << 8) | (unsigned)rb[3];
				sz = (long long)(v % (10u * 1024u * 1024u)) + 1; // 1..10MB
			}
			{
				int need_touch = 0;
				(void)create_sparse_with_rules(full_path, sz, 0, 0, 1, target_uid, target_gid, need_touch);
			}
			goto cleanup;
		}

		// file: по префиксу z_/y_/b_/a_ применяем правила таблицы
		if (strcmp(type, "file") == 0) {
			long long sz = 1024 * 1024;
			int set_mtime = 0;
			time_t mtime_sec = 0;

			if (has_prefix(leaf, "z_")) {
				// F(z): size > любого файла каталога (и развести с b_): max+2
				sz = max_size + 2;
				set_mtime = 1;
				mtime_sec = max_mtime + 1;
			} else if (has_prefix(leaf, "y_")) {
				// F(y): min-1 и epoch
				sz = (min_size > 0) ? (min_size - 1) : 0;
				set_mtime = 1;
				mtime_sec = 0; // 01.01.1970
			} else if (has_prefix(leaf, "b_")) {
				// F(b): max+1, mtime не контролируем
				sz = max_size + 1;
			} else if (has_prefix(leaf, "a_")) {
				// F(a): min-1, mtime не контролируем
				sz = (min_size > 0) ? (min_size - 1) : 0;
			}

			// КРИТИЧЕСКОЕ ИСПРАВЛЕНИЕ:
			// - подписываем на touch только те file, у которых mtime контролируется и при этом НЕ epoch(0).
			// - это гарантирует, что y_* (epoch) не будет иметь TOUCH_ATTR_*, а z_* (max+1) будет.
			int need_touch = (set_mtime == 1 && mtime_sec != 0) ? 1 : 0;

			if (create_sparse_with_rules(full_path, sz, set_mtime, mtime_sec, 1, target_uid, target_gid, need_touch) == 0) {
				fwrite(parent_dir, sizeof(char), strlen(parent_dir) + 1, backup);

				size_t one = 1;
				fwrite(&one, sizeof(size_t), 1, backup);

				decoy_file_t dec;
				memset(&dec, 0, sizeof(dec));
				strncpy(dec.name, leaf, sizeof(dec.name) - 1);
				strncpy(dec.type, "file", sizeof(dec.type) - 1);
				dec.last_touched = 0;
				fwrite(&dec, sizeof(decoy_file_t), 1, backup);
			}
			goto cleanup;
		}

cleanup:
		free_collected(files, file_count);
		free_collected(dirs, dir_count);
		free(most_common_ext);
	}

	fclose(f);
	return 0;
}

/* ------------------------ DOT export ------------------------ */

static void export_dot(node_t *n, FILE *f) {
	if (!n) return;

	int show = (n->child_count > 0) || (n->decoys_placed != 0) || (n->decoy_count > 0);
	if (!show) return;

	const char *label_base = strrchr(n->path, '/') ? strrchr(n->path, '/') + 1 : n->path;
	char label[2048];
	snprintf(label, sizeof(label), "%s", label_base);

	if (n->decoy_count > 0) {
		strcat(label, "\\nDecoys:");
		for (size_t i = 0; i < n->decoy_count; i++) {
			char buf[256];
			snprintf(buf, sizeof(buf), "\\n%s (%s)", n->decoys[i].name, n->decoys[i].type);
			strcat(label, buf);
		}
	}

	fprintf(f, "\"%p\" [label=\"%s\", style=filled, fillcolor=%s];\n",
	        (void *)n, label,
	        (n->decoy_count > 0) ? "red" : (n->decoys_placed ? "orange" : "lightgray"));

	for (size_t i = 0; i < n->child_count; i++) {
		node_t *c = n->children[i];
		fprintf(f, "\"%p\" -> \"%p\";\n", (void *)n, (void *)c);
		export_dot(c, f);
	}
}

/* ------------------------ Config: secure checks + JSON ------------------------ */

static int get_parent_dir(const char *path, char out[MAX_PATH]) {
	if (!path || !out) return -1;

	char tmp[MAX_PATH];
	strncpy(tmp, path, sizeof(tmp) - 1);
	tmp[sizeof(tmp) - 1] = '\0';

	char *d = dirname(tmp);
	if (!d) return -1;

	strncpy(out, d, MAX_PATH - 1);
	out[MAX_PATH - 1] = '\0';
	return 0;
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

/*
 * Загружает конфиг.
 * Возвращает:
 *  0  - OK, конфиг полный (ATTR_* + TOUCH_ATTR_*)
 *  1  - OK, ATTR_* загружены, но TOUCH_ATTR_* отсутствуют/битые -> сгенерированы новые TOUCH_ATTR_* (нужно переписать конфиг)
 * -1  - Ошибка: ATTR_* отсутствуют/битые
 */
static int load_config_json_ex(const char *config_path) {
	FILE *f = fopen(config_path, "rb");
	if (!f) return -1;

	if (fseek(f, 0, SEEK_END) != 0) {
		fclose(f);
		return -1;
	}
	long sz = ftell(f);
	if (sz < 0 || sz > 1024 * 1024) {
		fclose(f);
		return -1;
	}
	rewind(f);

	char *buf = (char *)malloc((size_t)sz + 1);
	if (!buf) {
		fclose(f);
		return -1;
	}
	size_t rd = fread(buf, 1, (size_t)sz, f);
	buf[rd] = '\0';
	fclose(f);

	char key[128] = {0};
	char val[256] = {0};

	int ok1 = json_extract_string(buf, "ATTR_KEY", key, sizeof(key));
	int ok2 = json_extract_string(buf, "ATTR_VALUE", val, sizeof(val));

	if (ok1 != 0 || ok2 != 0) {
		free(buf);
		return -1;
	}
	if (strncmp(key, "trusted.", 8) != 0) {
		free(buf);
		return -1;
	}
	if (val[0] == '\0') {
		free(buf);
		return -1;
	}

	strncpy(g_attr_key, key, sizeof(g_attr_key) - 1);
	g_attr_key[sizeof(g_attr_key) - 1] = '\0';

	strncpy(g_attr_value, val, sizeof(g_attr_value) - 1);
	g_attr_value[sizeof(g_attr_value) - 1] = '\0';

	// TOUCH_ATTR_* может отсутствовать в старом конфиге -> тогда генерим новый (случайный) и сигналим, что конфиг надо обновить
	char tkey[128] = {0};
	char tval[64]  = {0};
	int ok3 = json_extract_string(buf, "TOUCH_ATTR_KEY", tkey, sizeof(tkey));
	int ok4 = json_extract_string(buf, "TOUCH_ATTR_VALUE", tval, sizeof(tval));
	free(buf);

	if (ok3 == 0 && ok4 == 0) {
		if (strncmp(tkey, "trusted.", 8) != 0) return 1;
		if (tval[0] == '\0') return 1;

		strncpy(g_touch_attr_key, tkey, sizeof(g_touch_attr_key) - 1);
		g_touch_attr_key[sizeof(g_touch_attr_key) - 1] = '\0';

		strncpy(g_touch_attr_value, tval, sizeof(g_touch_attr_value) - 1);
		g_touch_attr_value[sizeof(g_touch_attr_value) - 1] = '\0';

		return 0;
	}

	// Нет touch-пары или она неполная -> генерим случайную touch-пару
	if (generate_random_touch_attr_pair() != 0) {
		strncpy(g_touch_attr_key, DEFAULT_TOUCH_ATTR_KEY, sizeof(g_touch_attr_key) - 1);
		g_touch_attr_key[sizeof(g_touch_attr_key) - 1] = '\0';
		strncpy(g_touch_attr_value, DEFAULT_TOUCH_ATTR_VALUE, sizeof(g_touch_attr_value) - 1);
		g_touch_attr_value[sizeof(g_touch_attr_value) - 1] = '\0';
	}
	return 1;
}

static int write_config_json_atomic(const char *config_path) {
	char tmp_path[MAX_PATH];
	snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld", config_path, (long)getpid());

	FILE *f = fopen(tmp_path, "wb");
	if (!f) return -1;

	fprintf(
		f,
		"{\n"
		"  \"ATTR_KEY\": \"%s\",\n"
		"  \"ATTR_VALUE\": \"%s\",\n"
	        "  \"TOUCH_ATTR_KEY\": \"%s\",\n"
	        "  \"TOUCH_ATTR_VALUE\": \"%s\"\n"
	        "}\n",
	        g_attr_key, g_attr_value,
	        g_touch_attr_key, g_touch_attr_value);

	if (fclose(f) != 0) {
		unlink(tmp_path);
		return -1;
	}

	(void)chmod(tmp_path, 0600);
	(void)chown(tmp_path, 0, 0);

	if (rename(tmp_path, config_path) != 0) {
		unlink(tmp_path);
		return -1;
	}

	(void)chmod(config_path, 0600);
	(void)chown(config_path, 0, 0);

	return 0;
}

static int load_or_create_config(const char *config_path) {
	char cfg_dir[MAX_PATH];
	if (get_parent_dir(config_path, cfg_dir) != 0) return -1;

	if (!path_exists(cfg_dir)) {
		if (ensure_parent_dirs(cfg_dir, 0700) != 0) return -1;
		(void)chmod(cfg_dir, 0700);
		(void)chown(cfg_dir, 0, 0);
	}

	if (check_secure_dir(cfg_dir) != 0) {
		fprintf(stderr, "Config directory is not secure (must be root:root and not group/other-writable): %s\n", cfg_dir);
		return -1;
	}

	if (!path_exists(config_path)) {
		// Создаём новый конфиг: обе пары (ATTR и TOUCH) генерируются случайно.
		if (generate_random_attr_pair() != 0) {
			strncpy(g_attr_key, DEFAULT_ATTR_KEY, sizeof(g_attr_key) - 1);
			g_attr_key[sizeof(g_attr_key) - 1] = '\0';
			strncpy(g_attr_value, DEFAULT_ATTR_VALUE, sizeof(g_attr_value) - 1);
			g_attr_value[sizeof(g_attr_value) - 1] = '\0';
		}
		if (generate_random_touch_attr_pair() != 0) {
			strncpy(g_touch_attr_key, DEFAULT_TOUCH_ATTR_KEY, sizeof(g_touch_attr_key) - 1);
			g_touch_attr_key[sizeof(g_touch_attr_key) - 1] = '\0';
			strncpy(g_touch_attr_value, DEFAULT_TOUCH_ATTR_VALUE, sizeof(g_touch_attr_value) - 1);
			g_touch_attr_value[sizeof(g_touch_attr_value) - 1] = '\0';
		}

		if (write_config_json_atomic(config_path) != 0) {
			fprintf(stderr, "Failed to create config: %s (%s)\n", config_path, strerror(errno));
			return -1;
		}

		fprintf(stderr, "Config not found, created with randomized ATTR_* and TOUCH_ATTR_*: %s\n", config_path);
		return 0;
	}

	if (check_secure_file_root_root(config_path) != 0) {
		fprintf(stderr, "Config file is not secure (must be root:root, not group/other-writable): %s\n", config_path);
		return -1;
	}

	int rc = load_config_json_ex(config_path);
	if (rc == 0) {
		return 0;
	}

	if (rc == 1) {
		// ATTR_* загружены, TOUCH_ATTR_* перегенерированы -> обновим конфиг, чтобы toucher имел ключи.
		if (write_config_json_atomic(config_path) != 0) {
			fprintf(stderr, "Failed to update config with generated TOUCH_ATTR_*: %s (%s)\n", config_path, strerror(errno));
			return -1;
		}
		fprintf(stderr, "Config updated: added/generated TOUCH_ATTR_* fields.\n");
		return 0;
	}

	// rc == -1: не смогли извлечь ATTR_* -> генерим обе пары и переписываем конфиг
	fprintf(stderr, "Warning: cannot extract ATTR_* from config, generating new randomized pairs and updating config.\n");

	if (generate_random_attr_pair() != 0) {
		strncpy(g_attr_key, DEFAULT_ATTR_KEY, sizeof(g_attr_key) - 1);
		g_attr_key[sizeof(g_attr_key) - 1] = '\0';
		strncpy(g_attr_value, DEFAULT_ATTR_VALUE, sizeof(g_attr_value) - 1);
		g_attr_value[sizeof(g_attr_value) - 1] = '\0';
	}

	if (generate_random_touch_attr_pair() != 0) {
		strncpy(g_touch_attr_key, DEFAULT_TOUCH_ATTR_KEY, sizeof(g_touch_attr_key) - 1);
		g_touch_attr_key[sizeof(g_touch_attr_key) - 1] = '\0';
		strncpy(g_touch_attr_value, DEFAULT_TOUCH_ATTR_VALUE, sizeof(g_touch_attr_value) - 1);
		g_touch_attr_value[sizeof(g_touch_attr_value) - 1] = '\0';
	}

	if (write_config_json_atomic(config_path) != 0) {
		fprintf(stderr, "Failed to update config with randomized values: %s (%s)\n", config_path, strerror(errno));
		return -1;
	}

	return 0;
}

/* ------------------------ Scan existing decoys by xattr ------------------------ */

static int has_decoy_xattr(const char *path) {
	char buf[512];
	ssize_t n = lgetxattr(path, g_attr_key, buf, (ssize_t)sizeof(buf) - 1);
	if (n <= 0) return 0;
	buf[n] = '\0';
	return (strcmp(buf, g_attr_value) == 0);
}

static void scan_existing_decoys_in_tree(node_t *super_root, const char *root_path) {
	if (!super_root || !root_path) return;

	DIR *d = opendir(root_path);
	if (!d) return;

	struct dirent *e;
	while ((e = readdir(d)) != NULL) {
		if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;

		char full[MAX_PATH];
		snprintf(full, sizeof(full), "%s/%s", root_path, e->d_name);

		struct stat st;
		if (lstat(full, &st) != 0) continue;

		if (has_decoy_xattr(full)) {
			char parent_dir[MAX_PATH];
			char leaf[256];
			if (split_parent_and_name(full, parent_dir, leaf) == 0) {
				node_t *parent_node = find_node_by_path(super_root, parent_dir);
				if (parent_node) {
					if (S_ISDIR(st.st_mode)) {
						(void)node_add_decoy(parent_node, leaf, "directory");
					} else if (S_ISREG(st.st_mode)) {
						(void)node_add_decoy(parent_node, leaf, "file");
					}
				}
			}
		}

		if (S_ISDIR(st.st_mode)) {
			if (!skip_fs(full)) {
				scan_existing_decoys_in_tree(super_root, full);
			}
		}
	}

	closedir(d);
}

/* ------------------------ CLI parsing ------------------------ */

static void usage(const char *prog) {
	fprintf(
		stderr,
			"usage: %s --config <config.json> <root1> [root2 ... rootN]\n"
			"notes:\n"
			"  - config.json must be in a root-only directory and owned by root:root\n"
			"  - roots must not be nested\n",
		prog
	);
}

int main(int argc, char **argv) {
	setlocale(LC_ALL, "");
	srand((unsigned int)time(NULL)); // слова-приманки (не безопасность)

	/*
	 * ИСПРАВЛЕНИЕ: гарантируем, что при создании decoy-объектов режим 0777
	 * не будет "урезан" текущим umask.
	 */
	umask(0);

	if (argc < 2) {
		usage(argv[0]);
		return 1;
	}

	const char *config_path = NULL;

	int i = 1;
	while (i < argc) {
		if (strcmp(argv[i], "--config") == 0) {
			if (i + 1 >= argc) {
				usage(argv[0]);
				return 1;
			}
			config_path = argv[i + 1];
			i += 2;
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

	if (load_or_create_config(config_path) != 0) {
		return 1;
	}

	size_t root_cnt = (size_t)(argc - i);
	char **roots = (char **)calloc(root_cnt, sizeof(char *));
	if (!roots) {
		fprintf(stderr, "calloc failed\n");
		return 1;
	}

	size_t real_cnt = 0;
	for (; i < argc; i++) {
		if (!is_dir(argv[i])) {
			fprintf(stderr, "Not a directory: %s\n", argv[i]);
			continue;
		}

		char *rp = realpath(argv[i], NULL);
		if (!rp) {
			fprintf(stderr, "realpath failed for %s: %s\n", argv[i], strerror(errno));
			continue;
		}

		roots[real_cnt++] = rp;
	}

	if (real_cnt == 0) {
		fprintf(stderr, "No valid roots provided.\n");
		free(roots);
		return 1;
	}

	for (size_t a = 0; a < real_cnt; a++) {
		for (size_t b = a + 1; b < real_cnt; b++) {
			if (strcmp(roots[a], roots[b]) == 0) {
				fprintf(stderr, "Duplicate root: %s\n", roots[a]);
				for (size_t t = 0; t < real_cnt; t++) free(roots[t]);
				free(roots);
				return 1;
			}
			if (is_nested_path(roots[a], roots[b]) || is_nested_path(roots[b], roots[a])) {
				fprintf(stderr, "Nested roots are not allowed: '%s' and '%s'\n", roots[a], roots[b]);
				for (size_t t = 0; t < real_cnt; t++) free(roots[t]);
				free(roots);
				return 1;
			}
		}
	}

	node_t *super_root = node_create("__roots__", NULL, 0);
	if (!super_root) {
		fprintf(stderr, "node_create failed\n");
		for (size_t t = 0; t < real_cnt; t++) free(roots[t]);
		free(roots);
		return 1;
	}

	int k = 2;

	for (size_t r = 0; r < real_cnt; r++) {
		node_t *root_node = node_create(roots[r], super_root, 1);
		if (!root_node) continue;

		if (node_add_child(super_root, root_node) != 0) {
			free(root_node);
			continue;
		}

		build_tree(root_node);
		root_node->decoys_placed = 1;
	}

	for (size_t r = 0; r < real_cnt; r++) {
		scan_existing_decoys_in_tree(super_root, roots[r]);
	}

	for (size_t r = 0; r < super_root->child_count; r++) {
		mark_decoys(super_root->children[r], k);
		resolve_conflicts(super_root->children[r]);
		super_root->children[r]->decoys_placed = 1;
	}

	node_t *min_dir = super_root->child_count ? super_root->children[0] : NULL;
	node_t *max_dir = min_dir;
	if (min_dir && max_dir) {
		for (size_t r = 0; r < super_root->child_count; r++) {
			find_min_max_name(super_root->children[r], &min_dir, &max_dir);
		}
	}

	FILE *prop_f = fopen("proposed_decoys.txt", "w");
	if (prop_f) {
		for (size_t r = 0; r < super_root->child_count; r++) {
			collect_proposed_decoys(super_root->children[r], prop_f);
		}
		fclose(prop_f);
	}

	printf("Config: %s\nATTR_KEY=%s\nATTR_VALUE=%s\nTOUCH_ATTR_KEY=%s\nTOUCH_ATTR_VALUE=%s\n",
	       config_path, g_attr_key, g_attr_value, g_touch_attr_key, g_touch_attr_value);

	printf("Edit proposed_decoys.txt if needed, then press Enter to generate decoys...\n");
	(void)getchar();

	FILE *backup = fopen("/etc/decoy_backup.bin", "wb");
	if (backup) {
		(void)create_from_proposed("proposed_decoys.txt", backup);
		fclose(backup);
	} else {
		fprintf(stderr, "cannot open /etc/decoy_backup.bin: %s\n", strerror(errno));
	}

	FILE *dot = fopen("tree.dot", "w");
	if (dot) {
		fprintf(dot, "digraph FS { rankdir=TB; node [shape=box];\n");
		export_dot(super_root, dot);
		fprintf(dot, "}\n");
		fclose(dot);
		(void)system("dot -Tsvg tree.dot -o tree.svg");
		printf("Generated tree.svg\n");
	}

	free_tree(super_root);

	for (size_t t = 0; t < real_cnt; t++) free(roots[t]);
	free(roots);

	return 0;
}
