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

#define MAX_PATH            4096
#define INITIAL_CHILD_CAP   256

// ВАЖНО: user.* виден обычному пользователю. Если вы хотите скрыть метку от ransomware без root,
// лучше использовать trusted.* (потребуются права root на установку xattr).
// Оставляю ваш исходный ключ, чтобы изменения были минимальными.
#define ATTR_KEY            "user.decoy"
#define ATTR_VALUE          "honeypot_file"

typedef struct {
	char name[128];
	char type[16];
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

static int skip_fs(const char *p) {
	return !strcmp(p, "/proc") ||
	       !strcmp(p, "/sys")  ||
	       !strcmp(p, "/dev")  ||
	       !strcmp(p, "/run")  ||
	       !strcmp(p, "/snap");
}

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

		if (root->child_count >= root->child_capacity) {
			size_t new_cap = root->child_capacity ? root->child_capacity * 2 : INITIAL_CHILD_CAP;
			node_t **tmp = (node_t **)realloc(root->children, new_cap * sizeof(node_t *));
			if (!tmp) {
				free(child);
				continue;
			}
			root->children = tmp;
			root->child_capacity = new_cap;
		}

		root->children[root->child_count++] = child;
		build_tree(child);
	}

	closedir(d);
}

static void mark_decoys(node_t *n, int k) {
	if (!n) return;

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
		if (n->decoys_placed && c->decoys_placed) {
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

static int str_cmp(const void *a, const void *b) {
	return strcoll(*(const char **)a, *(const char **)b);
}

static void collect_files_dirs(
	const char *path,
	char ***files, size_t *file_count,
	char ***dirs, size_t *dir_count,
	long long *max_size, long long *min_size,
	time_t *max_mtime,
	char **most_common_ext,
	size_t *ext_counts
) {
	*files = NULL;
	*dirs = NULL;
	*file_count = 0;
	*dir_count = 0;
	*max_size = 0;
	*min_size = -1;
	*max_mtime = 0;
	memset(ext_counts, 0, 256 * sizeof(size_t));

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

		char *ext = strrchr(e->d_name, '.');
		if (ext && ext[1] != '\0') {
			ext++;
			size_t idx = (size_t)(unsigned char)ext[0];
			ext_counts[idx]++;
		}
	}

	closedir(d);

	if (*file_count > 0) qsort(*files, *file_count, sizeof(char *), str_cmp);
	if (*dir_count > 0) qsort(*dirs, *dir_count, sizeof(char *), str_cmp);

	size_t max_ext_count = 0;
	char max_ext_char = '\0';
	for (size_t i = 0; i < 256; i++) {
		if (ext_counts[i] > max_ext_count) {
			max_ext_count = ext_counts[i];
			max_ext_char = (char)i;
		}
	}

	if (max_ext_char) {
		*most_common_ext = (char *)malloc(2);
		if (*most_common_ext) {
			(*most_common_ext)[0] = max_ext_char;
			(*most_common_ext)[1] = '\0';
		}
	} else {
		*most_common_ext = strdup("txt");
	}
}

static void free_collected(char **items, size_t count) {
	if (!items) return;
	for (size_t i = 0; i < count; i++) free(items[i]);
	free(items);
}

static int create_decoy_dir(
	const char *path,
	const char *base_name,
	int set_latest_mtime,
	time_t latest_mtime,
	char *out_name
) {
	char name[128];
	strncpy(name, base_name, sizeof(name) - 1);
	name[sizeof(name) - 1] = '\0';

	int suffix = 0;

	while (1) {
		char full[MAX_PATH];
		snprintf(full, sizeof(full), "%s/%s", path, name);

		struct stat st;
		if (lstat(full, &st) != 0) {
			if (mkdir(full, 0755) == 0) {
				(void)setxattr(full, ATTR_KEY, ATTR_VALUE, strlen(ATTR_VALUE), 0);

				if (set_latest_mtime) {
					struct timespec ts[2] = {
						{ latest_mtime + 1, 0 },
						{ latest_mtime + 1, 0 }
					};
					(void)utimensat(AT_FDCWD, full, ts, 0);
				}

				// FIX: out_name может быть NULL (например, при создании из proposed)
				if (out_name) {
					strcpy(out_name, name);
				}

				return 0;
			}
			return -1;
		}

		suffix++;
		snprintf(name, sizeof(name), "%s_%d", base_name, suffix);
	}

	return -1;
}

static int create_sparse_decoy(
	const char *path,
	const char *base_name,
	const char *ext,
	long long size,
	int set_latest_mtime,
	time_t latest_mtime,
	char *out_name
) {
	char name[128];
	snprintf(name, sizeof(name), "%s.%s", base_name, ext);

	int suffix = 0;
	char full[MAX_PATH];

	while (1) {
		snprintf(full, sizeof(full), "%s/%s", path, name);

		struct stat st;
		if (lstat(full, &st) != 0) break;

		suffix++;
		snprintf(name, sizeof(name), "%s_%d.%s", base_name, suffix, ext);
	}

	int fd = open(full, O_CREAT | O_WRONLY | O_EXCL, 0644);
	if (fd == -1) return -1;

	if (ftruncate(fd, size) == -1) {
		close(fd);
		unlink(full);
		return -1;
	}

	(void)fsetxattr(fd, ATTR_KEY, ATTR_VALUE, strlen(ATTR_VALUE), 0);
	close(fd);

	if (set_latest_mtime) {
		struct utimbuf ut = { latest_mtime + 1, latest_mtime + 1 };
		(void)utime(full, &ut);
	}

	// FIX: out_name может быть NULL
	if (out_name) {
		strcpy(out_name, name);
	}

	return 0;
}

/* ---------- Proposed list generation (как в исходнике) ---------- */

static void collect_proposed_decoys(node_t *n, FILE *prop_f) {
	if (!n) return;

	if (n->decoys_placed) {
		char **files = NULL;
		size_t file_count = 0;

		char **dirs = NULL;
		size_t dir_count = 0;

		long long max_size = 0;
		long long min_size = -1;

		time_t max_mtime = 0;
		char *most_common_ext = NULL;
		size_t ext_counts[256] = {0};

		collect_files_dirs(n->path, &files, &file_count, &dirs, &dir_count,
		                   &max_size, &min_size, &max_mtime, &most_common_ext, ext_counts);

		if (min_size == -1) min_size = 0;
		if (max_size == 0) max_size = 1024LL * 1024;

		const char *attractive_words[] = {"report", "passwords", "certificates", "отчёт", "пароли"};
		size_t aw_count = sizeof(attractive_words) / sizeof(char *);

		const char *common_enc_exts[] = {"pdf", "docx", "xlsx", "jpg", "zip"};
		size_t ce_count = sizeof(common_enc_exts) / sizeof(char *);

		char full[MAX_PATH];

		char max_dir_base[128] = "z_";
		strcat(max_dir_base, attractive_words[rand() % aw_count]);
		snprintf(full, sizeof(full), "%s/%s", n->path, max_dir_base);
		fprintf(prop_f, "%s:directory\n", full);

		char min_dir_base[128] = "a_";
		strcat(min_dir_base, attractive_words[rand() % aw_count]);
		snprintf(full, sizeof(full), "%s/%s", n->path, min_dir_base);
		fprintf(prop_f, "%s:directory\n", full);

		char max_file_base[128] = "z_";
		strcat(max_file_base, attractive_words[rand() % aw_count]);
		snprintf(full, sizeof(full), "%s/%s.%s", n->path, max_file_base, common_enc_exts[rand() % ce_count]);
		fprintf(prop_f, "%s:file\n", full);

		char second_file_base[128] = "y_";
		strcat(second_file_base, attractive_words[rand() % aw_count]);
		snprintf(full, sizeof(full), "%s/%s.%s", n->path, second_file_base, most_common_ext ? most_common_ext : "txt");
		fprintf(prop_f, "%s:file\n", full);

		char penult_file_base[128] = "b_";
		strcat(penult_file_base, attractive_words[rand() % aw_count]);
		snprintf(full, sizeof(full), "%s/%s.%s", n->path, penult_file_base, most_common_ext ? most_common_ext : "txt");
		fprintf(prop_f, "%s:file\n", full);

		char min_file_base[128] = "a_";
		strcat(min_file_base, attractive_words[rand() % aw_count]);
		snprintf(full, sizeof(full), "%s/%s.%s", n->path, min_file_base, common_enc_exts[rand() % ce_count]);
		fprintf(prop_f, "%s:file\n", full);

		free_collected(files, file_count);
		free_collected(dirs, dir_count);
		free(most_common_ext);
	}

	for (size_t i = 0; i < n->child_count; i++) {
		collect_proposed_decoys(n->children[i], prop_f);
	}
}

/* ---------- Создание строго по proposed_decoys.txt ---------- */

static int create_dir_exact(const char *full_path) {
	if (mkdir(full_path, 0755) != 0) {
		return -1;
	}
	(void)lsetxattr(full_path, ATTR_KEY, ATTR_VALUE, strlen(ATTR_VALUE), 0);
	return 0;
}

static int create_file_sparse_exact(const char *full_path, long long size) {
	int fd = open(full_path, O_CREAT | O_EXCL | O_WRONLY, 0644);
	if (fd < 0) return -1;

	if (ftruncate(fd, size) != 0) {
		close(fd);
		unlink(full_path);
		return -1;
	}

	(void)fsetxattr(fd, ATTR_KEY, ATTR_VALUE, strlen(ATTR_VALUE), 0);
	close(fd);
	return 0;
}

static int split_parent_and_name(const char *full_path, char parent[MAX_PATH], char name[256]) {
	if (!full_path || !parent || !name) return -1;

	strncpy(parent, full_path, MAX_PATH - 1);
	parent[MAX_PATH - 1] = '\0';

	char *slash = strrchr(parent, '/');
	if (!slash) {
		// нет '/', считаем текущий каталог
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

		char parent_dir[MAX_PATH];
		char leaf[256];
		if (split_parent_and_name(full_path, parent_dir, leaf) != 0) continue;

		if (strcmp(type, "directory") == 0) {
			(void)create_dir_exact(full_path);
			continue;
		}

		if (strcmp(type, "file") == 0) {
			// Размер оставляем как в исходной логике: 1MB.
			if (create_file_sparse_exact(full_path, 1024LL * 1024) == 0) {
				// backup: сохраняем parent_dir и одну запись decoy_file_t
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
			continue;
		}
	}

	fclose(f);
	return 0;
}

/* ---------- DOT export / free ---------- */

static void export_dot(node_t *n, FILE *f) {
	if (!n) return;

	int show = (n->child_count > 0) || (n->decoys_placed != 0);
	if (!show) return;

	const char *label_base = strrchr(n->path, '/') ? strrchr(n->path, '/') + 1 : n->path;
	char label[2048];
	snprintf(label, sizeof(label), "%s", label_base);

	fprintf(f, "\"%p\" [label=\"%s\", style=filled, fillcolor=%s];\n",
	        (void *)n, label, n->decoys_placed ? "red" : "lightgray");

	for (size_t i = 0; i < n->child_count; i++) {
		node_t *c = n->children[i];
		fprintf(f, "\"%p\" -> \"%p\";\n", (void *)n, (void *)c);
		export_dot(c, f);
	}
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

int main(int argc, char **argv) {
	if (argc < 2) {
		printf("usage: %s <root>\n", argv[0]);
		return 1;
	}

	setlocale(LC_ALL, "");
	srand((unsigned int)time(NULL));

	int k = 2;

	node_t *root = node_create(argv[1], NULL, 0);
	if (!root) {
		fprintf(stderr, "node_create failed\n");
		return 1;
	}

	build_tree(root);
	mark_decoys(root, k);
	resolve_conflicts(root);
	root->decoys_placed = 1;

	node_t *min_dir = root;
	node_t *max_dir = root;
	find_min_max_name(root, &min_dir, &max_dir);

	FILE *prop_f = fopen("proposed_decoys.txt", "w");
	if (prop_f) {
		collect_proposed_decoys(root, prop_f);
		fclose(prop_f);
	}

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
		export_dot(root, dot);
		fprintf(dot, "}\n");
		fclose(dot);
		(void)system("dot -Tsvg tree.dot -o tree.svg");
		printf("Generated tree.svg\n");
	}

	free_tree(root);
	return 0;
}
