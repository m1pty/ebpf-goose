#!/usr/bin/env bash
# mock_fs.sh — генератор ОБШИРНОЙ файловой системы под тесты ransomware/eBPF
#
# Гарантии:
#  - реальная глубина дерева попадает в диапазон [min_depth..max_depth]
#  - создаёт минимум target_files файлов (обычно чуть больше)
#  - имена поддиректорий уникальные -> нет "схлопывания" дерева
#
# Usage:
#   ./mock_fs.sh <root> <min_depth> <max_depth> <target_files> [min_subdirs] [max_subdirs] [min_files_per_dir] [max_files_per_dir] [spike_prob] [spike_extra_dirs] [seed]
#
# Примеры:
#   rm -rf ./test-dir
#   ./mock_fs.sh ./test-dir 5 10 5000  2 5  20 60  3 6  123
#
set -euo pipefail

die(){ echo "[-] $*" >&2; exit 2; }
is_int(){ [[ "${1:-}" =~ ^-?[0-9]+$ ]]; }

seed_rng() {
  local seed="${1:-}"
  [[ -n "$seed" ]] && RANDOM=$((seed % 32768))
}

rand_between(){ # inclusive
  local lo="$1" hi="$2"
  ((hi < lo)) && die "rand_between: hi < lo ($hi < $lo)"
  echo $(( lo + (RANDOM % (hi - lo + 1)) ))
}

# --- ransomware-ish extensions ---
EXT_TEXT=(txt rtf csv conf ini cfg yaml yml json xml sql log md tex)
EXT_DOCS=(doc docx xls xlsx ppt pptx pdf odt ods odp)
EXT_MEDIA=(jpg jpeg png gif tiff bmp raw heic mp3 wav flac mp4 mov mkv avi)
EXT_ARCH=(zip rar 7z tar gz bz2 xz)
EXT_DB=(db sqlite mdb accdb)
EXT_KEYS=(pem key pfx crt)

pick() { local -n a="$1"; echo "${a[$((RANDOM % ${#a[@]}))]}"; }

write_text() {
  local path="$1"
  {
    echo "id=$RANDOM"
    echo "user=user$((RANDOM%500))"
    echo "ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    for _ in {1..25}; do echo "line $RANDOM $RANDOM $RANDOM"; done
  } > "$path"
}

write_bin() {
  local path="$1" size="$2"
  head -c "$size" /dev/urandom > "$path"
}

gen_one_file() {
  local dir="$1"
  local base="file_$((RANDOM%100000000))"
  local kind=$((RANDOM % 100))
  local ext path

  if (( kind < 35 )); then
    ext="$(pick EXT_TEXT)"; path="${dir}/${base}.${ext}"
    write_text "$path"
  elif (( kind < 65 )); then
    ext="$(pick EXT_DOCS)"; path="${dir}/${base}.${ext}"
    write_bin "$path" "$(rand_between 2048 65536)"
  elif (( kind < 85 )); then
    ext="$(pick EXT_MEDIA)"; path="${dir}/${base}.${ext}"
    write_bin "$path" "$(rand_between 4096 262144)"
  elif (( kind < 95 )); then
    ext="$(pick EXT_ARCH)"; path="${dir}/${base}.${ext}"
    write_bin "$path" "$(rand_between 1024 131072)"
  else
    if (( RANDOM % 2 == 0 )); then
      ext="$(pick EXT_DB)"; path="${dir}/${base}.${ext}"
      write_bin "$path" "$(rand_between 4096 131072)"
    else
      ext="$(pick EXT_KEYS)"; path="${dir}/${base}.${ext}"
      write_text "$path"
    fi
  fi
}

main() {
  local root="${1:-./test-dir}"
  local min_depth="${2:-5}"
  local max_depth="${3:-10}"
  local target_files="${4:-5000}"

  local min_subdirs="${5:-2}"
  local max_subdirs="${6:-5}"

  local min_files_dir="${7:-20}"
  local max_files_dir="${8:-60}"

  local spike_prob="${9:-3}"          # %
  local spike_extra_dirs="${10:-6}"   # add N dirs
  local seed="${11:-}"

  is_int "$min_depth" || die "min_depth must be int"
  is_int "$max_depth" || die "max_depth must be int"
  is_int "$target_files" || die "target_files must be int"
  is_int "$min_subdirs" || die "min_subdirs must be int"
  is_int "$max_subdirs" || die "max_subdirs must be int"
  is_int "$min_files_dir" || die "min_files_per_dir must be int"
  is_int "$max_files_dir" || die "max_files_per_dir must be int"
  is_int "$spike_prob" || die "spike_prob must be int"
  is_int "$spike_extra_dirs" || die "spike_extra_dirs must be int"

  (( min_depth >= 1 )) || die "min_depth >= 1"
  (( max_depth >= min_depth )) || die "max_depth must be >= min_depth"
  (( target_files >= 1000 )) || die "target_files must be >= 1000 (по твоему требованию)"
  (( min_subdirs >= 1 )) || die "min_subdirs must be >= 1"
  (( max_subdirs >= min_subdirs )) || die "max_subdirs must be >= min_subdirs"
  (( min_files_dir >= 1 )) || die "min_files_per_dir must be >= 1"
  (( max_files_dir >= min_files_dir )) || die "max_files_per_dir must be >= min_files_per_dir"
  (( spike_prob >= 0 && spike_prob <= 100 )) || die "spike_prob 0..100"
  (( spike_extra_dirs >= 0 )) || die "spike_extra_dirs >= 0"

  seed_rng "$seed"
  mkdir -p "$root"

  echo "[*] generating FS at: $root"
  echo "    depth: $min_depth..$max_depth"
  echo "    target_files: $target_files"
  echo "    subdirs/dir: $min_subdirs..$max_subdirs (spike ${spike_prob}% +${spike_extra_dirs})"
  echo "    files/dir:   $min_files_dir..$max_files_dir"
  [[ -n "$seed" ]] && echo "    seed=$seed"

  # Выбираем реальную глубину в диапазоне, чтобы не было "случайно 4"
  local real_depth
  real_depth="$(rand_between "$min_depth" "$max_depth")"
  echo "    chosen_real_depth=$real_depth"

  # Строим каркас дерева (BFS), гарантируя глубину real_depth и умеренную ширину
  # Затем наполняем файлами до target_files, распределяя по всем директориям.
  local -a dirs=("$root")
  local -a newdirs=()
  local dir_counter=0

  for ((depth=1; depth<real_depth; depth++)); do
    newdirs=()
    for d in "${dirs[@]}"; do
      local n
      n="$(rand_between "$min_subdirs" "$max_subdirs")"
      if (( spike_prob > 0 )) && (( RANDOM % 100 < spike_prob )); then
        n=$((n + spike_extra_dirs))
      fi

      for ((i=1; i<=n; i++)); do
        dir_counter=$((dir_counter + 1))
        # Уникальные имена -> нет коллизий и "схлопывания"
        local sub="${d}/d${depth}_$dir_counter"
        mkdir -p "$sub"
        newdirs+=("$sub")
      done
    done
    dirs=("${newdirs[@]}")
  done

  # Собираем все директории для заполнения файлами
  mapfile -t all_dirs < <(find "$root" -type d)

  # Сначала сделаем "много файлов везде" базово, чтобы распределение было правдоподобным
  local files_created=0
  for d in "${all_dirs[@]}"; do
    local k
    k="$(rand_between "$min_files_dir" "$max_files_dir")"
    for ((i=1; i<=k; i++)); do
      gen_one_file "$d"
    done
  done
  files_created="$(find "$root" -type f | wc -l)"

  # Если всё ещё меньше target_files — дозаливаем равномерно
  while (( files_created < target_files )); do
    local idx=$((RANDOM % ${#all_dirs[@]}))
    gen_one_file "${all_dirs[$idx]}"
    files_created=$((files_created + 1))
  done

  echo "[*] done."
  echo "    dirs:  $(find "$root" -type d | wc -l)"
  echo "    files: $(find "$root" -type f | wc -l)"
  echo "    max_dir_depth(NF): $(find "$root" -type d | awk -F/ '{print NF}' | sort -n | tail -n 1)"
}

main "$@"
