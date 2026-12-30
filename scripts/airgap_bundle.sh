#!/usr/bin/env bash
# AEGIS Air-Gapped Offline Deployment Bundle Kit (Linux / macOS)
# Builds/saves all production Docker images + configs + SHA-256 manifest for offline transfer,
# and verifies + loads them on an air-gapped host.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

PROD_COMPOSE="${REPO_ROOT}/docker-compose.prod.yml"
CADDYFILE="${REPO_ROOT}/deploy/Caddyfile"
ENV_EXAMPLE="${REPO_ROOT}/.env.example"
MODELS_DIR="${REPO_ROOT}/models"

LOCAL_IMAGES=(
  "aegis/guard-proxy:latest"
  "aegis/blue-core:latest"
  "aegis/soc-dashboard:latest"
)

UPSTREAM_IMAGES=(
  "redis:7-alpine"
  "qdrant/qdrant:v1.13.4"
  "caddy:2-alpine"
)

LLM_IMAGE="ghcr.io/ggml-org/llama.cpp:server-cuda"

usage() {
  cat <<'EOF'
AEGIS Air-Gapped Deployment Bundle Kit

Usage:
  scripts/airgap_bundle.sh export [options]
  scripts/airgap_bundle.sh load   [options]

Export options:
  --output <dir>       Output bundle directory (default: ./dist/aegis-airgap-bundle)
  --include-models     Copy ./models/*.gguf into <output>/models/
  --skip-llm-image     Omit ghcr.io/ggml-org/llama.cpp:server-cuda from the image archive
  --no-compress        Save uncompressed aegis-images.tar instead of aegis-images.tar.gz
  --dry-run            Validate inputs and print planned actions without running Docker save
  -h, --help           Show this help message

Load options:
  --input <dir>        Input bundle directory (default: ./dist/aegis-airgap-bundle)
  --skip-verify        Skip SHA256SUMS.txt verification (not recommended)
  --dry-run            Validate bundle layout and print planned load/bring-up commands
  -h, --help           Show this help message
EOF
}

sha256_file() {
  local target="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$target" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$target" | awk '{print tolower($1)}'
  else
    echo "ERROR: Neither sha256sum nor shasum is installed." >&2
    exit 1
  fi
}

cmd_export() {
  local output_dir="${REPO_ROOT}/dist/aegis-airgap-bundle"
  local include_models="false"
  local skip_llm_image="false"
  local compress="true"
  local dry_run="false"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --output)
        [[ $# -ge 2 ]] || { echo "ERROR: --output requires a directory path" >&2; exit 2; }
        output_dir="$2"
        shift 2
        ;;
      --include-models)
        include_models="true"
        shift
        ;;
      --skip-llm-image)
        skip_llm_image="true"
        shift
        ;;
      --no-compress)
        compress="false"
        shift
        ;;
      --dry-run)
        dry_run="true"
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        echo "ERROR: Unknown export option: $1" >&2
        usage >&2
        exit 2
        ;;
    esac
  done

  for required in "$PROD_COMPOSE" "$CADDYFILE" "$ENV_EXAMPLE"; do
    if [[ ! -f "$required" ]]; then
      echo "ERROR: Required file missing: $required" >&2
      exit 1
    fi
  done

  local archive_name="aegis-images.tar.gz"
  if [[ "$compress" == "false" ]]; then
    archive_name="aegis-images.tar"
  fi

  local all_images=("${LOCAL_IMAGES[@]}" "${UPSTREAM_IMAGES[@]}")
  if [[ "$skip_llm_image" == "false" ]]; then
    all_images+=("$LLM_IMAGE")
  fi

  echo "[AEGIS airgap export]"
  echo "  Repo root:       ${REPO_ROOT}"
  echo "  Output dir:      ${output_dir}"
  echo "  Image archive:   ${archive_name}"
  echo "  Include models:  ${include_models}"
  echo "  Skip LLM image:  ${skip_llm_image}"
  echo "  Images (${#all_images[@]}):"
  for img in "${all_images[@]}"; do
    echo "    - ${img}"
  done

  if [[ "$dry_run" == "true" ]]; then
    echo "[DRY-RUN] Would build local production images via: docker compose -f docker-compose.prod.yml build"
    echo "[DRY-RUN] Would pull upstream images and save ${#all_images[@]} images to ${output_dir}/${archive_name}"
    echo "[DRY-RUN] Would copy docker-compose.prod.yml, deploy/Caddyfile, .env.example and generate SHA256SUMS.txt"
    if [[ "$include_models" == "true" ]]; then
      echo "[DRY-RUN] Would copy ${MODELS_DIR}/*.gguf (if present) into ${output_dir}/models/"
    fi
    return 0
  fi

  if ! command -v docker >/dev/null 2>&1; then
    echo "ERROR: docker CLI is required for export." >&2
    exit 1
  fi

  mkdir -p "${output_dir}/deploy"

  echo "Building local production images..."
  (
    cd "$REPO_ROOT"
    UPSTREAM_URL="${UPSTREAM_URL:-http://upstream:8080}" \
    REDIS_PASSWORD="${REDIS_PASSWORD:-placeholder-build-only}" \
    SOC_API_KEY="${SOC_API_KEY:-placeholder-build-only}" \
    SESSION_SECRET="${SESSION_SECRET:-placeholder-build-only}" \
      docker compose -f "$PROD_COMPOSE" build
  )

  echo "Pulling upstream images..."
  for img in "${UPSTREAM_IMAGES[@]}"; do
    docker pull "$img"
  done
  if [[ "$skip_llm_image" == "false" ]]; then
    docker pull "$LLM_IMAGE"
  fi

  echo "Saving Docker image archive (${output_dir}/${archive_name})..."
  if [[ "$compress" == "true" ]]; then
    docker save "${all_images[@]}" | gzip -c > "${output_dir}/${archive_name}"
  else
    docker save -o "${output_dir}/${archive_name}" "${all_images[@]}"
  fi

  cp "$PROD_COMPOSE" "${output_dir}/docker-compose.prod.yml"
  cp "$CADDYFILE" "${output_dir}/deploy/Caddyfile"
  cp "$ENV_EXAMPLE" "${output_dir}/.env.example"

  local manifest_files=(
    "$archive_name"
    "docker-compose.prod.yml"
    "deploy/Caddyfile"
    ".env.example"
  )

  if [[ "$include_models" == "true" ]]; then
    mkdir -p "${output_dir}/models"
    shopt -s nullglob
    local gguf_files=("${MODELS_DIR}"/*.gguf)
    shopt -u nullglob
    if [[ ${#gguf_files[@]} -eq 0 ]]; then
      echo "WARNING: No .gguf files found in ${MODELS_DIR}; skipping model copy."
    else
      for model_path in "${gguf_files[@]}"; do
        local base_name
        base_name="$(basename "$model_path")"
        echo "Copying model: ${base_name}"
        cp "$model_path" "${output_dir}/models/${base_name}"
        manifest_files+=("models/${base_name}")
      done
    fi
  fi

  echo "Generating SHA256SUMS.txt..."
  : > "${output_dir}/SHA256SUMS.txt"
  for rel in "${manifest_files[@]}"; do
    local digest
    digest="$(sha256_file "${output_dir}/${rel}")"
    printf '%s  %s\n' "$digest" "$rel" >> "${output_dir}/SHA256SUMS.txt"
  done

  echo "Air-gap bundle exported successfully to: ${output_dir}"
}

cmd_load() {
  local input_dir="${REPO_ROOT}/dist/aegis-airgap-bundle"
  local skip_verify="false"
  local dry_run="false"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --input)
        [[ $# -ge 2 ]] || { echo "ERROR: --input requires a directory path" >&2; exit 2; }
        input_dir="$2"
        shift 2
        ;;
      --skip-verify)
        skip_verify="true"
        shift
        ;;
      --dry-run)
        dry_run="true"
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        echo "ERROR: Unknown load option: $1" >&2
        usage >&2
        exit 2
        ;;
    esac
  done

  local archive_path=""
  if [[ -f "${input_dir}/aegis-images.tar.gz" ]]; then
    archive_path="${input_dir}/aegis-images.tar.gz"
  elif [[ -f "${input_dir}/aegis-images.tar" ]]; then
    archive_path="${input_dir}/aegis-images.tar"
  fi

  echo "[AEGIS airgap load]"
  echo "  Input dir:       ${input_dir}"
  echo "  Skip verify:     ${skip_verify}"
  echo "  Image archive:   ${archive_path:-<auto-detect aegis-images.tar[.gz]>}"

  if [[ "$dry_run" == "true" ]]; then
    echo "[DRY-RUN] Would verify ${input_dir}/SHA256SUMS.txt"
    echo "[DRY-RUN] Would run: docker load -i ${archive_path:-${input_dir}/aegis-images.tar.gz}"
    echo "[DRY-RUN] Next steps on air-gapped host:"
    echo "  cd \"${input_dir}\""
    echo "  cp .env.example .env   # set UPSTREAM_URL, REDIS_PASSWORD, SOC_API_KEY, ADMIN_PASSWORD, SESSION_SECRET"
    echo "  docker compose -f docker-compose.prod.yml up -d --no-build --pull never"
    return 0
  fi

  if [[ ! -d "$input_dir" ]]; then
    echo "ERROR: Input directory not found: ${input_dir}" >&2
    exit 1
  fi
  if [[ -z "$archive_path" ]]; then
    echo "ERROR: Neither aegis-images.tar.gz nor aegis-images.tar found in ${input_dir}" >&2
    exit 1
  fi

  if [[ "$skip_verify" == "false" ]]; then
    local sums_file="${input_dir}/SHA256SUMS.txt"
    if [[ ! -f "$sums_file" ]]; then
      echo "ERROR: SHA256SUMS.txt not found in ${input_dir} (pass --skip-verify to bypass)" >&2
      exit 1
    fi
    echo "Verifying SHA-256 checksums..."
    while IFS= read -r line || [[ -n "$line" ]]; do
      line="${line%$'\r'}"
      [[ -z "$line" ]] && continue
      local expected rel actual
      if [[ ! "$line" =~ ^([0-9a-fA-F]{64})[[:space:]]+\*?(.+)$ ]]; then
        echo "ERROR: Malformed SHA256SUMS.txt line: ${line}" >&2
        exit 1
      fi
      expected="$(printf '%s' "${BASH_REMATCH[1]}" | tr '[:upper:]' '[:lower:]')"
      rel="${BASH_REMATCH[2]}"
      if [[ "$rel" == /* || "$rel" =~ (^|/)\.\.(/|$) || "$rel" == *\\* ]]; then
        echo "ERROR: Unsafe relative path in SHA256SUMS.txt: ${rel}" >&2
        exit 1
      fi
      if [[ ! -f "${input_dir}/${rel}" ]]; then
        echo "ERROR: Missing file listed in SHA256SUMS.txt: ${rel}" >&2
        exit 1
      fi
      actual="$(sha256_file "${input_dir}/${rel}")"
      if [[ "$actual" != "$expected" ]]; then
        echo "ERROR: SHA-256 mismatch for ${rel} (expected ${expected}, got ${actual})" >&2
        exit 1
      fi
      echo "  OK  ${rel}"
    done < "$sums_file"
  fi

  if ! command -v docker >/dev/null 2>&1; then
    echo "ERROR: docker CLI is required for load." >&2
    exit 1
  fi

  echo "Loading Docker images from ${archive_path}..."
  docker load -i "$archive_path"

  cat <<EOF

Air-gap images loaded successfully.
Bring up AEGIS offline with:
  cd "${input_dir}"
  cp .env.example .env
  # Edit .env: set UPSTREAM_URL, REDIS_PASSWORD, SOC_API_KEY, ADMIN_PASSWORD, SESSION_SECRET
  docker compose -f docker-compose.prod.yml up -d --no-build --pull never
EOF
}

main() {
  if [[ $# -lt 1 ]]; then
    usage >&2
    exit 2
  fi
  local subcmd="$1"
  shift
  case "$subcmd" in
    export)
      cmd_export "$@"
      ;;
    load)
      cmd_load "$@"
      ;;
    -h|--help|help)
      usage
      ;;
    *)
      echo "ERROR: Unknown command: ${subcmd}" >&2
      usage >&2
      exit 2
      ;;
  esac
}

main "$@"
