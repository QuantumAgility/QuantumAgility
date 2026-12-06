#!/usr/bin/env bash
# Release image'ını temiz bir Git commit'inden üretir ve kaynağını doğrular.
#
# - Build context `git archive <commit>` çıktısıdır: izlenmeyen, ignore edilmiş veya yerel
#   değiştirilmiş hiçbir dosya (.env, raporlar, anahtarlar, deploy/network-policy.json) build'e girmez.
# - Önbelleksiz (--no-cache) build alınır; önceki geliştirme build'lerinin cache katmanları kullanılmaz.
# - Image içindeki BUILD-MANIFEST.json'daki source_commit ve source_tree_sha256 değerleri, burada
#   git archive üzerinden hesaplanan değerlerle eşleşmezse script başarısız olur.
# - Runtime içerik denetimi çalıştırılır.
#
# Kullanım: tools/release_build.sh <git-ref> <image-tag>
#   ör.     tools/release_build.sh v0.18.1-rc1 quantumagility:0.18.1-rc1
set -euo pipefail
REF="${1:?git ref required}"
TAG="${2:?image tag required}"
REPO="$(git rev-parse --show-toplevel)"
COMMIT="$(git -C "${REPO}" rev-parse --verify "${REF}^{commit}")"
CTX="$(mktemp -d -t qa-release-XXXXXX)"
trap 'rm -rf "${CTX}"' EXIT

echo "== source: ${REF} -> ${COMMIT}"
git -C "${REPO}" archive --format=tar "${COMMIT}" | tar -x -C "${CTX}"
read -r EXPECTED_TREE EXPECTED_FILES < <(python3 "${CTX}/tools/source_digest.py" "${CTX}")
echo "   tree sha256=${EXPECTED_TREE} files=${EXPECTED_FILES}"

echo "== build (no cache, clean context)"
docker build --no-cache --target runtime --build-arg SOURCE_COMMIT="${COMMIT}" -t "${TAG}" "${CTX}"

echo "== provenance check"
docker run --rm --network none --entrypoint cat "${TAG}" /app/BUILD-MANIFEST.json > "${CTX}/manifest.json"
python3 - "${CTX}/manifest.json" "${COMMIT}" "${EXPECTED_TREE}" "${EXPECTED_FILES}" <<'EOF'
import json, sys
manifest, commit, tree, files = json.load(open(sys.argv[1])), sys.argv[2], sys.argv[3], int(sys.argv[4])
problems = []
if manifest["source_commit"] != commit: problems.append(f"source_commit {manifest['source_commit']} != {commit}")
if manifest["source_tree_sha256"]["sha256"] != tree: problems.append("source tree digest differs from git archive (a tracked file was excluded or changed)")
if manifest["source_tree_sha256"]["files"] != files: problems.append(f"file count {manifest['source_tree_sha256']['files']} != {files}")
if problems:
    print("\n".join(problems)); sys.exit(1)
print(f"   manifest matches commit {commit[:12]} and tree {tree[:12]} ({files} files)")
EOF

echo "== runtime content check"
"${CTX}/tools/check_runtime_image.sh" "${TAG}"
echo "== image"
docker image inspect "${TAG}" --format '   id={{.Id}} created={{.Created}}'
echo "release build ok: ${TAG}"
