#!/bin/sh
# Regenerate the API contract artefacts from the Rust code (the single source of truth):
#   1. openapi.json                 helm-agent openapi (built in Docker through dev.sh)
#   2. pwa/src/api/schema.d.ts      TypeScript types, `bunx openapi-typescript` (bun on the host, no node needed)
#   3. clients/kotlin/              Kotlin client, openapitools/openapi-generator-cli (Docker)
#
#   sh agent-rs/gen.sh               all three
#   GEN_ONLY=openapi sh agent-rs/gen.sh   (or ts, kotlin; space separated)
#
# Run it after any change to a dto.rs or a #[utoipa::path]; commit the three outputs together.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
host_dir=$( (cd "$here" && pwd -W) 2>/dev/null || echo "$here")
only=${GEN_ONLY:-"openapi ts kotlin"}
TS_GEN=openapi-typescript@7.4.4
KOTLIN_GEN=openapitools/openapi-generator-cli:v7.10.0

wants() { case " $only " in *" $1 "*) return 0;; *) return 1;; esac; }

if wants openapi; then
  tmp="$here/openapi.json.tmp"
  sh "$here/dev.sh" gen run -q --locked -p helm-agent -- openapi > "$tmp"
  # A failed build prints nothing on stdout: never replace the contract with an empty file.
  head -c 1 "$tmp" | grep -q '{' || { echo "gen.sh: openapi output is not JSON" >&2; rm -f "$tmp"; exit 1; }
  mv "$tmp" "$here/openapi.json"
  echo "openapi.json: $(grep -c '"operationId"' "$here/openapi.json") operations"
fi

if wants ts; then
  mkdir -p "$here/pwa/src/api"
  (cd "$here" && bunx --bun "$TS_GEN" openapi.json -o pwa/src/api/schema.d.ts)
fi

if wants kotlin; then
  rm -rf "$here/clients/kotlin"
  mkdir -p "$here/clients/kotlin"
  MSYS_NO_PATHCONV=1 docker run --rm -v "$host_dir:/local" "$KOTLIN_GEN" generate \
    -i /local/openapi.json -g kotlin -o /local/clients/kotlin \
    --additional-properties=packageName=dev.helm.api,library=jvm-okhttp4,serializationLibrary=kotlinx_serialization,enumPropertyNaming=UPPERCASE,sortParamsByRequiredFlag=true \
    --global-property=apiDocs=false,modelDocs=false,apiTests=false,modelTests=false >/dev/null
  echo "clients/kotlin: $(find "$here/clients/kotlin" -name '*.kt' | wc -l | tr -d ' ') Kotlin files"
fi
