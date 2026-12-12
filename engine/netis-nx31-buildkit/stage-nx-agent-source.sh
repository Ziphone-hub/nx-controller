#!/usr/bin/env bash
set -euo pipefail

[ "$#" -eq 2 ] || [ "$#" -eq 3 ] || exit 1
source_dir="$1"
destination="$2"
command="${3:-nx-agent-register}"
job_source=(
    --include=/internal/wgconfig/ --include='/internal/wgconfig/*.go'
    --include=/internal/jobclient/ --include='/internal/jobclient/*.go'
    --include=/internal/jobapi/ --include=/internal/jobapi/protocol/
    --include='/internal/jobapi/protocol/*.go'
)
case "$command" in
    nx-agent-register)
        [ -s "$source_dir/internal/wgconfig/plan.go" ] &&
            [ -s "$source_dir/internal/jobclient/client.go" ] || exit 1
        extra=("${job_source[@]}")
        ;;
    nx-wireguard)
        [ -s "$source_dir/internal/wgconfig/plan.go" ] &&
            [ -s "$source_dir/internal/jobclient/client.go" ] &&
            [ -d "$source_dir/internal/wgupdate" ] || exit 1
        extra=(
            "${job_source[@]}"
            --include=/internal/wgupdate/ --include='/internal/wgupdate/*.go'
        )
        ;;
    nx-controller)
        [ -s "$source_dir/internal/adminpanel/ui/index.html" ] &&
            [ -s "$source_dir/internal/registry/store.go" ] || exit 1
        extra=(--include='/internal/***')
        ;;
    *) exit 1 ;;
esac
if [ ! -s "$source_dir/go.mod" ] ||
    [ ! -s "$source_dir/cmd/$command/main.go" ] ||
    [ ! -s "$source_dir/internal/regprotocol/protocol.go" ]; then
    printf 'Missing %s sources in %s\n' "$command" "$source_dir" >&2
    exit 1
fi

mkdir -p "$destination"
rsync -r --delete --delete-excluded \
    --include=/go.mod --include=/go.sum --include=/cmd/ --include="/cmd/$command/" \
    --include=/internal/ --include=/internal/regprotocol/ --exclude='*_test.go' \
    --include="/cmd/$command/*.go" --include='/internal/regprotocol/*.go' "${extra[@]}" \
    --exclude='*' "$source_dir/" "$destination/"
