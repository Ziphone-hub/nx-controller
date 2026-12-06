# Sourced from build-source-config.sh in the tagged OpenWrt checkout.

download_kernel_reference() {
    local directory="https://downloads.openwrt.org/releases/$VERSION/targets/$TARGET/$SUBTARGET"
    local archive_name="openwrt-imagebuilder-$VERSION-$TARGET-$SUBTARGET.Linux-x86_64"
    local archive="$archive_name.tar.zst"
    local imagebuilder_cache="$HOME/OpenWrt-Builder-work/netis-nx31-buildkit/work"
    local cache="$SOURCE_ROOT/official-kernel"
    local checksums="$cache/sha256sums-$VERSION"
    local checksum archive_path reference new_reference

    mkdir -p "$cache"
    curl --fail --location --retry 3 --connect-timeout 20 --silent --show-error \
        "$directory/sha256sums" -o "$checksums.part"
    mv -f "$checksums.part" "$checksums"
    checksum="$(awk -v name="$archive" '$2 == name || $2 == "*" name { print $1; exit }' "$checksums")"
    [[ "$checksum" =~ ^[0-9a-f]{64}$ ]] || fail "Official checksum not found for $archive."
    reference="$cache/$archive_name-$checksum-with-keys"
    if [ ! -d "$reference" ]; then
        archive_path="$cache/$archive"
        if [ -s "$imagebuilder_cache/$archive" ] &&
            printf '%s  %s\n' "$checksum" "$imagebuilder_cache/$archive" | sha256sum --check --status; then
            archive_path="$imagebuilder_cache/$archive"
        elif ! [ -s "$archive_path" ] ||
            ! printf '%s  %s\n' "$checksum" "$archive_path" | sha256sum --check --status; then
            printf 'Downloading official kernel reference from %s...\n' "$archive_name" >&2
            curl --fail --location --retry 3 --connect-timeout 20 --silent --show-error \
                "$directory/$archive" -o "$archive_path.part"
            printf '%s  %s\n' "$checksum" "$archive_path.part" | sha256sum --check --status ||
                fail "SHA-256 mismatch for the official kernel reference archive: $archive"
            mv -f "$archive_path.part" "$archive_path"
        fi
        new_reference="$(mktemp -d "$cache/reading-$VERSION.XXXXXXXX")"
        if ! tar --zstd -xf "$archive_path" -C "$new_reference" --strip-components=1 --wildcards \
            "$archive_name/.config" "$archive_name/.packageinfo" "$archive_name/include/kernel.mk" \
            "$archive_name/repositories" "$archive_name/keys/openwrt-*.pem" \
            "$archive_name/build_dir/target-*/linux-$TARGET"_"$SUBTARGET/linux-[0-9]*/.config"; then
            fail "Could not read the kernel configuration from $archive."
        fi
        mv -T "$new_reference" "$reference"
    fi
    printf '%s\n' "$reference"
}

prepare_official_kernel() {
    local reference kernel_release series merged computed reference_abi config_dir config_path candidate
    local repository_prefix repository_suffix
    local -a packaged_configs official_feeds fragments=() operators=()

    reference="$(set -e; download_kernel_reference)"
    official_imagebuilder_repositories="$reference/repositories"
    official_imagebuilder_keys="$reference/keys"
    official_build_config="$reference/.config"
    [ -s "$official_build_config" ] && [ -s "$reference/.packageinfo" ] ||
        fail 'Official ImageBuilder configuration is incomplete.'
    packaged_configs=("$reference"/build_dir/target-*/linux-"$TARGET"_"$SUBTARGET"/linux-[0-9]*/.config)
    [ "${#packaged_configs[@]}" -eq 1 ] && [ -f "${packaged_configs[0]}" ] ||
        fail 'Expected exactly one released Linux configuration.'
    official_linux_config="${packaged_configs[0]}"
    kernel_release="$(basename "$(dirname "$official_linux_config")")"
    kernel_release="${kernel_release#linux-}"
    [[ "$kernel_release" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "Unexpected kernel release: $kernel_release."
    series="${kernel_release%.*}"
    reference_abi="$(sed -n -E 's/^[[:space:]]*LINUX_VERMAGIC:=.*,([0-9a-f]{32})\)$/\1/p' "$reference/include/kernel.mk")"
    [[ "$reference_abi" =~ ^[0-9a-f]{32}$ ]] || fail 'Could not read the official kernel ABI from the verified ImageBuilder.'
    official_kernel="$kernel_release"
    official_kernel_abi="$reference_abi"
    repository_prefix="https://downloads.openwrt.org/releases/$VERSION/targets/$TARGET/$SUBTARGET/kmods/$official_kernel-"
    repository_suffix="-$official_kernel_abi/packages.adb"
    mapfile -t official_feeds < <(awk -v prefix="$repository_prefix" -v suffix="$repository_suffix" \
        'index($0, prefix) == 1 && substr($0, length($0) - length(suffix) + 1) == suffix { print }' \
        "$reference/repositories")
    [ "${#official_feeds[@]}" -eq 1 ] || fail 'Could not identify the official kmod repository for this kernel.'
    official_kmods_repository="${official_feeds[0]}"
    official_kernel_revision="${official_kmods_repository#"$repository_prefix"}"
    official_kernel_revision="${official_kernel_revision%"$repository_suffix"}"
    [[ "$official_kernel_revision" =~ ^[0-9]+$ ]] || fail 'Unexpected official kernel package revision.'
    config_path="$SOURCE_DIR/.builder-kernel-config"

    # Reproduce OpenWrt's kernel-config merge using the release build inputs.
    for config_dir in "target/linux/generic" "target/linux/$TARGET" "target/linux/$TARGET/$SUBTARGET"; do
        for candidate in "$config_dir/config-$series" "$config_dir/config-default"; do
            if [ -f "$candidate" ]; then
                if [ "${#fragments[@]}" -gt 0 ]; then operators+=(+); fi
                fragments+=("$candidate")
                break
            fi
        done
    done
    [ "${#fragments[@]}" -gt 0 ] || fail 'Missing Linux configuration fragments.'
    scripts/kconfig.pl "${operators[@]}" "${fragments[@]}" > "$config_path.target"
    awk '/^(#[[:space:]]+)?CONFIG_KERNEL/{sub("CONFIG_KERNEL_","CONFIG_");print}' \
        "$official_build_config" >> "$config_path.target"
    printf '# CONFIG_KALLSYMS_EXTRA_PASS is not set\n# CONFIG_KALLSYMS_ALL is not set\nCONFIG_KALLSYMS_UNCOMPRESSED=y\n' \
        >> "$config_path.target"
    scripts/package-metadata.pl kconfig "$reference/.packageinfo" "$official_build_config" "$series" \
        > "$config_path.override"
    merged="$config_path.merged"
    scripts/kconfig.pl 'm+' '+' "$config_path.target" /dev/null "$config_path.override" > "$merged"
    computed="$(grep -v INITRAMFS "$merged" | grep '=[ym]' | LC_ALL=C sort | md5sum | awk '{print $1}')"
    [ "$computed" = "$official_kernel_abi" ] ||
        fail "Reconstructed kernel configuration produced ABI $computed, expected $official_kernel_abi."

    printf 'Verified official Linux %s kernel configuration, ABI %s.\n' "$official_kernel" "$official_kernel_abi"
    export OPENWRT_BUILDER_KERNEL_CONFIG="$merged"
    python3 "$ROOT/apply-kernel-config.py" "$SOURCE_DIR/include/kernel-defaults.mk"
}

check_selected_kernel_options() {
    local config_path="$OPENWRT_BUILDER_KERNEL_CONFIG" series="${official_kernel%.*}"
    scripts/package-metadata.pl kconfig tmp/.packageinfo .config "$series" > "$config_path.requested"
    awk -F= '
        NR == FNR { if ($1 ~ /^CONFIG_/) ref[$1] = $2; next }
        /^CONFIG_/ && ref[$1] != $2 && !(ref[$1] == "y" && $2 == "m") {
            printf "ERROR: selected package requires %s; official kernel has %s=%s.\n", $0, $1,
                ($1 in ref ? ref[$1] : "n") > "/dev/stderr"
            incompatible = 1
        }
        END { exit incompatible }
    ' "$config_path" "$config_path.requested" ||
        fail 'The selected packages are incompatible with the official Linux configuration.'
}

verify_built_kernel() {
    local manifest="$1" built_version built_abi kernel_config_path
    local -a kernel_builds=(build_dir/target-*/linux-"$TARGET"_"$SUBTARGET"/linux-"$official_kernel")

    [ "${#kernel_builds[@]}" -eq 1 ] && [ -d "${kernel_builds[0]}" ] ||
        fail 'Cannot identify the compiled Linux build directory.'
    kernel_config_path="${kernel_builds[0]}"
    built_abi="$(cat "$kernel_config_path/.vermagic")"
    [ "$built_abi" = "$official_kernel_abi" ] ||
        fail "Built kernel ABI $built_abi differs from the verified official ABI $official_kernel_abi."
    built_version="$(awk '$1 == "kernel" { print $3 }' "$manifest")"
    [ "$built_version" = "$official_kernel~$official_kernel_abi-r$official_kernel_revision" ] ||
        fail "The firmware manifest contains an unexpected kernel package: $built_version."
    # The ImageBuilder export follows recovery-image generation, which turns
    # on the XZ initramfs decoder after the sysupgrade kernel has been compiled.
    local recovery_options='^(# )?CONFIG_(RD_XZ|DECOMPRESS_XZ)(=| )'
    diff -u <(grep -Ev "$recovery_options" "$official_linux_config") \
        <(grep -Ev "$recovery_options" "$kernel_config_path/.config.modules.save") ||
        fail 'The compiled Linux configuration differs from the official release.'
    cp "$kernel_config_path/.config.modules.save" "$OUT/kernel-config.txt"
    printf 'Kernel package: %s\nKernel ABI: %s (official OpenWrt)\nOfficial kmod repository: %s\n' \
        "$built_version" "$official_kernel_abi" "$official_kmods_repository"
}
