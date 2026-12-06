package backup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// ImportStandby stages an authenticated generation without touching live configuration.
func ImportStandby(ctx context.Context, archive, keyPath, store, source, confirm string) (Info, error) {
	info, files, err := load(archive, keyPath)
	if err != nil {
		return Info{}, err
	}
	defer clearFiles(files)
	if !validHex(source, 16) || info.Standby == nil || info.Standby.Source != source || info.ID != confirm {
		return Info{}, errors.New("source or confirmation does not match the authenticated standby snapshot")
	}
	store, err = existingDirectory(store)
	if err != nil {
		return Info{}, err
	}
	dirInfo, err := os.Stat(store)
	if err != nil {
		return Info{}, err
	}
	if dirInfo.Mode().Perm() != 0700 {
		return Info{}, errors.New("standby store must be private (mode 0700)")
	}
	fd, err := unix.Open(filepath.Join(store, ".import.lock"), unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		return Info{}, err
	}
	defer unix.Close(fd)
	var lockInfo unix.Stat_t
	if err := unix.Fstat(fd, &lockInfo); err != nil || lockInfo.Mode&unix.S_IFMT != unix.S_IFREG {
		return Info{}, errors.New("invalid standby import lock")
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return Info{}, fmt.Errorf("lock standby store: %w", err)
	}
	last, err := lastStandbyGeneration(store, source)
	if err != nil {
		return Info{}, err
	}
	if info.Standby.Generation <= last {
		return Info{}, fmt.Errorf("standby generation %d must be newer than %d", info.Standby.Generation, last)
	}
	stage, err := os.MkdirTemp(store, ".import-")
	if err != nil {
		return Info{}, err
	}
	defer os.RemoveAll(stage)
	if err := restoreFiles(ctx, files, stage); err != nil {
		return Info{}, err
	}
	manifest, err := json.Marshal(info)
	if err != nil {
		return Info{}, err
	}
	if err := savePrivate(filepath.Join(stage, "snapshot.json"), manifest); err != nil {
		return Info{}, err
	}
	if err := syncDir(stage); err != nil {
		return Info{}, err
	}
	if err := ctx.Err(); err != nil {
		return Info{}, err
	}
	destination := filepath.Join(store, fmt.Sprintf("generation-%020d", info.Standby.Generation))
	if err := renameNew(stage, destination); err != nil {
		return Info{}, err
	}
	return info, syncDir(store)
}

func lastStandbyGeneration(store, source string) (uint64, error) {
	entries, err := os.ReadDir(store)
	if err != nil {
		return 0, err
	}
	var newest uint64
	for _, entry := range entries {
		sequence, ok := strings.CutPrefix(entry.Name(), "generation-")
		if !ok {
			continue
		}
		generation, err := strconv.ParseUint(sequence, 10, 64)
		if err != nil || len(sequence) != 20 || generation == 0 || !entry.IsDir() {
			return 0, errors.New("invalid generation in standby store")
		}
		data, err := readRegular(filepath.Join(store, entry.Name(), "snapshot.json"), 4096, true)
		if err != nil {
			return 0, err
		}
		var info Info
		if err := json.Unmarshal(data, &info); err != nil || info.Standby == nil ||
			info.Standby.Source != source || info.Standby.Generation != generation {
			return 0, errors.New("standby store has a different source or inconsistent generation")
		}
		newest = max(newest, generation)
	}
	return newest, nil
}
