//go:build !linux

package backup

import "errors"

func renameNew(source, destination string) error {
	return errors.New("NX BPI backup publication requires Linux")
}
