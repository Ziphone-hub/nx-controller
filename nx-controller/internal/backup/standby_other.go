//go:build !linux

package backup

import (
	"context"
	"errors"
)

func ImportStandby(context.Context, string, string, string, string, string) (Info, error) {
	return Info{}, errors.New("standby import requires the Linux receiving filesystem")
}
