//go:build !linux

package tunnel

import (
	"context"
	"fmt"
	"os"
)

func ReceiveTunFD(ctx context.Context, sockPath string) (*os.File, error) {
	return nil, fmt.Errorf("TUN fd passing is only supported on Linux/Android")
}
