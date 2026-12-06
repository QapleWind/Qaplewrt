//go:build !linux && !darwin

package appliance

import (
	"fmt"
	"os"
)

func lockState(dir string) (*os.File, error) { return nil, fmt.Errorf("unsupported runtime platform") }
