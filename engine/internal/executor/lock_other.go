//go:build !linux && !darwin

package executor

func lock(string) (func(), error) {
	return nil, invalid("laboratory file locking supports Linux and macOS only")
}
