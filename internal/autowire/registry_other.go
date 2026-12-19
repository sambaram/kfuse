//go:build !windows

package autowire

type noopEnvStore struct{}

func newPlatformUserEnvStore() userEnvStore {
	return noopEnvStore{}
}

func (noopEnvStore) Get(string) (string, bool, error) { return "", false, nil }
func (noopEnvStore) Set(string, string) error         { return nil }
func (noopEnvStore) Delete(string) error              { return nil }
