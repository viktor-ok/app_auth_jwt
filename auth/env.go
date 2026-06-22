package auth

import (
	"log/slog"
	"os"
)

const sk = "SECRET_KEY"

func setEnvSecretKey() error {
	if err := os.Setenv(sk, "777-blue-protected"); err != nil {
		return err
	}

	return nil
}

func getEnv(key string) string {
	err := setEnvSecretKey()
	if err != nil {
		slog.Error("error setEnvSecretKey", "err", err)
		os.Exit(2)
	}
	env, ok := os.LookupEnv(key)
	if !ok {
		slog.Error("empty or null secret key", "key", key)
		os.Exit(2)
	}

	return env
}

// SecretKey returns the secret key as a byte slice.
func SecretKey() []byte {
	return []byte(getEnv(sk))
}
