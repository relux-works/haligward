package shell

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	for _, key := range []string{"HALIGWARD_CONFIG", "HALIGWARD_HOME", "HALIGWARD_SYSTEM_CONFIG", "HALIGWARD_GLOBAL_USER_BIN", "ARCHON_CONFIG", "ARCHON_HOME", "CURATOR_CONFIG", "CURATOR_HOME", "ARCHON_SYSTEM_CONFIG", "CURATOR_SYSTEM_CONFIG", "ARCHON_GLOBAL_USER_BIN", "CURATOR_GLOBAL_USER_BIN"} {
		if err := os.Unsetenv(key); err != nil {
			panic(err)
		}
	}
	os.Exit(m.Run())
}
