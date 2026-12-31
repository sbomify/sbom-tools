package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The launcher finds bun and cdxgen from its own path, so it is built into a
// bundle whose bun reports how it was started.
func TestLauncherIgnoresTheProjectsBunConfiguration(t *testing.T) {
	prefix, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	launcher := filepath.Join(prefix, "bin", "cdxgen")
	entry := filepath.Join(prefix, "node_modules", "@cyclonedx", "cdxgen", "bin", "cdxgen.js")
	if out, err := exec.Command("go", "build", "-o", launcher, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	write(t, entry, "")
	write(t, filepath.Join(prefix, "bin", "bun"), "#!/bin/sh\npwd\nprintf '%s\\n' \"$@\"\n")

	project, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(launcher, "-o", "bom.json", "--config=mine", "a b", ".")
	cmd.Dir = project
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}

	// bun's own options come before the script. Everything the caller passed
	// comes after it, untouched, and the working directory stays the project.
	want := []string{project, "--config=/dev/null", "--no-env-file", entry, "-o", "bom.json", "--config=mine", "a b", "."}
	if got := strings.TrimSpace(string(out)); got != strings.Join(want, "\n") {
		t.Errorf("bun was started with\n%s\nwant\n%s", got, strings.Join(want, "\n"))
	}
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
}
