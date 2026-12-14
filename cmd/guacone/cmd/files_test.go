//
// Copyright 2026 The GUAC Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cmd

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// filesCmdArgsEnv holds the newline-separated guacone arguments for the child
// process started by TestFilesCmdExitStatus.
const filesCmdArgsEnv = "GUACONE_TEST_FILES_CMD_ARGS"

// TestFilesCmdExitStatus checks the exit status of "guacone collect files".
// Each case runs in a child process because a failed run exits the process
// and the command registers collectors and key providers globally, which can
// only be done once per process.
func TestFilesCmdExitStatus(t *testing.T) {
	if args := os.Getenv(filesCmdArgsEnv); args != "" {
		rootCmd.SetArgs(strings.Split(args, "\n"))
		Execute()
		os.Exit(0)
	}

	// Reserve a local port and close it, so connections to it are refused.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("unable to reserve a port: %v", err)
	}
	gqlAddr := "http://" + l.Addr().String() + "/query"
	if err := l.Close(); err != nil {
		t.Fatalf("unable to close listener: %v", err)
	}

	emptyDir := t.TempDir()
	notSBOM := filepath.Join(t.TempDir(), "not-an-sbom.json")
	if err := os.WriteFile(notSBOM, []byte(`{"hello": "world"}`), 0o600); err != nil {
		t.Fatalf("unable to write test file: %v", err)
	}
	sbom := filepath.Join("..", "..", "..", "internal", "testing", "testdata", "exampledata", "alpine-cyclonedx.json")

	tests := []struct {
		name     string
		path     string
		wantExit int
	}{
		{name: "empty directory", path: emptyDir, wantExit: 0},
		{name: "path does not exist", path: filepath.Join(emptyDir, "missing"), wantExit: 1},
		{name: "document is not an SBOM", path: notSBOM, wantExit: 1},
		{name: "graphql server unreachable", path: sbom, wantExit: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := []string{"collect", "files", tt.path, "--gql-addr", gqlAddr}
			cmd := exec.Command(os.Args[0], "-test.run=^TestFilesCmdExitStatus$")
			cmd.Env = append(os.Environ(), filesCmdArgsEnv+"="+strings.Join(args, "\n"))
			out, err := cmd.CombinedOutput()

			exit := 0
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				exit = exitErr.ExitCode()
			} else if err != nil {
				t.Fatalf("unable to run guacone: %v", err)
			}
			if exit != tt.wantExit {
				t.Errorf("guacone %s: exit status %d, want %d\noutput:\n%s", strings.Join(args, " "), exit, tt.wantExit, out)
			}
		})
	}
}
