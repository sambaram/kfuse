//go:build windows

package sandbox

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	integrityProbeEnv = "KFUSE_TEST_INTEGRITY_PROBE"
	jobWaitProbeEnv   = "KFUSE_TEST_JOB_WAIT_PROBE"
	workspaceProbeEnv = "KFUSE_TEST_WORKSPACE_PROBE"
	writeTargetEnv    = "KFUSE_TEST_WRITE_TARGET"
)

// TestWorkspaceWriteProbe is the child-process helper for workspace write and
// denial tests. The parent passes the target path in writeTargetEnv.
func TestWorkspaceWriteProbe(t *testing.T) {
	if os.Getenv(workspaceProbeEnv) != "1" {
		return
	}
	target := os.Getenv(writeTargetEnv)
	file, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, os.ErrPermission) {
			fmt.Println("WRITE_DENIED")
			return
		}
		fmt.Printf("WRITE_ERROR=%v\n", err)
		return
	}
	_, writeErr := file.WriteString("low-integrity-write")
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		fmt.Printf("WRITE_ERROR=%v\n", errors.Join(writeErr, closeErr))
		return
	}
	fmt.Println("WRITE_OK")
}

func TestIntegrityProbe(t *testing.T) {
	if os.Getenv(integrityProbeEnv) != "1" {
		return
	}
	sid, err := processIntegritySID(windows.GetCurrentProcessToken())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return
	}
	fmt.Println("INTEGRITY=" + sid.String())
}

func TestJobWaitProbe(t *testing.T) {
	role := os.Getenv(jobWaitProbeEnv)
	if role == "" {
		return
	}
	if role == "child" {
		time.Sleep(30 * time.Second)
		return
	}
	fmt.Println("PARENT_READY")
	if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil {
		return
	}
	spawned := 0
	for i := 0; i < 3; i++ {
		child := exec.Command(os.Args[0], "-test.run=^TestJobWaitProbe$")
		child.Env = append(os.Environ(), jobWaitProbeEnv+"=child")
		if err := child.Start(); err != nil {
			break
		}
		spawned++
	}
	fmt.Printf("SPAWNED=%d\n", spawned)
	fmt.Println("JOB_READY")
	time.Sleep(30 * time.Second)
}

func TestLowIntegrityTokenHasLowMandatorySID(t *testing.T) {
	token, err := newLowIntegrityToken()
	if err != nil {
		t.Fatalf("create Low Integrity token: %v", err)
	}
	defer token.Close()
	sid, err := processIntegritySID(token)
	if err != nil {
		t.Fatal(err)
	}
	if got := sid.String(); got != "S-1-16-4096" {
		t.Fatalf("integrity SID = %s, want S-1-16-4096", got)
	}
}

func TestEnforcePreparesLowIntegrityChild(t *testing.T) {
	env := append(os.Environ(), integrityProbeEnv+"=1")
	prepared := Config{Workspace: t.TempDir(), Mode: ModeEnforce}.Prepare(
		[]string{os.Args[0], "-test.run=^TestIntegrityProbe$"},
		env,
	)
	defer prepared.Cleaner()
	if !prepared.LowIntegrity || prepared.SysProcAttr == nil {
		t.Fatalf("Low Integrity token was not prepared; notes: %v", prepared.Notes)
	}
	cmd := exec.Command(prepared.Argv[0], prepared.Argv[1:]...)
	cmd.Env = prepared.Env
	cmd.SysProcAttr = prepared.SysProcAttr
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Low Integrity child failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "INTEGRITY=S-1-16-4096") {
		t.Fatalf("child output did not contain Low Integrity SID: %s", out)
	}
}

func runLowIntegrityWorkspaceChild(t *testing.T, workspace, target string) string {
	t.Helper()
	prepared := Config{Workspace: workspace, Mode: ModeEnforce}.Prepare(
		[]string{os.Args[0], "-test.run=^TestWorkspaceWriteProbe$"},
		append(
			os.Environ(),
			workspaceProbeEnv+"=1",
			writeTargetEnv+"="+target,
		),
	)
	t.Cleanup(prepared.Cleaner)
	if !prepared.LowIntegrity || prepared.SysProcAttr == nil {
		t.Fatalf("Low Integrity token was not prepared; notes: %v", prepared.Notes)
	}
	cmd := exec.Command(prepared.Argv[0], prepared.Argv[1:]...)
	cmd.Env = prepared.Env
	cmd.SysProcAttr = prepared.SysProcAttr
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Low Integrity probe failed: %v\n%s", err, out)
	}
	return string(out)
}

func TestLowIntegrityChildWritesInsideWorkspace(t *testing.T) {
	workspace := t.TempDir()
	nested := filepath.Join(workspace, "nested")
	if err := os.MkdirAll(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	existing := filepath.Join(workspace, "existing.txt")
	if err := os.WriteFile(existing, []byte("before"), 0o600); err != nil {
		t.Fatal(err)
	}

	for name, target := range map[string]string{
		"modify existing": existing,
		"create nested":   filepath.Join(nested, "new-file.txt"),
	} {
		out := runLowIntegrityWorkspaceChild(t, workspace, target)
		if !strings.Contains(out, "WRITE_OK") {
			t.Fatalf("%s: Low Integrity child could not write %s: %s", name, target, out)
		}
		data, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("%s: read back %s: %v", name, target, err)
		}
		if string(data) != "low-integrity-write" {
			t.Fatalf("%s: %s = %q, want low-integrity-write", name, target, data)
		}
	}
}

func TestLowIntegrityChildDeniedOutsideWorkspace(t *testing.T) {
	workspace := t.TempDir()
	outside := t.TempDir()
	target := filepath.Join(outside, "outside.txt")
	out := runLowIntegrityWorkspaceChild(t, workspace, target)
	if !strings.Contains(out, "WRITE_DENIED") {
		t.Fatalf("Low Integrity child was not denied outside the workspace: %s", out)
	}
	if _, err := os.Stat(target); err == nil {
		t.Fatal("Low Integrity child created a file outside the workspace")
	}
}

func TestLowIntegrityRejectsHomeWorkspace(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		t.Skip("user home directory is unavailable")
	}
	if _, err := validateLowIntegrityWorkspace(home); err == nil {
		t.Fatalf("home directory %q was accepted for Low Integrity labeling", home)
	}
	prepared := Config{Workspace: home, Mode: ModeEnforce}.Prepare(
		[]string{os.Args[0], "-test.run=^TestIntegrityProbe$"},
		os.Environ(),
	)
	defer prepared.Cleaner()
	if prepared.LowIntegrity || prepared.Wrapped || prepared.SysProcAttr != nil {
		t.Fatalf("home workspace must not be wrapped with Low Integrity: %+v", prepared)
	}
	if notes := strings.Join(prepared.Notes, "\n"); !strings.Contains(notes, "project subdirectory") {
		t.Fatalf("rejection should ask for a project subdirectory: %q", notes)
	}

	volume := filepath.VolumeName(home)
	if volume != "" {
		root := volume + string(filepath.Separator)
		if _, err := validateLowIntegrityWorkspace(root); err == nil {
			t.Fatalf("drive root %q was accepted for Low Integrity labeling", root)
		}
	}
	if systemRoot := os.Getenv("SystemRoot"); strings.TrimSpace(systemRoot) != "" {
		if _, err := validateLowIntegrityWorkspace(systemRoot); err == nil {
			t.Fatalf("Windows system directory %q was accepted for Low Integrity labeling", systemRoot)
		}
	}
}

func TestBindJobEnforcesKillOnClose(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestJobWaitProbe$")
	cmd.Env = append(os.Environ(), jobWaitProbeEnv+"=parent")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(stdout)
	line, err := readLineWithin(reader, 5*time.Second)
	if err != nil || !strings.Contains(line, "PARENT_READY") {
		_ = cmd.Process.Kill()
		t.Fatalf("job probe did not start: %q %v", line, err)
	}
	release, err := BindJob(cmd.Process.Pid)
	if err != nil {
		_ = cmd.Process.Kill()
		t.Fatalf("BindJob: %v", err)
	}
	_, _ = io.WriteString(stdin, "go\n")
	_ = stdin.Close()
	for {
		line, err = readLineWithin(reader, 5*time.Second)
		if err != nil {
			release()
			_ = cmd.Process.Kill()
			t.Fatalf("waiting for job probe: %v", err)
		}
		if strings.Contains(line, "JOB_READY") {
			break
		}
	}
	release()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("child survived job handle close")
	}
}

func TestBindJobEnforcesActiveProcessLimit(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestJobWaitProbe$")
	cmd.Env = append(os.Environ(), jobWaitProbeEnv+"=parent")
	cmd.SysProcAttr = SuspendForContainment(nil)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	release, err := bindJob(cmd.Process.Pid, 2)
	if err != nil {
		_ = cmd.Process.Kill()
		t.Fatalf("bindJob: %v", err)
	}
	defer release()
	if err := ResumeContainment(cmd.Process.Pid); err != nil {
		_ = cmd.Process.Kill()
		t.Fatalf("ResumeContainment: %v", err)
	}
	reader := bufio.NewReader(stdout)
	if line, err := readLineWithin(reader, 5*time.Second); err != nil || !strings.Contains(line, "PARENT_READY") {
		_ = cmd.Process.Kill()
		t.Fatalf("job limit probe did not start: %q %v", line, err)
	}
	_, _ = io.WriteString(stdin, "go\n")
	_ = stdin.Close()
	spawned := ""
	for {
		line, err := readLineWithin(reader, 5*time.Second)
		if err != nil {
			_ = cmd.Process.Kill()
			t.Fatalf("waiting for active-process result: %v", err)
		}
		if strings.HasPrefix(line, "SPAWNED=") {
			spawned = strings.TrimSpace(line)
		}
		if strings.Contains(line, "JOB_READY") {
			break
		}
	}
	release()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("limited child survived job handle close")
	}
	if spawned != "SPAWNED=1" {
		t.Fatalf("active-process limit 2 allowed %q, want one grandchild", spawned)
	}
}

func readLineWithin(reader *bufio.Reader, timeout time.Duration) (string, error) {
	type result struct {
		line string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		line, err := reader.ReadString('\n')
		done <- result{line: line, err: err}
	}()
	select {
	case got := <-done:
		return got.line, got.err
	case <-time.After(timeout):
		return "", fmt.Errorf("timed out waiting for child output")
	}
}

func processIntegritySID(token windows.Token) (*windows.SID, error) {
	var size uint32
	err := windows.GetTokenInformation(token, windows.TokenIntegrityLevel, nil, 0, &size)
	if err != nil && err != windows.ERROR_INSUFFICIENT_BUFFER {
		return nil, fmt.Errorf("size token integrity: %w", err)
	}
	buffer := make([]byte, size)
	err = windows.GetTokenInformation(
		token,
		windows.TokenIntegrityLevel,
		&buffer[0],
		uint32(len(buffer)),
		&size,
	)
	if err != nil {
		return nil, fmt.Errorf("read token integrity: %w", err)
	}
	label := (*tokenMandatoryLabel)(unsafe.Pointer(&buffer[0]))
	return label.sid, nil
}
