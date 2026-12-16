//go:build windows

package sandbox

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	integrityProbeEnv = "KFUSE_TEST_INTEGRITY_PROBE"
	jobWaitProbeEnv   = "KFUSE_TEST_JOB_WAIT_PROBE"
)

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
	prepared := Config{Mode: ModeEnforce}.Prepare(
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
