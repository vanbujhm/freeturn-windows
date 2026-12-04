package vklogin

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// TestMain: если задана VKLOGIN_HELPER, тестовый бинарник играет роль
// дочернего процесса входа (до разбора флагов Go).
func TestMain(m *testing.M) {
	switch os.Getenv("VKLOGIN_HELPER") {
	case "ok":
		fmt.Println("[WebView2 Error] шум")
		fmt.Println(FormatResult(Result{Cookies: "remixsid=abc", UserAgent: "UA"}))
		os.Exit(0)
	case "none":
		os.Exit(0)
	case "sleep":
		time.Sleep(time.Minute)
		os.Exit(0)
	case "grandchild":
		// внук наследует stdout/stderr и держит каналы открытыми
		gc := exec.Command(os.Args[0])
		gc.Env = append(os.Environ(), "VKLOGIN_HELPER=sleep10")
		gc.Stdout, gc.Stderr = os.Stdout, os.Stderr
		if err := gc.Start(); err != nil {
			os.Exit(2)
		}
		time.Sleep(time.Minute)
		os.Exit(0)
	case "sleep10":
		// сообщаем свой PID тесту, чтобы тот гарантированно убрал процесс
		if f := os.Getenv("VKLOGIN_PIDFILE"); f != "" {
			tmp := f + ".tmp"
			if os.WriteFile(tmp, []byte(strconv.Itoa(os.Getpid())), 0o600) == nil {
				os.Rename(tmp, f)
			}
		}
		time.Sleep(10 * time.Second)
		os.Exit(0)
	case "big":
		buf := make([]byte, maxOutput+1024)
		for i := range buf {
			buf[i] = 'x'
		}
		os.Stdout.Write(buf)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestRunOK(t *testing.T) {
	t.Setenv("VKLOGIN_HELPER", "ok")
	r, err := Run(context.Background(), os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	if r.Cookies != "remixsid=abc" || r.UserAgent != "UA" {
		t.Fatalf("r = %+v", r)
	}
}

func TestRunNoResult(t *testing.T) {
	t.Setenv("VKLOGIN_HELPER", "none")
	if _, err := Run(context.Background(), os.Args[0]); !errors.Is(err, ErrCancelled) {
		t.Fatalf("err = %v", err)
	}
}

func TestRunTooBig(t *testing.T) {
	t.Setenv("VKLOGIN_HELPER", "big")
	_, err := Run(context.Background(), os.Args[0])
	if err == nil || errors.Is(err, ErrCancelled) {
		t.Fatalf("err = %v", err)
	}
}

func TestRunCancel(t *testing.T) {
	t.Setenv("VKLOGIN_HELPER", "sleep")
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	start := time.Now()
	_, err := Run(ctx, os.Args[0])
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("отмена заняла %v", d)
	}
}

func TestRunCancelGrandchildHoldsPipes(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "grandchild.pid")
	t.Setenv("VKLOGIN_HELPER", "grandchild")
	t.Setenv("VKLOGIN_PIDFILE", pidFile)
	// внук не должен пережить тест: иначе он держит тестовый exe и go не
	// может его удалить
	t.Cleanup(func() {
		var pid int
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			b, err := os.ReadFile(pidFile)
			if err != nil {
				continue
			}
			if pid, err = strconv.Atoi(string(b)); err == nil {
				break
			}
		}
		if pid == 0 {
			return // внук не успел стартовать
		}
		p, err := os.FindProcess(pid)
		if err != nil {
			return
		}
		p.Kill()
		p.Wait()
	})
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(500*time.Millisecond, cancel)
	start := time.Now()
	_, err := Run(ctx, os.Args[0])
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if d := time.Since(start); d > 4*time.Second {
		t.Fatalf("отмена заняла %v", d)
	}
}

func TestRunStartFailure(t *testing.T) {
	_, err := Run(context.Background(), filepath.Join(t.TempDir(), "нет-такого.exe"))
	if err == nil || errors.Is(err, ErrCancelled) {
		t.Fatalf("err = %v", err)
	}
}
