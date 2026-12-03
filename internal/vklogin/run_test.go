package vklogin

import (
	"context"
	"errors"
	"fmt"
	"os"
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
