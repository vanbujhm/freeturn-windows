package vklogin

import (
	"bytes"
	"context"
	"os/exec"
	"time"
)

// limitWriter копирует не больше max байт; при превышении вызывает onFull
// и дальше отбрасывает данные, чтобы канал не заполнялся.
type limitWriter struct {
	buf    bytes.Buffer
	max    int
	onFull func()
	full   bool
}

func (w *limitWriter) Write(p []byte) (int, error) {
	if w.full {
		return len(p), nil
	}
	if room := w.max - w.buf.Len(); len(p) > room {
		w.buf.Write(p[:room])
		w.full = true
		w.onFull()
		return len(p), nil
	}
	return w.buf.Write(p)
}

// waitDelay ограничивает ожидание каналов, которые держат внуки процесса
// (msedgewebview2) после завершения родителя.
const waitDelay = 2 * time.Second

// Run запускает exe с Flag, читает stdout (не больше maxOutput) и разбирает
// результат. Код выхода не важен — решает только строка с Marker. Отмена ctx
// убивает процесс и возвращает ctx.Err() за ограниченное время.
func Run(ctx context.Context, exe string) (Result, error) {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	out := &limitWriter{max: maxOutput, onFull: cancel}
	cmd := exec.CommandContext(runCtx, exe, Flag)
	cmd.Stdout = out
	cmd.Stderr = nil // NUL: без канала и горутины копирования
	cmd.WaitDelay = waitDelay
	runErr := cmd.Run()
	if ctxErr := ctx.Err(); ctxErr != nil {
		return Result{}, ctxErr
	}
	if cmd.ProcessState == nil {
		// процесс не стартовал: отдаём настоящую причину, код выхода не важен
		return Result{}, runErr
	}
	if out.full {
		return Result{}, errTooBig
	}
	return ParseOutput(out.buf.Bytes())
}
