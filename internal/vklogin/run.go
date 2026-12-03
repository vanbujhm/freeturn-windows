package vklogin

import (
	"context"
	"io"
	"os/exec"
)

// Run запускает exe с Flag, читает stdout (не больше maxOutput) и разбирает
// результат. Код выхода не важен — решает только строка с Marker. Отмена ctx
// убивает процесс и возвращает ctx.Err().
func Run(ctx context.Context, exe string) (Result, error) {
	cmd := exec.CommandContext(ctx, exe, Flag)
	cmd.Stderr = io.Discard
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return Result{}, err
	}
	if err := cmd.Start(); err != nil {
		return Result{}, err
	}
	out, readErr := io.ReadAll(io.LimitReader(stdout, maxOutput+1))
	tooBig := len(out) > maxOutput
	if tooBig {
		// Лишнее не читаем: процесс мог бы повиснуть на заполненном канале.
		_ = cmd.Process.Kill()
	}
	_ = cmd.Wait()
	if ctxErr := ctx.Err(); ctxErr != nil {
		return Result{}, ctxErr
	}
	if tooBig {
		return Result{}, errTooBig
	}
	if readErr != nil {
		return Result{}, readErr
	}
	return ParseOutput(out)
}
