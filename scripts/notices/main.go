//go:build ignore

// Программа переписывает LICENSES/THIRD-PARTY-NOTICES.txt по модулям Go, которые
// вкомпилированы в freeturn.exe и freeturn-service.exe. Запуск из корня репозитория:
//
//	go run scripts/notices/main.go
//
// Шапка, пояснение про fhttp и раздел @wailsio/runtime берутся из нынешнего файла как есть.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

const (
	noticesPath = "LICENSES/THIRD-PARTY-NOTICES.txt"
	fhttpPath   = "github.com/bogdanfinn/fhttp"
	wailsTitle  = "@wailsio/runtime"
	listFormat  = `{{with .Module}}{{.Path}} {{.Version}} {{.Dir}}{{with .Replace}} {{.Path}}@{{.Version}}{{end}}{{end}}`
)

var sep = strings.Repeat("=", 78)

type module struct {
	path, version, dir, replace string
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "notices:", err)
		os.Exit(1)
	}
}

func run() error {
	raw, err := os.ReadFile(noticesPath)
	if err != nil {
		return err
	}
	old := strings.ReplaceAll(string(raw), "\r\n", "\n")

	// Шапка: первые 4 строки.
	lines := strings.SplitN(old, "\n", 5)
	if len(lines) < 5 {
		return fmt.Errorf("%s: нет шапки", noticesPath)
	}
	header := strings.Join(lines[:4], "\n") + "\n\n"

	// Пояснение про fhttp лежит между его заголовком и разделом @wailsio/runtime.
	wailsMark := sep + "\n" + wailsTitle + " "
	wailsAt := strings.Index(old, wailsMark)
	if wailsAt < 0 {
		return fmt.Errorf("%s: нет раздела %s", noticesPath, wailsTitle)
	}
	wails := old[wailsAt:]
	fhttpBody, err := fhttpNote(old[:wailsAt])
	if err != nil {
		return err
	}

	mods, err := listModules()
	if err != nil {
		return err
	}

	var out strings.Builder
	out.WriteString(header)
	var fhttp *module
	for i := range mods {
		m := &mods[i]
		files, err := licenseFiles(m.dir)
		if err != nil {
			return err
		}
		if len(files) == 0 {
			if m.path == fhttpPath {
				fhttp = m
				continue
			}
			return fmt.Errorf("у модуля %s нет файла лицензии", m.path)
		}
		title := m.path + " " + m.version
		if m.replace != "" {
			title += " (замена: " + m.replace + ")"
		}
		for _, f := range files {
			text, err := os.ReadFile(filepath.Join(m.dir, f))
			if err != nil {
				return err
			}
			section(&out, title+"  —  "+f, string(text))
		}
	}

	goText, err := goLicense()
	if err != nil {
		return err
	}
	goVer, err := goOutput("env", "GOVERSION")
	if err != nil {
		return err
	}
	section(&out, "Стандартная библиотека и среда выполнения Go ("+strings.TrimSpace(goVer)+")  —  LICENSE", goText)

	if fhttp != nil {
		section(&out, fhttp.path+" "+fhttp.version, fhttpBody)
	}
	out.WriteString(wails)

	return os.WriteFile(noticesPath, []byte(out.String()), 0o644)
}

// section дописывает раздел: рамка из заголовка и текст, после текста пустая строка.
func section(b *strings.Builder, title, text string) {
	text = strings.TrimRight(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	b.WriteString(sep + "\n" + title + "\n" + sep + "\n" + text + "\n\n")
}

// fhttpNote достаёт из нынешнего файла текст пояснения под заголовком fhttp.
func fhttpNote(beforeWails string) (string, error) {
	mark := sep + "\n" + fhttpPath + " "
	at := strings.Index(beforeWails, mark)
	if at < 0 {
		return "", fmt.Errorf("%s: нет раздела %s", noticesPath, fhttpPath)
	}
	rest := beforeWails[at+len(mark):]
	nl := strings.Index(rest, "\n"+sep+"\n")
	if nl < 0 {
		return "", fmt.Errorf("%s: разорван раздел %s", noticesPath, fhttpPath)
	}
	return strings.TrimRight(rest[nl+len(sep)+2:], "\n"), nil
}

// listModules даёт модули зависимостей обоих исполняемых файлов по алфавиту, без главного.
func listModules() ([]module, error) {
	out, err := goOutput("list", "-deps", "-f", listFormat, "./cmd/freeturn", "./cmd/freeturn-service")
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var mods []module
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		// У стандартной библиотеки модуля нет, у главного модуля нет версии.
		if len(f) < 3 || seen[f[0]] {
			continue
		}
		m := module{path: f[0], version: f[1], dir: f[2]}
		if len(f) > 3 {
			m.replace = f[3]
		}
		seen[m.path] = true
		mods = append(mods, m)
	}
	sort.Slice(mods, func(i, j int) bool { return mods[i].path < mods[j].path })
	return mods, nil
}

// licenseFiles возвращает файлы LICENSE*, COPYING*, PATENTS* из корня модуля по алфавиту.
func licenseFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		up := strings.ToUpper(e.Name())
		if strings.HasPrefix(up, "LICENSE") || strings.HasPrefix(up, "COPYING") || strings.HasPrefix(up, "PATENTS") {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)
	return files, nil
}

func goLicense() (string, error) {
	root, err := goOutput("env", "GOROOT")
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(filepath.Join(strings.TrimSpace(root), "LICENSE"))
	return string(b), err
}

func goOutput(args ...string) (string, error) {
	cmd := exec.Command("go", args...)
	cmd.Stderr = os.Stderr
	b, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("go %s: %w", strings.Join(args, " "), err)
	}
	return string(b), nil
}
