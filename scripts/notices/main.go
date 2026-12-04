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
	"slices"
	"sort"
	"strings"
)

const (
	noticesPath = "LICENSES/THIRD-PARTY-NOTICES.txt"
	fhttpPath   = "github.com/bogdanfinn/fhttp"
	wailsTitle  = "@wailsio/runtime"
	// Поля через табуляцию: в путях бывают пробелы. Первое - каталог пакета, дальше модуль.
	listFormat = "{{.Dir}}\t{{with .Module}}{{.Path}}\t{{.Version}}\t{{.Dir}}\t{{with .Replace}}{{.Path}}@{{.Version}}{{end}}{{end}}"
)

var sep = strings.Repeat("=", 78)

type module struct {
	path, version, dir, replace string
	// pkgDirs - каталоги вкомпилированных пакетов модуля, отличные от корня модуля.
	pkgDirs []string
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
		// Свои LICENSE*/COPYING* в каталогах пакетов, например webviewloader у go-webview2.
		for _, sub := range m.pkgDirs {
			subDir := filepath.Join(m.dir, filepath.FromSlash(sub))
			subFiles, err := noticeFiles(subDir, false)
			if err != nil {
				return err
			}
			subTitle := m.path + "/" + sub + " " + m.version
			if m.replace != "" {
				subTitle += " (замена: " + m.replace + ")"
			}
			for _, f := range subFiles {
				text, err := os.ReadFile(filepath.Join(subDir, f))
				if err != nil {
					return err
				}
				section(&out, subTitle+"  —  "+f, string(text))
			}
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
	byPath := map[string]*module{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimRight(line, "\r"), "\t")
		// У стандартной библиотеки модуля нет, у главного модуля нет версии.
		if len(f) < 5 || f[1] == "" || f[2] == "" {
			continue
		}
		pkgDir, path := f[0], f[1]
		m := byPath[path]
		if m == nil {
			m = &module{path: path, version: f[2], dir: f[3], replace: f[4]}
			byPath[path] = m
		}
		rel, err := filepath.Rel(m.dir, pkgDir)
		if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
			continue
		}
		rel = filepath.ToSlash(rel)
		if !slices.Contains(m.pkgDirs, rel) {
			m.pkgDirs = append(m.pkgDirs, rel)
		}
	}
	mods := make([]module, 0, len(byPath))
	for _, m := range byPath {
		sort.Strings(m.pkgDirs)
		mods = append(mods, *m)
	}
	sort.Slice(mods, func(i, j int) bool { return mods[i].path < mods[j].path })
	return mods, nil
}

// licenseFiles возвращает файлы LICENSE*, COPYING*, PATENTS* из корня модуля по алфавиту.
func licenseFiles(dir string) ([]string, error) { return noticeFiles(dir, true) }

// noticeFiles возвращает файлы LICENSE*, COPYING* (и PATENTS*, если patents) из каталога по алфавиту.
func noticeFiles(dir string, patents bool) ([]string, error) {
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
		if strings.HasPrefix(up, "LICENSE") || strings.HasPrefix(up, "COPYING") || (patents && strings.HasPrefix(up, "PATENTS")) {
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
