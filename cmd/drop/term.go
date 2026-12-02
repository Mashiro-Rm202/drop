package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"unicode/utf16"
)

var stdin = bufio.NewReader(os.Stdin)

func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func readLine() (string, error) {
	s, err := stdin.ReadString('\n')
	if err != nil && s == "" {
		return "", err
	}
	return strings.TrimRight(s, "\r\n"), nil
}

func prompt(label string) (string, error) {
	fmt.Fprint(os.Stderr, label)
	s, err := readLine()
	return strings.TrimSpace(s), err
}

// readSecret reads a line without echoing it when stdin is a terminal.
func readSecret(label string) (string, error) {
	fmt.Fprint(os.Stderr, label)
	restore, ok := noEcho()
	if ok {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt)
		done := make(chan struct{})
		go func() {
			select {
			case <-sig:
				restore()
				fmt.Fprintln(os.Stderr)
				os.Exit(130)
			case <-done:
			}
		}()
		defer func() {
			close(done)
			signal.Stop(sig)
			restore()
			fmt.Fprintln(os.Stderr)
		}()
	}
	return readLine()
}

// ---------- clipboard ----------

func clipCopy(s string) error {
	switch runtime.GOOS {
	case "darwin":
		return pipeTo(s, "pbcopy")
	case "windows":
		// clip.exe reads UTF-16LE when the input starts with a BOM.
		u := utf16.Encode([]rune(s))
		b := make([]byte, 2, 2+2*len(u))
		b[0], b[1] = 0xFF, 0xFE
		for _, c := range u {
			b = append(b, byte(c), byte(c>>8))
		}
		cmd := exec.Command("clip.exe")
		cmd.Stdin = strings.NewReader(string(b))
		return cmd.Run()
	default:
		if os.Getenv("WAYLAND_DISPLAY") != "" {
			if err := pipeTo(s, "wl-copy"); err == nil {
				return nil
			}
		}
		if err := pipeTo(s, "xclip", "-selection", "clipboard"); err == nil {
			return nil
		}
		return pipeTo(s, "xsel", "--clipboard", "--input")
	}
}

func clipPaste() (string, error) {
	var out []byte
	var err error
	switch runtime.GOOS {
	case "darwin":
		out, err = exec.Command("pbpaste").Output()
	case "windows":
		out, err = exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
			"[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; Get-Clipboard -Raw").Output()
		if err == nil {
			out = []byte(strings.TrimSuffix(strings.TrimSuffix(string(out), "\n"), "\r"))
		}
	default:
		if os.Getenv("WAYLAND_DISPLAY") != "" {
			if out, err = exec.Command("wl-paste", "--no-newline").Output(); err == nil {
				break
			}
		}
		if out, err = exec.Command("xclip", "-selection", "clipboard", "-o").Output(); err != nil {
			out, err = exec.Command("xsel", "--clipboard", "--output").Output()
		}
	}
	if err != nil {
		return "", fmt.Errorf("读取剪贴板失败: %w", err)
	}
	return string(out), nil
}

func pipeTo(s string, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(s)
	return cmd.Run()
}
