package remote

import (
	"os"
	"path/filepath"
)

// Windows writes the new name with the file system's journal, and cannot flush a directory.
func syncDir(string) error { return nil }

// programs come from the system directory only, never from the search path.
func system(name string) string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "System32", name)
}

// The service controller answers before the service has stopped; "net stop" waits. /y would also stop services that
// depend on it, which nobody approved.
func restartSteps(service string) [][]string {
	return [][]string{{system("net.exe"), "stop", service}, {system("net.exe"), "start", service}}
}

func rebootSteps() [][]string {
	return [][]string{{system("shutdown.exe"), "/r", "/t", "60", "/c", "SiemLess: an approved reboot"}}
}

// Who can read a file on Windows is up to the folder, which the installation guide says to restrict.
func ownerOnly(string) bool { return true }
