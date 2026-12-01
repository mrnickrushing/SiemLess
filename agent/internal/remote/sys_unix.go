//go:build !windows

package remote

import "os"

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func restartSteps(service string) [][]string {
	return [][]string{{"systemctl", "--no-ask-password", "restart", "--", service}}
}

// A minute's notice lets the result reach the server, and whoever is on the machine save their work.
func rebootSteps() [][]string {
	return [][]string{{"shutdown", "-r", "+1", "SiemLess: an approved reboot"}}
}

func ownerOnly(path string) bool {
	i, err := os.Stat(path)
	return err == nil && i.Mode().Perm()&0o077 == 0
}
