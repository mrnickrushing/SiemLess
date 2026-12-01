package remote

import (
	"os"
	"os/exec"
)

func environment() []string {
	var out []string
	for _, k := range []string{"SystemRoot", "SystemDrive", "TEMP", "TMP", "ProgramData", "ProgramFiles", "COMSPEC"} {
		if v := os.Getenv(k); v != "" {
			out = append(out, k+"="+v)
		}
	}
	return append(out, "PATH="+system(""))
}

func ownGroup(*exec.Cmd) {}
