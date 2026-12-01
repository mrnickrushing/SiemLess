// Package devconf backs up the configuration of switches, routers and firewalls. It logs in over SSH with a key from the
// local config and runs one fixed command per kind of device, which only reads. The complete configuration stays on this
// host; what is sent to the server has its passwords and keys removed first.
package devconf

import (
	"regexp"
	"strings"
)

type kind struct {
	command  string
	complete []*regexp.Regexp // all of them, or the answer is not a whole configuration
	volatile *regexp.Regexp   // lines that change without anybody changing anything
	// noMark: secrets are scrambled anew every time, so a mark that tells them apart would differ every time too.
	noMark bool
}

func re(s string) *regexp.Regexp { return regexp.MustCompile(s) }

var kinds = map[string]kind{
	"ios": {command: "show running-config", complete: []*regexp.Regexp{re(`(?m)^version `), re(`(?m)^end$`)},
		volatile: re(`^(Building configuration|Current configuration ?:|! Last configuration change|! NVRAM config last|ntp clock-period )`)},
	"nxos": {command: "show running-config", complete: []*regexp.Regexp{re(`(?m)^version `), re(`(?m)^hostname |^switchname |^interface `)},
		volatile: re(`^!(Time|Running configuration last done at|Command):`)},
	"eos": {command: "show running-config", complete: []*regexp.Regexp{re(`(?m)^! device:|(?m)^hostname `), re(`(?m)^end$`)},
		volatile: re(`^! (Command|Startup-config last modified)`)},
	"junos": {command: "show configuration | display set | no-more", complete: []*regexp.Regexp{re(`(?m)^set version `), re(`(?m)^set system `)},
		volatile: re(`^## Last (commit|changed)`)},
	"routeros": {command: "/export", complete: []*regexp.Regexp{re(`(?m)^# .*by RouterOS`), re(`(?m)^/(interface|ip|system)`)},
		volatile: re(`^# .*by RouterOS`)},
	"fortios": {command: "show", complete: []*regexp.Regexp{re(`(?m)^config system global`), re(`(?m)^end$`)},
		volatile: re(`^#(conf_file_ver|buildno|config-version)=`), noMark: true},
	"openwrt": {command: "uci export", complete: []*regexp.Regexp{re(`(?m)^package network$`), re(`(?m)^package system$`)},
		volatile: nil},
	"pfsense": {command: "cat /conf/config.xml", complete: []*regexp.Regexp{re(`(?m)^<(pfsense|opnsense)[ >]`), re(`(?m)^</(pfsense|opnsense)>`)},
		volatile: nil},
}

func init() { kinds["opnsense"] = kinds["pfsense"] }

// Kinds lists what Device.Type may be.
func Kinds() string { return "ios, nxos, eos, junos, routeros, fortios, openwrt, pfsense or opnsense" }

var revision = re(`(?s)\n[ \t]*<revision[ >].*?</revision>`)

// tidy removes what is not configuration: control characters, trailing spaces and lines that change by themselves.
func tidy(name, s string) string {
	k := kinds[name]
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if r < 32 || r == 127 || r == 0xfffd {
			return -1
		}
		return r
	}, strings.ToValidUTF8(strings.ReplaceAll(s, "\r\n", "\n"), ""))
	if name == "pfsense" || name == "opnsense" {
		s = revision.ReplaceAllString(s, "")
	}
	if name == "routeros" { // long lines are wrapped, possibly between a name and its value
		s = wrapped.ReplaceAllString(s, "")
	}
	var out []string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimRight(line, " \t")
		if k.volatile != nil && k.volatile.MatchString(line) {
			continue
		}
		out = append(out, line)
	}
	return strings.Trim(strings.Join(out, "\n"), "\n") + "\n"
}

var wrapped = re(`\\\n[ \t]*`)
