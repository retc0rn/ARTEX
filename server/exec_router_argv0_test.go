package server

import "testing"

func TestRouteArgv0(t *testing.T) {
	cases := []struct {
		name string
		argv []string
		want string
	}{
		{"empty", nil, ""},
		{"direct binary", []string{"hashcat", "-m", "0", "h.txt"}, "hashcat"},
		{"direct path", []string{"/usr/bin/nmap", "-sV", "t"}, "/usr/bin/nmap"},
		{"bash -c routed program", []string{"bash", "-c", "hashcat -m 0 h.txt"}, "hashcat"},
		{"sh -c routed program", []string{"sh", "-c", "nmap -sV 127.0.0.1"}, "nmap"},
		{"bash -c path-qualified", []string{"bash", "-c", "/opt/hashcat/hashcat --version"}, "/opt/hashcat/hashcat"},
		{"bash -c pipeline does not route", []string{"bash", "-c", "hashcat --version | head -1"}, ""},
		{"bash -c && chain does not route", []string{"bash", "-c", "cd /tmp && hashcat --version"}, ""},
		{"bash -c expansion does not route", []string{"bash", "-c", "hashcat -m 0 $HOME/h.txt"}, ""},
		{"bash -c redirect does not route", []string{"bash", "-c", "hashcat --version > /tmp/v"}, ""},
		{"bash without -c", []string{"bash", "script.sh"}, "bash"},
		{"bash -c with extra args", []string{"bash", "-c", "hashcat --version", "extra"}, "bash"},
	}
	for _, c := range cases {
		if got := routeArgv0(c.argv); got != c.want {
			t.Errorf("%s: routeArgv0(%v) = %q, want %q", c.name, c.argv, got, c.want)
		}
	}
}
