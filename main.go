package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type LogSource struct {
	Kind string // "file" or "journald"
	Path string // file path when Kind == "file"
	Unit string // systemd unit when Kind == "journald"
}

type EventKind string

const (
	EventInvalidUser EventKind = "INVALID_USER"
	EventFailedPass  EventKind = "FAILED_PASS"
	EventPreauthDrop EventKind = "PREAUTH_DROP"
	EventAccepted    EventKind = "ACCEPTED"
)

type AuthEvent struct {
	Time  string
	PID   string
	IP    string
	Login string
	Kind  EventKind
}

type InProgressEntry struct {
	Event   AuthEvent
	Started time.Time
}

type IPStats struct {
	IP        string
	Failures  int
	LastLogin string
	LastSeen  string
}

type ActiveConn struct {
	RemoteIP   string
	RemotePort int
	LocalPort  int
}

const ipPattern = `((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]*:[0-9a-fA-F:.]+)`

var (
	rePID         = regexp.MustCompile(`sshd(?:-session)?\[(\d+)\]:`)
	reInvalidFrom = regexp.MustCompile(`Invalid user (\S+) from ` + ipPattern)
	reClosedUser  = regexp.MustCompile(`Connection closed by (?:invalid|authenticating) user (\S+) ` + ipPattern)
	reFailedPass  = regexp.MustCompile(`Failed password for (?:invalid user )?(\S+) from ` + ipPattern)
	reAccepted    = regexp.MustCompile(`Accepted \S+ for (\S+) from ` + ipPattern)
	reBareClosed  = regexp.MustCompile(`Connection (?:closed|reset) by ` + ipPattern)
)

func parseSSHPorts(mainConfig string) ([]int, error) {
	visited := map[string]bool{}
	var ports []int
	hasExplicitPort := false

	var parseFile func(path string) error
	parseFile = func(path string) error {
		abs, err := filepath.Abs(path)
		if err != nil {
			abs = path
		}
		if visited[abs] {
			return nil
		}
		visited[abs] = true

		f, err := os.Open(abs)
		if err != nil {
			return err
		}
		defer f.Close()

		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if idx := strings.IndexByte(line, '#'); idx >= 0 {
				line = strings.TrimSpace(line[:idx])
			}
			if line == "" {
				continue
			}

			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}

			directive := strings.ToLower(fields[0])
			switch directive {
			case "port":
				p, err := strconv.Atoi(fields[1])
				if err == nil && p > 0 && p <= 65535 {
					hasExplicitPort = true
					ports = append(ports, p)
				}
			case "include":
				for _, pattern := range fields[1:] {
					if !filepath.IsAbs(pattern) {
						pattern = filepath.Join(filepath.Dir(abs), pattern)
					}
					matches, err := filepath.Glob(pattern)
					if err == nil {
						for _, m := range matches {
							_ = parseFile(m)
						}
					}
				}
			}
		}
		return scanner.Err()
	}

	if err := parseFile(mainConfig); err != nil {
		return nil, err
	}
	if !hasExplicitPort {
		return []int{22}, nil
	}
	return ports, nil
}

func readOSRelease() (id string, idLike string) {
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return "", ""
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			id = strings.ToLower(v)
		case "ID_LIKE":
			idLike = strings.ToLower(v)
		}
	}
	return id, idLike
}

func isRedHatFamily(id, idLike string) bool {
	tokens := append([]string{id}, strings.Fields(idLike)...)
	for _, t := range tokens {
		switch t {
		case "rhel", "fedora", "centos", "rocky", "almalinux":
			return true
		}
	}
	return false
}

func isDebianFamily(id, idLike string) bool {
	tokens := append([]string{id}, strings.Fields(idLike)...)
	for _, t := range tokens {
		switch t {
		case "debian", "ubuntu":
			return true
		}
	}
	return false
}

func detectSSHLogSource() LogSource {
	id, idLike := readOSRelease()

	var preferredFiles []string
	unit := "sshd"

	switch {
	case isRedHatFamily(id, idLike):
		preferredFiles = []string{"/var/log/secure", "/var/log/auth.log"}
		unit = "sshd"
	case isDebianFamily(id, idLike):
		preferredFiles = []string{"/var/log/auth.log", "/var/log/secure"}
		unit = "ssh"
	default:
		preferredFiles = []string{"/var/log/secure", "/var/log/auth.log"}
		unit = "sshd"
	}

	for _, p := range preferredFiles {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return LogSource{Kind: "file", Path: p}
		}
	}

	return LogSource{Kind: "journald", Unit: unit}
}

func portsToHexSet(ports []int) map[string]bool {
	set := make(map[string]bool, len(ports))
	for _, p := range ports {
		set[fmt.Sprintf("%04X", p)] = true
	}
	return set
}

func parseValidIP(raw string) (string, bool) {
	ip := net.ParseIP(strings.Trim(raw, "[]"))
	if ip == nil {
		return "", false
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String(), true
	}
	return ip.String(), true
}

func parseLine(line string) (AuthEvent, bool) {
	fields := strings.Fields(line)
	ts := ""
	if len(fields) >= 3 {
		ts = strings.Join(fields[:3], " ")
	}
	pid := ""
	if pm := rePID.FindStringSubmatch(line); pm != nil {
		pid = pm[1]
	}

	if m := reFailedPass.FindStringSubmatch(line); m != nil {
		if ip, ok := parseValidIP(m[2]); ok {
			return AuthEvent{Time: ts, PID: pid, Login: m[1], IP: ip, Kind: EventFailedPass}, true
		}
	}
	if m := reInvalidFrom.FindStringSubmatch(line); m != nil {
		if ip, ok := parseValidIP(m[2]); ok {
			return AuthEvent{Time: ts, PID: pid, Login: m[1], IP: ip, Kind: EventInvalidUser}, true
		}
	}
	if m := reClosedUser.FindStringSubmatch(line); m != nil {
		if ip, ok := parseValidIP(m[2]); ok {
			return AuthEvent{Time: ts, PID: pid, Login: m[1], IP: ip, Kind: EventPreauthDrop}, true
		}
	}
	if m := reAccepted.FindStringSubmatch(line); m != nil {
		if ip, ok := parseValidIP(m[2]); ok {
			return AuthEvent{Time: ts, PID: pid, Login: m[1], IP: ip, Kind: EventAccepted}, true
		}
	}
	if m := reBareClosed.FindStringSubmatch(line); m != nil {
		if ip, ok := parseValidIP(m[1]); ok {
			return AuthEvent{Time: ts, PID: pid, Login: "-", IP: ip, Kind: EventPreauthDrop}, true
		}
	}
	return AuthEvent{}, false
}

func tailFile(ctx context.Context, path string, fromStart bool, out chan<- AuthEvent) {
	for {
		if ctx.Err() != nil {
			return
		}
		f, err := os.Open(path)
		if err != nil {
			time.Sleep(1 * time.Second)
			continue
		}
		info, _ := f.Stat()
		if !fromStart && info != nil && info.Size() > 8192 {
			_, _ = f.Seek(-8192, io.SeekEnd)
		}
		reader := bufio.NewReader(f)
		if !fromStart && info != nil && info.Size() > 8192 {
			_, _ = reader.ReadString('\n')
		}

		for {
			if ctx.Err() != nil {
				_ = f.Close()
				return
			}
			line, err := reader.ReadString('\n')
			if err != nil {
				if err == io.EOF {
					curInfo, statErr := os.Stat(path)
					curPos, _ := f.Seek(0, io.SeekCurrent)
					if statErr != nil || (info != nil && !os.SameFile(info, curInfo)) || (curInfo != nil && curPos > curInfo.Size()) {
						break
					}
					time.Sleep(250 * time.Millisecond)
					continue
				}
				break
			}
			if ev, ok := parseLine(strings.TrimSpace(line)); ok {
				select {
				case out <- ev:
				case <-ctx.Done():
					_ = f.Close()
					return
				}
			}
		}
		_ = f.Close()
		fromStart = true
		time.Sleep(250 * time.Millisecond)
	}
}

func streamJournald(ctx context.Context, unit string, out chan<- AuthEvent) {
	for {
		if ctx.Err() != nil {
			return
		}
		cmd := exec.CommandContext(ctx, "journalctl", "-u", unit, "-f", "-o", "cat")
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			time.Sleep(1 * time.Second)
			continue
		}
		if err := cmd.Start(); err != nil {
			time.Sleep(1 * time.Second)
			continue
		}

		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			if ev, ok := parseLine(strings.TrimSpace(scanner.Text())); ok {
				select {
				case out <- ev:
				case <-ctx.Done():
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
					return
				}
			}
		}
		_ = cmd.Wait()
		time.Sleep(1 * time.Second)
	}
}

func parseHexAddr(token string) (string, int, bool) {
	parts := strings.Split(token, ":")
	if len(parts) != 2 {
		return "", 0, false
	}
	portVal, err := strconv.ParseUint(parts[1], 16, 16)
	if err != nil {
		return "", 0, false
	}
	ipHex := parts[0]
	if len(ipHex) == 8 {
		raw, err := strconv.ParseUint(ipHex, 16, 32)
		if err != nil {
			return "", 0, false
		}
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(raw))
		return net.IP(b[:]).String(), int(portVal), true
	}
	return "", 0, false
}

func parseIPv6Hex(ipHex string) (string, bool) {
	if len(ipHex) != 32 {
		return "", false
	}
	var b [16]byte
	for i := 0; i < 4; i++ {
		word, err := strconv.ParseUint(ipHex[i*8:(i+1)*8], 16, 32)
		if err != nil {
			return "", false
		}
		binary.LittleEndian.PutUint32(b[i*4:(i+1)*4], uint32(word))
	}
	ip := net.IP(b[:])
	if v4 := ip.To4(); v4 != nil {
		return v4.String(), true
	}
	return ip.String(), true
}

func readProcNetFile(path string, hexPorts map[string]bool, isV6 bool) []ActiveConn {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var conns []ActiveConn
	scanner := bufio.NewScanner(f)
	first := true
	for scanner.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 {
			continue
		}
		localParts := strings.Split(fields[1], ":")
		if len(localParts) != 2 {
			continue
		}
		localHexPort := strings.ToUpper(localParts[1])
		if strings.ToUpper(fields[3]) != "01" || !hexPorts[localHexPort] {
			continue
		}
		localPort, _ := strconv.ParseInt(localHexPort, 16, 32)

		remParts := strings.Split(fields[2], ":")
		if len(remParts) != 2 {
			continue
		}
		remPortVal, err := strconv.ParseUint(remParts[1], 16, 16)
		if err != nil {
			continue
		}

		var remIP string
		var ok bool
		if isV6 {
			remIP, ok = parseIPv6Hex(remParts[0])
		} else {
			remIP, _, ok = parseHexAddr(fields[2])
		}
		if ok {
			conns = append(conns, ActiveConn{
				RemoteIP:   remIP,
				RemotePort: int(remPortVal),
				LocalPort:  int(localPort),
			})
		}
	}
	return conns
}

func procExists(pid string) bool {
	if pid == "" {
		return false
	}
	_, err := os.Stat(filepath.Join("/proc", pid))
	return err == nil
}

func pruneStaleInProgress(inProgress map[string]InProgressEntry, maxAge time.Duration, now time.Time) {
	for pid, entry := range inProgress {
		if !procExists(pid) || now.Sub(entry.Started) > maxAge {
			delete(inProgress, pid)
		}
	}
}

func renderTop(
	ports []int,
	logSrc LogSource,
	active []ActiveConn,
	inProgress map[string]InProgressEntry,
	stats map[string]*IPStats,
	recent []AuthEvent,
) {
	totalFails := 0
	rows := make([]*IPStats, 0, len(stats))
	for _, s := range stats {
		totalFails += s.Failures
		rows = append(rows, s)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Failures == rows[j].Failures {
			return rows[i].IP < rows[j].IP
		}
		return rows[i].Failures > rows[j].Failures
	})

	var b strings.Builder
	b.WriteString("\x1b[H\x1b[2J")
	b.WriteString(fmt.Sprintf("sshtop  |  %s  |  ports: %v  |  active: %d  in-progress: %d  failed-events: %d\n",
		time.Now().Format("15:04:05"), ports, len(active), len(inProgress), totalFails))
	if logSrc.Kind == "file" {
		b.WriteString(fmt.Sprintf("log: %s\n\n", logSrc.Path))
	} else {
		b.WriteString(fmt.Sprintf("log: journald (%s)\n\n", logSrc.Unit))
	}

	b.WriteString(fmt.Sprintf("ACTIVE ESTABLISHED (%d)\n", len(active)))
	if len(active) == 0 {
		b.WriteString("  (none)\n")
	} else {
		for i, c := range active {
			if i >= 6 {
				break
			}
			b.WriteString(fmt.Sprintf("  %-18s :%-5d -> port %d\n", c.RemoteIP, c.RemotePort, c.LocalPort))
		}
	}

	b.WriteString(fmt.Sprintf("\nCONNECTIONS IN PROGRESS (%d)\n", len(inProgress)))
	if len(inProgress) == 0 {
		b.WriteString("  (none)\n")
	} else {
		count := 0
		for pid, entry := range inProgress {
			if count >= 6 {
				break
			}
			b.WriteString(fmt.Sprintf("  pid %-7s  %-18s  login: %-14s  %s\n", pid, entry.Event.IP, entry.Event.Login, entry.Event.Time))
			count++
		}
	}

	b.WriteString("\nTOP FAILED IPS\n")
	b.WriteString(fmt.Sprintf("  %-18s %-8s %-16s %-12s\n", "IP", "FAILS", "LAST LOGIN", "LAST SEEN"))
	for i, r := range rows {
		if i >= 10 {
			break
		}
		b.WriteString(fmt.Sprintf("  %-18s %-8d %-16s %-12s\n", r.IP, r.Failures, r.LastLogin, r.LastSeen))
	}

	b.WriteString("\nRECENT EVENTS\n")
	start := len(recent) - 8
	if start < 0 {
		start = 0
	}
	for _, ev := range recent[start:] {
		b.WriteString(fmt.Sprintf("  %-12s %-14s %-18s login: %s\n", ev.Time, ev.Kind, ev.IP, ev.Login))
	}

	fmt.Print(b.String())
}

func main() {
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "sshtop must be run as root or via sudo to read SSH logs and /proc network state.")
		os.Exit(1)
	}

	cfgPath := flag.String("config", "/etc/ssh/sshd_config", "path to sshd_config")
	logPath := flag.String("log", "", "override SSH log file path")
	fromStart := flag.Bool("from-start", false, "read log file from beginning instead of near end")
	flag.Parse()

	ports, err := parseSSHPorts(*cfgPath)
	if err != nil {
		ports = []int{22}
	}
	hexPorts := portsToHexSet(ports)

	var logSrc LogSource
	if *logPath != "" {
		logSrc = LogSource{Kind: "file", Path: *logPath}
	} else {
		logSrc = detectSSHLogSource()
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	events := make(chan AuthEvent, 256)
	if logSrc.Kind == "file" {
		go tailFile(ctx, logSrc.Path, *fromStart, events)
	} else if logSrc.Kind == "journald" {
		go streamJournald(ctx, logSrc.Unit, events)
	}

	inProgress := make(map[string]InProgressEntry)
	stats := make(map[string]*IPStats)
	var recent []AuthEvent
	active := append(
		readProcNetFile("/proc/net/tcp", hexPorts, false),
		readProcNetFile("/proc/net/tcp6", hexPorts, true)...,
	)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	renderTop(ports, logSrc, active, inProgress, stats, recent)

	for {
		select {
		case <-sigCh:
			cancel()
			fmt.Print("\x1b[0m\n")
			return
		case ev := <-events:
			recent = append(recent, ev)
			if len(recent) > 200 {
				recent = recent[len(recent)-200:]
			}

			switch ev.Kind {
			case EventInvalidUser:
				if ev.PID != "" {
					inProgress[ev.PID] = InProgressEntry{
						Event:   ev,
						Started: time.Now(),
					}
				}
				s, ok := stats[ev.IP]
				if !ok {
					s = &IPStats{IP: ev.IP}
					stats[ev.IP] = s
				}
				s.Failures++
				if ev.Login != "" {
					s.LastLogin = ev.Login
				}
				s.LastSeen = ev.Time
			case EventFailedPass, EventPreauthDrop:
				if ev.PID != "" {
					delete(inProgress, ev.PID)
				}
				s, ok := stats[ev.IP]
				if !ok {
					s = &IPStats{IP: ev.IP}
					stats[ev.IP] = s
				}
				s.Failures++
				if ev.Login != "" && ev.Login != "-" {
					s.LastLogin = ev.Login
				}
				s.LastSeen = ev.Time
			case EventAccepted:
				if ev.PID != "" {
					delete(inProgress, ev.PID)
				}
			}
		case <-ticker.C:
			pruneStaleInProgress(inProgress, 60*time.Second, time.Now())
			active = append(
				readProcNetFile("/proc/net/tcp", hexPorts, false),
				readProcNetFile("/proc/net/tcp6", hexPorts, true)...,
			)
			renderTop(ports, logSrc, active, inProgress, stats, recent)
		}
	}
}
