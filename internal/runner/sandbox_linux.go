//go:build linux && amd64

package runner

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/auzzybuilds/skillguard/internal/manifest"
)

const (
	sandboxHelperArg = "__sandbox-helper"
	helperEnv        = "SKILLGUARD_SANDBOX_HELPER"
	helperErrPrefix  = "skillguard sandbox helper:"
	maxWorkFilesOut  = 5000
)

// sandboxConfig is passed to the helper as JSON on stdin. Fields tagged "-"
// stay in the parent process.
type sandboxConfig struct {
	Command          []string      `json:"command"`
	SkillDir         string        `json:"skillDir,omitempty"`
	WorkDir          string        `json:"workDir"`
	RootfsParent     string        `json:"rootfsParent"`
	RWPaths          []string      `json:"rwPaths"`
	WorkWritableAll  bool          `json:"workWritableAll"`
	Env              []string      `json:"env"`
	AllowedEndpoints []string      `json:"allowedEndpoints"` // "ip:port", canonical
	Hosts            []string      `json:"hosts"`
	MemoryMB         int           `json:"memoryMb"`
	CPUSeconds       int           `json:"cpuSeconds"`
	MaxProcesses     int           `json:"maxProcesses"`
	Timeout          time.Duration `json:"-"`
	MaxOutputBytes   int           `json:"-"`
	NetworkIsolated  bool          `json:"-"`
}

type sandboxOutcome struct {
	exitCode  int
	stdout    string
	stderr    string
	truncated bool
	timedOut  bool
	duration  time.Duration
}

// HandleHelperCLI runs the sandbox helper when the binary was started as the
// helper. It is called by main before normal CLI parsing.
func HandleHelperCLI() int {
	if err := runHelper(os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "%s %v\n", helperErrPrefix, err)
		return 125
	}
	return 0
}

// IsHelperInvocation reports whether this process should act as the sandbox
// helper. It is checked first in main.
func IsHelperInvocation() bool {
	if os.Getenv(helperEnv) == "1" {
		return true
	}
	return len(os.Args) > 1 && os.Args[1] == sandboxHelperArg
}

func helperSpec() (string, []string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", nil, fmt.Errorf("locate current executable: %w", err)
	}
	if strings.HasSuffix(exe, ".test") {
		return exe, []string{"-test.run=^TestSandboxHelperProcess$"}, nil
	}
	return exe, []string{sandboxHelperArg}, nil
}

var (
	probeOnce sync.Once
	probeErr  error
)

// probe reports whether the full Linux sandbox can start in this environment.
// The result is cached for the process lifetime.
func probe() error {
	probeOnce.Do(func() { probeErr = probeSandbox() })
	return probeErr
}

func probeSandbox() error {
	tmp, err := os.MkdirTemp("", "skillguard-probe-*")
	if err != nil {
		return fmt.Errorf("create probe directory: %w", err)
	}
	defer os.RemoveAll(tmp)
	work := filepath.Join(tmp, "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		return fmt.Errorf("create probe work directory: %w", err)
	}
	out, err := runSandbox(sandboxConfig{
		Command: []string{"/bin/sh", "-c", "exit 0"}, WorkDir: work, RootfsParent: tmp,
		Hosts: []string{"127.0.0.1 localhost"}, MemoryMB: 128, CPUSeconds: 2, MaxProcesses: 16,
		Timeout: 5 * time.Second, MaxOutputBytes: 64 << 10, NetworkIsolated: true,
	})
	if err != nil {
		return err
	}
	if out.exitCode != 0 {
		msg := strings.TrimSpace(out.stderr)
		if msg == "" {
			msg = fmt.Sprintf("exit code %d", out.exitCode)
		}
		return fmt.Errorf("probe failed: %s", msg)
	}
	return nil
}

func runSandbox(cfg sandboxConfig) (sandboxOutcome, error) {
	start := time.Now()
	if err := checkConfigForParent(&cfg); err != nil {
		return sandboxOutcome{}, err
	}
	configData, err := json.Marshal(cfg)
	if err != nil {
		return sandboxOutcome{}, fmt.Errorf("encode sandbox config: %w", err)
	}
	exe, args, err := helperSpec()
	if err != nil {
		return sandboxOutcome{}, err
	}
	sockFDs, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return sandboxOutcome{}, fmt.Errorf("create helper socket: %w", err)
	}
	parentSock := sockFDs[0]
	childSock := os.NewFile(uintptr(sockFDs[1]), "skillguard-helper-sock")
	defer unix.Close(parentSock)

	cmd := exec.Command(exe, args...)
	cmd.Stdin = bytes.NewReader(configData)
	cmd.Env = []string{helperEnv + "=1"}
	stdout := &cappedBuffer{limit: cfg.MaxOutputBytes}
	stderr := &cappedBuffer{limit: cfg.MaxOutputBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.ExtraFiles = []*os.File{childSock}

	flags := uintptr(unix.CLONE_NEWUSER | unix.CLONE_NEWNS | unix.CLONE_NEWPID | unix.CLONE_NEWIPC | unix.CLONE_NEWUTS)
	if cfg.NetworkIsolated {
		flags |= unix.CLONE_NEWNET
	}
	uid := uint32(os.Getuid())
	gid := uint32(os.Getgid())
	cmd.SysProcAttr = &unix.SysProcAttr{
		Cloneflags: flags,
		UidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: int(uid), Size: 1},
		},
		GidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: int(gid), Size: 1},
		},
		GidMappingsEnableSetgroups: false,
		Pdeathsig:                  unix.SIGKILL,
		Setpgid:                    true,
	}
	if err := cmd.Start(); err != nil {
		childSock.Close()
		return sandboxOutcome{}, fmt.Errorf("start sandbox helper: %w", err)
	}
	childSock.Close()

	killAll := func() {
		_ = unix.Kill(-cmd.Process.Pid, unix.SIGKILL)
		_ = cmd.Process.Kill()
	}
	waitWithTimeout := func(d time.Duration) error {
		ch := make(chan error, 1)
		go func() { ch <- cmd.Wait() }()
		select {
		case err := <-ch:
			return err
		case <-time.After(d):
			killAll()
			return <-ch
		}
	}
	result := func(exit int, timedOut bool) sandboxOutcome {
		if timedOut {
			exit = 124
		}
		return sandboxOutcome{
			exitCode: exit, stdout: stdout.String(), stderr: stderr.String(),
			truncated: stdout.Truncated() || stderr.Truncated(), timedOut: timedOut,
			duration: time.Since(start),
		}
	}

	// The helper installs the seccomp filter and reports the listener fd number.
	// The parent duplicates that fd with pidfd_getfd. Sending it with sendmsg
	// over the socket would itself be intercepted by the user-notification filter.
	listenerFD, rerr := receiveListener(parentSock, cmd.Process.Pid, cfg.Timeout)
	if rerr != nil {
		killAll()
		_ = waitWithTimeout(2 * time.Second)
		if errors.Is(rerr, errListenerTimeout) {
			return result(124, true), nil
		}
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = rerr.Error()
		}
		return sandboxOutcome{}, fmt.Errorf("sandbox setup failed: %s", msg)
	}
	defer unix.Close(listenerFD)

	// Tell the helper to proceed, then serve its seccomp notifications.
	if err := unix.Send(parentSock, []byte{1}, 0); err != nil {
		killAll()
		_ = waitWithTimeout(2 * time.Second)
		return sandboxOutcome{}, fmt.Errorf("acknowledge sandbox helper: %w", err)
	}
	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()

	allowed := make(map[string]bool, len(cfg.AllowedEndpoints))
	for _, ep := range cfg.AllowedEndpoints {
		if i := strings.LastIndexByte(ep, ':'); i > 0 {
			allowed[ep[:i]+"|"+ep[i+1:]] = true
		}
	}
	deadline := time.Now().Add(cfg.Timeout - time.Since(start))
	timedOut := false
	var waitErr error
	waited := false
	for !waited {
		select {
		case waitErr = <-waitCh:
			waited = true
			continue
		default:
		}
		if time.Now().After(deadline) {
			timedOut = true
			killAll()
			select {
			case waitErr = <-waitCh:
				waited = true
			case <-time.After(2 * time.Second):
				waited = true
			}
			continue
		}
		pollFDs := []unix.PollFd{{Fd: int32(listenerFD), Events: unix.POLLIN}}
		n, perr := unix.Poll(pollFDs, 25)
		if perr != nil {
			if perr == unix.EINTR {
				continue
			}
			// Treat an unexpected poll error like a timeout: kill and reap.
			killAll()
			waitErr = <-waitCh
			waited = true
			break
		}
		if n > 0 && pollFDs[0].Revents&unix.POLLIN != 0 {
			// Exactly one notification per poll to keep the loop non-blocking.
			serveOneNotification(listenerFD, cmd.Process.Pid, allowed)
		}
		if n > 0 && pollFDs[0].Revents&(unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0 {
			// Give the wait goroutine a moment to report the exit status.
			select {
			case waitErr = <-waitCh:
				waited = true
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	exit := -1
	if cmd.ProcessState != nil {
		exit = cmd.ProcessState.ExitCode()
	}
	_ = waitErr
	if timedOut {
		exit = 124
	}
	return result(exit, timedOut), nil
}

func checkConfigForParent(cfg *sandboxConfig) error {
	if len(cfg.Command) == 0 {
		return errors.New("sandbox command is empty")
	}
	if cfg.MaxOutputBytes <= 0 {
		cfg.MaxOutputBytes = defaultOutputKB * 1024
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultTimeout
	}
	return nil
}

var errListenerTimeout = errors.New("timed out waiting for the sandbox helper")

// receiveListener waits for the helper to report its seccomp listener fd number,
// then duplicates that fd into the parent with pidfd_getfd.
func receiveListener(sockFD, childPID int, timeout time.Duration) (int, error) {
	deadline := time.Now().Add(timeout)
	buf := make([]byte, 32)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return -1, errListenerTimeout
		}
		ms := int(remaining / time.Millisecond)
		if ms < 1 {
			ms = 1
		}
		if ms > 100 {
			ms = 100
		}
		pfds := []unix.PollFd{{Fd: int32(sockFD), Events: unix.POLLIN}}
		n, err := unix.Poll(pfds, ms)
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			return -1, fmt.Errorf("wait for sandbox helper: %w", err)
		}
		if n == 0 || pfds[0].Revents&(unix.POLLIN|unix.POLLHUP|unix.POLLERR) == 0 {
			continue
		}
		rn, rerr := unix.Read(sockFD, buf)
		if rerr == unix.EINTR {
			continue
		}
		if rerr != nil {
			return -1, fmt.Errorf("read helper message: %w", rerr)
		}
		if rn == 0 {
			return -1, errors.New("helper closed the channel before reporting a listener")
		}
		fd, perr := strconv.Atoi(strings.TrimSpace(string(buf[:rn])))
		if perr != nil || fd < 0 || fd > 1<<20 {
			return -1, errors.New("helper reported an invalid listener fd")
		}
		return duplicateListenerFD(childPID, fd)
	}
}

func duplicateListenerFD(childPID, childFD int) (int, error) {
	pidfd, _, errno := unix.Syscall(unix.SYS_PIDFD_OPEN, uintptr(childPID), 0, 0)
	if errno != 0 {
		return -1, fmt.Errorf("pidfd_open: %w", errno)
	}
	defer unix.Close(int(pidfd))
	dup, _, errno := unix.Syscall(unix.SYS_PIDFD_GETFD, pidfd, uintptr(childFD), 0)
	if errno != 0 {
		return -1, fmt.Errorf("pidfd_getfd: %w", errno)
	}
	return int(dup), nil
}

// ---- seccomp user notification ABI ----

const (
	seccompIoctlNotifRecv = 0xC0502100 // _IOWR('!', 0, struct seccomp_notif)
	seccompIoctlNotifSend = 0xC0182101 // _IOWR('!', 1, struct seccomp_notif_resp)

	seccompRetKillProcess = 0x80000000
	seccompRetErrno       = 0x00050000
	seccompRetUserNotif   = 0x7fc00000
	seccompRetAllow       = 0x7fff0000

	seccompFlagContinue = 1

	auditArchX86_64 = 0xC000003E
)

type seccompData struct {
	Nr                 int32
	Arch               uint32
	InstructionPointer uint64
	Args               [6]uint64
}

type seccompNotif struct {
	ID    uint64
	PID   uint32
	Flags uint32
	Data  seccompData
}

type seccompNotifResp struct {
	ID    uint64
	Val   int64
	Error int32
	Flags uint32
}

// serveOneNotification handles one pending seccomp user notification. The
// response either lets the syscall continue or fails it with EACCES.
func serveOneNotification(fd, pid int, allowed map[string]bool) {
	var notif seccompNotif
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(seccompIoctlNotifRecv), uintptr(unsafe.Pointer(&notif)))
	if errno != 0 {
		return
	}
	ok, denyErrno := decideNotification(pid, &notif, allowed)
	resp := seccompNotifResp{ID: notif.ID}
	if ok {
		resp.Flags = seccompFlagContinue
	} else {
		resp.Error = -int32(denyErrno)
	}
	_, _, _ = unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(seccompIoctlNotifSend), uintptr(unsafe.Pointer(&resp)))
}

func decideNotification(pid int, n *seccompNotif, allowed map[string]bool) (allow bool, denyErrno unix.Errno) {
	var addrPtr, addrLen uint64
	switch n.Data.Nr {
	case unix.SYS_CONNECT:
		addrPtr, addrLen = n.Data.Args[1], n.Data.Args[2]
	case unix.SYS_SENDTO:
		addrPtr, addrLen = n.Data.Args[4], n.Data.Args[5]
	case unix.SYS_SENDMSG:
		// struct msghdr on x86_64: msg_name at 0, msg_namelen at 8.
		var hdr [16]byte
		if err := readChildMemory(pid, n.Data.Args[1], hdr[:]); err != nil {
			return false, unix.EACCES
		}
		addrPtr = binary.LittleEndian.Uint64(hdr[0:8])
		addrLen = uint64(binary.LittleEndian.Uint32(hdr[8:12]))
	default:
		return false, unix.EPERM
	}
	if addrPtr == 0 || addrLen == 0 {
		// Connected socket: the peer was vetted at connect() time.
		return true, 0
	}
	if addrLen < 2 || addrLen > 128 {
		return false, unix.EINVAL
	}
	buf := make([]byte, addrLen)
	if err := readChildMemory(pid, addrPtr, buf); err != nil {
		return false, unix.EACCES
	}
	family := binary.LittleEndian.Uint16(buf[0:2])
	var (
		ip   net.IP
		port int
	)
	switch family {
	case unix.AF_INET:
		if len(buf) < 8 {
			return false, unix.EINVAL
		}
		port = int(binary.BigEndian.Uint16(buf[2:4]))
		ip = net.IPv4(buf[4], buf[5], buf[6], buf[7]).To4()
	case unix.AF_INET6:
		if len(buf) < 24 {
			return false, unix.EINVAL
		}
		port = int(binary.BigEndian.Uint16(buf[2:4]))
		raw := make(net.IP, 16)
		copy(raw, buf[8:24])
		if v4 := raw.To4(); v4 != nil {
			ip = v4
		} else {
			ip = raw
		}
	default:
		return false, unix.EACCES
	}
	key := ip.String() + "|" + strconv.Itoa(port)
	if allowed[key] {
		return true, 0
	}
	return false, unix.EACCES
}

func readChildMemory(pid int, remote uint64, dst []byte) error {
	local := []unix.Iovec{{Base: &dst[0], Len: uint64(len(dst))}}
	rem := []unix.RemoteIovec{{Base: uintptr(remote), Len: len(dst)}}
	n, err := unix.ProcessVMReadv(pid, local, rem, 0)
	if err != nil {
		return err
	}
	if n != len(dst) {
		return io.ErrUnexpectedEOF
	}
	return nil
}

// ---- helper process ----

func runHelper(in io.Reader, out, errOut io.Writer) error {
	data, err := io.ReadAll(io.LimitReader(in, 1<<20))
	if err != nil {
		return fmt.Errorf("read config: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var cfg sandboxConfig
	if err := dec.Decode(&cfg); err != nil {
		return fmt.Errorf("parse config: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("parse config: trailing data")
	}
	if err := validateHelperConfig(&cfg); err != nil {
		return err
	}
	if err := setupAndExec(&cfg); err != nil {
		return err
	}
	return errors.New("exec returned unexpectedly")
}

var envKeyRE = func(s string) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	for i, r := range s {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '_' || (i > 0 && r >= '0' && r <= '9') {
			continue
		}
		return false
	}
	return true
}

func validateHelperConfig(cfg *sandboxConfig) error {
	if len(cfg.Command) == 0 || !strings.HasPrefix(cfg.Command[0], "/") {
		return errors.New("invalid command")
	}
	for _, a := range cfg.Command {
		if strings.ContainsRune(a, 0) {
			return errors.New("command argument contains NUL")
		}
	}
	for _, p := range []string{cfg.WorkDir, cfg.RootfsParent} {
		if !filepath.IsAbs(p) || strings.ContainsRune(p, 0) {
			return fmt.Errorf("invalid host path %q", p)
		}
	}
	if cfg.SkillDir != "" && (!filepath.IsAbs(cfg.SkillDir) || strings.ContainsRune(cfg.SkillDir, 0)) {
		return errors.New("invalid skill directory")
	}
	for _, rel := range cfg.RWPaths {
		if rel == "" {
			continue
		}
		if err := manifest.ValidateFilePath(rel); err != nil {
			return fmt.Errorf("invalid writable path %q: %w", rel, err)
		}
	}
	for _, kv := range cfg.Env {
		i := strings.IndexByte(kv, '=')
		if i <= 0 || !envKeyRE(kv[:i]) || strings.ContainsRune(kv[i+1:], 0) {
			return fmt.Errorf("invalid environment entry")
		}
	}
	for _, h := range cfg.Hosts {
		if strings.ContainsAny(h, "\n\r\x00") {
			return errors.New("invalid hosts line")
		}
	}
	if cfg.MemoryMB < 16 || cfg.CPUSeconds < 1 || cfg.MaxProcesses < 1 {
		return errors.New("invalid resource limits")
	}
	return nil
}

func setupAndExec(cfg *sandboxConfig) error {
	rootfs := filepath.Join(cfg.RootfsParent, "rootfs")
	if err := os.MkdirAll(rootfs, 0o755); err != nil {
		return fmt.Errorf("create rootfs directory: %w", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make mounts private: %w", err)
	}
	if err := unix.Mount("tmpfs", rootfs, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "size=32m,mode=0755"); err != nil {
		return fmt.Errorf("mount root tmpfs: %w", err)
	}
	for _, d := range []string{"proc", "dev", "tmp", "work", "skill", "etc"} {
		if err := os.MkdirAll(filepath.Join(rootfs, d), 0o755); err != nil {
			return err
		}
	}
	// Read-only bind mounts of runtime directories needed by interpreters.
	for _, top := range []string{"/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/libx32", "/etc", "/opt"} {
		if err := bindRuntimePath(rootfs, top); err != nil {
			return err
		}
	}
	// /proc for the new PID namespace.
	if err := unix.Mount("proc", filepath.Join(rootfs, "proc"), "proc", unix.MS_NOSUID|unix.MS_NOEXEC|unix.MS_NODEV, ""); err != nil {
		return fmt.Errorf("mount proc: %w", err)
	}
	// Minimal /dev.
	if err := setupDev(rootfs); err != nil {
		return err
	}
	// Private writable /tmp.
	tmpDir := filepath.Join(rootfs, "tmp")
	if err := unix.Mount("tmpfs", tmpDir, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "size=32m,mode=1777"); err != nil {
		return fmt.Errorf("mount tmp: %w", err)
	}
	// /etc/hosts pinned to allowlisted hostnames only.
	hostsData := "127.0.0.1 localhost\n::1 localhost\n" + strings.Join(cfg.Hosts, "\n") + "\n"
	hostsPath := filepath.Join(tmpDir, "skillguard-hosts")
	if err := os.WriteFile(hostsPath, []byte(hostsData), 0o644); err != nil {
		return fmt.Errorf("write hosts file: %w", err)
	}
	etcHosts := filepath.Join(rootfs, "etc", "hosts")
	if _, err := os.Lstat(etcHosts); err == nil {
		if err := unix.Mount(hostsPath, etcHosts, "", unix.MS_BIND, ""); err != nil {
			return fmt.Errorf("mount hosts file: %w", err)
		}
		_ = unix.Mount("", etcHosts, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY, "")
	}
	// Work directory: read-only by default; declared write bases are bind
	// mounted read-write on top. A pattern covering the whole work directory
	// makes the whole mount read-write.
	workDst := filepath.Join(rootfs, "work")
	if err := unix.Mount(cfg.WorkDir, workDst, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
		return fmt.Errorf("bind work directory: %w", err)
	}
	if !cfg.WorkWritableAll {
		if err := unix.Mount("", workDst, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_REC, ""); err != nil {
			return fmt.Errorf("remount work read-only: %w", err)
		}
		for _, rel := range cfg.RWPaths {
			if rel == "" {
				continue
			}
			src := filepath.Join(cfg.WorkDir, filepath.FromSlash(rel))
			dst := filepath.Join(workDst, filepath.FromSlash(rel))
			if _, err := os.Stat(src); err != nil {
				return fmt.Errorf("writable path %q missing: %w", rel, err)
			}
			if err := unix.Mount(src, dst, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
				return fmt.Errorf("bind writable path %q: %w", rel, err)
			}
		}
	}
	// Skill directory, always read-only.
	if cfg.SkillDir != "" {
		skillDst := filepath.Join(rootfs, "skill")
		if err := bindReadOnly(cfg.SkillDir, skillDst); err != nil {
			return fmt.Errorf("bind skill directory: %w", err)
		}
	}

	// Switch to the new root.
	oldRoot := filepath.Join(rootfs, ".oldroot")
	if err := os.MkdirAll(oldRoot, 0o755); err != nil {
		return err
	}
	if err := unix.PivotRoot(rootfs, oldRoot); err != nil {
		return fmt.Errorf("pivot_root: %w", err)
	}
	if err := os.Chdir("/"); err != nil {
		return err
	}
	if err := unix.Unmount("/.oldroot", unix.MNT_DETACH); err != nil {
		return fmt.Errorf("detach old root: %w", err)
	}
	_ = os.Remove("/.oldroot")
	if err := os.Chdir("/work"); err != nil {
		return fmt.Errorf("chdir /work: %w", err)
	}
	_ = unix.Sethostname([]byte("skillguard"))

	// Give the target an empty stdin instead of the config pipe.
	if devNull, err := unix.Open("/dev/null", unix.O_RDONLY, 0); err == nil {
		_ = unix.Dup2(devNull, 0)
		if devNull != 0 {
			_ = unix.Close(devNull)
		}
	}

	// Resource limits.
	setLimit := func(resource int, value uint64) error {
		return unix.Setrlimit(resource, &unix.Rlimit{Cur: value, Max: value})
	}
	for _, lim := range []struct {
		res int
		val uint64
	}{
		{unix.RLIMIT_CPU, uint64(cfg.CPUSeconds)},
		{unix.RLIMIT_AS, uint64(cfg.MemoryMB) << 20},
		{unix.RLIMIT_NOFILE, 256},
		{unix.RLIMIT_NPROC, uint64(cfg.MaxProcesses)},
		{unix.RLIMIT_FSIZE, 64 << 20},
		{unix.RLIMIT_CORE, 0},
	} {
		if err := setLimit(lim.res, lim.val); err != nil {
			return fmt.Errorf("set rlimit %d: %w", lim.res, err)
		}
	}

	// From here on the calling OS thread must stay the same through execve; the
	// seccomp filter is installed on this thread and inherited by the target.
	runtime.LockOSThread()
	filter, err := buildSandboxFilter()
	if err != nil {
		return err
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("set no_new_privs: %w", err)
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	listenerFD, _, errno := unix.Syscall(unix.SYS_SECCOMP, 1 /* SECCOMP_SET_MODE_FILTER */, 8 /* NEW_LISTENER */, uintptr(unsafe.Pointer(&prog)))
	if errno != 0 {
		return fmt.Errorf("install seccomp filter: %w", errno)
	}
	// Report the listener fd number with write(2), which is not intercepted.
	sockFD := 3 // ExtraFiles[0]
	if _, err := unix.Write(sockFD, []byte(strconv.Itoa(int(listenerFD))+"\n")); err != nil {
		return fmt.Errorf("report seccomp listener: %w", err)
	}
	var ack [1]byte
	n, err := unix.Read(sockFD, ack[:])
	if err != nil || n != 1 {
		return fmt.Errorf("sandbox parent did not acknowledge: %v", err)
	}
	_ = unix.Close(int(listenerFD))
	_ = unix.Close(sockFD)

	if err := unix.Exec(cfg.Command[0], cfg.Command, cfg.Env); err != nil {
		return fmt.Errorf("exec %s: %w", cfg.Command[0], err)
	}
	return nil
}

func bindRuntimePath(rootfs, hostPath string) error {
	info, err := os.Lstat(hostPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat %s: %w", hostPath, err)
	}
	dst := filepath.Join(rootfs, hostPath)
	switch {
	case info.Mode()&os.ModeSymlink != 0:
		target, err := os.Readlink(hostPath)
		if err != nil {
			return fmt.Errorf("readlink %s: %w", hostPath, err)
		}
		return os.Symlink(target, dst)
	case info.IsDir():
		if err := os.MkdirAll(dst, 0o755); err != nil {
			return err
		}
		if err := bindReadOnly(hostPath, dst); err != nil {
			return fmt.Errorf("bind %s: %w", hostPath, err)
		}
		return nil
	default:
		return nil
	}
}

func bindReadOnly(src, dst string) error {
	if err := unix.Mount(src, dst, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
		return err
	}
	return unix.Mount("", dst, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_REC, "")
}

func setupDev(rootfs string) error {
	dev := filepath.Join(rootfs, "dev")
	if err := unix.Mount("tmpfs", dev, "tmpfs", unix.MS_NOSUID, "size=4m,mode=0755"); err != nil {
		return fmt.Errorf("mount dev tmpfs: %w", err)
	}
	for _, name := range []string{"null", "zero", "full", "random", "urandom", "tty"} {
		src := "/dev/" + name
		if _, err := os.Stat(src); err != nil {
			continue
		}
		dst := filepath.Join(dev, name)
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_RDWR, 0o666)
		if err != nil {
			return fmt.Errorf("create /dev/%s mountpoint: %w", name, err)
		}
		f.Close()
		if err := unix.Mount(src, dst, "", unix.MS_BIND, ""); err != nil {
			return fmt.Errorf("bind /dev/%s: %w", name, err)
		}
	}
	for name, target := range map[string]string{"fd": "/proc/self/fd", "stdin": "/proc/self/fd/0", "stdout": "/proc/self/fd/1", "stderr": "/proc/self/fd/2"} {
		_ = os.Symlink(target, filepath.Join(dev, name))
	}
	shm := filepath.Join(dev, "shm")
	if err := os.MkdirAll(shm, 0o1777); err != nil {
		return err
	}
	if err := unix.Mount("tmpfs", shm, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "size=8m,mode=1777"); err != nil {
		return fmt.Errorf("mount /dev/shm: %w", err)
	}
	return nil
}

// ---- seccomp filter builder ----

const (
	bpfLD  = 0x00
	bpfJMP = 0x05
	bpfRET = 0x06
	bpfW   = 0x00
	bpfABS = 0x20
	bpfJEQ = 0x10
	bpfK   = 0x00
	bpfJA  = 0x00
	bpfALU = 0x04
	bpfAND = 0x50
)

type bpfFix struct {
	idx     int
	jt, jf  string
	jaLabel string
	isJA    bool
}

type bpfAsm struct {
	ins    []unix.SockFilter
	labels map[string]int
	fix    []bpfFix
}

func newBPFAsm() *bpfAsm { return &bpfAsm{labels: map[string]int{}} }

func (a *bpfAsm) label(name string) { a.labels[name] = len(a.ins) }

func (a *bpfAsm) stmt(code uint16, k uint32) {
	a.ins = append(a.ins, unix.SockFilter{Code: code, K: k})
}

func (a *bpfAsm) jeq(k uint32, jt, jf string) {
	a.fix = append(a.fix, bpfFix{idx: len(a.ins), jt: jt, jf: jf})
	a.ins = append(a.ins, unix.SockFilter{Code: bpfJMP | bpfJEQ | bpfK, K: k})
}

func (a *bpfAsm) ja(label string) {
	a.fix = append(a.fix, bpfFix{idx: len(a.ins), jaLabel: label, isJA: true})
	a.ins = append(a.ins, unix.SockFilter{Code: bpfJMP | bpfJA, K: 0})
}

func (a *bpfAsm) build() ([]unix.SockFilter, error) {
	for _, f := range a.fix {
		next := f.idx + 1
		if f.isJA {
			target, ok := a.labels[f.jaLabel]
			if !ok {
				return nil, fmt.Errorf("seccomp filter: missing label %q", f.jaLabel)
			}
			off := target - next
			if off < 0 {
				return nil, fmt.Errorf("seccomp filter: backward jump to %q", f.jaLabel)
			}
			a.ins[f.idx].K = uint32(off)
			continue
		}
		set := func(label string) (uint8, error) {
			if label == "" {
				return 0, nil
			}
			target, ok := a.labels[label]
			if !ok {
				return 0, fmt.Errorf("seccomp filter: missing label %q", label)
			}
			off := target - next
			if off < 0 || off > 255 {
				return 0, fmt.Errorf("seccomp filter: jump to %q out of range (%d)", label, off)
			}
			return uint8(off), nil
		}
		jt, err := set(f.jt)
		if err != nil {
			return nil, err
		}
		jf, err := set(f.jf)
		if err != nil {
			return nil, err
		}
		a.ins[f.idx].Jt = jt
		a.ins[f.idx].Jf = jf
	}
	return a.ins, nil
}

// buildSandboxFilter returns a seccomp-BPF program that:
//   - denies namespace, mount, kernel, ptrace, BPF, io_uring and module syscalls
//   - allows clone only without namespace flags
//   - allows only AF_INET/AF_INET6 non-raw sockets
//   - routes connect, sendto and sendmsg to the parent for allowlist checks
func buildSandboxFilter() ([]unix.SockFilter, error) {
	a := newBPFAsm()
	a.stmt(bpfLD|bpfW|bpfABS, 4) // seccomp_data.arch
	a.jeq(auditArchX86_64, "", "eperm")
	a.stmt(bpfLD|bpfW|bpfABS, 0) // seccomp_data.nr

	blocked := []uint32{
		unix.SYS_MOUNT, unix.SYS_UMOUNT2, unix.SYS_PIVOT_ROOT, unix.SYS_CHROOT, unix.SYS_SETNS, unix.SYS_UNSHARE,
		unix.SYS_KEXEC_LOAD, unix.SYS_KEXEC_FILE_LOAD, unix.SYS_REBOOT, unix.SYS_SWAPON, unix.SYS_SWAPOFF,
		unix.SYS_INIT_MODULE, unix.SYS_FINIT_MODULE, unix.SYS_DELETE_MODULE, unix.SYS_BPF, unix.SYS_PERF_EVENT_OPEN,
		unix.SYS_PTRACE, unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV, unix.SYS_USERFAULTFD,
		unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER,
		unix.SYS_OPEN_BY_HANDLE_AT, unix.SYS_NAME_TO_HANDLE_AT, unix.SYS_KEYCTL, unix.SYS_ADD_KEY, unix.SYS_REQUEST_KEY,
		unix.SYS_ACCT, unix.SYS_SETTIMEOFDAY, unix.SYS_CLOCK_SETTIME, unix.SYS_CLOCK_ADJTIME,
		unix.SYS_SETHOSTNAME, unix.SYS_SETDOMAINNAME, unix.SYS_SYSLOG, unix.SYS_VHANGUP, unix.SYS_SECCOMP,
		unix.SYS_OPEN_TREE, unix.SYS_MOVE_MOUNT, unix.SYS_FSOPEN, unix.SYS_FSCONFIG, unix.SYS_FSMOUNT, unix.SYS_FSPICK,
		unix.SYS_MKNOD, unix.SYS_MKNODAT, unix.SYS_SENDMMSG, unix.SYS_QUOTACTL, unix.SYS_PIDFD_OPEN,
		unix.SYS_PIDFD_GETFD, unix.SYS_KCMP, unix.SYS_IOPL, unix.SYS_IOPERM, unix.SYS_MODIFY_LDT,
	}
	for _, nr := range blocked {
		a.jeq(nr, "eperm", "")
	}
	// clone3: return ENOSYS so libc falls back to clone, which we can inspect.
	a.jeq(unix.SYS_CLONE3, "enosys", "")

	// clone(flags, ...): reject namespace creation flags. Only inspect args[0]
	// when the syscall is actually clone; other syscalls fall through.
	a.jeq(unix.SYS_CLONE, "", "socket_check")
	a.stmt(bpfLD|bpfW|bpfABS, 16) // args[0] low 32 bits
	a.stmt(bpfALU|bpfAND|bpfK, uint32(unix.CLONE_NEWNS|unix.CLONE_NEWUSER|unix.CLONE_NEWNET|unix.CLONE_NEWPID|unix.CLONE_NEWIPC|unix.CLONE_NEWUTS|unix.CLONE_NEWCGROUP))
	a.jeq(0, "", "eperm")

	// socket(domain, type, protocol): only INET/INET6, no SOCK_RAW.
	a.label("socket_check")
	a.stmt(bpfLD|bpfW|bpfABS, 0)
	a.jeq(unix.SYS_SOCKET, "", "after_socket")
	a.stmt(bpfLD|bpfW|bpfABS, 16) // domain
	a.jeq(unix.AF_INET, "sock_type", "")
	a.jeq(unix.AF_INET6, "sock_type", "eperm")
	a.label("sock_type")
	a.stmt(bpfLD|bpfW|bpfABS, 24) // type
	a.stmt(bpfALU|bpfAND|bpfK, 0xf)
	a.jeq(unix.SOCK_RAW, "eperm", "")
	a.stmt(bpfRET|bpfK, seccompRetAllow)
	a.label("after_socket")

	// connect / sendto / sendmsg go to the supervisor.
	a.stmt(bpfLD|bpfW|bpfABS, 0)
	a.jeq(unix.SYS_CONNECT, "notify", "")
	a.jeq(unix.SYS_SENDTO, "notify", "")
	a.jeq(unix.SYS_SENDMSG, "notify", "")
	a.stmt(bpfRET|bpfK, seccompRetAllow)

	a.label("notify")
	a.stmt(bpfRET|bpfK, seccompRetUserNotif)
	a.label("eperm")
	a.stmt(bpfRET|bpfK, seccompRetErrno|uint32(unix.EACCES))
	a.label("enosys")
	a.stmt(bpfRET|bpfK, seccompRetErrno|uint32(unix.ENOSYS))

	return a.build()
}

// ---- capped capture ----

type cappedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.buf.Len() >= c.limit {
		c.truncated = c.truncated || len(p) > 0
		return len(p), nil
	}
	room := c.limit - c.buf.Len()
	if len(p) > room {
		c.buf.Write(p[:room])
		c.truncated = true
		return len(p), nil
	}
	c.buf.Write(p)
	return len(p), nil
}

func (c *cappedBuffer) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

func (c *cappedBuffer) Truncated() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.truncated
}

// Unused compile-time references kept minimal.
var _ = errOutUnused

func errOutUnused(io.Writer) {}
