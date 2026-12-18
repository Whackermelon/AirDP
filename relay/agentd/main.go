package main

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const agentVersion = "1.0"

type Config struct {
	Broker          string `json:"connect"`
	RdpShare        string `json:"rdp_share"`
	RdpListen       string `json:"rdp_listen"`
	Worker          string `json:"worker"`
	NativeWorker    string `json:"native_worker"`
	PowerShell      string `json:"powershell"`
	Token           string `json:"token"`
	TLSPin          string `json:"tls_pin"`
	DirectTries     int    `json:"direct_tries"`
	Fallback        *bool  `json:"rdp_fallback"`
	Log             string `json:"log"`
	LockFile        string `json:"lock_file"`
	SegmentSize     int64  `json:"segment_size"`
	MaxSegments     int    `json:"max_segments"`
	ChunkSize       int    `json:"chunk"`
	HeartbeatSecs   int    `json:"heartbeat_secs"`
	ParallelWorkers int    `json:"parallel_workers"`
}

type Logger struct {
	mu sync.Mutex
	f  *os.File
}

func newLogger(path string) *Logger {
	l := &Logger{}
	if path != "" {
		_ = os.MkdirAll(filepath.Dir(path), 0755)
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err == nil {
			l.f = f
		}
	}
	return l
}

func (l *Logger) Printf(format string, args ...interface{}) {
	if l == nil || l.f == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	line := fmt.Sprintf("%s %s\n", time.Now().Format("2006-01-02 15:04:05"), fmt.Sprintf(format, args...))
	_, _ = l.f.WriteString(line)
}

func fileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

func countSegments(dir string) int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".dat" {
			n++
		}
	}
	return n
}

func writeCurrent(share, sid string) {
	tmp := filepath.Join(share, ".current.tmp")
	dst := filepath.Join(share, "current.txt")
	if err := os.WriteFile(tmp, []byte(sid), 0644); err == nil {
		if err := os.Rename(tmp, dst); err == nil {
			return
		}
	}
	_ = os.WriteFile(dst, []byte(sid), 0644)
	_ = os.Remove(tmp)
}

type rdpRelay struct {
	share       string
	segmentSize int64
	maxSegments int
	bufSize     int
	ln          net.Listener
	addr        string
	stop        chan struct{}
}

func newRdpRelay(share, listen string, seg int64, maxSeg int, chunk int, log *Logger) (*rdpRelay, error) {
	if share == "" {
		return nil, errors.New("rdp share is empty")
	}
	if seg <= 0 {
		seg = 1024 * 1024
	}
	if maxSeg <= 0 {
		maxSeg = 16
	}
	if chunk < 4096 {
		chunk = 131072
	}
	if listen == "" {
		listen = "127.0.0.1:0"
	}
	if err := os.MkdirAll(share, 0755); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return nil, err
	}
	r := &rdpRelay{
		share:       share,
		segmentSize: seg,
		maxSegments: maxSeg,
		bufSize:     chunk,
		ln:          ln,
		addr:        ln.Addr().String(),
		stop:        make(chan struct{}),
	}
	_ = os.WriteFile(filepath.Join(share, "win.pid"), []byte(fmt.Sprintf("%d", os.Getpid())), 0644)
	go func() {
		for {
			select {
			case <-r.stop:
				return
			default:
			}
			if _, err := os.Stat(filepath.Join(share, "stop")); err == nil {
				_ = ln.Close()
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
	}()
	go r.acceptLoop(log)
	return r, nil
}

func (r *rdpRelay) Close() {
	select {
	case <-r.stop:
	default:
		close(r.stop)
	}
	_ = r.ln.Close()
}

func (r *rdpRelay) acceptLoop(log *Logger) {
	for {
		conn, err := r.ln.Accept()
		if err != nil {
			select {
			case <-r.stop:
				return
			default:
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go r.handleConn(conn, log)
	}
}

func (r *rdpRelay) openSegment(dir string, seq uint64) (*os.File, error) {
	if seq > 0 {
		for countSegments(dir) >= r.maxSegments {
			select {
			case <-r.stop:
				return nil, errors.New("relay stopped")
			default:
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	path := filepath.Join(dir, fmt.Sprintf("%010d.dat", seq))
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
}

func (r *rdpRelay) sendFromConn(conn net.Conn, outDir string) {
	seq := uint64(0)
	f, err := r.openSegment(outDir, seq)
	if err != nil {
		_ = os.WriteFile(filepath.Join(outDir, "eof"), []byte{}, 0644)
		return
	}
	written := int64(0)
	buf := make([]byte, r.bufSize)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			if written >= r.segmentSize {
				_ = f.Close()
				seq++
				f, err = r.openSegment(outDir, seq)
				if err != nil {
					_ = os.WriteFile(filepath.Join(outDir, "eof"), []byte{}, 0644)
					return
				}
				written = 0
			}
			if _, werr := f.Write(buf[:n]); werr != nil {
				_ = f.Close()
				_ = os.WriteFile(filepath.Join(outDir, "eof"), []byte{}, 0644)
				return
			}
			written += int64(n)
		}
		if err != nil {
			_ = f.Close()
			_ = os.WriteFile(filepath.Join(outDir, "eof"), []byte{}, 0644)
			return
		}
	}
}

func (r *rdpRelay) receiveToConn(conn net.Conn, inDir string) {
	seq := uint64(0)
	offset := int64(0)
	var f *os.File
	closeCurrent := func() {
		if f != nil {
			_ = f.Close()
			f = nil
		}
	}
	buf := make([]byte, r.bufSize)
	for {
		path := filepath.Join(inDir, fmt.Sprintf("%010d.dat", seq))
		var size int64
		if st, err := os.Stat(path); err == nil {
			size = st.Size()
		}
		if size > offset {
			if f == nil {
				var err error
				f, err = os.Open(path)
				if err != nil {
					time.Sleep(4 * time.Millisecond)
					continue
				}
			}
			toRead := size - offset
			if toRead > int64(len(buf)) {
				toRead = int64(len(buf))
			}
			n, err := f.ReadAt(buf[:toRead], offset)
			if n > 0 {
				if _, werr := conn.Write(buf[:n]); werr != nil {
					closeCurrent()
					_ = conn.Close()
					return
				}
				offset += int64(n)
				continue
			}
			if err != nil && err != io.EOF {
				closeCurrent()
			}
			if n > 0 {
				continue
			}
		}
		nextPath := filepath.Join(inDir, fmt.Sprintf("%010d.dat", seq+1))
		if fileExists(nextPath) {
			closeCurrent()
			_ = os.Remove(path)
			seq++
			offset = 0
			continue
		}
		if fileExists(filepath.Join(inDir, "eof")) && size <= offset {
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			} else {
				_ = conn.Close()
			}
			return
		}
		time.Sleep(4 * time.Millisecond)
	}
}

func (r *rdpRelay) handleConn(conn net.Conn, log *Logger) {
	sid := fmt.Sprintf("s_%d", time.Now().UnixNano())
	sdir := filepath.Join(r.share, sid)
	w2k := filepath.Join(sdir, "w2k")
	k2w := filepath.Join(sdir, "k2w")
	if err := os.MkdirAll(w2k, 0755); err != nil {
		_ = conn.Close()
		return
	}
	_ = os.MkdirAll(k2w, 0755)
	writeCurrent(r.share, sid)
	if log != nil {
		log.Printf("rdp relay session %s started", sid)
	}
	done := make(chan string, 2)
	go func() {
		r.sendFromConn(conn, w2k)
		done <- "send"
	}()
	go func() {
		r.receiveToConn(conn, k2w)
		done <- "recv"
	}()
	select {
	case <-done:
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	case <-r.stop:
	case <-time.After(24 * time.Hour):
	}
	_ = conn.Close()
	_ = os.RemoveAll(sdir)
}

type Worker struct {
	mu       sync.Mutex
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	psPath   string
	worker   string
	native   bool
	log      *Logger
	onFrame  func(map[string]interface{})
	onExit   func(error)
	started  bool
	stopping bool
}

func NewWorker(psPath, worker string, log *Logger, onFrame func(map[string]interface{}), onExit func(error)) *Worker {
	return &Worker{psPath: psPath, worker: worker, log: log, onFrame: onFrame, onExit: onExit}
}

func NewNativeWorker(exe string, log *Logger, onFrame func(map[string]interface{})) *Worker {
	return &Worker{psPath: exe, native: true, log: log, onFrame: onFrame}
}

func (w *Worker) ensureLocked() error {
	if w.cmd != nil && w.stdin != nil {
		return nil
	}
	if w.psPath == "" {
		w.psPath = "powershell.exe"
	}
	var cmd *exec.Cmd
	if w.native {
		cmd = exec.Command(w.psPath)
	} else {
		args := []string{"-NoProfile", "-ExecutionPolicy", "Bypass"}
		if runtime.GOOS == "windows" {
			args = append(args, "-Sta", "-WindowStyle", "Hidden")
		}
		args = append(args, "-File", w.worker)
		cmd = exec.Command(w.psPath, args...)
		if dir := filepath.Dir(w.worker); dir != "" && dir != "." {
			cmd.Dir = dir
		}
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		_ = in.Close()
		return err
	}
	errPipe, err := cmd.StderrPipe()
	if err != nil {
		_ = in.Close()
		return err
	}
	if err := cmd.Start(); err != nil {
		_ = in.Close()
		return err
	}
	w.cmd = cmd
	w.stdin = in
	w.started = true
	w.stopping = false
	go func() {
		sc := bufio.NewScanner(errPipe)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			if w.log != nil {
				w.log.Printf("worker stderr: %s", sc.Text())
			}
		}
	}()
	go w.readLoop(cmd, out)
	return nil
}

func (w *Worker) readLoop(cmd *exec.Cmd, out io.Reader) {
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
	var readErr error
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.UseNumber()
		var obj map[string]interface{}
		if err := dec.Decode(&obj); err != nil {
			if w.log != nil {
				w.log.Printf("worker invalid json: %v", err)
			}
			continue
		}
		if w.onFrame != nil {
			w.onFrame(obj)
		}
	}
	if err := sc.Err(); err != nil {
		readErr = err
	}
	_ = cmd.Wait()
	w.mu.Lock()
	if w.cmd == cmd {
		w.cmd = nil
		w.stdin = nil
	}
	w.mu.Unlock()
	if w.log != nil {
		w.log.Printf("worker exited: %v", readErr)
	}
	if w.onExit != nil {
		w.onExit(readErr)
	}
}

func (w *Worker) Send(obj map[string]interface{}) error {
	raw, err := json.Marshal(obj)
	if err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.ensureLocked(); err != nil {
		return err
	}
	if _, err := w.stdin.Write(append(raw, '\n')); err != nil {
		_ = w.stdin.Close()
		w.stdin = nil
		if w.cmd != nil {
			_ = w.cmd.Process.Kill()
		}
		w.cmd = nil
		return err
	}
	return nil
}

func (w *Worker) Reset() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.stopping = true
	if w.stdin != nil {
		_ = w.stdin.Close()
		w.stdin = nil
	}
	if w.cmd != nil && w.cmd.Process != nil {
		_ = w.cmd.Process.Kill()
	}
	w.cmd = nil
	w.started = false
}

type tunnelMsg struct {
	data  []byte
	close bool
}

type Tunnel struct {
	id         string
	a          *Agent
	mode       string
	conn       net.Conn
	file       *os.File
	msgCh      chan tunnelMsg
	once       sync.Once
	closed     chan struct{}
	total      int64
	offset     int64
	hasher     hash.Hash
	comp       string
	window     int64
	received   int64
	lastAck    int64
	pipeR      *io.PipeReader
	pipeW      *io.PipeWriter
	decompDone chan error
}

func (t *Tunnel) finish(ok bool, errMsg string, extra map[string]interface{}) {
	t.once.Do(func() {
		t.a.removeTunnel(t)
		if t.conn != nil {
			_ = t.conn.Close()
		}
		if t.pipeW != nil {
			_ = t.pipeW.Close()
			t.pipeW = nil
		}
		if t.pipeR != nil {
			_ = t.pipeR.Close()
			t.pipeR = nil
		}
		if t.file != nil {
			_ = t.file.Close()
			t.file = nil
		}
		close(t.closed)
		frame := map[string]interface{}{
			"type":      "tunnel_close",
			"tunnel_id": t.id,
			"ok":        ok,
		}
		if errMsg != "" {
			frame["error"] = errMsg
		}
		for k, v := range extra {
			frame[k] = v
		}
		_ = t.a.writeJSONFrame(frame)
	})
}

func (t *Tunnel) enqueue(msg tunnelMsg) {
	select {
	case t.msgCh <- msg:
	case <-t.closed:
	}
}

func (t *Tunnel) maybeAck(force bool) {
	if t.mode != "fswrite" || t.window <= 0 {
		return
	}
	if !force && t.received-t.lastAck < 131072 {
		return
	}
	t.lastAck = t.received
	_ = t.a.writeJSONFrame(map[string]interface{}{
		"type":      "tunnel_ack",
		"tunnel_id": t.id,
		"bytes":     t.received,
	})
}

func (t *Tunnel) requestClose(errMsg string) {
	if t.mode == "fsread" {
		t.finish(errMsg == "", errMsg, map[string]interface{}{"bytes": t.total})
		return
	}
	select {
	case t.msgCh <- tunnelMsg{close: true}:
	case <-t.closed:
	}
}

func (t *Tunnel) writeLoop() {
	for {
		select {
		case <-t.closed:
			return
		case msg := <-t.msgCh:
			if len(msg.data) > 0 {
				if t.mode == "tcp" {
					if _, err := t.conn.Write(msg.data); err != nil {
						t.finish(false, err.Error(), nil)
						return
					}
				} else if t.mode == "fswrite" {
					if t.comp == "zlib" {
						if _, err := t.pipeW.Write(msg.data); err != nil {
							t.finish(false, err.Error(), nil)
							return
						}
						t.received += int64(len(msg.data))
						t.maybeAck(false)
					} else if t.file != nil {
						n, err := t.file.Write(msg.data)
						if n > 0 {
							_, _ = t.hasher.Write(msg.data[:n])
							t.received += int64(n)
						}
						if err != nil {
							t.finish(false, err.Error(), nil)
							return
						}
						t.maybeAck(false)
					}
				}
			}
			if msg.close {
				if t.mode == "tcp" {
					if t.conn != nil {
						_ = t.conn.Close()
					}
					t.finish(true, "", nil)
					return
				}
				if t.mode == "fswrite" {
					var size int64
					if t.comp == "zlib" {
						if t.pipeW != nil {
							_ = t.pipeW.Close()
							t.pipeW = nil
						}
						derr := <-t.decompDone
						if derr != nil {
							t.finish(false, derr.Error(), nil)
							return
						}
					}
					if t.file != nil {
						_ = t.file.Sync()
						if st, err := t.file.Stat(); err == nil {
							size = st.Size()
						}
						_ = t.file.Close()
						t.file = nil
					}
					t.maybeAck(true)
					sha := hex.EncodeToString(t.hasher.Sum(nil))
					t.finish(true, "", map[string]interface{}{"bytes": size, "sha256": sha})
					return
				}
				t.finish(true, "", nil)
				return
			}
		}
	}
}

func (t *Tunnel) tcpReader() {
	buf := make([]byte, 64*1024)
	for {
		n, err := t.conn.Read(buf)
		if n > 0 {
			if werr := t.a.writeDataFrame(t.id, buf[:n]); werr != nil {
				t.finish(false, werr.Error(), nil)
				return
			}
		}
		if err != nil {
			if err == io.EOF {
				t.finish(true, "", nil)
			} else {
				t.finish(false, err.Error(), nil)
			}
			return
		}
	}
}

func (t *Tunnel) fileReader() {
	buf := make([]byte, 64*1024)
	if t.offset > 0 {
		if _, err := t.file.Seek(0, io.SeekStart); err == nil {
			if _, err := io.CopyN(t.hasher, t.file, t.offset); err != nil {
				t.finish(false, err.Error(), nil)
				return
			}
		}
		if _, err := t.file.Seek(t.offset, io.SeekStart); err != nil {
			t.finish(false, err.Error(), nil)
			return
		}
	}
	if t.comp == "zlib" {
		var out bytes.Buffer
		zw := zlib.NewWriter(&out)
		for {
			n, err := t.file.Read(buf)
			if n > 0 {
				_, _ = t.hasher.Write(buf[:n])
				if _, werr := zw.Write(buf[:n]); werr != nil {
					t.finish(false, werr.Error(), nil)
					return
				}
				if ferr := zw.Flush(); ferr != nil {
					t.finish(false, ferr.Error(), nil)
					return
				}
				if out.Len() > 0 {
					if werr := t.a.writeDataFrame(t.id, out.Bytes()); werr != nil {
						t.finish(false, werr.Error(), nil)
						return
					}
					out.Reset()
				}
			}
			if err != nil {
				if err == io.EOF {
					_ = zw.Close()
					if out.Len() > 0 {
						if werr := t.a.writeDataFrame(t.id, out.Bytes()); werr != nil {
							t.finish(false, werr.Error(), nil)
							return
						}
					}
					sha := hex.EncodeToString(t.hasher.Sum(nil))
					t.finish(true, "", map[string]interface{}{"bytes": t.total, "sha256": sha})
				} else {
					_ = zw.Close()
					t.finish(false, err.Error(), nil)
				}
				return
			}
		}
	}
	for {
		n, err := t.file.Read(buf)
		if n > 0 {
			_, _ = t.hasher.Write(buf[:n])
			if werr := t.a.writeDataFrame(t.id, buf[:n]); werr != nil {
				t.finish(false, werr.Error(), nil)
				return
			}
		}
		if err != nil {
			if err == io.EOF {
				sha := hex.EncodeToString(t.hasher.Sum(nil))
				t.finish(true, "", map[string]interface{}{"bytes": t.total, "sha256": sha})
			} else {
				t.finish(false, err.Error(), nil)
			}
			return
		}
	}
}

type Agent struct {
	cfg      Config
	cfgPath  string
	flagCfg  Config
	hasFlags map[string]bool
	log      *Logger
	worker   *Worker

	connMu sync.Mutex
	conn   net.Conn

	writeMu sync.Mutex

	cwdMu sync.Mutex
	cwd   string

	tunnelsMu sync.Mutex
	tunnels   map[string]*Tunnel

	poolMu   sync.Mutex
	pool     []*Worker
	poolNext int

	nativeMu     sync.Mutex
	nativeWorker *Worker

	reqWorkersMu sync.Mutex
	reqWorkers   map[string]*Worker

	relayMu sync.Mutex
	relay   *rdpRelay

	stopCh  chan struct{}
	stopped int32
}

func strVal(v interface{}) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		if t {
			return "true"
		}
		return "false"
	default:
		return ""
	}
}

func int64Val(v interface{}) int64 {
	switch t := v.(type) {
	case json.Number:
		n, _ := t.Int64()
		return n
	case float64:
		return int64(t)
	case int64:
		return t
	case int:
		return int64(t)
	case string:
		n, _ := strconv.ParseInt(strings.TrimSpace(t), 10, 64)
		return n
	default:
		return 0
	}
}

func boolVal(v interface{}, def bool) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		b, err := strconv.ParseBool(t)
		if err == nil {
			return b
		}
	}
	return def
}

const (
	frameJSON    byte = 1
	frameData    byte = 2
	maxFrameSize      = 64 * 1024 * 1024
)

func readFrame(r io.Reader) (byte, []byte, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return 0, nil, err
	}
	length := binary.BigEndian.Uint32(hdr[:4])
	typ := hdr[4]
	if int(length) > maxFrameSize {
		return 0, nil, errors.New("frame too large")
	}
	payload := make([]byte, int(length))
	if length > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
	}
	return typ, payload, nil
}

func encodeDataPayload(id string, data []byte) []byte {
	ib := []byte(id)
	buf := make([]byte, 4+len(ib)+len(data))
	binary.BigEndian.PutUint32(buf[:4], uint32(len(ib)))
	copy(buf[4:], ib)
	copy(buf[4+len(ib):], data)
	return buf
}

func decodeDataPayload(payload []byte) (string, []byte, error) {
	if len(payload) < 4 {
		return "", nil, errors.New("short data frame")
	}
	n := int(binary.BigEndian.Uint32(payload[:4]))
	if n < 0 || n > len(payload)-4 {
		return "", nil, errors.New("invalid data frame id length")
	}
	return string(payload[4 : 4+n]), payload[4+n:], nil
}

func (a *Agent) writeRawFrame(typ byte, payload []byte) error {
	if len(payload) > maxFrameSize {
		return errors.New("frame too large")
	}
	hdr := make([]byte, 5)
	binary.BigEndian.PutUint32(hdr[:4], uint32(len(payload)))
	hdr[4] = typ
	a.connMu.Lock()
	conn := a.conn
	a.connMu.Unlock()
	if conn == nil {
		return errors.New("not connected")
	}
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(hdr); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := conn.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func (a *Agent) writeDataFrame(id string, data []byte) error {
	return a.writeRawFrame(frameData, encodeDataPayload(id, data))
}

func (a *Agent) writeJSONFrame(obj map[string]interface{}) error {
	raw, err := json.Marshal(obj)
	if err != nil {
		return err
	}
	return a.writeRawFrame(frameJSON, raw)
}

func (a *Agent) setCwd(cwd string) {
	if cwd == "" {
		return
	}
	a.cwdMu.Lock()
	a.cwd = cwd
	a.cwdMu.Unlock()
}

func (a *Agent) resolvePath(path string) string {
	if path == "" {
		path = "."
	}
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	a.cwdMu.Lock()
	base := a.cwd
	a.cwdMu.Unlock()
	if base == "" {
		base = os.Getenv("USERPROFILE")
		if base == "" {
			base = os.Getenv("HOME")
		}
		if base == "" {
			base = os.TempDir()
		}
	}
	return filepath.Clean(filepath.Join(base, path))
}

func (a *Agent) addTunnel(t *Tunnel) {
	a.tunnelsMu.Lock()
	old := a.tunnels[t.id]
	a.tunnels[t.id] = t
	a.tunnelsMu.Unlock()
	if old != nil && old != t {
		old.finish(false, "tunnel replaced", nil)
	}
}

func (a *Agent) getTunnel(id string) *Tunnel {
	a.tunnelsMu.Lock()
	t := a.tunnels[id]
	a.tunnelsMu.Unlock()
	return t
}

func (a *Agent) removeTunnel(t *Tunnel) {
	a.tunnelsMu.Lock()
	if a.tunnels[t.id] == t {
		delete(a.tunnels, t.id)
	}
	a.tunnelsMu.Unlock()
}

func (a *Agent) closeAllTunnels() {
	a.tunnelsMu.Lock()
	list := make([]*Tunnel, 0, len(a.tunnels))
	for id, t := range a.tunnels {
		list = append(list, t)
		delete(a.tunnels, id)
	}
	a.tunnelsMu.Unlock()
	for _, t := range list {
		t.finish(false, "agent disconnected", nil)
	}
}

func (a *Agent) sendTunnelOpen(id, tid string, ok bool, errMsg string, extra map[string]interface{}) {
	frame := map[string]interface{}{
		"type":      "tunnel_open",
		"id":        id,
		"tunnel_id": tid,
		"ok":        ok,
		"rc":        0,
		"out":       "",
		"err":       "",
		"cwd":       "",
	}
	if !ok {
		frame["rc"] = 1
		frame["err"] = base64.StdEncoding.EncodeToString([]byte(errMsg))
	}
	for k, v := range extra {
		frame[k] = v
	}
	_ = a.writeJSONFrame(frame)
}

func (a *Agent) handleTCPOpen(obj map[string]interface{}) {
	id := strVal(obj["id"])
	tid := strVal(obj["tunnel_id"])
	if tid == "" {
		tid = id
	}
	host := strVal(obj["host"])
	port := int(int64Val(obj["port"]))
	if host == "" || port <= 0 {
		a.sendTunnelOpen(id, tid, false, "invalid target", nil)
		return
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		a.sendTunnelOpen(id, tid, false, err.Error(), nil)
		return
	}
	t := &Tunnel{
		id:     tid,
		a:      a,
		mode:   "tcp",
		conn:   conn,
		msgCh:  make(chan tunnelMsg, 1024),
		closed: make(chan struct{}),
	}
	a.addTunnel(t)
	a.sendTunnelOpen(id, tid, true, "", map[string]interface{}{"host": host, "port": port})
	go t.tcpReader()
	go t.writeLoop()
}

func (a *Agent) handleFSOpen(obj map[string]interface{}) {
	id := strVal(obj["id"])
	tid := strVal(obj["tunnel_id"])
	if tid == "" {
		tid = id
	}
	mode := strings.ToLower(strVal(obj["mode"]))
	abs := a.resolvePath(strVal(obj["path"]))
	offset := int64Val(obj["offset"])
	doComp := boolVal(obj["compress"], false)
	if mode == "read" {
		f, err := os.Open(abs)
		if err != nil {
			a.sendTunnelOpen(id, tid, false, err.Error(), nil)
			return
		}
		st, err := f.Stat()
		if err != nil {
			_ = f.Close()
			a.sendTunnelOpen(id, tid, false, err.Error(), nil)
			return
		}
		size := st.Size()
		if offset < 0 || offset > size {
			_ = f.Close()
			a.sendTunnelOpen(id, tid, false, "invalid offset", nil)
			return
		}
		t := &Tunnel{
			id:     tid,
			a:      a,
			mode:   "fsread",
			file:   f,
			msgCh:  make(chan tunnelMsg, 1),
			closed: make(chan struct{}),
			total:  size,
			offset: offset,
			hasher: sha256.New(),
		}
		if doComp {
			t.comp = "zlib"
		}
		a.addTunnel(t)
		a.sendTunnelOpen(id, tid, true, "", map[string]interface{}{
			"path": abs, "size": size, "offset": offset, "comp": t.comp,
		})
		go t.fileReader()
		return
	}
	if mode == "write" {
		if doComp && offset != 0 {
			a.sendTunnelOpen(id, tid, false, "compressed resume is not supported", nil)
			return
		}
		if err := os.MkdirAll(filepath.Dir(abs), 0755); err != nil {
			a.sendTunnelOpen(id, tid, false, err.Error(), nil)
			return
		}
		flags := os.O_CREATE | os.O_WRONLY
		if offset == 0 {
			flags |= os.O_TRUNC
		} else {
			flags = os.O_CREATE | os.O_RDWR
		}
		f, err := os.OpenFile(abs, flags, 0644)
		if err != nil {
			a.sendTunnelOpen(id, tid, false, err.Error(), nil)
			return
		}
		hasher := sha256.New()
		if offset > 0 {
			st, err := f.Stat()
			if err != nil {
				_ = f.Close()
				a.sendTunnelOpen(id, tid, false, err.Error(), nil)
				return
			}
			if st.Size() < offset {
				_ = f.Close()
				a.sendTunnelOpen(id, tid, false, "resume offset exceeds remote partial size", nil)
				return
			}
			if st.Size() > offset {
				if err := f.Truncate(offset); err != nil {
					_ = f.Close()
					a.sendTunnelOpen(id, tid, false, err.Error(), nil)
					return
				}
			}
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				_ = f.Close()
				a.sendTunnelOpen(id, tid, false, err.Error(), nil)
				return
			}
			if _, err := io.CopyN(hasher, f, offset); err != nil {
				_ = f.Close()
				a.sendTunnelOpen(id, tid, false, err.Error(), nil)
				return
			}
			if _, err := f.Seek(offset, io.SeekStart); err != nil {
				_ = f.Close()
				a.sendTunnelOpen(id, tid, false, err.Error(), nil)
				return
			}
		}
		window := int64Val(obj["window"])
		t := &Tunnel{
			id:       tid,
			a:        a,
			mode:     "fswrite",
			file:     f,
			msgCh:    make(chan tunnelMsg, 1024),
			closed:   make(chan struct{}),
			total:    offset,
			hasher:   hasher,
			window:   window,
			received: offset,
			lastAck:  offset,
		}
		if doComp {
			t.comp = "zlib"
			pr, pw := io.Pipe()
			t.pipeR = pr
			t.pipeW = pw
			t.decompDone = make(chan error, 1)
			go func() {
				zr, err := zlib.NewReader(pr)
				if err != nil {
					t.decompDone <- err
					return
				}
				defer zr.Close()
				_, err = io.CopyBuffer(io.MultiWriter(t.file, t.hasher), zr, make([]byte, 64*1024))
				t.decompDone <- err
			}()
		}
		a.addTunnel(t)
		a.sendTunnelOpen(id, tid, true, "", map[string]interface{}{
			"path": abs, "offset": offset, "window": window, "comp": t.comp,
		})
		go t.writeLoop()
		return
	}
	a.sendTunnelOpen(id, tid, false, "unknown fs mode", nil)
}

func (a *Agent) handleFSStat(obj map[string]interface{}) {
	id := strVal(obj["id"])
	abs := a.resolvePath(strVal(obj["path"]))
	frame := map[string]interface{}{
		"id":     id,
		"type":   "fs_stat",
		"ok":     true,
		"rc":     0,
		"out":    "",
		"err":    "",
		"cwd":    "",
		"path":   abs,
		"exists": false,
		"size":   int64(0),
		"is_dir": false,
	}
	st, err := os.Stat(abs)
	if err == nil {
		frame["exists"] = true
		frame["size"] = st.Size()
		frame["is_dir"] = st.IsDir()
	} else if !os.IsNotExist(err) {
		frame["ok"] = false
		frame["rc"] = 1
		frame["err"] = base64.StdEncoding.EncodeToString([]byte(err.Error()))
	}
	_ = a.writeJSONFrame(frame)
}

func (a *Agent) handleFSList(obj map[string]interface{}) {
	id := strVal(obj["id"])
	abs := a.resolvePath(strVal(obj["path"]))
	frame := map[string]interface{}{
		"id":      id,
		"type":    "fs_list",
		"ok":      true,
		"rc":      0,
		"out":     "",
		"err":     "",
		"cwd":     "",
		"path":    abs,
		"sep":     string(os.PathSeparator),
		"entries": []map[string]interface{}{},
	}
	entries, err := os.ReadDir(abs)
	if err != nil {
		frame["ok"] = false
		frame["rc"] = 1
		frame["err"] = base64.StdEncoding.EncodeToString([]byte(err.Error()))
		_ = a.writeJSONFrame(frame)
		return
	}
	offset := int(int64Val(obj["offset"]))
	if offset < 0 {
		offset = 0
	}
	if offset > len(entries) {
		offset = len(entries)
	}
	list := make([]map[string]interface{}, 0, 256)
	for i := offset; i < len(entries); i++ {
		if len(list) >= 2000 {
			break
		}
		e := entries[i]
		item := map[string]interface{}{
			"name":   e.Name(),
			"is_dir": e.IsDir(),
		}
		if info, ierr := e.Info(); ierr == nil {
			item["size"] = info.Size()
			item["mtime"] = info.ModTime().Unix()
		}
		list = append(list, item)
	}
	next := offset + len(list)
	frame["entries"] = list
	frame["offset"] = offset
	if next < len(entries) {
		frame["next_offset"] = next
		frame["truncated"] = true
	} else {
		frame["next_offset"] = nil
		frame["truncated"] = false
	}
	_ = a.writeJSONFrame(frame)
}

func (a *Agent) loadConfig(path string) (Config, error) {
	var cfg Config
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func (a *Agent) reloadConfig() {
	paths := []string{}
	if a.cfgPath != "" {
		paths = append(paths, a.cfgPath)
	}
	if def := defaultConfigPath(); def != "" {
		found := false
		for _, p := range paths {
			if p == def {
				found = true
				break
			}
		}
		if !found {
			paths = append(paths, def)
		}
	}
	var cfg Config
	var err error
	for _, p := range paths {
		cfg, err = a.loadConfig(p)
		if err == nil {
			break
		}
	}
	if err != nil {
		return
	}
	if cfg.Broker != "" {
		a.cfg.Broker = cfg.Broker
	}
	if cfg.RdpShare != "" {
		a.cfg.RdpShare = cfg.RdpShare
	}
	if cfg.Token != "" {
		a.cfg.Token = cfg.Token
	}
	if cfg.TLSPin != "" {
		a.cfg.TLSPin = cfg.TLSPin
	}
	if cfg.Worker != "" {
		a.cfg.Worker = cfg.Worker
	}
	if cfg.NativeWorker != "" {
		a.cfg.NativeWorker = cfg.NativeWorker
	}
	if cfg.PowerShell != "" {
		a.cfg.PowerShell = cfg.PowerShell
	}
}

func (a *Agent) fallbackEnabled() bool {
	if a.cfg.Fallback == nil {
		return true
	}
	return *a.cfg.Fallback
}

func (a *Agent) ensureRelay() (string, error) {
	a.relayMu.Lock()
	defer a.relayMu.Unlock()
	if a.relay != nil {
		return a.relay.addr, nil
	}
	seg := a.cfg.SegmentSize
	maxSeg := a.cfg.MaxSegments
	chunk := a.cfg.ChunkSize
	r, err := newRdpRelay(a.cfg.RdpShare, a.cfg.RdpListen, seg, maxSeg, chunk, a.log)
	if err != nil {
		return "", err
	}
	a.relay = r
	a.log.Printf("rdp relay fallback listening on %s share=%s", r.addr, a.cfg.RdpShare)
	return r.addr, nil
}

func (a *Agent) dialAddr(addr string, timeout time.Duration) (net.Conn, error) {
	pin := strings.ToLower(strings.TrimSpace(a.cfg.TLSPin))
	pin = strings.TrimPrefix(pin, "sha256:")
	if pin == "" {
		return nil, errors.New("tls_pin is required (plaintext broker connections are disabled)")
	}
	expected, err := hex.DecodeString(pin)
	if err != nil || len(expected) != sha256.Size {
		return nil, errors.New("invalid tls_pin")
	}
	tlsCfg := &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
	}
	tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("broker presented no certificate")
		}
		sum := sha256.Sum256(rawCerts[0])
		if subtle.ConstantTimeCompare(sum[:], expected) != 1 {
			return errors.New("broker certificate pin mismatch")
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	dialer := &tls.Dialer{NetDialer: &net.Dialer{Timeout: timeout}, Config: tlsCfg}
	return dialer.DialContext(ctx, "tcp", addr)
}

func (a *Agent) connectOnce() (net.Conn, error) {
	a.reloadConfig()
	broker := a.cfg.Broker
	if broker == "" {
		return nil, errors.New("broker address is empty")
	}
	tries := a.cfg.DirectTries
	if tries <= 0 {
		tries = 2
	}
	var lastErr error
	for i := 0; i < tries; i++ {
		conn, err := a.dialAddr(broker, 2*time.Second)
		if err == nil {
			a.log.Printf("connected directly to broker %s", broker)
			return conn, nil
		}
		lastErr = err
		time.Sleep(400 * time.Millisecond)
	}
	if !a.fallbackEnabled() {
		return nil, lastErr
	}
	addr, err := a.ensureRelay()
	if err != nil {
		return nil, fmt.Errorf("direct %v; rdp relay: %v", lastErr, err)
	}
	for i := 0; i < 40; i++ {
		conn, derr := a.dialAddr(addr, 2*time.Second)
		if derr == nil {
			a.log.Printf("connected via rdp relay %s -> %s", addr, broker)
			return conn, nil
		}
		lastErr = derr
		time.Sleep(150 * time.Millisecond)
	}
	return nil, fmt.Errorf("rdp relay dial failed: %v", lastErr)
}

func (a *Agent) run() {
	for atomic.LoadInt32(&a.stopped) == 0 {
		conn, err := a.connectOnce()
		if err != nil {
			a.log.Printf("connect failed: %v", err)
			time.Sleep(1500 * time.Millisecond)
			continue
		}
		a.serveConn(conn)
		if atomic.LoadInt32(&a.stopped) == 0 {
			time.Sleep(600 * time.Millisecond)
		}
	}
}

func (a *Agent) getNativeWorker() *Worker {
	a.nativeMu.Lock()
	defer a.nativeMu.Unlock()
	if a.nativeWorker != nil {
		return a.nativeWorker
	}
	p := a.cfg.NativeWorker
	if p == "" {
		if exe, err := os.Executable(); err == nil {
			p = filepath.Join(filepath.Dir(exe), "airdp-native.exe")
		}
	}
	if p == "" {
		return nil
	}
	if st, err := os.Stat(p); err != nil || st.IsDir() {
		return nil
	}
	w := NewNativeWorker(p, a.log, a.onWorkerFrame)
	a.nativeWorker = w
	return w
}

func (a *Agent) closeNativeWorker() {
	a.nativeMu.Lock()
	w := a.nativeWorker
	a.nativeWorker = nil
	a.nativeMu.Unlock()
	if w != nil {
		w.Reset()
	}
}

var nativeAutoCommands = map[string]bool{
	"cmd": true, "whoami": true, "hostname": true, "ipconfig": true, "ping": true,
	"net": true, "tasklist": true, "taskkill": true, "systeminfo": true, "ver": true,
	"sc": true, "wmic": true, "reg": true, "nltest": true, "findstr": true, "where": true,
	"arp": true, "route": true, "nslookup": true, "tracert": true, "netstat": true,
	"curl": true, "certutil": true, "schtasks": true, "gpresult": true, "icacls": true,
	"robocopy": true, "xcopy": true, "quser": true, "query": true, "pathping": true,
	"driverquery": true, "vol": true, "attrib": true, "more": true, "tree": true,
}

func looksNative(cmd string) bool {
	s := strings.TrimSpace(cmd)
	if s == "" || strings.HasPrefix(s, "\"") || strings.HasPrefix(s, "'") {
		return false
	}
	if strings.ContainsAny(s, "$`|;&<>(){}[]") || strings.Contains(s, "::") || strings.Contains(s, "=") {
		return false
	}
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return false
	}
	first := strings.ToLower(strings.Trim(fields[0], "\"'"))
	return nativeAutoCommands[first]
}

func (a *Agent) pickPoolWorker(id string) *Worker {
	maxW := a.cfg.ParallelWorkers
	if maxW <= 0 {
		maxW = 3
	}
	a.poolMu.Lock()
	defer a.poolMu.Unlock()
	if len(a.pool) < maxW && (len(a.pool) == 0 || a.poolNext%len(a.pool) == 0) {
		w := NewWorker(a.cfg.PowerShell, a.cfg.Worker, a.log, a.onWorkerFrame, nil)
		a.pool = append(a.pool, w)
		idx := len(a.pool) - 1
		a.poolNext = idx + 1
		a.setReqWorker(id, w)
		return w
	}
	idx := a.poolNext % len(a.pool)
	a.poolNext++
	w := a.pool[idx]
	a.setReqWorker(id, w)
	return w
}

func (a *Agent) setReqWorker(id string, w *Worker) {
	if id == "" || w == nil {
		return
	}
	a.reqWorkersMu.Lock()
	a.reqWorkers[id] = w
	a.reqWorkersMu.Unlock()
}

func (a *Agent) getReqWorker(id string) *Worker {
	if id == "" {
		return nil
	}
	a.reqWorkersMu.Lock()
	w := a.reqWorkers[id]
	a.reqWorkersMu.Unlock()
	return w
}

func (a *Agent) clearReqWorker(id string) {
	if id == "" {
		return
	}
	a.reqWorkersMu.Lock()
	delete(a.reqWorkers, id)
	a.reqWorkersMu.Unlock()
}

func (a *Agent) closePool() {
	a.poolMu.Lock()
	pool := append([]*Worker(nil), a.pool...)
	a.pool = nil
	a.poolMu.Unlock()
	for _, w := range pool {
		w.Reset()
	}
}

func (a *Agent) serveConn(conn net.Conn) {
	a.connMu.Lock()
	if a.conn != nil {
		_ = a.conn.Close()
	}
	a.conn = conn
	a.connMu.Unlock()
	defer func() {
		wasCurrent := false
		a.connMu.Lock()
		if a.conn == conn {
			a.conn = nil
			wasCurrent = true
		}
		a.connMu.Unlock()
		_ = conn.Close()
		if wasCurrent {
			a.closeAllTunnels()
		}
	}()

	host, _ := os.Hostname()
	hello := map[string]interface{}{
		"type":    "hello",
		"version": agentVersion,
		"host":    host,
		"pid":     os.Getpid(),
		"os":      runtime.GOOS,
		"token":   a.cfg.Token,
	}
	if err := a.writeJSONFrame(hello); err != nil {
		a.log.Printf("hello failed: %v", err)
		return
	}
	done := make(chan struct{})
	defer close(done)
	hbSecs := a.cfg.HeartbeatSecs
	if hbSecs <= 0 {
		hbSecs = 2
	}
	go func() {
		t := time.NewTicker(time.Duration(hbSecs) * time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-a.stopCh:
				return
			case <-t.C:
				if err := a.writeJSONFrame(map[string]interface{}{"type": "heartbeat", "ts": time.Now().Unix()}); err != nil {
					return
				}
			}
		}
	}()

	for {
		typ, payload, err := readFrame(conn)
		if err != nil {
			a.log.Printf("broker connection closed: %v", err)
			break
		}
		if typ == frameData {
			fid, data, derr := decodeDataPayload(payload)
			if derr != nil {
				continue
			}
			if t := a.getTunnel(fid); t != nil && len(data) > 0 && t.mode != "fsread" {
				t.enqueue(tunnelMsg{data: data})
			}
			continue
		}
		if typ != frameJSON {
			continue
		}
		dec := json.NewDecoder(bytes.NewReader(payload))
		dec.UseNumber()
		var obj map[string]interface{}
		if err := dec.Decode(&obj); err != nil {
			a.log.Printf("broker invalid json: %v", err)
			continue
		}
		rtype := strings.ToLower(strVal(obj["type"]))
		if rtype == "shutdown" || rtype == "stop" {
			atomic.StoreInt32(&a.stopped, 1)
			select {
			case <-a.stopCh:
			default:
				close(a.stopCh)
			}
			return
		}
		if rtype == "tcp_open" {
			go a.handleTCPOpen(obj)
			continue
		}
		if rtype == "fs_open" {
			go a.handleFSOpen(obj)
			continue
		}
		if rtype == "fs_stat" {
			go a.handleFSStat(obj)
			continue
		}
		if rtype == "fs_list" {
			go a.handleFSList(obj)
			continue
		}
		if rtype == "tunnel_data" {
			tid := strVal(obj["tunnel_id"])
			t := a.getTunnel(tid)
			if t != nil {
				raw, _ := base64.StdEncoding.DecodeString(strVal(obj["data"]))
				if len(raw) > 0 && t.mode != "fsread" {
					t.enqueue(tunnelMsg{data: raw})
				}
			}
			continue
		}
		if rtype == "tunnel_close" {
			tid := strVal(obj["tunnel_id"])
			t := a.getTunnel(tid)
			if t != nil {
				t.requestClose(strVal(obj["error"]))
			}
			continue
		}
		id := strVal(obj["id"])
		if rtype == "ping" {
			_ = a.writeJSONFrame(map[string]interface{}{
				"id": id, "ok": true, "rc": 0, "out": "", "err": "", "cwd": a.resolvePath("."),
			})
			continue
		}
		targetWorker := a.worker
		isExec := rtype == "exec" || rtype == ""
		if rtype == "cancel" {
			if w := a.getReqWorker(strVal(obj["target_id"])); w != nil {
				targetWorker = w
			}
		} else if isExec && id != "" {
			if boolVal(obj["parallel"], false) {
				targetWorker = a.pickPoolWorker(id)
			} else {
				engine := strings.ToLower(strVal(obj["engine"]))
				useNative := engine == "native" || (engine == "auto" && looksNative(strVal(obj["cmd"])))
				if useNative {
					if nw := a.getNativeWorker(); nw != nil {
						targetWorker = nw
						a.setReqWorker(id, nw)
					}
				}
			}
		}
		sendErr := targetWorker.Send(obj)
		if sendErr != nil && targetWorker != a.worker {
			a.log.Printf("native worker send failed (%v), falling back to PowerShell", sendErr)
			targetWorker = a.worker
			sendErr = targetWorker.Send(obj)
		}
		if sendErr != nil {
			a.clearReqWorker(id)
			a.log.Printf("worker send failed: %v", sendErr)
			if id != "" {
				errB64 := base64.StdEncoding.EncodeToString([]byte("worker error: " + sendErr.Error()))
				final := map[string]interface{}{
					"id":  id,
					"ok":  false,
					"rc":  1,
					"err": errB64,
					"cwd": "",
					"out": "",
				}
				if rtype == "exec" || rtype == "" {
					final["streamed"] = true
				}
				_ = a.writeJSONFrame(final)
			}
		}
	}
}

func sanitizeID(id string) string {
	if id == "" {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	var b strings.Builder
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return b.String()
}

func (a *Agent) onWorkerFrame(obj map[string]interface{}) {
	if cwd := strVal(obj["cwd"]); cwd != "" {
		a.setCwd(cwd)
	}
	rtype := strings.ToLower(strVal(obj["type"]))
	id := strVal(obj["id"])
	if rtype == "stream" {
		if id == "" {
			return
		}
		raw, err := base64.StdEncoding.DecodeString(strVal(obj["data"]))
		if err == nil && len(raw) > 0 {
			_ = a.writeDataFrame(id, raw)
		}
		return
	}
	if id == "" {
		return
	}
	if streamed, ok := obj["streamed"].(bool); ok && streamed {
		obj["out"] = ""
	}
	a.clearReqWorker(id)
	_ = a.writeJSONFrame(obj)
}

func acquireLock(path string) (bool, error) {
	if path == "" {
		return true, nil
	}
	if st, err := os.Stat(path); err == nil {
		age := time.Since(st.ModTime())
		if age < 15*time.Second {
			return false, nil
		}
		_ = os.Remove(path)
	}
	_ = os.MkdirAll(filepath.Dir(path), 0755)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		if os.IsExist(err) {
			return false, nil
		}
		return false, err
	}
	_, _ = f.WriteString(fmt.Sprintf("%d\n", os.Getpid()))
	_ = f.Close()
	return true, nil
}

func touchLock(path string) {
	if path == "" {
		return
	}
	now := time.Now()
	_ = os.Chtimes(path, now, now)
}

func defaultConfigPath() string {
	exe, err := os.Executable()
	if err == nil {
		dir := filepath.Dir(exe)
		p := filepath.Join(dir, "agent.json")
		if fileExists(p) {
			return p
		}
	}
	return `\\tsclient\airdp\agent.json`
}

func main() {
	cfgPath := flag.String("config", "", "path to agent JSON config")
	connect := flag.String("connect", "", "broker host:port")
	share := flag.String("share", "", "RDP shared directory for relay fallback")
	worker := flag.String("worker", "", "path to airdp-psworker.ps1")
	token := flag.String("token", "", "broker authentication token")
	lockFile := flag.String("lock", "", "single-instance lock file")
	logPath := flag.String("log", "", "agent log file")
	directTries := flag.Int("direct-tries", 0, "direct TCP attempts before RDP fallback")
	flag.Parse()

	path := *cfgPath
	if path == "" {
		path = defaultConfigPath()
	}
	var cfg Config
	if data, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(data, &cfg)
	}
	if *connect != "" {
		cfg.Broker = *connect
	}
	if *share != "" {
		cfg.RdpShare = *share
	}
	if *worker != "" {
		cfg.Worker = *worker
	}
	if *token != "" {
		cfg.Token = *token
	}
	if *lockFile != "" {
		cfg.LockFile = *lockFile
	}
	if *logPath != "" {
		cfg.Log = *logPath
	}
	if *directTries > 0 {
		cfg.DirectTries = *directTries
	}

	exeDir := "."
	if exe, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exe)
	}
	if cfg.Worker == "" {
		cfg.Worker = filepath.Join(exeDir, "airdp-psworker.ps1")
	}
	if cfg.NativeWorker == "" {
		cfg.NativeWorker = filepath.Join(exeDir, "airdp-native.exe")
	}
	if cfg.PowerShell == "" {
		cfg.PowerShell = "powershell.exe"
	}
	if cfg.Log == "" {
		cfg.Log = filepath.Join(os.TempDir(), "airdp-agentd.log")
	}
	if cfg.LockFile == "" {
		cfg.LockFile = filepath.Join(os.TempDir(), "airdp-agentd.lock")
	}
	if cfg.MaxSegments <= 0 {
		cfg.MaxSegments = 16
	}
	if cfg.SegmentSize <= 0 {
		cfg.SegmentSize = 1024 * 1024
	}
	if cfg.ChunkSize <= 0 {
		cfg.ChunkSize = 131072
	}

	ok, err := acquireLock(cfg.LockFile)
	if err != nil || !ok {
		return
	}
	defer os.Remove(cfg.LockFile)

	log := newLogger(cfg.Log)
	log.Printf("airdp-agentd %s starting pid=%d broker=%s worker=%s", agentVersion, os.Getpid(), cfg.Broker, cfg.Worker)

	stopCh := make(chan struct{})
	initCwd := os.Getenv("USERPROFILE")
	if initCwd == "" {
		initCwd = os.Getenv("HOME")
	}
	if initCwd == "" {
		initCwd = os.TempDir()
	}
	a := &Agent{
		cfg:        cfg,
		cfgPath:    path,
		log:        log,
		tunnels:    make(map[string]*Tunnel),
		reqWorkers: make(map[string]*Worker),
		cwd:        initCwd,
		stopCh:     stopCh,
	}
	a.worker = NewWorker(cfg.PowerShell, cfg.Worker, log, a.onWorkerFrame, nil)

	go func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-t.C:
				touchLock(cfg.LockFile)
			}
		}
	}()
	a.run()
	a.worker.Reset()
	a.closeNativeWorker()
	a.closePool()
	if a.relay != nil {
		a.relay.Close()
	}
}
