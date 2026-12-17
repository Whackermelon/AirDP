package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

type streamChunk struct {
	id   string
	data []byte
}

type execResult struct {
	id        string
	ok        bool
	rc        int
	errMsg    string
	cancelled bool
}

type worker struct {
	outMu       sync.Mutex
	reqCh       chan map[string]interface{}
	streamCh    chan streamChunk
	doneCh      chan execResult
	cwd         string
	activeID    string
	activeCmd   *exec.Cmd
	cancelledID string
	queue       []map[string]interface{}
}

func (w *worker) writeJSON(obj map[string]interface{}) {
	b, err := json.Marshal(obj)
	if err != nil {
		return
	}
	w.outMu.Lock()
	defer w.outMu.Unlock()
	_, _ = os.Stdout.Write(append(b, '\n'))
}

func b64(text string) string {
	return base64.StdEncoding.EncodeToString([]byte(text))
}

func (w *worker) sendStream(id string, data []byte) {
	if len(data) == 0 || id == "" {
		return
	}
	w.writeJSON(map[string]interface{}{
		"id":   id,
		"type": "stream",
		"data": base64.StdEncoding.EncodeToString(data),
	})
}

func (w *worker) finish(id string, ok bool, rc int, errMsg string, cancelled bool) {
	frame := map[string]interface{}{
		"id":       id,
		"ok":       ok,
		"rc":       rc,
		"err":      "",
		"cwd":      w.cwd,
		"streamed": true,
	}
	if errMsg != "" {
		frame["err"] = b64(errMsg)
	}
	if cancelled {
		frame["cancelled"] = true
	}
	w.writeJSON(frame)
}

func killProcessTree(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	if runtime.GOOS == "windows" {
		_ = exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid)).Run()
	}
	_ = cmd.Process.Kill()
}

func (w *worker) handleCd(id, raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	fields := strings.Fields(trimmed)
	if len(fields) == 0 {
		return false
	}
	cmdName := strings.ToLower(fields[0])
	if cmdName != "cd" && cmdName != "chdir" {
		return false
	}
	args := fields[1:]
	if len(args) > 0 && (strings.EqualFold(args[0], "/d") || strings.EqualFold(args[0], "/D")) {
		args = args[1:]
	}
	if len(args) == 0 {
		w.sendStream(id, []byte(w.cwd+"\r\n"))
		w.finish(id, true, 0, "", false)
		return true
	}
	target := strings.TrimSpace(strings.Join(args, " "))
	target = strings.Trim(target, "\"'")
	if target == "~" {
		if home, err := os.UserHomeDir(); err == nil {
			target = home
		}
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(w.cwd, target)
	}
	target = filepath.Clean(target)
	st, err := os.Stat(target)
	if err != nil || !st.IsDir() {
		w.finish(id, false, 1, "Le chemin specifie est introuvable", false)
		return true
	}
	w.cwd = target
	w.finish(id, true, 0, "", false)
	return true
}

func (w *worker) startExec(req map[string]interface{}) {
	id, _ := req["id"].(string)
	if id == "" {
		id = fmt.Sprintf("%d", time.Now().UnixNano())
	}
	cmdline, _ := req["cmd"].(string)
	if w.handleCd(id, cmdline) {
		return
	}
	cmd := newShellCmd(cmdline)
	if w.cwd != "" {
		cmd.Dir = w.cwd
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		w.finish(id, false, 1, err.Error(), false)
		return
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		w.finish(id, false, 1, err.Error(), false)
		return
	}
	if err := cmd.Start(); err != nil {
		w.finish(id, false, 1, err.Error(), false)
		return
	}
	w.activeID = id
	w.activeCmd = cmd
	go func() {
		var wg sync.WaitGroup
		copyPipe := func(r io.Reader) {
			defer wg.Done()
			buf := make([]byte, 32768)
			for {
				n, err := r.Read(buf)
				if n > 0 {
					chunk := make([]byte, n)
					copy(chunk, buf[:n])
					select {
					case w.streamCh <- streamChunk{id: id, data: chunk}:
					case <-time.After(30 * time.Second):
					}
				}
				if err != nil {
					return
				}
			}
		}
		wg.Add(2)
		go copyPipe(stdout)
		go copyPipe(stderr)
		wg.Wait()
		err := cmd.Wait()
		rc := 0
		ok := true
		errMsg := ""
		if err != nil {
			if ee, isExit := err.(*exec.ExitError); isExit {
				rc = ee.ExitCode()
			} else {
				rc = 1
				ok = false
				errMsg = err.Error()
			}
		}
		select {
		case w.doneCh <- execResult{id: id, ok: ok, rc: rc, errMsg: errMsg}:
		case <-time.After(30 * time.Second):
		}
	}()
}

func (w *worker) startNext() {
	if w.activeID != "" {
		return
	}
	for len(w.queue) > 0 {
		req := w.queue[0]
		w.queue = w.queue[1:]
		w.startExec(req)
		if w.activeID != "" {
			return
		}
	}
}

func (w *worker) loop() {
	for {
		var streamIn <-chan streamChunk
		var doneIn <-chan execResult
		if w.activeID != "" {
			streamIn = w.streamCh
			doneIn = w.doneCh
		}
		select {
		case req, ok := <-w.reqCh:
			if !ok {
				if w.activeCmd != nil {
					killProcessTree(w.activeCmd)
				}
				return
			}
			rtype, _ := req["type"].(string)
			switch strings.ToLower(rtype) {
			case "ping":
				id, _ := req["id"].(string)
				w.writeJSON(map[string]interface{}{"id": id, "ok": true, "rc": 0, "out": "", "err": "", "cwd": w.cwd})
			case "cancel":
				id, _ := req["id"].(string)
				target, _ := req["target_id"].(string)
				cancelled := false
				if w.activeID != "" && w.activeID == target {
					cancelled = true
					w.cancelledID = target
					if w.activeCmd != nil {
						killProcessTree(w.activeCmd)
					}
				} else if target != "" {
					kept := w.queue[:0]
					for _, q := range w.queue {
						qid, _ := q["id"].(string)
						if qid == target {
							cancelled = true
							w.finish(qid, false, 130, "commande annulée", true)
							continue
						}
						kept = append(kept, q)
					}
					w.queue = kept
				}
				w.writeJSON(map[string]interface{}{"id": id, "ok": true, "rc": 0, "out": "", "err": "", "cwd": "", "cancelled": cancelled})
			case "clip_get", "clip_set", "clip_files_get", "clip_files_set":
				id, _ := req["id"].(string)
				w.writeJSON(map[string]interface{}{"id": id, "ok": false, "rc": 1, "err": b64("commande non supportee par le worker natif"), "cwd": ""})
			default:
				if w.activeID == "" {
					w.startExec(req)
				} else {
					w.queue = append(w.queue, req)
				}
			}
		case chunk := <-streamIn:
			if chunk.id == w.activeID {
				w.sendStream(chunk.id, chunk.data)
			}
		case res := <-doneIn:
			if res.id != w.activeID {
				continue
			}
			cancelled := w.cancelledID != "" && w.cancelledID == res.id
			rc := res.rc
			ok := res.ok
			errMsg := res.errMsg
			if cancelled {
				rc = 130
				ok = false
				errMsg = "commande annulée"
				w.cancelledID = ""
			}
			w.activeID = ""
			w.activeCmd = nil
			w.finish(res.id, ok, rc, errMsg, cancelled)
			w.startNext()
		}
	}
}

func main() {
	home := os.Getenv("USERPROFILE")
	if home == "" {
		home = os.Getenv("HOME")
	}
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	cwd, _ := os.Getwd()
	if home != "" {
		if st, err := os.Stat(home); err == nil && st.IsDir() {
			cwd = home
		}
	}
	w := &worker{
		reqCh:    make(chan map[string]interface{}, 64),
		streamCh: make(chan streamChunk, 256),
		doneCh:   make(chan execResult, 4),
		cwd:      cwd,
	}
	go func() {
		sc := bufio.NewScanner(os.Stdin)
		sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			dec := json.NewDecoder(strings.NewReader(line))
			dec.UseNumber()
			var req map[string]interface{}
			if err := dec.Decode(&req); err != nil {
				continue
			}
			select {
			case w.reqCh <- req:
			case <-time.After(30 * time.Second):
			}
		}
		close(w.reqCh)
	}()
	w.loop()
}
