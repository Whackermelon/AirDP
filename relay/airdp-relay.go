package main

import (
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"
)

var (
	shareDir    string
	segmentSize int64
	maxSegments int
	bufSize     int
)

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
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
	os.WriteFile(dst, []byte(sid), 0644)
	os.Remove(tmp)
}

func openSegment(dir string, seq uint64) (*os.File, error) {
	if seq > 0 {
		for countSegments(dir) >= maxSegments {
			if _, err := os.Stat(filepath.Join(shareDir, "stop")); err == nil {
				return nil, fmt.Errorf("relay stop requested")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	path := filepath.Join(dir, fmt.Sprintf("%010d.dat", seq))
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
}

func sendFromConn(conn net.Conn, outDir string) {
	seq := uint64(0)
	f, err := openSegment(outDir, seq)
	if err != nil {
		os.WriteFile(filepath.Join(outDir, "eof"), []byte{}, 0644)
		return
	}
	written := int64(0)
	buf := make([]byte, bufSize)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			if written >= segmentSize {
				f.Close()
				seq++
				f, err = openSegment(outDir, seq)
				if err != nil {
					os.WriteFile(filepath.Join(outDir, "eof"), []byte{}, 0644)
					return
				}
				written = 0
			}
			if _, werr := f.Write(buf[:n]); werr != nil {
				f.Close()
				os.WriteFile(filepath.Join(outDir, "eof"), []byte{}, 0644)
				return
			}
			written += int64(n)
		}
		if err != nil {
			f.Close()
			os.WriteFile(filepath.Join(outDir, "eof"), []byte{}, 0644)
			return
		}
	}
}

func receiveToConn(conn net.Conn, inDir string) {
	seq := uint64(0)
	offset := int64(0)
	var f *os.File
	closeCurrent := func() {
		if f != nil {
			f.Close()
			f = nil
		}
	}
	buf := make([]byte, bufSize)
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
			if _, err := f.Seek(offset, io.SeekStart); err != nil {
				closeCurrent()
				time.Sleep(4 * time.Millisecond)
				continue
			}
			toRead := size - offset
			if toRead > int64(bufSize) {
				toRead = int64(bufSize)
			}
			n, err := f.Read(buf[:toRead])
			if n > 0 {
				if _, werr := conn.Write(buf[:n]); werr != nil {
					closeCurrent()
					conn.Close()
					return
				}
				offset += int64(n)
				if n > 0 && err == nil {
					continue
				}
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
			os.Remove(path)
			seq++
			offset = 0
			continue
		}
		if fileExists(filepath.Join(inDir, "eof")) {
			if size <= offset {
				if tc, ok := conn.(*net.TCPConn); ok {
					tc.CloseWrite()
				} else {
					conn.Close()
				}
				return
			}
		}
		time.Sleep(4 * time.Millisecond)
	}
}

func handleConn(conn net.Conn) {
	sid := fmt.Sprintf("s_%d", time.Now().UnixNano())
	sdir := filepath.Join(shareDir, sid)
	w2k := filepath.Join(sdir, "w2k")
	k2w := filepath.Join(sdir, "k2w")
	os.MkdirAll(w2k, 0755)
	os.MkdirAll(k2w, 0755)
	writeCurrent(shareDir, sid)
	done := make(chan string, 2)
	go func() {
		sendFromConn(conn, w2k)
		done <- "send"
	}()
	go func() {
		receiveToConn(conn, k2w)
		done <- "recv"
	}()
	select {
	case <-done:
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	case <-time.After(24 * time.Hour):
	}
	conn.Close()
	os.RemoveAll(sdir)
}

func main() {
	listen := flag.String("listen", "127.0.0.1:11443", "local listen address for the ligolo agent")
	share := flag.String("share", `\\tsclient\airdp\rt`, "shared directory for the RDP tunnel")
	seg := flag.Int64("segment", 1048576, "segment size in bytes")
	maxSeg := flag.Int("max-segments", 16, "max in-flight segment files per direction")
	bs := flag.Int("chunk", 131072, "socket read/write buffer size")
	flag.Parse()
	shareDir = *share
	segmentSize = *seg
	maxSegments = *maxSeg
	bufSize = *bs
	os.MkdirAll(shareDir, 0755)
	os.WriteFile(filepath.Join(shareDir, "win.pid"), []byte(fmt.Sprintf("%d", os.Getpid())), 0644)
	go func() {
		for {
			if _, err := os.Stat(filepath.Join(shareDir, "stop")); err == nil {
				os.Exit(0)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}()
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		os.Exit(1)
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go handleConn(conn)
	}
}
