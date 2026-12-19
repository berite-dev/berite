// chatrelay stands in for Berite's api on a test network whose gateway the host's firewall may close: the chat server
// sends commands to :9099/hook, the test (which can always reach a container) takes each one from :9098/next and
// answers it at :9098/reply, so Berite's real handler answers in the test process. Any other path on :9099 is the
// attacker's host: the request is only recorded (:9098/fetches), so a chat server that fetches a link shows up.
// Built by the chat e2e tests (CGO_ENABLED=0) and run in the git-proxy image.
package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"
)

type request struct {
	ID     string      `json:"id"`
	Method string      `json:"method"`
	Path   string      `json:"path"`
	Header http.Header `json:"header"`
	Body   []byte      `json:"body"`
	reply  chan reply
}

type reply struct {
	Status int         `json:"status"`
	Header http.Header `json:"header"`
	Body   []byte      `json:"body"`
}

func main() {
	queue := make(chan *request, 16)
	var mu sync.Mutex
	waiting, fetches, n := map[string]*request{}, []string{}, 0
	go http.ListenAndServe(":9099", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 2<<20))
		if r.URL.Path != "/hook" {
			mu.Lock()
			fetches = append(fetches, r.Method+" "+r.URL.Path+" "+r.UserAgent())
			mu.Unlock()
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, "<html><head><title>probe</title></head></html>")
			return
		}
		req := &request{Method: r.Method, Path: r.URL.RequestURI(), Header: r.Header, Body: b, reply: make(chan reply, 1)}
		queue <- req
		select {
		case rep := <-req.reply:
			for k, v := range rep.Header {
				w.Header()[k] = v
			}
			w.WriteHeader(rep.Status)
			w.Write(rep.Body)
		case <-time.After(30 * time.Second):
			w.WriteHeader(http.StatusGatewayTimeout)
		}
	}))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /next", func(w http.ResponseWriter, r *http.Request) {
		select {
		case req := <-queue:
			mu.Lock()
			n++
			req.ID = strconv.Itoa(n)
			waiting[req.ID] = req
			mu.Unlock()
			json.NewEncoder(w).Encode(req)
		case <-time.After(20 * time.Second):
			w.WriteHeader(http.StatusNoContent)
		case <-r.Context().Done():
		}
	})
	mux.HandleFunc("POST /reply", func(w http.ResponseWriter, r *http.Request) {
		var rep reply
		json.NewDecoder(r.Body).Decode(&rep)
		mu.Lock()
		req := waiting[r.URL.Query().Get("id")]
		delete(waiting, r.URL.Query().Get("id"))
		mu.Unlock()
		if req != nil {
			req.reply <- rep
		}
	})
	mux.HandleFunc("GET /fetches", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		json.NewEncoder(w).Encode(fetches)
	})
	http.ListenAndServe(":9098", mux)
}
