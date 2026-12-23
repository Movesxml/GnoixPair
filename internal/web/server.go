package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"gnoixpair/internal/lockdown"
	"gnoixpair/internal/usbmux"
)

//go:embed static/index.html
var indexHTMLTemplate string

// Job represents an asynchronous pairing or export operation stored in memory only.
type Job struct {
	ID           string    `json:"id"`
	Status       string    `json:"status"` // "running" | "waiting_trust" | "verifying" | "done" | "error"
	Stage        string    `json:"stage"`
	Message      string    `json:"message"`
	FileName     string    `json:"fileName,omitempty"`
	DownloadURL  string    `json:"downloadUrl,omitempty"`
	VerifiedTLS  bool      `json:"verifiedTls"`
	VerifyDetail string    `json:"verifyDetail,omitempty"`
	UDID         string    `json:"udid,omitempty"`
	DeviceName   string    `json:"deviceName,omitempty"`
	HostID       string    `json:"hostId,omitempty"`
	Source       string    `json:"source,omitempty"`
	CreatedAt    time.Time `json:"createdAt"`

	plistXML []byte
}

// Server serves the local 127.0.0.1 pairing web UI and JSON API.
type Server struct {
	token string
	mu    sync.Mutex
	jobs  map[string]*Job
	mux   *http.ServeMux
}

func NewServer() (*Server, error) {
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return nil, err
	}
	s := &Server{
		token: hex.EncodeToString(tokenBytes),
		jobs:  make(map[string]*Job),
		mux:   http.NewServeMux(),
	}
	s.registerRoutes()
	return s, nil
}

func (s *Server) Token() string {
	return s.token
}

func (s *Server) Handler() http.Handler {
	return s.mux
}

// Listen binds strictly to 127.0.0.1 on the preferred port, falling back to an ephemeral port if occupied.
func Listen(preferredPort int) (net.Listener, string, error) {
	if preferredPort > 0 {
		addr := fmt.Sprintf("127.0.0.1:%d", preferredPort)
		if ln, err := net.Listen("tcp", addr); err == nil {
			return ln, fmt.Sprintf("http://%s", ln.Addr().String()), nil
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, "", err
	}
	return ln, fmt.Sprintf("http://%s", ln.Addr().String()), nil
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("/", s.handleIndex)
	s.mux.HandleFunc("/api/devices", s.withAuth(s.handleDevices))
	s.mux.HandleFunc("/api/pair", s.withAuth(s.handlePair))
	s.mux.HandleFunc("/api/read-existing", s.withAuth(s.handleReadExisting))
	s.mux.HandleFunc("/api/jobs/", s.withAuth(s.handleJobStatus))
	s.mux.HandleFunc("/api/download/", s.withAuth(s.handleDownload))
}

func (s *Server) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		supplied := r.Header.Get("X-Gnoix-Token")
		if supplied == "" {
			supplied = r.URL.Query().Get("token")
		}
		if len(supplied) != len(s.token) || subtle.ConstantTimeCompare([]byte(supplied), []byte(s.token)) != 1 {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "无效的本地访问令牌"})
			return
		}
		next(w, r)
	}
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	html := strings.ReplaceAll(indexHTMLTemplate, "__GNOIX_TOKEN__", s.token)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write([]byte(html))
}

func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 GET"})
		return
	}
	rawDevices, err := usbmux.ListDevices()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"devices": []lockdown.DeviceInfo{},
			"error":   err.Error(),
		})
		return
	}
	infos := make([]lockdown.DeviceInfo, 0, len(rawDevices))
	for _, dev := range rawDevices {
		infos = append(infos, lockdown.ProbeDeviceInfo(dev))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"devices": infos,
	})
}

type pairRequest struct {
	DeviceID int    `json:"deviceId"`
	UDID     string `json:"udid"`
}

func (s *Server) handlePair(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 POST"})
		return
	}
	var req pairRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请求 JSON 格式错误"})
		return
	}
	if req.DeviceID <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "缺少有效的 deviceId"})
		return
	}

	job := s.newJob("connecting", "正在初始化独立 Classic Lockdown 配对...", "new_pair")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()

		res, err := lockdown.PairAndExport(ctx, req.DeviceID, func(stage, msg string) {
			status := "running"
			switch stage {
			case "waiting_trust":
				status = "waiting_trust"
			case "verifying":
				status = "verifying"
			}
			s.updateJob(job.ID, func(j *Job) {
				j.Status = status
				j.Stage = stage
				j.Message = msg
			})
		})
		if err != nil {
			s.updateJob(job.ID, func(j *Job) {
				j.Status = "error"
				j.Stage = "failed"
				j.Message = err.Error()
			})
			return
		}
		s.finishJobWithResult(job.ID, res)
	}()

	writeJSON(w, http.StatusOK, map[string]any{"jobId": job.ID})
}

func (s *Server) handleReadExisting(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 POST"})
		return
	}
	var req pairRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请求 JSON 格式错误"})
		return
	}
	if strings.TrimSpace(req.UDID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "缺少有效的 udid"})
		return
	}

	job := s.newJob("reading", "正在读取系统已有配对记录并校验 TLS...", "system_record")
	go func() {
		res, err := lockdown.ReadSystemPairRecord(req.UDID, req.DeviceID)
		if err != nil {
			s.updateJob(job.ID, func(j *Job) {
				j.Status = "error"
				j.Stage = "failed"
				j.Message = err.Error()
			})
			return
		}
		s.finishJobWithResult(job.ID, res)
	}()

	writeJSON(w, http.StatusOK, map[string]any{"jobId": job.ID})
}

func (s *Server) handleJobStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 GET"})
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/jobs/")
	if id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "缺少 jobId"})
		return
	}
	s.mu.Lock()
	job, ok := s.jobs[id]
	if !ok {
		s.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "任务不存在"})
		return
	}
	snapshot := *job
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, snapshot)
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 GET"})
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/download/")
	s.mu.Lock()
	job, ok := s.jobs[id]
	var data []byte
	var fileName string
	if ok && len(job.plistXML) > 0 {
		data = make([]byte, len(job.plistXML))
		copy(data, job.plistXML)
		fileName = job.FileName
	}
	s.mu.Unlock()

	if !ok || len(data) == 0 {
		http.NotFound(w, r)
		return
	}
	if fileName == "" {
		fileName = "gnoix.mobiledevicepairing"
	}
	w.Header().Set("Content-Type", "application/x-plist")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fileName))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(data)
}

func (s *Server) newJob(stage, msg, source string) *Job {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	id := hex.EncodeToString(b)
	job := &Job{
		ID:        id,
		Status:    "running",
		Stage:     stage,
		Message:   msg,
		Source:    source,
		CreatedAt: time.Now(),
	}
	s.mu.Lock()
	s.jobs[id] = job
	s.pruneOldJobsLocked()
	s.mu.Unlock()
	return job
}

func (s *Server) updateJob(id string, fn func(j *Job)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if job, ok := s.jobs[id]; ok {
		fn(job)
	}
}

func (s *Server) finishJobWithResult(id string, res *lockdown.ExportResult) {
	s.updateJob(id, func(j *Job) {
		j.Status = "done"
		j.Stage = "completed"
		if res.VerifiedTLS {
			j.Message = "配对文件已生成，且 StartSession + 双向 TLS 校验通过！"
		} else {
			j.Message = "配对文件已生成（在线校验提示：" + res.VerifyDetail + "）"
		}
		j.FileName = res.FileName
		j.DownloadURL = fmt.Sprintf("/api/download/%s?token=%s", id, s.token)
		j.VerifiedTLS = res.VerifiedTLS
		j.VerifyDetail = res.VerifyDetail
		j.UDID = res.UDID
		j.DeviceName = res.DeviceName
		j.HostID = res.HostID
		j.Source = res.Source
		j.plistXML = res.PlistXML
	})
}

func (s *Server) pruneOldJobsLocked() {
	if len(s.jobs) <= 32 {
		return
	}
	cutoff := time.Now().Add(-30 * time.Minute)
	for id, j := range s.jobs {
		if j.CreatedAt.Before(cutoff) {
			delete(s.jobs, id)
		}
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
