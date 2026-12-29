package views

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

const (
	maxWebhookBodyBytes = 4 << 20 // 4 MiB
	webhookReadTimeout  = 10 * time.Second
	webhookWriteTimeout = 10 * time.Second
	webhookIdleTimeout  = 60 * time.Second
	signatureHeader     = "X-Views-Signature-256"
	signaturePrefix     = "sha256="
	sourceHeader        = "X-Views-Source"
)

type healthResponse struct {
	Status           string    `json:"status" yaml:"status"`
	Ready            bool      `json:"ready" yaml:"ready"`
	ReadOnly         bool      `json:"readonly,omitempty" yaml:"readonly,omitempty"`
	Version          uint64    `json:"version" yaml:"version"`
	UpdatedAt        time.Time `json:"updated_at,omitempty" yaml:"updated_at,omitempty"`
	Source           string    `json:"source,omitempty" yaml:"source,omitempty"`
	Sources          int       `json:"sources" yaml:"sources"`
	UnhealthySources int       `json:"unhealthy_sources" yaml:"unhealthy_sources"`
	ACLs             int       `json:"acls" yaml:"acls"`
	Views            int       `json:"views" yaml:"views"`
	Records          int       `json:"records" yaml:"records"`
}

type mutationResponse struct {
	Status    string    `json:"status" yaml:"status"`
	Version   uint64    `json:"version" yaml:"version"`
	UpdatedAt time.Time `json:"updated_at" yaml:"updated_at"`
	Source    string    `json:"source" yaml:"source"`
	Sources   int       `json:"sources" yaml:"sources"`
	ACLs      int       `json:"acls" yaml:"acls"`
	Views     int       `json:"views" yaml:"views"`
	Records   int       `json:"records" yaml:"records"`
}

type errorResponse struct {
	Error string `json:"error" yaml:"error"`
}

type aclPrefixesBody struct {
	Prefixes []string `json:"prefixes" yaml:"prefixes"`
}

// WebhookHandler returns an http.Handler serving the views webhook API.
// Exported so tests and custom CoreDNS binaries can mount or inspect it directly.
func (v *Views) WebhookHandler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", v.handleHealth)

	mux.HandleFunc("GET /v1/config", v.withAuth(v.handleGetConfig))
	mux.HandleFunc("PUT /v1/config", v.withAuth(v.handlePutConfig))

	mux.HandleFunc("GET /v1/sources", v.withAuth(v.handleListSources))
	mux.HandleFunc("GET /v1/sources/{name}", v.withAuth(v.handleGetSourceByName))
	mux.HandleFunc("PUT /v1/sources/{name}", v.withAuth(v.handlePutSourceByName))
	mux.HandleFunc("DELETE /v1/sources/{name}", v.withAuth(v.handleDeleteSourceByName))

	mux.HandleFunc("GET /v1/acls", v.withAuth(v.handleGetACLs))
	mux.HandleFunc("PUT /v1/acls", v.withAuth(v.handlePutACLs))
	mux.HandleFunc("PUT /v1/acls/{name}", v.withAuth(v.handlePutACLByName))
	mux.HandleFunc("DELETE /v1/acls/{name}", v.withAuth(v.handleDeleteACLByName))

	mux.HandleFunc("GET /v1/views", v.withAuth(v.handleGetViews))
	mux.HandleFunc("PUT /v1/views", v.withAuth(v.handlePutViews))
	mux.HandleFunc("GET /v1/views/{name}", v.withAuth(v.handleGetViewByName))
	mux.HandleFunc("PUT /v1/views/{name}", v.withAuth(v.handlePutViewByName))
	mux.HandleFunc("DELETE /v1/views/{name}", v.withAuth(v.handleDeleteViewByName))
	mux.HandleFunc("PATCH /v1/views/{name}/records", v.withAuth(v.handlePatchViewRecords))

	mux.HandleFunc("POST /v1/reload", v.withAuth(v.handleReload))
	mux.HandleFunc("POST /reload", v.withAuth(v.handleReload))

	return v.recoverMiddleware(mux)
}

func (v *Views) recoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				log.Errorf("recovered panic in webhook handler %s %s: %v", r.Method, r.URL.Path, rec)
				writeAPIResponse(w, r, http.StatusInternalServerError, errorResponse{Error: "internal server error"})
			}
		}()

		if v.WebhookReadOnly {
			switch r.Method {
			case http.MethodPut, http.MethodPatch, http.MethodDelete:
				writeAPIResponse(w, r, http.StatusMethodNotAllowed, errorResponse{Error: "webhook is configured in read-only mode"})
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

func (v *Views) startWebhook() error {
	ln, err := net.Listen("tcp", v.WebhookAddr)
	if err != nil {
		return fmt.Errorf("listen webhook on %s: %w", v.WebhookAddr, err)
	}

	srv := &http.Server{
		Handler:      v.WebhookHandler(),
		ReadTimeout:  webhookReadTimeout,
		WriteTimeout: webhookWriteTimeout,
		IdleTimeout:  webhookIdleTimeout,
	}
	v.webhookServer = srv

	go func() {
		log.Infof("webhook server listening on %s", ln.Addr().String())
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Errorf("webhook server stopped with error: %v", err)
		}
	}()

	return nil
}

func (v *Views) stopWebhook(ctx context.Context) error {
	if v.webhookServer == nil {
		return nil
	}
	return v.webhookServer.Shutdown(ctx)
}

func (v *Views) withAuth(next func(http.ResponseWriter, *http.Request, []byte)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body []byte
		if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
			limited := http.MaxBytesReader(w, r.Body, maxWebhookBodyBytes)
			var err error
			body, err = io.ReadAll(limited)
			if err != nil {
				var maxErr *http.MaxBytesError
				if errors.As(err, &maxErr) {
					writeAPIResponse(w, r, http.StatusRequestEntityTooLarge, errorResponse{Error: "request body exceeds maximum allowed size"})
					return
				}
				writeAPIResponse(w, r, http.StatusBadRequest, errorResponse{Error: fmt.Sprintf("read body: %v", err)})
				return
			}
		}

		if v.WebhookSecret != "" && !v.authenticate(r, body) {
			writeAPIResponse(w, r, http.StatusUnauthorized, errorResponse{Error: "unauthorized"})
			return
		}

		next(w, r, body)
	}
}

func (v *Views) authenticate(r *http.Request, body []byte) bool {
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(auth, "Bearer ") {
		token := strings.TrimPrefix(auth, "Bearer ")
		if subtle.ConstantTimeCompare([]byte(token), []byte(v.WebhookSecret)) == 1 {
			return true
		}
	}

	sig := r.Header.Get(signatureHeader)
	if strings.HasPrefix(sig, signaturePrefix) {
		providedHex := strings.TrimPrefix(sig, signaturePrefix)
		providedMAC, err := hex.DecodeString(providedHex)
		if err != nil {
			return false
		}
		mac := hmac.New(sha256.New, []byte(v.WebhookSecret))
		_, _ = mac.Write(body)
		return hmac.Equal(providedMAC, mac.Sum(nil))
	}

	return false
}

func (v *Views) handleHealth(w http.ResponseWriter, r *http.Request) {
	snap := v.snapshot.Load()
	summaries := v.ListSources()
	unhealthy := 0
	for _, s := range summaries {
		if !s.Healthy {
			unhealthy++
		}
	}
	status := "ok"
	if unhealthy > 0 {
		status = "degraded"
	}
	resp := healthResponse{
		Status:           status,
		Ready:            v.Ready(),
		ReadOnly:         v.WebhookReadOnly,
		Sources:          len(summaries),
		UnhealthySources: unhealthy,
	}
	if snap != nil {
		resp.Version = snap.Version
		resp.UpdatedAt = snap.UpdatedAt
		resp.Source = snap.Source
		resp.ACLs = len(snap.Config.ACLs)
		resp.Views = len(snap.Views)
		resp.Records = snap.TotalRecords()
	}
	writeAPIResponse(w, r, http.StatusOK, resp)
}

func (v *Views) handleGetConfig(w http.ResponseWriter, r *http.Request, _ []byte) {
	snap := v.snapshot.Load()
	setSnapshotHeaders(w, snap)
	writeAPIResponse(w, r, http.StatusOK, snap.CloneConfig())
}

func (v *Views) handlePutConfig(w http.ResponseWriter, r *http.Request, body []byte) {
	var cfg Config
	if err := decodeRequestBody(r, body, &cfg); err != nil {
		writeDecodeError(w, r, "decode config", err)
		return
	}

	snap, err := v.ApplyConfig(requestTargetSource(r), cfg, v.WebhookPersist)
	if err != nil {
		writeMutationError(w, r, err)
		return
	}
	writeAPIResponse(w, r, http.StatusOK, v.makeMutationResponse("updated", snap))
}

func (v *Views) handleListSources(w http.ResponseWriter, r *http.Request, _ []byte) {
	setSnapshotHeaders(w, v.snapshot.Load())
	writeAPIResponse(w, r, http.StatusOK, v.ListSources())
}

func (v *Views) handleGetSourceByName(w http.ResponseWriter, r *http.Request, _ []byte) {
	name := strings.TrimSpace(r.PathValue("name"))
	layer, ok := v.GetLayer(name)
	if !ok {
		writeAPIResponse(w, r, http.StatusNotFound, errorResponse{Error: fmt.Sprintf("source %q not found", name)})
		return
	}
	setSnapshotHeaders(w, v.snapshot.Load())
	writeAPIResponse(w, r, http.StatusOK, layer)
}

func (v *Views) handlePutSourceByName(w http.ResponseWriter, r *http.Request, body []byte) {
	name := strings.TrimSpace(r.PathValue("name"))
	var layer Layer
	if err := decodeRequestBody(r, body, &layer); err != nil {
		writeDecodeError(w, r, "decode source layer", err)
		return
	}
	if layer.Name != "" && layer.Name != name {
		writeAPIResponse(w, r, http.StatusBadRequest, errorResponse{
			Error: fmt.Sprintf("body name %q does not match path source %q", layer.Name, name),
		})
		return
	}
	layer.Name = name

	snap, err := v.SetLayer(layer, v.WebhookPersist)
	if err != nil {
		writeMutationError(w, r, err)
		return
	}
	writeAPIResponse(w, r, http.StatusOK, v.makeMutationResponse("updated", snap))
}

func (v *Views) handleDeleteSourceByName(w http.ResponseWriter, r *http.Request, _ []byte) {
	name := strings.TrimSpace(r.PathValue("name"))
	snap, found, err := v.DeleteLayer(name, v.WebhookPersist)
	if err != nil {
		writeMutationError(w, r, err)
		return
	}
	if !found {
		writeAPIResponse(w, r, http.StatusNotFound, errorResponse{Error: fmt.Sprintf("source %q not found", name)})
		return
	}
	writeAPIResponse(w, r, http.StatusOK, v.makeMutationResponse("deleted", snap))
}

func (v *Views) handleGetACLs(w http.ResponseWriter, r *http.Request, _ []byte) {
	snap := v.snapshot.Load()
	setSnapshotHeaders(w, snap)
	acls := snap.CloneConfig().ACLs
	if acls == nil {
		acls = map[string][]string{}
	}
	writeAPIResponse(w, r, http.StatusOK, acls)
}

func (v *Views) handlePutACLs(w http.ResponseWriter, r *http.Request, body []byte) {
	var acls map[string][]string
	if err := decodeRequestBody(r, body, &acls); err != nil {
		writeDecodeError(w, r, "decode acls", err)
		return
	}

	snap, err := v.ApplyACLs(requestTargetSource(r), acls, v.WebhookPersist)
	if err != nil {
		writeMutationError(w, r, err)
		return
	}
	writeAPIResponse(w, r, http.StatusOK, v.makeMutationResponse("updated", snap))
}

func (v *Views) handlePutACLByName(w http.ResponseWriter, r *http.Request, body []byte) {
	name := strings.TrimSpace(r.PathValue("name"))
	schema, err := detectMediaSchema(r.Header.Get("Content-Type"))
	if err != nil {
		writeDecodeError(w, r, "decode acl body", err)
		return
	}

	prefixes, err := decodeACLPrefixesBody(schema, body)
	if err != nil {
		writeDecodeError(w, r, "decode acl body", err)
		return
	}

	snap, err := v.UpsertACL(requestTargetSource(r), name, prefixes, v.WebhookPersist)
	if err != nil {
		writeMutationError(w, r, err)
		return
	}
	writeAPIResponse(w, r, http.StatusOK, v.makeMutationResponse("updated", snap))
}

func (v *Views) handleDeleteACLByName(w http.ResponseWriter, r *http.Request, _ []byte) {
	name := strings.TrimSpace(r.PathValue("name"))
	snap, found, err := v.DeleteACL(requestTargetSource(r), name, v.WebhookPersist)
	if err != nil {
		writeMutationError(w, r, err)
		return
	}
	if !found {
		writeAPIResponse(w, r, http.StatusNotFound, errorResponse{Error: fmt.Sprintf("ACL %q not found", name)})
		return
	}
	writeAPIResponse(w, r, http.StatusOK, v.makeMutationResponse("deleted", snap))
}

func (v *Views) handleGetViews(w http.ResponseWriter, r *http.Request, _ []byte) {
	snap := v.snapshot.Load()
	setSnapshotHeaders(w, snap)
	writeAPIResponse(w, r, http.StatusOK, snap.CloneConfig().Views)
}

func (v *Views) handlePutViews(w http.ResponseWriter, r *http.Request, body []byte) {
	var views []ViewSpec
	if err := decodeRequestBody(r, body, &views); err != nil {
		writeDecodeError(w, r, "decode views", err)
		return
	}

	snap, err := v.ApplyViews(requestTargetSource(r), views, v.WebhookPersist)
	if err != nil {
		writeMutationError(w, r, err)
		return
	}
	writeAPIResponse(w, r, http.StatusOK, v.makeMutationResponse("updated", snap))
}

func (v *Views) handleGetViewByName(w http.ResponseWriter, r *http.Request, _ []byte) {
	name := strings.TrimSpace(r.PathValue("name"))
	snap := v.snapshot.Load()
	vw, ok := snap.FindView(name)
	if !ok {
		writeAPIResponse(w, r, http.StatusNotFound, errorResponse{Error: fmt.Sprintf("view %q not found", name)})
		return
	}
	setSnapshotHeaders(w, snap)
	writeAPIResponse(w, r, http.StatusOK, vw)
}

func (v *Views) handlePutViewByName(w http.ResponseWriter, r *http.Request, body []byte) {
	name := strings.TrimSpace(r.PathValue("name"))
	var vw ViewSpec
	if err := decodeRequestBody(r, body, &vw); err != nil {
		writeDecodeError(w, r, "decode view", err)
		return
	}
	if vw.Name != "" && vw.Name != name {
		writeAPIResponse(w, r, http.StatusBadRequest, errorResponse{
			Error: fmt.Sprintf("body name %q does not match path name %q", vw.Name, name),
		})
		return
	}
	vw.Name = name

	snap, err := v.UpsertView(requestTargetSource(r), vw, v.WebhookPersist)
	if err != nil {
		writeMutationError(w, r, err)
		return
	}
	writeAPIResponse(w, r, http.StatusOK, v.makeMutationResponse("updated", snap))
}

func (v *Views) handleDeleteViewByName(w http.ResponseWriter, r *http.Request, _ []byte) {
	name := strings.TrimSpace(r.PathValue("name"))
	snap, found, err := v.DeleteView(requestTargetSource(r), name, v.WebhookPersist)
	if err != nil {
		writeMutationError(w, r, err)
		return
	}
	if !found {
		writeAPIResponse(w, r, http.StatusNotFound, errorResponse{Error: fmt.Sprintf("view %q not found", name)})
		return
	}
	writeAPIResponse(w, r, http.StatusOK, v.makeMutationResponse("deleted", snap))
}

func (v *Views) handlePatchViewRecords(w http.ResponseWriter, r *http.Request, body []byte) {
	name := strings.TrimSpace(r.PathValue("name"))
	var patch RecordPatch
	if err := decodeRequestBody(r, body, &patch); err != nil {
		writeDecodeError(w, r, "decode record patch", err)
		return
	}

	snap, found, err := v.PatchViewRecords(requestTargetSource(r), name, patch, v.WebhookPersist)
	if !found {
		writeAPIResponse(w, r, http.StatusNotFound, errorResponse{Error: fmt.Sprintf("view %q not found", name)})
		return
	}
	if err != nil {
		writeMutationError(w, r, err)
		return
	}
	writeAPIResponse(w, r, http.StatusOK, v.makeMutationResponse("patched", snap))
}

func (v *Views) handleReload(w http.ResponseWriter, r *http.Request, _ []byte) {
	if !v.hasPullSource() {
		writeAPIResponse(w, r, http.StatusBadRequest, errorResponse{Error: "reload requires at least one configured pull source (config, views, or source)"})
		return
	}

	target := strings.TrimSpace(r.URL.Query().Get("source"))
	snap, err := v.ReloadSource(r.Context(), target)
	if err != nil {
		writeAPIResponse(w, r, http.StatusBadGateway, errorResponse{Error: err.Error()})
		return
	}
	writeAPIResponse(w, r, http.StatusOK, v.makeMutationResponse("reloaded", snap))
}

func requestTargetSource(r *http.Request) string {
	if q := strings.TrimSpace(r.URL.Query().Get("source")); q != "" {
		return q
	}
	if h := strings.TrimSpace(r.Header.Get(sourceHeader)); h != "" {
		return h
	}
	return WebhookSourceName
}

func setSnapshotHeaders(w http.ResponseWriter, snap *Snapshot) {
	if snap == nil {
		return
	}
	w.Header().Set("X-Views-Snapshot-Version", strconv.FormatUint(snap.Version, 10))
	if snap.Source != "" {
		w.Header().Set(sourceHeader, snap.Source)
	}
	if !snap.UpdatedAt.IsZero() {
		w.Header().Set("X-Views-Updated-At", snap.UpdatedAt.Format(time.RFC3339))
	}
}

func decodeRequestBody(r *http.Request, body []byte, out any) error {
	schema, err := detectMediaSchema(r.Header.Get("Content-Type"))
	if err != nil {
		return err
	}
	return decodePayload(body, schema, out)
}

func writeDecodeError(w http.ResponseWriter, r *http.Request, prefix string, err error) {
	if errors.Is(err, ErrUnsupportedMediaType) {
		writeAPIResponse(w, r, http.StatusUnsupportedMediaType, errorResponse{Error: err.Error()})
		return
	}
	writeAPIResponse(w, r, http.StatusBadRequest, errorResponse{Error: fmt.Sprintf("%s: %v", prefix, err)})
}

func writeAPIResponse(w http.ResponseWriter, r *http.Request, status int, payload any) {
	w.Header().Add("Vary", "Accept")

	if negotiateResponseSchema(r) == SchemaYAML {
		data, err := yaml.Marshal(payload)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", mediaTypeYAML+"; charset=utf-8")
		w.WriteHeader(status)
		_, _ = w.Write(data)
		return
	}

	data, err := json.Marshal(payload)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", mediaTypeJSON+"; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}

func writeMutationError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrScopeViolation):
		writeAPIResponse(w, r, http.StatusForbidden, errorResponse{Error: err.Error()})
	case errors.Is(err, ErrACLInUse):
		writeAPIResponse(w, r, http.StatusConflict, errorResponse{Error: err.Error()})
	default:
		writeAPIResponse(w, r, http.StatusBadRequest, errorResponse{Error: err.Error()})
	}
}

func (v *Views) makeMutationResponse(status string, snap *Snapshot) mutationResponse {
	resp := mutationResponse{
		Status:  status,
		Sources: len(v.ListSources()),
	}
	if snap != nil {
		resp.Version = snap.Version
		resp.UpdatedAt = snap.UpdatedAt
		resp.Source = snap.Source
		resp.ACLs = len(snap.Config.ACLs)
		resp.Views = len(snap.Views)
		resp.Records = snap.TotalRecords()
	}
	return resp
}
