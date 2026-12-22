package siyuan

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"os"
	"strings"
	"sync"
	"time"
)

var (
	// ErrBlockNotFound indicates SiYuan responded cleanly that the queried block ID does not exist.
	ErrBlockNotFound = errors.New("siyuan block not found")
	// ErrNotebookClosed indicates the target SiYuan notebook is closed.
	ErrNotebookClosed = errors.New("siyuan notebook is closed")
	// ErrNotebookNotFound indicates the target SiYuan notebook does not exist.
	ErrNotebookNotFound = errors.New("siyuan notebook not found")
	// ErrNotReady indicates SiYuan bootProgress < 100.
	ErrNotReady = errors.New("siyuan kernel is not ready")
	// ErrAmbiguousDocPath indicates multiple sibling documents share the same title.
	ErrAmbiguousDocPath = errors.New("siyuan document path is ambiguous")
	// ErrAuthFailed indicates invalid SiYuan API token or auth rejection.
	ErrAuthFailed = errors.New("siyuan authentication failed")
)

// APIError represents an application-level SiYuan API error (even on HTTP 200 OK).
type APIError struct {
	Path       string
	HTTPStatus int
	Code       int
	Msg        string
	Reason     string
	CommitState string
}

func (e *APIError) Error() string {
	if e.Reason != "" {
		return fmt.Sprintf("siyuan %s error (http=%d code=%d reason=%s commitState=%s): %s", e.Path, e.HTTPStatus, e.Code, e.Reason, e.CommitState, e.Msg)
	}
	return fmt.Sprintf("siyuan %s error (http=%d code=%d): %s", e.Path, e.HTTPStatus, e.Code, e.Msg)
}

// Notebook describes a SiYuan notebook returned by /api/notebook/lsNotebooks.
type Notebook struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Closed bool   `json:"closed"`
}

// BootProgress describes /api/system/bootProgress data.
type BootProgress struct {
	Details  string `json:"details"`
	Progress int    `json:"progress"`
}

// NameCondition guards createDocByParent against concurrent duplicate doc creation.
type NameCondition struct {
	ParentID   *string `json:"parentID"`
	Title      string  `json:"title"`
	ExpectedID *string `json:"expectedID"`
}

// DocumentTitle is the structured v3.9+ title format (supports titles containing '/').
type DocumentTitle struct {
	Format string `json:"format"`
	Text   string `json:"text"`
}

// CreateDocByParentRequest matches SiYuan v3.9+ /api/filetree/createDocByParent.
type CreateDocByParentRequest struct {
	Notebook               string          `json:"notebook"`
	ParentID               *string         `json:"parentID"`
	ID                     string          `json:"id"`
	Title                  DocumentTitle   `json:"title"`
	Markdown               string          `json:"markdown"`
	ExpectedParentRevision string          `json:"expectedParentRevision,omitempty"`
	NameConditions         []NameCondition `json:"nameConditions,omitempty"`
}

// ResolveDocPathResult normalizes /api/filetree/resolveDocPath response fields across v3.9+.
type ResolveDocPathResult struct {
	Status          string
	ResolvedID      string
	LastMatchedID   string
	NextIndex       int
	ParentRevision  string
	NameConditions  []NameCondition
	CandidateCount  int
}

// Client communicates exclusively with SiYuan v3.9+ documented public APIs.
type Client struct {
	baseURL    string
	token      string
	httpClient *http.Client

	docLocksMu sync.Mutex
	docLocks   map[string]*sync.Mutex
}

// NewClient constructs a SiYuan API client with an isolated HTTP transport.
// Never enables InsecureSkipVerify; optional custom CA PEM file is supported for self-signed internal HTTPS.
func NewClient(baseURL, token, caCertFile string) (*Client, error) {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if strings.TrimSpace(caCertFile) != "" {
		pemBytes, err := os.ReadFile(caCertFile)
		if err != nil {
			return nil, fmt.Errorf("read siyuan CA cert %s: %w", caCertFile, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("no valid PEM certificates found in %s", caCertFile)
		}
		tlsCfg.RootCAs = pool
	}

	transport := &http.Transport{
		MaxIdleConns:          10,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		TLSClientConfig:       tlsCfg,
	}
	return &Client{
		baseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		token:   strings.TrimSpace(token),
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   45 * time.Second,
		},
		docLocks: make(map[string]*sync.Mutex),
	}, nil
}

// NewClientWithHTTPClient builds a Client with a custom http.Client (for httptest unit testing).
func NewClientWithHTTPClient(baseURL, token string, hc *http.Client) *Client {
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	return &Client{
		baseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		token:      strings.TrimSpace(token),
		httpClient: hc,
		docLocks:   make(map[string]*sync.Mutex),
	}
}

func (c *Client) lockDocKey(key string) func() {
	c.docLocksMu.Lock()
	mu, ok := c.docLocks[key]
	if !ok {
		mu = &sync.Mutex{}
		c.docLocks[key] = mu
	}
	c.docLocksMu.Unlock()
	mu.Lock()
	return mu.Unlock
}

type apiEnvelope struct {
	Code int             `json:"code"`
	Msg  string          `json:"msg"`
	Data json.RawMessage `json:"data"`
}

func (c *Client) postJSON(ctx context.Context, path string, payload any) (json.RawMessage, error) {
	if c.baseURL == "" {
		return nil, errors.New("siyuan URL is not configured")
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal %s: %w", path, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Token "+c.token)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("siyuan %s request: %w", path, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("read siyuan %s response: %w", path, err)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, fmt.Errorf("%w (http %d on %s)", ErrAuthFailed, resp.StatusCode, path)
	}

	var env apiEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("siyuan %s returned HTTP %d: %s", path, resp.StatusCode, summarizeResponseBody(raw, 512))
		}
		return nil, fmt.Errorf("decode siyuan %s envelope: %w", path, err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 || env.Code != 0 {
		apiErr := &APIError{
			Path:       path,
			HTTPStatus: resp.StatusCode,
			Code:       env.Code,
			Msg:        env.Msg,
		}
		var errDetail struct {
			Reason      string `json:"reason"`
			CommitState string `json:"commitState"`
		}
		if len(env.Data) > 0 {
			_ = json.Unmarshal(env.Data, &errDetail)
			apiErr.Reason = errDetail.Reason
			apiErr.CommitState = errDetail.CommitState
		}
		if strings.Contains(strings.ToLower(env.Msg), "auth") || strings.Contains(strings.ToLower(env.Msg), "token") {
			return nil, fmt.Errorf("%w: %v", ErrAuthFailed, apiErr)
		}
		return nil, apiErr
	}

	return env.Data, nil
}

// Version calls /api/system/version.
func (c *Client) Version(ctx context.Context) (string, error) {
	data, err := c.postJSON(ctx, "/api/system/version", map[string]any{})
	if err != nil {
		return "", err
	}
	var ver string
	if err := json.Unmarshal(data, &ver); err != nil {
		return "", fmt.Errorf("decode version: %w", err)
	}
	return ver, nil
}

// BootProgress calls /api/system/bootProgress.
func (c *Client) BootProgress(ctx context.Context) (BootProgress, error) {
	data, err := c.postJSON(ctx, "/api/system/bootProgress", map[string]any{})
	if err != nil {
		return BootProgress{}, err
	}
	var bp BootProgress
	if err := json.Unmarshal(data, &bp); err != nil {
		return BootProgress{}, fmt.Errorf("decode bootProgress: %w", err)
	}
	return bp, nil
}

// ListNotebooks calls /api/notebook/lsNotebooks.
func (c *Client) ListNotebooks(ctx context.Context) ([]Notebook, error) {
	data, err := c.postJSON(ctx, "/api/notebook/lsNotebooks", map[string]any{})
	if err != nil {
		return nil, err
	}
	var out struct {
		Notebooks []Notebook `json:"notebooks"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("decode lsNotebooks: %w", err)
	}
	return out.Notebooks, nil
}

// CheckNotebookReady ensures SiYuan bootProgress == 100 and the target notebook exists and is open.
func (c *Client) CheckNotebookReady(ctx context.Context, notebookID string) (string, error) {
	bp, err := c.BootProgress(ctx)
	if err != nil {
		return "", err
	}
	if bp.Progress < 100 {
		return "", fmt.Errorf("%w: progress=%d%% (%s)", ErrNotReady, bp.Progress, bp.Details)
	}
	nbs, err := c.ListNotebooks(ctx)
	if err != nil {
		return "", err
	}
	for _, nb := range nbs {
		if nb.ID == notebookID {
			if nb.Closed {
				return nb.Name, fmt.Errorf("%w: %s", ErrNotebookClosed, nb.Name)
			}
			return nb.Name, nil
		}
	}
	return "", fmt.Errorf("%w: %s", ErrNotebookNotFound, notebookID)
}

// ResolveDocPath calls /api/filetree/resolveDocPath with explicit segment array (supports '/' in titles).
func (c *Client) ResolveDocPath(ctx context.Context, notebookID string, segments []string) (*ResolveDocPathResult, error) {
	req := map[string]any{
		"notebook": notebookID,
		"start":    map[string]any{"kind": "root"},
		"segments": segments,
	}
	data, err := c.postJSON(ctx, "/api/filetree/resolveDocPath", req)
	if err != nil {
		return nil, err
	}

	var parsed struct {
		Status string `json:"status"`
		Start  *struct {
			ID       *string `json:"id"`
			Revision string  `json:"revision"`
		} `json:"start"`
		Resolved *struct {
			ID       string `json:"id"`
			Revision string `json:"revision"`
		} `json:"resolved"`
		Matched []struct {
			ID       string `json:"id"`
			Title    string `json:"title"`
			Revision string `json:"revision"`
		} `json:"matched"`
		NextIndex      int               `json:"nextIndex"`
		Revision       string            `json:"revision"`
		ParentRevision string            `json:"parentRevision"`
		NameConditions []NameCondition   `json:"nameConditions"`
		Candidates     []json.RawMessage `json:"candidates"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil, fmt.Errorf("decode resolveDocPath: %w", err)
	}

	res := &ResolveDocPathResult{
		Status:         parsed.Status,
		NextIndex:      parsed.NextIndex,
		ParentRevision: parsed.ParentRevision,
		NameConditions: parsed.NameConditions,
		CandidateCount: len(parsed.Candidates),
	}
	if res.ParentRevision == "" {
		res.ParentRevision = parsed.Revision
	}
	if parsed.Resolved != nil && parsed.Resolved.ID != "" {
		res.LastMatchedID = parsed.Resolved.ID
		if res.Status == "resolved" {
			res.ResolvedID = parsed.Resolved.ID
		}
		if res.ParentRevision == "" && parsed.Resolved.Revision != "" {
			res.ParentRevision = parsed.Resolved.Revision
		}
	}
	if len(parsed.Matched) > 0 {
		last := parsed.Matched[len(parsed.Matched)-1]
		if res.LastMatchedID == "" {
			res.LastMatchedID = last.ID
		}
		if res.Status == "resolved" && res.ResolvedID == "" {
			res.ResolvedID = last.ID
		}
		if res.ParentRevision == "" {
			res.ParentRevision = last.Revision
		}
	}
	if res.ParentRevision == "" && parsed.Start != nil && parsed.Start.Revision != "" {
		res.ParentRevision = parsed.Start.Revision
	}
	if res.Status == "missing" && res.NextIndex == 0 && len(parsed.Matched) > 0 {
		res.NextIndex = len(parsed.Matched)
	}
	return res, nil
}

// CreateDocByParent calls /api/filetree/createDocByParent with deterministic ID & nameConditions.
func (c *Client) CreateDocByParent(ctx context.Context, req CreateDocByParentRequest) (string, error) {
	data, err := c.postJSON(ctx, "/api/filetree/createDocByParent", req)
	if err != nil {
		return "", err
	}
	var out struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		// Some responses may return string directly
		var rawID string
		if err2 := json.Unmarshal(data, &rawID); err2 == nil && rawID != "" {
			return rawID, nil
		}
		return "", fmt.Errorf("decode createDocByParent: %w", err)
	}
	if out.ID == "" {
		return req.ID, nil
	}
	return out.ID, nil
}

// EnsureDocPath resolves segments in notebookID and creates any missing path segments atomically
// using a per-(notebook, path) mutex + resolveDocPath + createDocByParent(nameConditions).
func (c *Client) EnsureDocPath(ctx context.Context, notebookID string, segments []string, allowCreate bool) (string, error) {
	clean := make([]string, 0, len(segments))
	for _, seg := range segments {
		seg = strings.TrimSpace(seg)
		if seg != "" {
			clean = append(clean, seg)
		}
	}
	if len(clean) == 0 {
		return "", errors.New("empty document path segments")
	}

	unlock := c.lockDocKey(notebookID + "\x00" + strings.Join(clean, "\x00"))
	defer unlock()

	const maxAttempts = 4
	for attempt := 0; attempt < maxAttempts; attempt++ {
		res, err := c.ResolveDocPath(ctx, notebookID, clean)
		if err != nil {
			return "", err
		}

		switch res.Status {
		case "resolved":
			if res.ResolvedID == "" {
				return "", errors.New("resolveDocPath returned resolved with empty ID")
			}
			return res.ResolvedID, nil
		case "ambiguous":
			return "", fmt.Errorf("%w: %s (%d candidates)", ErrAmbiguousDocPath, strings.Join(clean, " / "), res.CandidateCount)
		case "missing":
			if !allowCreate {
				return "", fmt.Errorf("target document path missing and auto-create is disabled: %s", strings.Join(clean, " / "))
			}
			// Create missing segments step by step from res.NextIndex
			var parentID *string
			if res.LastMatchedID != "" {
				p := res.LastMatchedID
				parentID = &p
			}
			startIdx := res.NextIndex
			if startIdx < 0 || startIdx >= len(clean) {
				startIdx = 0
				parentID = nil
			}

			// Carry forward any nameConditions from resolveDocPath for the first missing segment
			planConflict := false
			for i := startIdx; i < len(clean); i++ {
				segTitle := clean[i]
				docID := GenerateNodeID(time.Now().UTC())
				var conds []NameCondition
				if i == startIdx && len(res.NameConditions) > 0 {
					// SiYuan v3.9+ resolveDocPath already returns exact ancestor + missing segment nameConditions.
					conds = append([]NameCondition(nil), res.NameConditions...)
				} else {
					conds = []NameCondition{
						{
							ParentID:   parentID,
							Title:      segTitle,
							ExpectedID: nil,
						},
					}
				}
				createReq := CreateDocByParentRequest{
					Notebook:       notebookID,
					ParentID:       parentID,
					ID:             docID,
					Title:          DocumentTitle{Format: "plain", Text: segTitle},
					Markdown:       "",
					NameConditions: conds,
				}
				if i == startIdx && res.ParentRevision != "" {
					createReq.ExpectedParentRevision = res.ParentRevision
				}

				createdID, createErr := c.CreateDocByParent(ctx, createReq)
				if createErr != nil {
					var apiErr *APIError
					if errors.As(createErr, &apiErr) && (apiErr.Reason == "planChanged" || apiErr.Reason == "parentUnavailable") {
						planConflict = true
						break
					}
					return "", createErr
				}
				p := createdID
				parentID = &p
			}
			if planConflict {
				continue
			}
			if parentID != nil && *parentID != "" {
				return *parentID, nil
			}
		default:
			return "", fmt.Errorf("unexpected resolveDocPath status %q", res.Status)
		}
	}
	return "", fmt.Errorf("failed to resolve or create document path after %d retries: %s", maxAttempts, strings.Join(clean, " / "))
}

// CreateStandaloneDoc creates a dedicated child document (for long texts / /doc command) under parentSegments.
// If a sibling with the exact title already exists, appends a short deterministic suffix so it never collides.
func (c *Client) CreateStandaloneDoc(ctx context.Context, notebookID string, parentSegments []string, title, markdown, prebuiltDocID string, allowCreateParent bool) (string, string, error) {
	parentID, err := c.EnsureDocPath(ctx, notebookID, parentSegments, allowCreateParent)
	if err != nil {
		return "", "", err
	}
	if prebuiltDocID == "" {
		prebuiltDocID = GenerateNodeID(time.Now().UTC())
	}
	cleanTitle := strings.TrimSpace(title)
	if cleanTitle == "" {
		cleanTitle = "长文记录 " + time.Now().Format("150405")
	}

	pID := parentID
	for suffix := 0; suffix < 5; suffix++ {
		tryTitle := cleanTitle
		if suffix > 0 {
			tryTitle = fmt.Sprintf("%s (%d)", cleanTitle, suffix+1)
		}
		req := CreateDocByParentRequest{
			Notebook: notebookID,
			ParentID: &pID,
			ID:       prebuiltDocID,
			Title:    DocumentTitle{Format: "plain", Text: tryTitle},
			Markdown: markdown,
			NameConditions: []NameCondition{
				{ParentID: &pID, Title: tryTitle, ExpectedID: nil},
			},
		}
		docID, err := c.CreateDocByParent(ctx, req)
		if err == nil {
			fullPath := strings.Join(append(append([]string(nil), parentSegments...), tryTitle), "/")
			return docID, fullPath, nil
		}
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.Reason == "planChanged" {
			continue
		}
		return "", "", err
	}
	return "", "", fmt.Errorf("failed to create standalone doc %q due to repeated title collisions", cleanTitle)
}

// UploadAsset uploads a local staged file via /api/asset/upload, strictly validating
// errFiles and failedFiles are empty and extracting succFiles[0].Path (with succMap fallback).
func (c *Client) UploadAsset(ctx context.Context, filePath, uploadName, mimeType string) (string, error) {
	if c.baseURL == "" {
		return "", errors.New("siyuan URL is not configured")
	}
	f, err := os.Open(filePath)
	if err != nil {
		return "", fmt.Errorf("open staged asset: %w", err)
	}

	// Stream multipart via io.Pipe so large 50 MiB videos don't double-buffer in RAM.
	// Guarantee writer goroutine exits before closing f to avoid data races and early-response deadlocks.
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	contentType := mw.FormDataContentType()

	errCh := make(chan error, 1)
	var writerWG sync.WaitGroup
	writerWG.Add(1)
	go func() {
		defer writerWG.Done()
		defer close(errCh)
		if err := mw.WriteField("assetsDirPath", "/assets/"); err != nil {
			_ = pw.CloseWithError(err)
			errCh <- err
			return
		}
		if mimeType == "" {
			mimeType = "application/octet-stream"
		}
		safeUploadName := strings.NewReplacer(`"`, "_", "\r", "", "\n", "").Replace(uploadName)
		if safeUploadName == "" {
			safeUploadName = "attachment.bin"
		}
		h := make(textproto.MIMEHeader)
		h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="file[]"; filename="%s"`, safeUploadName))
		h.Set("Content-Type", mimeType)
		part, err := mw.CreatePart(h)
		if err != nil {
			_ = pw.CloseWithError(err)
			errCh <- err
			return
		}
		if _, err := io.Copy(part, f); err != nil {
			_ = pw.CloseWithError(err)
			errCh <- err
			return
		}
		if err := mw.Close(); err != nil {
			_ = pw.CloseWithError(err)
			errCh <- err
			return
		}
		_ = pw.Close()
	}()

	defer func() {
		_ = pr.Close()
		writerWG.Wait()
		_ = f.Close()
	}()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/asset/upload", pr)
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", contentType)
	if c.token != "" {
		req.Header.Set("Authorization", "Token "+c.token)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("upload asset request: %w", err)
	}
	defer resp.Body.Close()

	// Close read end before waiting on writerWG so an early error response (e.g. 401/413) never deadlocks.
	_ = pr.Close()
	writerWG.Wait()
	pipeErr := <-errCh

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return "", fmt.Errorf("read upload response: %w", err)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return "", fmt.Errorf("%w (http %d on /api/asset/upload)", ErrAuthFailed, resp.StatusCode)
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 && pipeErr != nil {
		return "", fmt.Errorf("stream multipart upload: %w", pipeErr)
	}

	var env apiEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return "", fmt.Errorf("decode upload envelope (http %d): %w", resp.StatusCode, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || env.Code != 0 {
		return "", &APIError{Path: "/api/asset/upload", HTTPStatus: resp.StatusCode, Code: env.Code, Msg: env.Msg}
	}

	var data struct {
		ErrFiles    []string `json:"errFiles"`
		FailedFiles []struct {
			Index int    `json:"index"`
			Name  string `json:"name"`
			Error string `json:"error"`
		} `json:"failedFiles"`
		SuccFiles []struct {
			Index int    `json:"index"`
			Name  string `json:"name"`
			Path  string `json:"path"`
		} `json:"succFiles"`
		SuccMap map[string]string `json:"succMap"`
	}
	if err := json.Unmarshal(env.Data, &data); err != nil {
		return "", fmt.Errorf("decode upload data: %w", err)
	}

	// Strictly check BOTH errFiles and failedFiles even when code == 0!
	if len(data.ErrFiles) > 0 || len(data.FailedFiles) > 0 {
		return "", fmt.Errorf("siyuan asset upload partial/full failure despite code=0: errFiles=%v failedFiles=%+v msg=%s",
			data.ErrFiles, data.FailedFiles, env.Msg)
	}

	if len(data.SuccFiles) > 0 && data.SuccFiles[0].Path != "" {
		return data.SuccFiles[0].Path, nil
	}
	for _, p := range data.SuccMap {
		if p != "" {
			return p, nil
		}
	}
	return "", errors.New("siyuan asset upload returned no asset path in succFiles or succMap")
}

func (c *Client) writeBlockOp(ctx context.Context, apiPath string, req map[string]any) (string, error) {
	data, err := c.postJSON(ctx, apiPath, req)
	if err != nil {
		return "", err
	}
	var txs []struct {
		DoOperations []struct {
			Action string `json:"action"`
			ID     string `json:"id"`
		} `json:"doOperations"`
	}
	if err := json.Unmarshal(data, &txs); err == nil {
		for _, tx := range txs {
			for _, op := range tx.DoOperations {
				if op.ID != "" {
					return op.ID, nil
				}
			}
		}
	}
	return "", nil
}

// AppendBlock calls /api/block/appendBlock to atomically insert a Markdown block with inline Kramdown IAL.
func (c *Client) AppendBlock(ctx context.Context, parentDocID, markdown string) (string, error) {
	return c.writeBlockOp(ctx, "/api/block/appendBlock", map[string]any{
		"dataType": "markdown",
		"data":     markdown,
		"parentID": parentDocID,
	})
}

// PrependBlock 调用公开接口 /api/block/prependBlock 将块前置插入到父容器（如月度文档）最顶部。
func (c *Client) PrependBlock(ctx context.Context, parentID, markdown string) (string, error) {
	return c.writeBlockOp(ctx, "/api/block/prependBlock", map[string]any{
		"dataType": "markdown",
		"data":     markdown,
		"parentID": parentID,
	})
}

// InsertBlockAfter 调用公开接口 /api/block/insertBlock 将新块紧贴插入在 previousID 之后（用于日期二级标题下日内倒序置顶）。
func (c *Client) InsertBlockAfter(ctx context.Context, previousID, markdown string) (string, error) {
	return c.writeBlockOp(ctx, "/api/block/insertBlock", map[string]any{
		"dataType":   "markdown",
		"data":       markdown,
		"previousID": previousID,
	})
}

// UnfoldBlock 调用公开接口 /api/block/unfoldBlock 展开处于折叠状态的标题块，避免新插记录被折叠隐藏。
func (c *Client) UnfoldBlock(ctx context.Context, blockID string) error {
	_, err := c.postJSON(ctx, "/api/block/unfoldBlock", map[string]any{"id": blockID})
	return err
}

// EnsureDailyHeading 确保月度文档中存在当日 ## YYYY-MM-DD 二级标题块；
// 新日期通过 PrependBlock 置顶在文档最上方，若已有标题被折叠则自动展开，被误删时自动补建。
func (c *Client) EnsureDailyHeading(ctx context.Context, notebookID, docID, dateKey string) (string, error) {
	if strings.TrimSpace(docID) == "" || strings.TrimSpace(dateKey) == "" {
		return "", errors.New("docID and dateKey are required for daily heading")
	}
	unlock := c.lockDocKey(notebookID + "\x00heading\x00" + docID)
	defer unlock()

	headingID := DeterministicDateHeadingID(notebookID, docID, dateKey)
	attrs, err := c.GetBlockAttrs(ctx, headingID)
	if err == nil {
		if attrs["fold"] == "1" {
			_ = c.UnfoldBlock(ctx, headingID)
		}
		return headingID, nil
	}
	if !errors.Is(err, ErrBlockNotFound) {
		return "", err
	}

	headingMD := BuildDateHeadingMarkdown(headingID, dateKey)
	if _, pErr := c.PrependBlock(ctx, docID, headingMD); pErr != nil {
		// 若 PrependBlock 响应中断但远端已落盘，通过 getBlockAttrs 确认后直接复用，避免重复标题。
		if _, gErr := c.GetBlockAttrs(ctx, headingID); gErr == nil {
			return headingID, nil
		}
		return "", pErr
	}
	return headingID, nil
}

// GetBlockAttrs calls /api/attr/getBlockAttrs (public API!) for deterministic block-ID reconciliation.
// Returns ErrBlockNotFound ONLY when SiYuan is online and explicitly confirms the block does not exist.
func (c *Client) GetBlockAttrs(ctx context.Context, blockID string) (map[string]string, error) {
	data, err := c.postJSON(ctx, "/api/attr/getBlockAttrs", map[string]any{"id": blockID})
	if err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.HTTPStatus >= 200 && apiErr.HTTPStatus < 300 {
			lower := strings.ToLower(apiErr.Msg)
			if strings.Contains(lower, "not found") || strings.Contains(lower, "未找到") || strings.Contains(lower, "不存在") {
				return nil, fmt.Errorf("%w: %s", ErrBlockNotFound, apiErr.Msg)
			}
		}
		return nil, err
	}
	var attrs map[string]string
	if err := json.Unmarshal(data, &attrs); err != nil {
		return nil, fmt.Errorf("decode getBlockAttrs: %w", err)
	}
	if len(attrs) == 0 {
		return nil, ErrBlockNotFound
	}
	return attrs, nil
}

func summarizeResponseBody(raw []byte, maxBytes int) string {
	s := strings.TrimSpace(string(raw))
	if len(s) <= maxBytes {
		return s
	}
	return s[:maxBytes] + "...(truncated)"
}
