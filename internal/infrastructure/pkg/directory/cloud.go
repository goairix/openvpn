package directory

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// CloudProvider identifies one supported enterprise IM/SaaS directory upstream.
type CloudProvider string

const (
	ProviderFeishu   CloudProvider = "feishu"
	ProviderWeCom    CloudProvider = "wecom"
	ProviderDingTalk CloudProvider = "dingtalk"

	defaultFeishuBaseURL   = "https://open.feishu.cn"
	defaultWeComBaseURL    = "https://qyapi.weixin.qq.com"
	defaultDingTalkBaseURL = "https://oapi.dingtalk.com"
	maxCloudResponseBytes  = 8 << 20
)

// Valid reports whether p is a supported cloud directory provider.
func (p CloudProvider) Valid() bool {
	return p == ProviderFeishu || p == ProviderWeCom || p == ProviderDingTalk
}

// CloudConfig holds decrypted runtime connection parameters for one Feishu, WeCom, or DingTalk directory fetch.
type CloudConfig struct {
	ID               string
	Provider         CloudProvider
	AppID            string // Feishu AppID, WeCom CorpID, or DingTalk AppKey
	AppSecret        string // Feishu AppSecret, WeCom CorpSecret, or DingTalk AppSecret
	BaseURL          string // Optional custom/private-deployment API base URL
	RootDepartmentID string // Optional root department ID ("0" for Feishu, "1" for WeCom/DingTalk)
	HTTPClient       *http.Client
}

// FetchCloud fetches a complete Snapshot from Feishu, WeCom, or DingTalk using only Go stdlib HTTP/JSON.
func FetchCloud(ctx context.Context, cfg CloudConfig) (Snapshot, error) {
	if !sourceName.MatchString(cfg.ID) {
		return Snapshot{}, fmt.Errorf("invalid directory source ID %q", cfg.ID)
	}
	if !cfg.Provider.Valid() {
		return Snapshot{}, fmt.Errorf("unsupported cloud directory provider %q", cfg.Provider)
	}
	if strings.TrimSpace(cfg.AppID) == "" || strings.TrimSpace(cfg.AppSecret) == "" {
		return Snapshot{}, fmt.Errorf("AppID and AppSecret are required")
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	switch cfg.Provider {
	case ProviderFeishu:
		return fetchFeishu(ctx, client, cfg)
	case ProviderWeCom:
		return fetchWeCom(ctx, client, cfg)
	case ProviderDingTalk:
		return fetchDingTalk(ctx, client, cfg)
	default:
		return Snapshot{}, fmt.Errorf("unsupported cloud directory provider %q", cfg.Provider)
	}
}

func cloudJSONRequest(ctx context.Context, client *http.Client, method, endpoint, bearer string, reqBody, out any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxCloudResponseBytes))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("HTTP %d from %s", resp.StatusCode, endpoint)
	}
	return json.Unmarshal(data, out)
}

func deriveUsername(email, fallbackID string) string {
	email = strings.TrimSpace(strings.ToLower(email))
	if email != "" {
		return email
	}
	return strings.TrimSpace(fallbackID)
}

// --- Feishu / Lark Open API ---

func fetchFeishu(ctx context.Context, client *http.Client, cfg CloudConfig) (Snapshot, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = defaultFeishuBaseURL
	}
	rootDept := strings.TrimSpace(cfg.RootDepartmentID)
	if rootDept == "" {
		rootDept = "0"
	}

	var tokenResp struct {
		Code              int    `json:"code"`
		Msg               string `json:"msg"`
		TenantAccessToken string `json:"tenant_access_token"`
	}
	if err := cloudJSONRequest(ctx, client, http.MethodPost, base+"/open-apis/auth/v3/tenant_access_token/internal", "", map[string]string{
		"app_id":     cfg.AppID,
		"app_secret": cfg.AppSecret,
	}, &tokenResp); err != nil {
		return Snapshot{}, fmt.Errorf("feishu auth: %w", err)
	}
	if tokenResp.Code != 0 || tokenResp.TenantAccessToken == "" {
		return Snapshot{}, fmt.Errorf("feishu auth error code=%d: %s", tokenResp.Code, tokenResp.Msg)
	}
	token := tokenResp.TenantAccessToken

	snap := Snapshot{
		Source:          cfg.ID,
		Departments:     make(map[string]string),
		DepartmentNames: make(map[string]string),
		Groups:          make(map[string]string),
	}
	deptIDs := []string{rootDept}
	snap.Departments[rootDept] = ""
	snap.DepartmentNames[rootDept] = "根部门"

	pageToken := ""
	for range 100 {
		q := url.Values{
			"fetch_child":        {"true"},
			"page_size":          {"50"},
			"department_id_type": {"open_department_id"},
		}
		if pageToken != "" {
			q.Set("page_token", pageToken)
		}
		var deptResp struct {
			Code int    `json:"code"`
			Msg  string `json:"msg"`
			Data struct {
				HasMore   bool   `json:"has_more"`
				PageToken string `json:"page_token"`
				Items     []struct {
					OpenDepartmentID   string `json:"open_department_id"`
					ParentDepartmentID string `json:"parent_department_id"`
					Name               string `json:"name"`
				} `json:"items"`
			} `json:"data"`
		}
		endpoint := fmt.Sprintf("%s/open-apis/contact/v3/departments/%s/children?%s", base, url.PathEscape(rootDept), q.Encode())
		if err := cloudJSONRequest(ctx, client, http.MethodGet, endpoint, token, nil, &deptResp); err != nil {
			return Snapshot{}, fmt.Errorf("feishu departments: %w", err)
		}
		if deptResp.Code != 0 {
			return Snapshot{}, fmt.Errorf("feishu departments error code=%d: %s", deptResp.Code, deptResp.Msg)
		}
		for _, item := range deptResp.Data.Items {
			id := strings.TrimSpace(item.OpenDepartmentID)
			if id == "" {
				continue
			}
			parent := strings.TrimSpace(item.ParentDepartmentID)
			if parent == id {
				parent = ""
			}
			snap.Departments[id] = parent
			snap.DepartmentNames[id] = strings.TrimSpace(item.Name)
			if !slices.Contains(deptIDs, id) {
				deptIDs = append(deptIDs, id)
			}
		}
		if !deptResp.Data.HasMore || deptResp.Data.PageToken == "" {
			break
		}
		pageToken = deptResp.Data.PageToken
	}
	// Normalize any dangling parent outside fetched subtree to rootDept.
	for id, parent := range snap.Departments {
		if parent != "" {
			if _, ok := snap.Departments[parent]; !ok {
				snap.Departments[id] = rootDept
			}
		}
	}

	usersByID := make(map[string]User)
	for _, deptID := range deptIDs {
		userPage := ""
		for range 100 {
			q := url.Values{
				"department_id":      {deptID},
				"department_id_type": {"open_department_id"},
				"user_id_type":       {"open_id"},
				"page_size":          {"50"},
			}
			if userPage != "" {
				q.Set("page_token", userPage)
			}
			var uResp struct {
				Code int    `json:"code"`
				Msg  string `json:"msg"`
				Data struct {
					HasMore   bool   `json:"has_more"`
					PageToken string `json:"page_token"`
					Items     []struct {
						OpenID        string   `json:"open_id"`
						UserID        string   `json:"user_id"`
						Name          string   `json:"name"`
						Email         string   `json:"email"`
						DepartmentIDs []string `json:"department_ids"`
						Status        struct {
							IsFrozen    bool `json:"is_frozen"`
							IsResigned  bool `json:"is_resigned"`
							IsActivated bool `json:"is_activated"`
						} `json:"status"`
					} `json:"items"`
				} `json:"data"`
			}
			endpoint := fmt.Sprintf("%s/open-apis/contact/v3/users/find_by_department?%s", base, q.Encode())
			if err := cloudJSONRequest(ctx, client, http.MethodGet, endpoint, token, nil, &uResp); err != nil {
				return Snapshot{}, fmt.Errorf("feishu users: %w", err)
			}
			if uResp.Code != 0 {
				return Snapshot{}, fmt.Errorf("feishu users error code=%d: %s", uResp.Code, uResp.Msg)
			}
			for _, item := range uResp.Data.Items {
				uid := strings.TrimSpace(item.OpenID)
				if uid == "" {
					uid = strings.TrimSpace(item.UserID)
				}
				if uid == "" {
					continue
				}
				fallback := item.UserID
				if fallback == "" {
					fallback = uid
				}
				u := usersByID[uid]
				u.ID = uid
				u.Username = deriveUsername(item.Email, fallback)
				u.DisplayName = strings.TrimSpace(item.Name)
				if u.DisplayName == "" {
					u.DisplayName = u.Username
				}
				u.Disabled = item.Status.IsResigned || item.Status.IsFrozen || !item.Status.IsActivated
				for _, d := range item.DepartmentIDs {
					if _, known := snap.Departments[d]; known && !slices.Contains(u.Departments, d) {
						u.Departments = append(u.Departments, d)
					}
				}
				if _, known := snap.Departments[deptID]; known && !slices.Contains(u.Departments, deptID) {
					u.Departments = append(u.Departments, deptID)
				}
				usersByID[uid] = u
			}
			if !uResp.Data.HasMore || uResp.Data.PageToken == "" {
				break
			}
			userPage = uResp.Data.PageToken
		}
	}

	snap.Users = make([]User, 0, len(usersByID))
	for _, u := range usersByID {
		slices.Sort(u.Departments)
		snap.Users = append(snap.Users, u)
	}
	slices.SortFunc(snap.Users, func(a, b User) int { return strings.Compare(a.ID, b.ID) })
	return snap, nil
}

// --- WeCom (Enterprise WeChat) API ---

func fetchWeCom(ctx context.Context, client *http.Client, cfg CloudConfig) (Snapshot, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = defaultWeComBaseURL
	}
	rootDept := strings.TrimSpace(cfg.RootDepartmentID)
	if rootDept == "" {
		rootDept = "1"
	}

	var tokenResp struct {
		ErrCode     int    `json:"errcode"`
		ErrMsg      string `json:"errmsg"`
		AccessToken string `json:"access_token"`
	}
	q := url.Values{"corpid": {cfg.AppID}, "corpsecret": {cfg.AppSecret}}
	if err := cloudJSONRequest(ctx, client, http.MethodGet, base+"/cgi-bin/gettoken?"+q.Encode(), "", nil, &tokenResp); err != nil {
		return Snapshot{}, fmt.Errorf("wecom auth: %w", err)
	}
	if tokenResp.ErrCode != 0 || tokenResp.AccessToken == "" {
		return Snapshot{}, fmt.Errorf("wecom auth errcode=%d: %s", tokenResp.ErrCode, tokenResp.ErrMsg)
	}
	token := tokenResp.AccessToken

	var deptResp struct {
		ErrCode    int    `json:"errcode"`
		ErrMsg     string `json:"errmsg"`
		Department []struct {
			ID       int    `json:"id"`
			Name     string `json:"name"`
			ParentID int    `json:"parentid"`
		} `json:"department"`
	}
	dq := url.Values{"access_token": {token}}
	if err := cloudJSONRequest(ctx, client, http.MethodGet, base+"/cgi-bin/department/list?"+dq.Encode(), "", nil, &deptResp); err != nil {
		return Snapshot{}, fmt.Errorf("wecom departments: %w", err)
	}
	if deptResp.ErrCode != 0 {
		return Snapshot{}, fmt.Errorf("wecom departments errcode=%d: %s", deptResp.ErrCode, deptResp.ErrMsg)
	}

	snap := Snapshot{
		Source:          cfg.ID,
		Departments:     make(map[string]string),
		DepartmentNames: make(map[string]string),
		Groups:          make(map[string]string),
	}
	for _, d := range deptResp.Department {
		id := strconv.Itoa(d.ID)
		parent := ""
		if d.ParentID > 0 && d.ParentID != d.ID {
			parent = strconv.Itoa(d.ParentID)
		}
		snap.Departments[id] = parent
		snap.DepartmentNames[id] = strings.TrimSpace(d.Name)
	}
	for id, parent := range snap.Departments {
		if parent != "" {
			if _, ok := snap.Departments[parent]; !ok {
				snap.Departments[id] = ""
			}
		}
	}

	var uResp struct {
		ErrCode  int    `json:"errcode"`
		ErrMsg   string `json:"errmsg"`
		UserList []struct {
			UserID     string `json:"userid"`
			Name       string `json:"name"`
			Email      string `json:"email"`
			Alias      string `json:"alias"`
			Department []int  `json:"department"`
			Status     int    `json:"status"` // 1=activated, 2=disabled, 4=unactivated, 5=exited
			Enable     *int   `json:"enable"`
		} `json:"userlist"`
	}
	uq := url.Values{"access_token": {token}, "department_id": {rootDept}, "fetch_child": {"1"}}
	if err := cloudJSONRequest(ctx, client, http.MethodGet, base+"/cgi-bin/user/list?"+uq.Encode(), "", nil, &uResp); err != nil {
		return Snapshot{}, fmt.Errorf("wecom users: %w", err)
	}
	if uResp.ErrCode != 0 {
		return Snapshot{}, fmt.Errorf("wecom users errcode=%d: %s", uResp.ErrCode, uResp.ErrMsg)
	}

	seen := make(map[string]bool, len(uResp.UserList))
	for _, item := range uResp.UserList {
		uid := strings.TrimSpace(item.UserID)
		if uid == "" || seen[uid] {
			continue
		}
		seen[uid] = true
		disabled := item.Status == 2 || item.Status == 5 || (item.Enable != nil && *item.Enable == 0)
		depts := make([]string, 0, len(item.Department))
		for _, did := range item.Department {
			s := strconv.Itoa(did)
			if _, known := snap.Departments[s]; known && !slices.Contains(depts, s) {
				depts = append(depts, s)
			}
		}
		slices.Sort(depts)
		fallback := strings.TrimSpace(item.Alias)
		if fallback == "" {
			fallback = uid
		}
		name := strings.TrimSpace(item.Name)
		if name == "" {
			name = uid
		}
		snap.Users = append(snap.Users, User{
			ID:          uid,
			Username:    deriveUsername(item.Email, fallback),
			DisplayName: name,
			Disabled:    disabled,
			Departments: depts,
		})
	}
	slices.SortFunc(snap.Users, func(a, b User) int { return strings.Compare(a.ID, b.ID) })
	return snap, nil
}

// --- DingTalk Open API ---

func fetchDingTalk(ctx context.Context, client *http.Client, cfg CloudConfig) (Snapshot, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = defaultDingTalkBaseURL
	}
	rootDept := int64(1)
	if raw := strings.TrimSpace(cfg.RootDepartmentID); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed <= 0 {
			return Snapshot{}, fmt.Errorf("dingtalk root department ID must be a positive integer")
		}
		rootDept = parsed
	}

	var tokenResp struct {
		ErrCode     int    `json:"errcode"`
		ErrMsg      string `json:"errmsg"`
		AccessToken string `json:"access_token"`
	}
	q := url.Values{"appkey": {cfg.AppID}, "appsecret": {cfg.AppSecret}}
	if err := cloudJSONRequest(ctx, client, http.MethodGet, base+"/gettoken?"+q.Encode(), "", nil, &tokenResp); err != nil {
		return Snapshot{}, fmt.Errorf("dingtalk auth: %w", err)
	}
	if tokenResp.ErrCode != 0 || tokenResp.AccessToken == "" {
		return Snapshot{}, fmt.Errorf("dingtalk auth errcode=%d: %s", tokenResp.ErrCode, tokenResp.ErrMsg)
	}
	token := tokenResp.AccessToken

	snap := Snapshot{
		Source:          cfg.ID,
		Departments:     make(map[string]string),
		DepartmentNames: make(map[string]string),
		Groups:          make(map[string]string),
	}
	rootStr := strconv.FormatInt(rootDept, 10)
	snap.Departments[rootStr] = ""
	snap.DepartmentNames[rootStr] = "根部门"

	queue := []int64{rootDept}
	visited := map[int64]bool{rootDept: true}
	for len(queue) > 0 && len(visited) < 2000 {
		cur := queue[0]
		queue = queue[1:]
		var subResp struct {
			ErrCode int    `json:"errcode"`
			ErrMsg  string `json:"errmsg"`
			Result  []struct {
				DeptID   int64  `json:"dept_id"`
				Name     string `json:"name"`
				ParentID int64  `json:"parent_id"`
			} `json:"result"`
		}
		endpoint := base + "/topapi/v2/department/listsub?access_token=" + url.QueryEscape(token)
		if err := cloudJSONRequest(ctx, client, http.MethodPost, endpoint, "", map[string]any{"dept_id": cur}, &subResp); err != nil {
			return Snapshot{}, fmt.Errorf("dingtalk departments: %w", err)
		}
		if subResp.ErrCode != 0 {
			return Snapshot{}, fmt.Errorf("dingtalk departments errcode=%d: %s", subResp.ErrCode, subResp.ErrMsg)
		}
		for _, d := range subResp.Result {
			idStr := strconv.FormatInt(d.DeptID, 10)
			parentStr := strconv.FormatInt(d.ParentID, 10)
			if d.ParentID == 0 || d.ParentID == d.DeptID {
				parentStr = ""
			}
			snap.Departments[idStr] = parentStr
			snap.DepartmentNames[idStr] = strings.TrimSpace(d.Name)
			if !visited[d.DeptID] {
				visited[d.DeptID] = true
				queue = append(queue, d.DeptID)
			}
		}
	}
	for id, parent := range snap.Departments {
		if parent != "" {
			if _, ok := snap.Departments[parent]; !ok {
				snap.Departments[id] = rootStr
			}
		}
	}

	usersByID := make(map[string]User)
	for did := range visited {
		cursor := 0
		for range 100 {
			var uResp struct {
				ErrCode int    `json:"errcode"`
				ErrMsg  string `json:"errmsg"`
				Result  struct {
					HasMore    bool `json:"has_more"`
					NextCursor int  `json:"next_cursor"`
					List       []struct {
						UserID     string  `json:"userid"`
						Name       string  `json:"name"`
						Email      string  `json:"email"`
						Active     bool    `json:"active"`
						DeptIDList []int64 `json:"dept_id_list"`
					} `json:"list"`
				} `json:"result"`
			}
			endpoint := base + "/topapi/v2/user/list?access_token=" + url.QueryEscape(token)
			if err := cloudJSONRequest(ctx, client, http.MethodPost, endpoint, "", map[string]any{
				"dept_id": did,
				"cursor":  cursor,
				"size":    50,
			}, &uResp); err != nil {
				return Snapshot{}, fmt.Errorf("dingtalk users: %w", err)
			}
			if uResp.ErrCode != 0 {
				return Snapshot{}, fmt.Errorf("dingtalk users errcode=%d: %s", uResp.ErrCode, uResp.ErrMsg)
			}
			didStr := strconv.FormatInt(did, 10)
			for _, item := range uResp.Result.List {
				uid := strings.TrimSpace(item.UserID)
				if uid == "" {
					continue
				}
				u := usersByID[uid]
				u.ID = uid
				u.Username = deriveUsername(item.Email, uid)
				u.DisplayName = strings.TrimSpace(item.Name)
				if u.DisplayName == "" {
					u.DisplayName = u.Username
				}
				u.Disabled = !item.Active
				for _, d := range item.DeptIDList {
					ds := strconv.FormatInt(d, 10)
					if _, known := snap.Departments[ds]; known && !slices.Contains(u.Departments, ds) {
						u.Departments = append(u.Departments, ds)
					}
				}
				if _, known := snap.Departments[didStr]; known && !slices.Contains(u.Departments, didStr) {
					u.Departments = append(u.Departments, didStr)
				}
				usersByID[uid] = u
			}
			if !uResp.Result.HasMore {
				break
			}
			cursor = uResp.Result.NextCursor
		}
	}

	snap.Users = make([]User, 0, len(usersByID))
	for _, u := range usersByID {
		slices.Sort(u.Departments)
		snap.Users = append(snap.Users, u)
	}
	slices.SortFunc(snap.Users, func(a, b User) int { return strings.Compare(a.ID, b.ID) })
	return snap, nil
}
