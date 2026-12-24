package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type apiClient struct {
	baseURL string
	token   string
	http    *http.Client
}

func newAPIClient(baseURL, token string, insecure bool, timeout time.Duration) *apiClient {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecure,
	}
	return &apiClient{
		baseURL: strings.TrimRight(baseURL, "/"),
		token:   token,
		http:    &http.Client{Timeout: timeout, Transport: tr},
	}
}

func (c *apiClient) doJSON(ctx context.Context, method, path string, reqBody, out any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		var errEnv struct {
			Error string `json:"Error"`
		}
		if json.Unmarshal(data, &errEnv) == nil && errEnv.Error != "" {
			return fmt.Errorf("HTTP %d: %s", resp.StatusCode, errEnv.Error)
		}
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

// doProfile calls POST /api/me/devices and parses the raw .ovpn / .conf profile response
// together with the X-Device-ID header returned by the server.
func (c *apiClient) doProfile(ctx context.Context, path string, reqBody any) (profileDelivery, error) {
	raw, err := json.Marshal(reqBody)
	if err != nil {
		return profileDelivery{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(raw))
	if err != nil {
		return profileDelivery{}, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return profileDelivery{}, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return profileDelivery{}, err
	}
	if resp.StatusCode >= 400 {
		var errEnv struct {
			Error string `json:"Error"`
		}
		if json.Unmarshal(data, &errEnv) == nil && errEnv.Error != "" {
			return profileDelivery{}, fmt.Errorf("HTTP %d: %s", resp.StatusCode, errEnv.Error)
		}
		return profileDelivery{}, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	if strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "application/json") {
		var delivery profileDelivery
		if err := json.Unmarshal(data, &delivery); err != nil {
			return profileDelivery{}, err
		}
		return delivery, nil
	}
	return profileDelivery{
		DeviceID: strings.TrimSpace(resp.Header.Get("X-Device-ID")),
		Profile:  string(data),
	}, nil
}

type portRule struct {
	Protocol string `json:"Protocol"`
	From     uint16 `json:"From"`
	To       uint16 `json:"To"`
}

type resourceView struct {
	ID        string     `json:"ID"`
	Name      string     `json:"Name"`
	Addresses []string   `json:"Addresses"`
	Domains   []string   `json:"Domains"`
	Ports     []portRule `json:"Ports"`
}

type deviceView struct {
	ID               string `json:"ID"`
	Name             string `json:"Name"`
	Protocol         string `json:"Protocol"`
	TunnelIP         string `json:"TunnelIP"`
	Status           string `json:"Status"`
	CertExpiresAt    string `json:"CertExpiresAt"`
	ExpiringSoon     bool   `json:"ExpiringSoon"`
	RoutesNeedUpdate bool   `json:"RoutesNeedUpdate"`
}

type myVPNResponse struct {
	User struct {
		ID          string `json:"ID"`
		Username    string `json:"Username"`
		DisplayName string `json:"DisplayName"`
	} `json:"User"`
	Resources     []resourceView `json:"Resources"`
	VPNConfigured bool           `json:"VPNConfigured"`
	Devices       []deviceView   `json:"Devices"`
	OpenVPN       *struct {
		CertExpiresAt string `json:"CertExpiresAt"`
		ExpiringSoon  bool   `json:"ExpiringSoon"`
	} `json:"OpenVPN"`
	WireGuard *struct {
		Configured       bool     `json:"Configured"`
		CredentialState  string   `json:"CredentialState"`
		RoutesNeedUpdate bool     `json:"RoutesNeedUpdate"`
		CanIncludeDNS    bool     `json:"CanIncludeDNS"`
		SplitDNSDomains  []string `json:"SplitDNSDomains"`
	} `json:"WireGuard"`
}

type stepUpStatus struct {
	Required bool   `json:"Required"`
	Active   bool   `json:"Active"`
	Expires  string `json:"ExpiresAt"`
}

type profileDelivery struct {
	DeviceID string `json:"DeviceID"`
	Protocol string `json:"Protocol"`
	Profile  string `json:"Profile"`
}
