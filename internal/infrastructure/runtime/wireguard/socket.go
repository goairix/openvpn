package wireguard

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	gateway "github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
)

func respond(w http.ResponseWriter, value any, err error) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]string{"Error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(value)
}
func (r *Runtime) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /wireguard/keys/{id}", func(w http.ResponseWriter, q *http.Request) {
		key, err := r.EnsureKey(q.Context(), q.PathValue("id"))
		respond(w, map[string]string{"PublicKey": key}, err)
	})
	mux.HandleFunc("DELETE /wireguard/keys/{id}", func(w http.ResponseWriter, q *http.Request) {
		respond(w, struct{}{}, r.RemoveKey(q.Context(), q.PathValue("id")))
	})
	mux.HandleFunc("POST /wireguard/profile", func(w http.ResponseWriter, q *http.Request) {
		var input ProfileRequest
		dec := json.NewDecoder(http.MaxBytesReader(w, q.Body, 1<<20))
		dec.DisallowUnknownFields()
		err := dec.Decode(&input)
		if err == nil {
			var extra any
			if dec.Decode(&extra) != io.EOF {
				err = fmt.Errorf("invalid trailing request data")
			}
		}
		if err != nil {
			respond(w, nil, fmt.Errorf("invalid WireGuard profile request"))
			return
		}
		profile, err := r.Profile(q.Context(), input)
		respond(w, map[string]string{"Profile": profile}, err)
	})
	mux.HandleFunc("GET /wireguard/peers", func(w http.ResponseWriter, q *http.Request) { rows, err := r.Peers(q.Context()); respond(w, rows, err) })
	mux.HandleFunc("POST /wireguard/psk/rotate", func(w http.ResponseWriter, q *http.Request) {
		var input struct {
			DeviceID string `json:"DeviceID"`
		}
		if q.Body != nil {
			dec := json.NewDecoder(http.MaxBytesReader(w, q.Body, 64<<10))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&input); err != nil && err != io.EOF {
				respond(w, nil, fmt.Errorf("invalid WireGuard PSK rotate request"))
				return
			}
		}
		respond(w, struct{}{}, r.RotatePSK(q.Context(), input.DeviceID))
	})
}

// Client reuses the restricted local gateway transport; it is never an external WireGuard API.
type Client struct{ Socket *gateway.Client }

func (c Client) EnsureKey(ctx context.Context, id string) (string, error) {
	if !identityName.MatchString(id) {
		return "", fmt.Errorf("invalid identity")
	}
	var out struct{ PublicKey string }
	err := c.Socket.Do(ctx, "POST", "/wireguard/keys/"+id, nil, &out)
	return out.PublicKey, err
}
func (c Client) RemoveKey(ctx context.Context, id string) error {
	if !identityName.MatchString(id) {
		return fmt.Errorf("invalid identity")
	}
	return c.Socket.Do(ctx, "DELETE", "/wireguard/keys/"+id, nil, &struct{}{})
}
func (c Client) Profile(ctx context.Context, q ProfileRequest) (string, error) {
	var out struct{ Profile string }
	err := c.Socket.Do(ctx, "POST", "/wireguard/profile", q, &out)
	return out.Profile, err
}
func (c Client) Peers(ctx context.Context) ([]PeerStatus, error) {
	var out []PeerStatus
	err := c.Socket.Do(ctx, "GET", "/wireguard/peers", nil, &out)
	return out, err
}
func (c Client) RotatePSK(ctx context.Context, deviceID string) error {
	if deviceID != "" && !identityName.MatchString(deviceID) {
		return fmt.Errorf("invalid identity")
	}
	return c.Socket.Do(ctx, "POST", "/wireguard/psk/rotate", map[string]string{"DeviceID": deviceID}, &struct{}{})
}
