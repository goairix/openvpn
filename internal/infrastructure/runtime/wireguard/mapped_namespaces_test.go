package wireguard

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestMappedNamespacesEmptyInstallation(t *testing.T) {
	for _, tc := range []struct {
		name, output string
		commandErr   error
		want         map[string]bool
		wantErr      bool
	}{
		{name: "missing namespace directory", want: map[string]bool{}},
		{name: "whitespace", output: "\n", want: map[string]bool{}},
		{name: "empty JSON", output: "[]", want: map[string]bool{}},
		{name: "existing namespace", output: `[{"name":"existing","id":0}]`, want: map[string]bool{"existing": true}},
		{name: "malformed output", output: "[", wantErr: true},
		{name: "command failure", commandErr: errors.New("permission denied"), wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &Runtime{run: func(_ context.Context, name string, args ...string) ([]byte, error) {
				if name+" "+strings.Join(args, " ") != "ip -j netns list" {
					t.Fatal("unexpected command")
				}
				return []byte(tc.output), tc.commandErr
			}}
			got, err := r.mappedNamespaces(context.Background())
			if (err != nil) != tc.wantErr {
				t.Fatalf("error=%v", err)
			}
			if err == nil && !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v; want %v", got, tc.want)
			}
		})
	}
}
