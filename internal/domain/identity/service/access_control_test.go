package service

import (
	"errors"
	"testing"

	iderr "github.com/goairix/openvpn/internal/domain/identity/errors"
	"github.com/goairix/openvpn/internal/domain/identity/model"
)

func TestAccessControlOrdinaryAdminCannotTouchAdmin(t *testing.T) {
	ac := NewAccessControlService()
	ordinary := model.User{ID: "local:op", Username: "op", Admin: true, Enabled: true, Modules: []model.Module{model.ModuleAccounts}}
	super := model.User{ID: "local:root", Username: "root", Admin: true, SuperAdmin: true, Enabled: true}
	otherAdmin := model.User{ID: "local:op2", Username: "op2", Admin: true, Enabled: true}
	regular := model.User{ID: "local:alice", Username: "alice", Enabled: true}

	if err := ac.CanManageAccount(ordinary, otherAdmin); !errors.Is(err, iderr.ErrForbidden) {
		t.Fatalf("expected ordinary admin managing admin to fail with ErrForbidden, got %v", err)
	}
	if err := ac.CanManageAccount(ordinary, regular); err != nil {
		t.Fatalf("expected ordinary admin with accounts module to manage regular user, got %v", err)
	}
	if err := ac.CanManageAccount(super, otherAdmin); err != nil {
		t.Fatalf("expected superadmin to manage other admin, got %v", err)
	}
}

func TestAccessControlPreserveLastLocalSuperAdmin(t *testing.T) {
	ac := NewAccessControlService()
	root1 := model.User{ID: "local:admin", Username: "admin", Admin: true, SuperAdmin: true, Enabled: true}
	root2 := model.User{ID: "local:admin2", Username: "admin2", Admin: true, SuperAdmin: true, Enabled: true}

	// Only 1 local superadmin -> blocked.
	if err := ac.PreserveSuperAdmin(root1, []model.User{root1}, map[string]string{root1.ID: "h1"}); !errors.Is(err, iderr.ErrLastSuperAdmin) {
		t.Fatalf("expected ErrLastSuperAdmin, got %v", err)
	}
	// Two local superadmins with passwords -> allowed.
	if err := ac.PreserveSuperAdmin(root1, []model.User{root1, root2}, map[string]string{root1.ID: "h1", root2.ID: "h2"}); err != nil {
		t.Fatalf("expected allowed when backup local superadmin exists, got %v", err)
	}
}
