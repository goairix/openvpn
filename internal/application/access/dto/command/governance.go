package command

import (
	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
)

// SaveResourceGroupCommand creates or updates a flat resource group.
type SaveResourceGroupCommand struct {
	ID               string
	UpdateExisting   bool
	Name             string
	Description      string
	ResourceIDs      []string
	Tags             []string
	OwnerIDs         []string
	Requestable      bool
	MaxGrantTTLHours int
	RequireStepUp    bool
	GatewayGroupID   string
}

// SaveAccessTemplateCommand creates or updates a reusable role access blueprint.
type SaveAccessTemplateCommand struct {
	ID              string
	UpdateExisting  bool
	Name            string
	Description     string
	ResourceIDs     []string
	GroupIDs        []string
	DefaultTTLHours int
	Condition       *accessmodel.AccessCondition
}

// ApplyAccessTemplateCommand applies an AccessTemplate's resources and groups to one principal.
type ApplyAccessTemplateCommand struct {
	TemplateID       string
	SubjectKind      accessmodel.SubjectKind
	SubjectID        string
	OverrideTTLHours *int
}
