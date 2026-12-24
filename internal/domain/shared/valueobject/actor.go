package valueobject

// Actor identifies the authenticated principal performing a management or self-service operation.
type Actor struct {
	ID       string
	Username string
}
