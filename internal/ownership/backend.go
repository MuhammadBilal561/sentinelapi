package ownership

// Backend selects the trusted ownership provider at startup.
type Backend string

const (
	BackendStatic   Backend = "static"
	BackendPostgres Backend = "postgres"
)
