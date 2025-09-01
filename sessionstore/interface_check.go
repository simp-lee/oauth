package sessionstore

// Compile-time interface implementation check
var (
	_ Store = (*Redis)(nil)
	_ Store = (*Memory)(nil)
)
