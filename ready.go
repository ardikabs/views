package views

// Ready implements the ready.Readiness interface from CoreDNS.
// It returns true once the initial snapshot has been loaded (or immediately in webhook-only mode).
func (v *Views) Ready() bool {
	return v.ready.Load()
}
