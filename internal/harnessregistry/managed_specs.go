package harnessregistry

import (
	upstream "github.com/relux-works/haligward-pantheon/pkg/harnessregistry"
	"github.com/relux-works/haligward/internal/harnessapi"
)

func ManagedHomeSpecs() []harnessapi.ManagedHomeSpec { return upstream.ManagedHomeSpecs() }

// ManagedHomeFlag returns the CLI flag used to relocate the managed home for
// flag-transported harnesses (CIP-0033).
func ManagedHomeFlag(id harnessapi.ID) string {
	switch CanonicalID(id) {
	case "antigravity", "agy":
		return "--gemini_dir"
	default:
		return ""
	}
}
