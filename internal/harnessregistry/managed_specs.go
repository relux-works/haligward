package harnessregistry

import (
	upstream "github.com/relux-works/haligward-pantheon/pkg/harnessregistry"
	"github.com/relux-works/haligward/internal/harnessapi"
)

func ManagedHomeSpecs() []harnessapi.ManagedHomeSpec { return upstream.ManagedHomeSpecs() }
