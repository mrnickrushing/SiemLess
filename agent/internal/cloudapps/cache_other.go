//go:build !windows

package cloudapps

import "context"

// CanReadCache says whether this system keeps the names it looked up where they can be read.
const CanReadCache = false

func Cache(context.Context) ([]string, error) { return nil, nil }
