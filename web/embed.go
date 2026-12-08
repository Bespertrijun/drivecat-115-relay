// Package web embeds the browser preview page served at /s/{share_id}.
package web

import (
	"embed"
	"io/fs"
)

//go:embed static
var files embed.FS

// Static returns the preview page assets (index.html, app.mjs, dc115.mjs, style.css).
func Static() fs.FS {
	sub, err := fs.Sub(files, "static")
	if err != nil {
		panic(err)
	}
	return sub
}
