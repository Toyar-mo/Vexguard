package web

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var distEmbed embed.FS

// DistFS returns a filesystem rooted at the compiled Vite SPA bundle (web/dist).
func DistFS() (fs.FS, error) {
	return fs.Sub(distEmbed, "dist")
}
