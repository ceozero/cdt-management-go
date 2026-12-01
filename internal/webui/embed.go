package webui

import (
	"embed"
	"encoding/json"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
)

//go:embed all:static
var embeddedFS embed.FS

// BootSettingsFunc returns (theme, skin) for anti-FOUC injection into index.html.
type BootSettingsFunc func() (theme string, skin string)

// Handler serves embedded dual-skin static assets ("classic" at / and "glass" at /glass/)
// with SPA fallback and dynamic <head> __BOOT_THEME__ / __BOOT_SKIN__ script injection.
func Handler(bootFn BootSettingsFunc) http.Handler {
	sub, err := fs.Sub(embeddedFS, "static")
	if err != nil {
		panic(err)
	}
	return HandlerWithFS(sub, bootFn)
}

// HandlerWithFS builds the SPA & dual-skin static asset handler against any fs.FS (used by unit tests too).
func HandlerWithFS(sub fs.FS, bootFn BootSettingsFunc) http.Handler {
	fileServer := http.FileServer(http.FS(sub))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upath := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")

		// Check if static/index.html is built yet
		if _, err := fs.Stat(sub, "index.html"); err != nil {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"message":"前端资源未构建。请先构建 web 与 web-glass。","hint":"cd web && npm run build && cd ../web-glass && npm run build"}`))
			return
		}

		isHashedAssetDir := strings.HasPrefix(upath, "assets/") || strings.HasPrefix(upath, "glass/assets/")

		// Serve exact static asset if it exists as a regular file (and isn't index.html needing boot script)
		if upath != "" && upath != "index.html" && upath != "glass/index.html" {
			if info, err := fs.Stat(sub, upath); err == nil && !info.IsDir() {
				ext := strings.ToLower(path.Ext(upath))
				if ctype := mime.TypeByExtension(ext); ctype != "" {
					w.Header().Set("Content-Type", ctype)
				} else if ext == ".webp" {
					w.Header().Set("Content-Type", "image/webp")
				}
				if isHashedAssetDir {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				} else {
					w.Header().Set("Cache-Control", "public, max-age=86400")
				}
				fileServer.ServeHTTP(w, r)
				return
			}
			// Never return 200 text/html for missing JS/CSS bundles under /assets/ or /glass/assets/
			if isHashedAssetDir {
				http.NotFound(w, r)
				return
			}
		}

		theme, skin := "system", "classic"
		if bootFn != nil {
			t, s := bootFn()
			if t == "light" || t == "dark" || t == "system" {
				theme = t
			}
			if s == "classic" || s == "glass" {
				skin = s
			}
		}

		entryName := "index.html"
		if skin == "glass" {
			if _, err := fs.Stat(sub, "glass/index.html"); err == nil {
				entryName = "glass/index.html"
			}
		}
		raw, err := fs.ReadFile(sub, entryName)
		if err != nil {
			http.Error(w, "missing SPA index.html", http.StatusInternalServerError)
			return
		}

		themeJSON, _ := json.Marshal(theme)
		skinJSON, _ := json.Marshal(skin)
		bootScript := "<script>window.__BOOT_THEME__=" + string(themeJSON) + ";window.__BOOT_SKIN__=" + string(skinJSON) + ";</script>"
		html := strings.Replace(string(raw), "<head>", "<head>"+bootScript, 1)

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(html))
	})
}
