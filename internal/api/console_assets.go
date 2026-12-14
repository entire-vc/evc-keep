package api

import (
	_ "embed"
	"net/http"
	"strconv"
)

// Canonical brand mark and browser icons embedded in the binary so the console
// stays completely self-contained with zero external requests.
var (
	//go:embed console_assets/favicon.svg
	consoleFaviconSVG []byte

	//go:embed console_assets/favicon.ico
	consoleFaviconICO []byte

	//go:embed console_assets/apple-touch-icon.png
	consoleAppleTouchIcon []byte
)

func writeConsoleAsset(w http.ResponseWriter, r *http.Request, contentType string, body []byte) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(body)
}

func (c *consoleRoutes) faviconSVG(w http.ResponseWriter, r *http.Request, _ consoleVisit) {
	writeConsoleAsset(w, r, "image/svg+xml; charset=utf-8", consoleFaviconSVG)
}

func (c *consoleRoutes) faviconICO(w http.ResponseWriter, r *http.Request, _ consoleVisit) {
	writeConsoleAsset(w, r, "image/x-icon", consoleFaviconICO)
}

func (c *consoleRoutes) appleTouchIcon(w http.ResponseWriter, r *http.Request, _ consoleVisit) {
	writeConsoleAsset(w, r, "image/png", consoleAppleTouchIcon)
}
