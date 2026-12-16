//go:build gui

package main

import (
	"context"
	"embed"
	"os"
	"time"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	wruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

//go:embed all:frontend/dist
var guiAssets embed.FS

// guiApp is the Wails-bound facade over app. Method names are called
// from frontend/dist/index.html via window.go.main.guiApp.
type guiApp struct {
	a   *app
	ctx context.Context
}

func (g *guiApp) startup(ctx context.Context) {
	g.ctx = ctx
	wruntime.WindowShow(ctx)
	wruntime.WindowUnminimise(ctx)
	wruntime.WindowCenter(ctx)
	go setWindowIcon()
}

func (g *guiApp) State() interface{} { return g.a.State() }

func (g *guiApp) SetProfile(profile string, confirm bool) (interface{}, error) {
	if err := g.a.SetProfile(profile, confirm); err != nil {
		return nil, err
	}
	return g.a.State(), nil
}

func (g *guiApp) SetRoot(root string) (interface{}, error) {
	if err := g.a.SetRoot(root); err != nil {
		return nil, err
	}
	return g.a.State(), nil
}

func (g *guiApp) SetTailnet(enabled bool) (interface{}, error) {
	if err := g.a.SetTailnet(enabled); err != nil {
		return nil, err
	}
	return g.a.State(), nil
}

func (g *guiApp) SetPaused(paused bool) interface{} {
	g.a.SetPaused(paused)
	return g.a.State()
}

func (g *guiApp) SetPorts(port, tailnetPort int) (interface{}, error) {
	if err := g.a.SetPorts(port, tailnetPort); err != nil {
		return nil, err
	}
	return g.a.State(), nil
}

func (g *guiApp) Checkpoints() (interface{}, error) { return g.a.Checkpoints() }
func (g *guiApp) Audit() interface{}                { return g.a.Audit() }
func (g *guiApp) Token() string                     { return g.a.Token() }

// RevealTunnelToken is the Wails binding for the eye button; local
// webview only, the value is never logged or audited.
func (g *guiApp) RevealTunnelToken(kind string) (string, error) {
	return g.a.RevealTunnelToken(kind)
}
func (g *guiApp) SetCloudflaredPath(path string) (interface{}, error) {
	if err := g.a.SetCloudflaredPath(path); err != nil {
		return nil, err
	}
	return g.a.State(), nil
}

// PickCloudflared opens a file dialog for cloudflared-windows-amd64.exe.
func (g *guiApp) PickCloudflared() (interface{}, error) {
	if g.ctx == nil {
		return g.a.State(), nil
	}
	path, err := wruntime.OpenFileDialog(g.ctx, wruntime.OpenDialogOptions{
		Title: "Select cloudflared executable",
		Filters: []wruntime.FileFilter{
			{DisplayName: "cloudflared (*.exe)", Pattern: "*.exe"},
		},
	})
	if err != nil || path == "" {
		return g.a.State(), err
	}
	if err := g.a.SetCloudflaredPath(path); err != nil {
		return nil, err
	}
	return g.a.State(), nil
}

func (g *guiApp) SetNgrokPath(path string) (interface{}, error) {
	if err := g.a.SetNgrokPath(path); err != nil {
		return nil, err
	}
	return g.a.State(), nil
}

// PickNgrok opens a file dialog for ngrok.exe.
func (g *guiApp) PickNgrok() (interface{}, error) {
	if g.ctx == nil {
		return g.a.State(), nil
	}
	path, err := wruntime.OpenFileDialog(g.ctx, wruntime.OpenDialogOptions{
		Title: "Select ngrok executable",
		Filters: []wruntime.FileFilter{
			{DisplayName: "ngrok (*.exe)", Pattern: "*.exe"},
		},
	})
	if err != nil || path == "" {
		return g.a.State(), err
	}
	if err := g.a.SetNgrokPath(path); err != nil {
		return nil, err
	}
	return g.a.State(), nil
}

// DownloadTool is the Wails binding for one-click official
// cloudflared/ngrok download; progress rides in State.
func (g *guiApp) DownloadTool(tool string) (interface{}, error) {
	if err := g.a.DownloadTool(tool); err != nil {
		return nil, err
	}
	return g.a.State(), nil
}

func (g *guiApp) Rollback(id string) error { return g.a.Rollback(id) }

func (g *guiApp) SetTunnel(mode string, start bool) (interface{}, error) {
	if err := g.a.SetTunnel(mode, start); err != nil {
		return nil, err
	}
	return g.a.State(), nil
}

func (g *guiApp) SetTunnelConfig(namedDomain, namedToken, ngrokDomain, ngrokToken string, publicPower, confirm bool) (interface{}, error) {
	if err := g.a.SetTunnelConfig(namedDomain, namedToken, ngrokDomain, ngrokToken, publicPower, confirm); err != nil {
		return nil, err
	}
	return g.a.State(), nil
}

// OpenURL opens an external download page in the system browser.
func (g *guiApp) OpenURL(url string) {
	if g.ctx != nil {
		wruntime.BrowserOpenURL(g.ctx, url)
	}
}

func runGUI() error {
	a, panelURL, cleanup, err := startApp()
	if err != nil {
		// Already running or panel port taken: show existing panel.
		if !wakeExistingWindow() {
			openBrowser(panelURLFallback())
		}
		return err
	}
	defer cleanup()
	g := &guiApp{a: a}
	// Tray: left click reopens the window, right click menu exits.
	// Closing the window quits the app and stops listeners/tunnels.
	startTray(func() {
		if g.ctx != nil {
			wruntime.WindowShow(g.ctx)
			wruntime.WindowUnminimise(g.ctx)
		}
	}, func() { go func() { a.shutdown(); cleanup() }(); time.Sleep(2 * time.Second); os.Exit(0) })
	_ = panelURL
	err = wails.Run(&options.App{
		Title:             "Tutulebridge",
		Width:             1180,
		Height:            780,
		MinWidth:          900,
		MinHeight:         600,
		HideWindowOnClose: false, // close = quit (user expectation)
		AssetServer:       &assetserver.Options{Assets: guiAssets},
		OnStartup:         g.startup,
		Bind:              []interface{}{g},
	})
	a.shutdown()
	if err != nil {
		showErrorBox("Tutulebridge window failed to start: " + err.Error())
	}
	return err
}

func panelURLFallback() string { return "http://127.0.0.1:49273/" }
