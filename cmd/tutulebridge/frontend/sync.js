// Generates dist/index.html from the loopback panel page so the GUI
// window and the browser panel share one UI source. The fetch-based
// api() is replaced with Wails bindings (window.go.main.guiApp).
const fs = require('fs');
const path = require('path');
const src = path.join(__dirname, '..', '..', '..', 'internal', 'panel', 'index.html');
let html = fs.readFileSync(src, 'utf8');
const apiStart = html.indexOf('async function api(path,body){');
const apiEnd = html.indexOf('\n}', apiStart);
if (apiStart < 0 || apiEnd < 0) { console.error('api() not found in panel index.html'); process.exit(1); }
const shim = `async function api(path,body){
  const g=window.go.main.guiApp;
  switch(path){
    case "/api/state": return g.State();
    case "/api/profile": return g.SetProfile(body.profile,!!body.confirm);
    case "/api/root": return g.SetRoot(body.root);
    case "/api/tailnet": return g.SetTailnet(!!body.enabled);
    case "/api/pause": return g.SetPaused(!!body.paused);
    case "/api/ports": return g.SetPorts(body.port,body.tailnetPort);
    case "/api/checkpoints": return g.Checkpoints();
    case "/api/audit": return g.Audit();
    case "/api/rollback": await g.Rollback(body.id); return {ok:true};
    case "/api/token": return {token:await g.Token()};
    case "/api/reveal-tunnel-token": return {token:await g.RevealTunnelToken(body.kind||"")};
    case "/api/tunnel": return g.SetTunnel(body.mode,!!body.start);
    case "/api/cloudflared-path": return g.SetCloudflaredPath(body.path||"");
    case "/api/ngrok-path": return g.SetNgrokPath(body.path||"");
    case "/api/pick-ngrok": return g.PickNgrok();
    case "/api/pick-cloudflared": return g.PickCloudflared();
    case "/api/download-tool": return g.DownloadTool(body.tool||"");
    case "/api/tunnel-config": return g.SetTunnelConfig(body.namedDomain||"",body.namedToken||"",body.ngrokDomain||"",body.ngrokToken||"",!!body.publicPower,!!body.confirm);
    default: throw new Error("unknown api "+path);
  }
}`;
html = html.slice(0, apiStart) + shim + html.slice(apiEnd + 2);
// External download links open in the system browser, not the webview.
html = html.replace('</script>', `document.addEventListener("click",e=>{
  const a=e.target.closest('a[target="_blank"]');
  if(a){e.preventDefault();window.go.main.guiApp.OpenURL(a.href);}
});
</script>`);
fs.mkdirSync(path.join(__dirname, 'dist'), { recursive: true });
fs.writeFileSync(path.join(__dirname, 'dist', 'index.html'), html);
console.log('frontend/dist/index.html', html.length, 'bytes');
